from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from reconmind.importers.normalize import (
    NormalizedAssetRef,
    NormalizedFinding,
    NormalizedHostRecord,
    NormalizedPortObservation,
    ParsedScanArtifact,
    ScanCoverage,
    classify_category,
    extract_cves,
    extract_cwes,
    normalize_location,
    normalize_severity,
    parse_cvss,
    parse_scan_timestamp,
    truncate_evidence,
)


def import_nuclei_items(items: list[dict[str, Any]]) -> ParsedScanArtifact:
    host_refs: dict[str, NormalizedAssetRef] = {}
    host_ports: dict[str, dict[tuple[int, str], NormalizedPortObservation]] = {}
    findings: list[NormalizedFinding] = []
    scan_timestamps: list[str] = []

    for item in items:
        info = item.get("info") if isinstance(item.get("info"), dict) else {}
        classification = (
            info.get("classification") if isinstance(info.get("classification"), dict) else {}
        )

        raw_target = str(item.get("matched-at") or item.get("host") or "").strip()
        ip_addr = str(item.get("ip") or "").strip() or None

        parsed = urlsplit(raw_target if "://" in raw_target else f"http://{raw_target}")
        hostname = parsed.hostname
        scheme = parsed.scheme.lower() if parsed.scheme else "http"
        default_port = 443 if scheme == "https" else (80 if "://" in raw_target else None)
        port_num = parsed.port or default_port

        if hostname and not ip_addr and all(c.isdigit() or c == "." for c in hostname):
            ip_addr = hostname
            hostname = None

        asset = NormalizedAssetRef(ip=ip_addr, hostname=hostname)
        ident = asset.identity()
        if not ident:
            continue

        host_refs.setdefault(ident, asset)
        host_ports.setdefault(ident, {})
        if port_num and 1 <= port_num <= 65535:
            host_ports[ident].setdefault(
                (port_num, "tcp"),
                NormalizedPortObservation(
                    port=port_num,
                    protocol="tcp",
                    service=scheme,
                    state="open",
                ),
            )

        template_id = str(item.get("template-id") or "").strip()
        title = str(info.get("name") or template_id or "Nuclei Finding").strip()
        location = normalize_location(parsed.path)
        ts = parse_scan_timestamp(str(item.get("timestamp") or ""))
        if ts:
            scan_timestamps.append(ts)

        raw_cve = classification.get("cve-id")
        cve_candidates: list[str] = [template_id, title]
        if isinstance(raw_cve, list):
            cve_candidates.extend(str(c) for c in raw_cve)
        elif isinstance(raw_cve, str):
            cve_candidates.append(raw_cve)
        cves = extract_cves(*cve_candidates)

        cvss = parse_cvss(classification.get("cvss-score"))
        severity = normalize_severity(str(info.get("severity") or ""), cvss=cvss)

        extracted = item.get("extracted-results")
        extracted_str = ", ".join(str(x) for x in extracted) if isinstance(extracted, list) else ""
        description = str(info.get("description") or "").strip()
        raw_cwe = classification.get("cwe-id")
        cwe_candidates: list[str] = [description]
        if isinstance(raw_cwe, list):
            cwe_candidates.extend(str(c) for c in raw_cwe)
        elif isinstance(raw_cwe, str):
            cwe_candidates.append(raw_cwe)
        cwes = extract_cwes(*cwe_candidates)
        evidence = "\n".join(
            part
            for part in (
                f"Template: {template_id}" if template_id else "",
                f"Matched: {raw_target}" if raw_target else "",
                f"Extracted: {extracted_str}" if extracted_str else "",
                description,
            )
            if part
        )

        category = classify_category(
            title=f"{title} {template_id}",
            service=scheme,
            port=port_num,
            cve_ids=cves,
        )

        findings.append(
            NormalizedFinding(
                asset=asset,
                port=port_num if port_num and 1 <= port_num <= 65535 else None,
                protocol="tcp",
                service=scheme,
                product="",
                version="",
                title=title,
                cve_ids=cves,
                cvss=cvss,
                severity=severity,
                evidence=truncate_evidence(evidence),
                category=category,
                source_tool="nuclei",
                rule_id=template_id,
                location=location,
                cwe_ids=cwes,
            )
        )

    hosts = [
        NormalizedHostRecord(asset=host_refs[ident], ports=list(host_ports[ident].values()))
        for ident in host_refs
    ]
    coverage = ScanCoverage(
        scope="matches_only",
        host_identities=list(host_refs.keys()),
        ports_by_host={
            ident: sorted(f"{proto}/{port_n}" for port_n, proto in ports_map.keys())
            for ident, ports_map in host_ports.items()
        },
        full_host_scan=False,
        complete=True,
    )

    return ParsedScanArtifact(
        source_tool="nuclei",
        scanned_at=max(scan_timestamps) if scan_timestamps else None,
        hosts=hosts,
        findings=findings,
        coverage=coverage,
    )
