from __future__ import annotations

import xml.etree.ElementTree as ET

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
    normalize_severity,
    parse_cvss,
    parse_scan_timestamp,
    truncate_evidence,
)


def _parse_port_spec(raw_port: str) -> tuple[int | None, str, str]:
    cleaned = raw_port.strip()
    service = ""
    if "(" in cleaned and cleaned.endswith(")"):
        base, svc = cleaned.split("(", 1)
        cleaned = base.strip()
        service = svc[:-1].strip()

    parts = cleaned.split("/", 1)
    proto = parts[1].strip().lower() if len(parts) == 2 and parts[1].strip() else "tcp"
    try:
        port_num = int(parts[0].strip())
    except ValueError:
        return None, proto, service
    if 1 <= port_num <= 65535:
        return port_num, proto, service
    return None, proto, service


def import_openvas_root(root: ET.Element) -> ParsedScanArtifact:
    host_ports: dict[str, dict[tuple[int, str], NormalizedPortObservation]] = {}
    host_refs: dict[str, NormalizedAssetRef] = {}
    findings: list[NormalizedFinding] = []
    scanned_at = parse_scan_timestamp(
        root.findtext("report/scan_start")
        or root.findtext("scan_start")
        or root.findtext("creation_time")
    )
    for host_el in root.findall(".//report/host"):
        ip_text = (host_el.findtext("ip") or "").strip()
        if ip_text:
            ref = NormalizedAssetRef(ip=ip_text)
            rid = ref.identity()
            if rid:
                host_refs.setdefault(rid, ref)
                host_ports.setdefault(rid, {})

    for result in root.findall(".//result"):
        host_el = result.find("host")
        host_text = (host_el.text or "").strip() if host_el is not None else ""
        hostname_el = host_el.find("hostname") if host_el is not None else None
        hostname = (hostname_el.text or "").strip() if hostname_el is not None else None

        ip_addr = host_text if host_text and any(c.isdigit() for c in host_text) else None
        if not ip_addr and host_text and not hostname:
            hostname = host_text

        asset = NormalizedAssetRef(ip=ip_addr, hostname=hostname)
        ident = asset.identity()
        if not ident:
            continue

        host_refs.setdefault(ident, asset)
        host_ports.setdefault(ident, {})

        port_num, protocol, service = _parse_port_spec(result.findtext("port") or "")
        if port_num is not None:
            host_ports[ident].setdefault(
                (port_num, protocol),
                NormalizedPortObservation(
                    port=port_num,
                    protocol=protocol,
                    service=service,
                    state="open",
                ),
            )

        nvt = result.find("nvt")
        nvt_oid = (nvt.get("oid") or "").strip() if nvt is not None else ""
        title = (
            (nvt.findtext("name") if nvt is not None else None)
            or result.findtext("name")
            or "OpenVAS Finding"
        ).strip()

        cve_texts: list[str] = []
        if nvt is not None:
            cve_texts.append(nvt.findtext("cve") or "")
            for ref in nvt.findall("refs/ref"):
                if (ref.get("type") or "").lower() == "cve" and ref.get("id"):
                    cve_texts.append(ref.get("id") or "")
        cves = extract_cves(*cve_texts, title)

        cvss = parse_cvss(
            (nvt.findtext("cvss_base") if nvt is not None else None)
            or result.findtext("severity")
        )
        threat = (result.findtext("threat") or "").strip()
        severity = normalize_severity(threat, cvss=cvss)

        description = (result.findtext("description") or "").strip()
        tags = (nvt.findtext("tags") if nvt is not None else "") or ""
        evidence = "\n".join(part for part in (description, tags.strip()) if part)
        cwe_texts: list[str] = [description, tags]
        if nvt is not None:
            for ref in nvt.findall("refs/ref"):
                if (ref.get("type") or "").lower() == "cwe" and ref.get("id"):
                    cwe_texts.append(ref.get("id") or "")
        cwes = extract_cwes(*cwe_texts)

        category = classify_category(
            title=title,
            service=service,
            port=port_num,
            cve_ids=cves,
        )

        findings.append(
            NormalizedFinding(
                asset=asset,
                port=port_num,
                protocol=protocol,
                service=service,
                product="",
                version="",
                title=title,
                cve_ids=cves,
                cvss=cvss,
                severity=severity,
                evidence=truncate_evidence(evidence),
                category=category,
                source_tool="openvas",
                rule_id=nvt_oid,
                location="",
                cwe_ids=cwes,
            )
        )

    hosts = [
        NormalizedHostRecord(asset=host_refs[ident], ports=list(host_ports[ident].values()))
        for ident in host_refs
    ]
    coverage = ScanCoverage(
        scope="host_list",
        host_identities=list(host_refs.keys()),
        ports_by_host={
            ident: sorted(f"{proto}/{port_n}" for port_n, proto in ports_map.keys())
            for ident, ports_map in host_ports.items()
        },
        full_host_scan=True,
        complete=True,
    )

    return ParsedScanArtifact(
        source_tool="openvas",
        scanned_at=scanned_at,
        hosts=hosts,
        findings=findings,
        coverage=coverage,
    )
