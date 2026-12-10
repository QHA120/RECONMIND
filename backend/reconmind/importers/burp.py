from __future__ import annotations

import base64
import xml.etree.ElementTree as ET
from urllib.parse import urlsplit

from reconmind.importers.normalize import (
    NormalizedAssetRef,
    NormalizedFinding,
    NormalizedHostRecord,
    NormalizedPortObservation,
    ParsedScanArtifact,
    classify_category,
    extract_cves,
    normalize_severity,
    truncate_evidence,
)


def _decode_burp_text(elem: ET.Element | None) -> str:
    if elem is None or not elem.text:
        return ""
    raw = elem.text.strip()
    if (elem.get("base64") or "").lower() == "true":
        try:
            return base64.b64decode(raw).decode("utf-8", errors="replace")
        except Exception:
            return raw
    return raw


def import_burp_root(root: ET.Element) -> ParsedScanArtifact:
    host_refs: dict[str, NormalizedAssetRef] = {}
    host_ports: dict[str, dict[tuple[int, str], NormalizedPortObservation]] = {}
    findings: list[NormalizedFinding] = []

    for issue in root.findall("issue"):
        host_el = issue.find("host")
        raw_host = (host_el.text or "").strip() if host_el is not None else ""
        ip_attr = (host_el.get("ip") or "").strip() if host_el is not None else ""

        parsed = urlsplit(raw_host if "://" in raw_host else f"http://{raw_host}")
        hostname = parsed.hostname
        scheme = parsed.scheme.lower() if parsed.scheme else "http"
        port_num = parsed.port or (443 if scheme == "https" else 80)

        if hostname and not ip_attr and all(c.isdigit() or c == "." for c in hostname):
            ip_attr = hostname
            hostname = None

        asset = NormalizedAssetRef(ip=ip_attr or None, hostname=hostname)
        ident = asset.identity()
        if not ident:
            continue

        host_refs.setdefault(ident, asset)
        host_ports.setdefault(ident, {})
        if 1 <= port_num <= 65535:
            host_ports[ident].setdefault(
                (port_num, "tcp"),
                NormalizedPortObservation(
                    port=port_num,
                    protocol="tcp",
                    service=scheme,
                    state="open",
                ),
            )

        title = (issue.findtext("name") or "Burp Suite Issue").strip()
        path = (issue.findtext("path") or "").strip()
        severity = normalize_severity(issue.findtext("severity"))
        detail = _decode_burp_text(issue.find("issueDetail"))
        background = _decode_burp_text(issue.find("issueBackground"))

        evidence_parts = [f"URL: {raw_host}{path}"] if raw_host else []
        if detail:
            evidence_parts.append(detail)
        elif background:
            evidence_parts.append(background)
        evidence = "\n".join(evidence_parts)

        cves = extract_cves(title, detail, background)
        category = classify_category(
            title=title,
            service=scheme,
            port=port_num,
            cve_ids=cves,
        )

        findings.append(
            NormalizedFinding(
                asset=asset,
                port=port_num if 1 <= port_num <= 65535 else None,
                protocol="tcp",
                service=scheme,
                product="",
                version="",
                title=title,
                cve_ids=cves,
                cvss=None,
                severity=severity,
                evidence=truncate_evidence(evidence),
                category=category,
                source_tool="burp",
            )
        )

    hosts = [
        NormalizedHostRecord(asset=host_refs[ident], ports=list(host_ports[ident].values()))
        for ident in host_refs
    ]

    return ParsedScanArtifact(
        source_tool="burp",
        scanned_at=None,
        hosts=hosts,
        findings=findings,
    )
