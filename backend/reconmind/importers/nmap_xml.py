from __future__ import annotations

import xml.etree.ElementTree as ET
from datetime import datetime, timezone

from reconmind.importers.normalize import (
    NormalizedAssetRef,
    NormalizedFinding,
    NormalizedHostRecord,
    NormalizedPortObservation,
    ParsedScanArtifact,
    classify_category,
    extract_cves,
    truncate_evidence,
)

_MEDIUM_CATEGORIES = frozenset({
    "exposed_database",
    "exposed_admin_service",
    "unnecessary_service",
})


def _epoch_to_iso(raw_epoch: str | None) -> str | None:
    if not raw_epoch:
        return None
    try:
        return datetime.fromtimestamp(int(raw_epoch), tz=timezone.utc).isoformat()
    except (ValueError, OSError):
        return None


def import_nmap_xml_root(root: ET.Element) -> ParsedScanArtifact:
    scanned_at = _epoch_to_iso(root.get("start"))
    hosts: list[NormalizedHostRecord] = []
    findings: list[NormalizedFinding] = []

    for host_el in root.findall("host"):
        status_el = host_el.find("status")
        if status_el is not None and status_el.get("state") == "down":
            continue

        ip_addr: str | None = None
        for addr_el in host_el.findall("address"):
            addr_type = (addr_el.get("addrtype") or "").lower()
            if addr_type in {"ipv4", "ipv6"} and addr_el.get("addr"):
                ip_addr = addr_el.get("addr")
                break

        hostname: str | None = None
        hn_el = host_el.find("hostnames/hostname")
        if hn_el is not None and hn_el.get("name"):
            hostname = hn_el.get("name")

        os_name: str | None = None
        osmatch_el = host_el.find("os/osmatch")
        if osmatch_el is not None and osmatch_el.get("name"):
            os_name = osmatch_el.get("name")

        asset = NormalizedAssetRef(ip=ip_addr, hostname=hostname, os=os_name)
        if not asset.identity():
            continue

        port_observations: list[NormalizedPortObservation] = []
        for port_el in host_el.findall("ports/port"):
            state_el = port_el.find("state")
            state = (state_el.get("state") if state_el is not None else "open") or "open"
            if state != "open":
                continue

            try:
                port_num = int(port_el.get("portid") or "0")
            except ValueError:
                continue
            if not 1 <= port_num <= 65535:
                continue

            protocol = (port_el.get("protocol") or "tcp").lower()
            svc_el = port_el.find("service")
            service = (svc_el.get("name") if svc_el is not None else "") or ""
            product = (svc_el.get("product") if svc_el is not None else "") or ""
            version = (svc_el.get("version") if svc_el is not None else "") or ""
            extra = (svc_el.get("extrainfo") if svc_el is not None else "") or ""

            port_observations.append(
                NormalizedPortObservation(
                    port=port_num,
                    protocol=protocol,
                    service=service,
                    product=product,
                    version=version,
                    state="open",
                )
            )

            label = product or service or f"port-{port_num}"
            title = f"{label} exposed on {port_num}/{protocol}"
            evidence_parts = [f"Port {port_num}/{protocol} open"]
            if service:
                evidence_parts.append(f"service={service}")
            if product:
                evidence_parts.append(f"product={product}")
            if version:
                evidence_parts.append(f"version={version}")
            if extra:
                evidence_parts.append(f"extrainfo={extra}")

            scripts_output: list[str] = []
            for script_el in port_el.findall("script"):
                sid = script_el.get("id") or "script"
                sout = script_el.get("output") or ""
                if sout:
                    scripts_output.append(f"[{sid}] {sout}")

            full_evidence = "; ".join(evidence_parts)
            if scripts_output:
                full_evidence += "\n" + "\n".join(scripts_output)

            cves = extract_cves(full_evidence)
            category = classify_category(
                title=title,
                service=f"{service} {product}",
                port=port_num,
                cve_ids=cves,
            )
            severity = "medium" if category in _MEDIUM_CATEGORIES else "info"

            findings.append(
                NormalizedFinding(
                    asset=asset,
                    port=port_num,
                    protocol=protocol,
                    service=service,
                    product=product,
                    version=version,
                    title=title,
                    cve_ids=cves,
                    cvss=None,
                    severity=severity,
                    evidence=truncate_evidence(full_evidence),
                    category=category,
                    source_tool="nmap",
                )
            )

        hosts.append(NormalizedHostRecord(asset=asset, ports=port_observations))

    return ParsedScanArtifact(
        source_tool="nmap",
        scanned_at=scanned_at,
        hosts=hosts,
        findings=findings,
    )
