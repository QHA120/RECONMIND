from __future__ import annotations

import xml.etree.ElementTree as ET

from reconmind.importers.normalize import (
    NormalizedAssetRef,
    NormalizedFinding,
    NormalizedHostRecord,
    NormalizedPortObservation,
    ParsedScanArtifact,
    classify_category,
    extract_cves,
    normalize_severity,
    parse_cvss,
    truncate_evidence,
)


def import_nessus_root(root: ET.Element) -> ParsedScanArtifact:
    hosts: list[NormalizedHostRecord] = []
    findings: list[NormalizedFinding] = []

    for report_host in root.findall(".//ReportHost"):
        props: dict[str, str] = {}
        for tag in report_host.findall("HostProperties/tag"):
            name = tag.get("name")
            if name and tag.text:
                props[name] = tag.text.strip()

        ip_addr = props.get("host-ip")
        hostname = props.get("host-fqdn") or report_host.get("name")
        if hostname == ip_addr:
            hostname = None
        os_name = props.get("operating-system")

        asset = NormalizedAssetRef(ip=ip_addr, hostname=hostname, os=os_name)
        if not asset.identity():
            continue

        seen_ports: dict[tuple[int, str], NormalizedPortObservation] = {}

        for item in report_host.findall("ReportItem"):
            try:
                port_num = int(item.get("port") or "0")
            except ValueError:
                port_num = 0
            port_opt = port_num if 1 <= port_num <= 65535 else None
            protocol = (item.get("protocol") or "tcp").lower()
            service = (item.get("svc_name") or "").strip()
            plugin_name = (item.get("pluginName") or "").strip()
            if not plugin_name:
                continue

            if port_opt is not None and (port_opt, protocol) not in seen_ports:
                seen_ports[(port_opt, protocol)] = NormalizedPortObservation(
                    port=port_opt,
                    protocol=protocol,
                    service=service,
                    state="open",
                )

            cves: list[str] = []
            for cve_el in item.findall("cve"):
                if cve_el.text:
                    cves.extend(extract_cves(cve_el.text))
            cves = list(dict.fromkeys(cves))

            raw_cvss = item.findtext("cvss3_base_score") or item.findtext("cvss_base_score") or ""
            cvss = parse_cvss(raw_cvss.strip())
            severity = normalize_severity(item.get("severity"), cvss=cvss)

            synopsis = (item.findtext("synopsis") or "").strip()
            plugin_output = (item.findtext("plugin_output") or "").strip()
            evidence = "\n".join(part for part in (synopsis, plugin_output) if part)

            category = classify_category(
                title=plugin_name,
                service=service,
                port=port_opt,
                cve_ids=cves,
            )

            findings.append(
                NormalizedFinding(
                    asset=asset,
                    port=port_opt,
                    protocol=protocol,
                    service=service,
                    product="",
                    version="",
                    title=plugin_name,
                    cve_ids=cves,
                    cvss=cvss,
                    severity=severity,
                    evidence=truncate_evidence(evidence),
                    category=category,
                    source_tool="nessus",
                )
            )

        hosts.append(NormalizedHostRecord(asset=asset, ports=list(seen_ports.values())))

    return ParsedScanArtifact(
        source_tool="nessus",
        scanned_at=None,
        hosts=hosts,
        findings=findings,
    )
