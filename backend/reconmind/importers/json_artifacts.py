from __future__ import annotations

from typing import Any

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
    parse_scan_timestamp,
    truncate_evidence,
)

_MEDIUM_CATEGORIES = frozenset({
    "exposed_database",
    "exposed_admin_service",
    "unnecessary_service",
})


def import_json_artifact(data: dict[str, Any], *, source_tool: str) -> ParsedScanArtifact:
    """Normalize existing Nmap JSON and RECONMIND summary JSON payloads."""
    source_meta = data.get("source") if isinstance(data.get("source"), dict) else {}
    scanned_at = (
        parse_scan_timestamp(str(source_meta.get("imported_at")))
        if source_meta.get("imported_at")
        else None
    )

    hosts: list[NormalizedHostRecord] = []
    findings: list[NormalizedFinding] = []
    host_identities: list[str] = []
    checked_ports_by_host: dict[str, set[str]] = {}

    raw_hosts = data.get("hosts") if isinstance(data.get("hosts"), list) else []
    for host in raw_hosts:
        if not isinstance(host, dict):
            continue
        if host.get("status") == "down":
            continue

        ip_addr: str | None = None
        for addr in host.get("addresses") or []:
            if isinstance(addr, str) and addr.strip():
                ip_addr = addr.strip()
                break
            if isinstance(addr, dict):
                atype = str(addr.get("type") or "").lower()
                if atype in {"", "ipv4", "ipv6"} and addr.get("address"):
                    ip_addr = str(addr["address"]).strip()
                    break

        hostname: str | None = None
        for hn in host.get("hostnames") or []:
            if isinstance(hn, str) and hn.strip():
                hostname = hn.strip()
                break
            if isinstance(hn, dict) and hn.get("name"):
                hostname = str(hn["name"]).strip()
                break

        asset = NormalizedAssetRef(ip=ip_addr, hostname=hostname)
        ident = asset.identity()
        if not ident:
            continue
        host_identities.append(ident)
        checked_ports_by_host.setdefault(ident, set())

        port_observations: list[NormalizedPortObservation] = []

        for port_entry in host.get("ports") or []:
            if not isinstance(port_entry, dict):
                continue
            port_num = port_entry.get("port")
            if not isinstance(port_num, int) or not 1 <= port_num <= 65535:
                continue
            protocol = str(port_entry.get("protocol") or "tcp").lower()
            checked_ports_by_host[ident].add(f"{protocol}/{port_num}")
            state = str(port_entry.get("state") or "open").lower()
            if state != "open":
                continue
            svc = port_entry.get("service") if isinstance(port_entry.get("service"), dict) else {}
            service_name = str(svc.get("name") or "")
            product = str(svc.get("product") or "")
            version = str(svc.get("version") or "")

            port_observations.append(
                NormalizedPortObservation(
                    port=port_num,
                    protocol=protocol,
                    service=service_name,
                    product=product,
                    version=version,
                    state="open",
                )
            )
            label = product or service_name or f"port-{port_num}"
            title = f"{label} exposed on {port_num}/{protocol}"
            evidence = (
                f"Port {port_num}/{protocol} open; "
                f"service={service_name}; product={product}; version={version}"
            )
            cves = extract_cves(evidence)
            cwes = extract_cwes(evidence)
            category = classify_category(
                title=title,
                service=f"{service_name} {product}",
                port=port_num,
                cve_ids=cves,
            )
            severity = "medium" if category in _MEDIUM_CATEGORIES else "info"

            findings.append(
                NormalizedFinding(
                    asset=asset,
                    port=port_num,
                    protocol=protocol,
                    service=service_name,
                    product=product,
                    version=version,
                    title=title,
                    cve_ids=cves,
                    cvss=None,
                    severity=severity,
                    evidence=truncate_evidence(evidence),
                    category=category,
                    source_tool=source_tool,
                    rule_id=f"open_port:{protocol}/{port_num}",
                    location="",
                    cwe_ids=cwes,
                )
            )

        if not port_observations:
            for svc_entry in host.get("open_services") or []:
                if not isinstance(svc_entry, dict):
                    continue
                port_num = svc_entry.get("port")
                port_opt = (
                    port_num
                    if isinstance(port_num, int) and 1 <= port_num <= 65535
                    else None
                )
                protocol = str(svc_entry.get("protocol") or "tcp").lower()
                service_name = str(svc_entry.get("service_name") or svc_entry.get("name") or "")
                product = str(svc_entry.get("product") or "")
                version = str(svc_entry.get("version") or "")

                if port_opt is not None:
                    port_observations.append(
                        NormalizedPortObservation(
                            port=port_opt,
                            protocol=protocol,
                            service=service_name,
                            product=product,
                            version=version,
                            state="open",
                        )
                    )
                label = product or service_name or (f"port-{port_opt}" if port_opt else "service")
                port_desc = f"{port_opt}/{protocol}" if port_opt else protocol
                title = f"{label} exposed on {port_desc}"
                evidence = (
                    f"Observed {port_desc}; "
                    f"service={service_name}; product={product}; version={version}"
                )
                cves = extract_cves(evidence)
                cwes = extract_cwes(evidence)
                category = classify_category(
                    title=title,
                    service=f"{service_name} {product}",
                    port=port_opt,
                    cve_ids=cves,
                )
                severity = "medium" if category in _MEDIUM_CATEGORIES else "info"

                findings.append(
                    NormalizedFinding(
                        asset=asset,
                        port=port_opt,
                        protocol=protocol,
                        service=service_name,
                        product=product,
                        version=version,
                        title=title,
                        cve_ids=cves,
                        cvss=None,
                        severity=severity,
                        evidence=truncate_evidence(evidence),
                        category=category,
                        source_tool=source_tool,
                        rule_id=(
                            f"open_service:{protocol}/"
                            f"{port_opt if port_opt is not None else 'none'}:"
                            f"{service_name.strip().lower()}"
                        ),
                        location="",
                        cwe_ids=cwes,
                    )
                )

        hosts.append(NormalizedHostRecord(asset=asset, ports=port_observations))

    coverage = ScanCoverage(
        scope="port_list",
        host_identities=host_identities,
        ports_by_host={k: sorted(v) for k, v in checked_ports_by_host.items()},
        full_host_scan=False,
        complete=True,
    )
    return ParsedScanArtifact(
        source_tool=source_tool,
        scanned_at=scanned_at,
        hosts=hosts,
        findings=findings,
        coverage=coverage,
    )
