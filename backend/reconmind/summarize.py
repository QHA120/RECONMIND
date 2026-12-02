from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path


class SummaryError(Exception):
    """Base summary error."""


class SummaryInputError(SummaryError):
    """Raised for missing/unreadable/invalid JSON input."""


class SummaryOutputError(SummaryError):
    """Raised for output path creation/write failures."""


@dataclass(frozen=True)
class MacAddressSummary:
    address: str
    vendor: str | None = None


@dataclass(frozen=True)
class ServiceSummary:
    port: int | None
    protocol: str
    service_name: str
    product: str | None = None
    version: str | None = None


@dataclass(frozen=True)
class HostSummary:
    addresses: list[str]
    hostnames: list[str]
    mac_addresses: list[MacAddressSummary]
    open_services: list[ServiceSummary]


@dataclass(frozen=True)
class SummaryResult:
    scan_metadata: dict[str, str]
    hosts: list[HostSummary]


def _read_json(input_path: Path) -> dict:
    if not input_path.exists() or not input_path.is_file():
        raise SummaryInputError(f"Input file does not exist: {input_path}")
    if input_path.suffix.lower() != ".json":
        raise SummaryInputError(
            f"Unsupported input file type for {input_path.name}; expected .json"
        )

    try:
        return json.loads(input_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise SummaryInputError(f"Failed to read input file '{input_path}': {exc}") from exc
    except json.JSONDecodeError as exc:
        raise SummaryInputError(f"Invalid JSON in {input_path}: {exc}") from exc


def _extract_scan_metadata(payload: dict) -> dict[str, str]:
    scan = payload.get("scan")
    scan = scan if isinstance(scan, dict) else {}
    source = payload.get("source")
    source = source if isinstance(source, dict) else {}
    evidence = source.get("evidence")
    evidence = evidence if isinstance(evidence, dict) else {}
    runstats = scan.get("runstats")
    runstats = runstats if isinstance(runstats, dict) else {}

    metadata = {
        "source_type": source.get("type"),
        "evidence_root_tag": evidence.get("root_tag"),
        "evidence_host_count": evidence.get("host_count"),
        "scanner": scan.get("scanner"),
        "args": scan.get("args"),
        "start": scan.get("start"),
        "start_human": scan.get("start_human"),
        "version": scan.get("version"),
        "xml_output_version": scan.get("xml_output_version"),
        "finished_time": runstats.get("finished_time"),
        "summary": runstats.get("summary"),
        "exit": runstats.get("exit"),
        "hosts_up": runstats.get("hosts_up"),
        "hosts_down": runstats.get("hosts_down"),
        "hosts_total": runstats.get("hosts_total"),
        "imported_at": source.get("imported_at"),
    }
    return {
        key: str(value)
        for key, value in metadata.items()
        if isinstance(value, (str, int, float)) and str(value).strip()
    }


def _service_name(port: dict) -> str:
    service = port.get("service")
    if isinstance(service, dict) and isinstance(service.get("name"), str):
        return service["name"]
    return "unknown"


def _host_matches(host: dict, host_filters: Iterable[str] | None) -> bool:
    wanted = {value.casefold() for value in host_filters or []}
    if not wanted:
        return True

    addresses = {
        address.get("address").casefold()
        for address in host.get("addresses", [])
        if isinstance(address, dict)
        and address.get("type") != "mac"
        and isinstance(address.get("address"), str)
    }
    hostnames = {
        hostname.get("name").casefold()
        for hostname in host.get("hostnames", [])
        if isinstance(hostname, dict) and isinstance(hostname.get("name"), str)
    }
    return bool(wanted.intersection(addresses | hostnames))


def _port_matches(
    port: dict,
    port_filters: Iterable[int] | None,
    service_filters: Iterable[str] | None,
) -> bool:
    if port_filters and port.get("port") not in port_filters:
        return False
    if service_filters:
        wanted = {service.casefold() for service in service_filters}
        if _service_name(port).casefold() not in wanted:
            return False
    return True


def _service_detail(service: ServiceSummary) -> str:
    details = [value for value in [service.product, service.version] if value]
    return f" ({' '.join(details)})" if details else ""


def build_summary(
    input_path: Path,
    host_filters: Iterable[str] | None = None,
    port_filters: Iterable[int] | None = None,
    service_filters: Iterable[str] | None = None,
) -> SummaryResult:
    payload = _read_json(input_path)
    hosts_payload = payload.get("hosts")
    if not isinstance(hosts_payload, list):
        hosts_payload = []

    hosts: list[HostSummary] = []
    for host in hosts_payload:
        if not isinstance(host, dict) or not _host_matches(host, host_filters):
            continue

        addresses: list[str] = []
        mac_addresses: list[MacAddressSummary] = []
        for address in host.get("addresses", []):
            if not isinstance(address, dict):
                continue
            raw_address = address.get("address")
            if not isinstance(raw_address, str) or not raw_address:
                continue
            if address.get("type") == "mac":
                vendor = address.get("vendor")
                mac_addresses.append(
                    MacAddressSummary(
                        address=raw_address,
                        vendor=vendor if isinstance(vendor, str) and vendor else None,
                    )
                )
            else:
                addresses.append(raw_address)

        hostnames = sorted(
            {
                hostname["name"]
                for hostname in host.get("hostnames", [])
                if isinstance(hostname, dict)
                and isinstance(hostname.get("name"), str)
                and hostname["name"]
            }
        )

        open_ports_payload = [
            port
            for port in host.get("ports", [])
            if isinstance(port, dict)
            and port.get("state") == "open"
            and _port_matches(port, port_filters, service_filters)
        ]
        if (port_filters or service_filters) and not open_ports_payload:
            continue

        open_ports_payload.sort(
            key=lambda port: (
                str(port.get("protocol", "")),
                int(port.get("port")) if isinstance(port.get("port"), int) else float("inf"),
                str(port.get("port", "")),
            )
        )

        open_services: list[ServiceSummary] = []
        for port in open_ports_payload:
            port_number = port.get("port")
            protocol = port.get("protocol")
            service = port.get("service")
            open_services.append(
                ServiceSummary(
                    port=port_number if isinstance(port_number, int) else None,
                    protocol=protocol if isinstance(protocol, str) else "unknown",
                    service_name=_service_name(port),
                    product=(
                        service.get("product")
                        if isinstance(service, dict)
                        and isinstance(service.get("product"), str)
                        and service.get("product")
                        else None
                    ),
                    version=(
                        service.get("version")
                        if isinstance(service, dict)
                        and isinstance(service.get("version"), str)
                        and service.get("version")
                        else None
                    ),
                )
            )

        hosts.append(
            HostSummary(
                addresses=addresses,
                hostnames=hostnames,
                mac_addresses=mac_addresses,
                open_services=open_services,
            )
        )

    return SummaryResult(scan_metadata=_extract_scan_metadata(payload), hosts=hosts)


def _format_summary_text(result: SummaryResult) -> str:
    lines = [f"Hosts found: {len(result.hosts)}"]
    if result.scan_metadata:
        lines.extend(["", "Scan metadata:"])
        lines.extend(
            f"  {key}: {result.scan_metadata[key]}" for key in sorted(result.scan_metadata)
        )

    for index, host in enumerate(result.hosts, start=1):
        lines.append("")
        lines.append(f"Host {index}: {', '.join(host.addresses) or 'unknown'}")
        if host.hostnames:
            lines.append(f"Hostnames: {', '.join(host.hostnames)}")
        if host.mac_addresses:
            mac_addresses = ", ".join(
                f"{entry.address} ({entry.vendor})" if entry.vendor else entry.address
                for entry in host.mac_addresses
            )
            lines.append(f"MAC addresses: {mac_addresses}")
        lines.append(f"Open ports: {len(host.open_services)}")
        lines.extend(
            f"  {entry.port if entry.port is not None else 'unknown'}/{entry.protocol}: "
            f"{entry.service_name}{_service_detail(entry)}"
            for entry in host.open_services
        )
    lines.append("")
    lines.append("Note: These are observed Nmap service data, not confirmed vulnerabilities.")
    return "\n".join(lines)


def _markdown_cell(value: str) -> str:
    return value.replace("|", r"\|").replace("\n", " ")


def _format_summary_markdown(result: SummaryResult) -> str:
    lines = ["# RECONMIND Summary", "", f"## Hosts found: {len(result.hosts)}"]
    if result.scan_metadata:
        lines.extend(["", "## Scan metadata"])
        lines.extend(
            f"- **{_markdown_cell(key)}**: {_markdown_cell(value)}"
            for key, value in sorted(result.scan_metadata.items())
        )

    for index, host in enumerate(result.hosts, start=1):
        lines.extend(["", f"### Host {index}: {', '.join(host.addresses) or 'unknown'}"])
        if host.hostnames:
            lines.append(f"- Hostnames: {', '.join(host.hostnames)}")
        if host.mac_addresses:
            mac_addresses = ", ".join(
                f"{entry.address} ({entry.vendor})" if entry.vendor else entry.address
                for entry in host.mac_addresses
            )
            lines.append(f"- MAC addresses: {mac_addresses}")
        lines.append(f"- Open ports: {len(host.open_services)}")
        if host.open_services:
            lines.extend(
                [
                    "",
                    "| Port | Protocol | Service | Product/Version |",
                    "| --- | --- | --- | --- |",
                ]
            )
            for entry in host.open_services:
                detail = " ".join(
                    value for value in [entry.product, entry.version] if value
                ) or "-"
                port = entry.port if entry.port is not None else "unknown"
                lines.append(
                    f"| {port} | {_markdown_cell(entry.protocol)} | "
                    f"{_markdown_cell(entry.service_name)} | {_markdown_cell(detail)} |"
                )
        else:
            lines.extend(["", "_No matching open services._"])
    lines.extend(
        [
            "",
            "Note: These are observed Nmap service data, not confirmed vulnerabilities.",
        ]
    )
    return "\n".join(lines)


def _format_summary_json(result: SummaryResult) -> str:
    payload = {
        "hosts_found": len(result.hosts),
        "scan_metadata": result.scan_metadata,
        "hosts": [
            {
                "index": index,
                "addresses": host.addresses,
                "hostnames": host.hostnames,
                "mac_addresses": [
                    {
                        "address": mac.address,
                        **({"vendor": mac.vendor} if mac.vendor else {}),
                    }
                    for mac in host.mac_addresses
                ],
                "open_ports": [
                    f"{service.port if service.port is not None else 'unknown'}/"
                    f"{service.protocol}: {service.service_name}{_service_detail(service)}"
                    for service in host.open_services
                ],
                "open_services": [
                    {
                        "port": service.port,
                        "protocol": service.protocol,
                        "service": service.service_name,
                        **({"product": service.product} if service.product else {}),
                        **({"version": service.version} if service.version else {}),
                    }
                    for service in host.open_services
                ],
            }
            for index, host in enumerate(result.hosts, start=1)
        ],
        "note": "These are observed Nmap service data, not confirmed vulnerabilities.",
    }
    return json.dumps(payload, indent=2, sort_keys=True)


def format_summary(result: SummaryResult, output_format: str = "text") -> str:
    """Render a summary in the requested format."""
    if output_format == "text":
        return _format_summary_text(result)
    if output_format == "markdown":
        return _format_summary_markdown(result)
    if output_format == "json":
        return _format_summary_json(result)
    raise SummaryError(f"Unsupported summary format: {output_format}")


def write_summary_output(report: str, output_path: Path) -> None:
    """Write a report, creating parent directories when necessary."""
    parent = output_path.parent
    try:
        if parent.exists() and not parent.is_dir():
            raise SummaryOutputError(f"Output directory path is not a directory: {parent}")
        parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise SummaryOutputError(f"Failed to create output directory '{parent}': {exc}") from exc

    try:
        output_path.write_text(report + "\n", encoding="utf-8")
    except OSError as exc:
        raise SummaryOutputError(f"Failed to write output file '{output_path}': {exc}") from exc
