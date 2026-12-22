from __future__ import annotations

import hashlib
import html
import json
from dataclasses import asdict, dataclass
from pathlib import Path

from reconmind.summarize import SummaryError, SummaryInputError


@dataclass(frozen=True)
class AddressEvidence:
    address: str
    address_type: str
    vendor: str | None = None


@dataclass(frozen=True)
class HostEvidence:
    identity: str
    addresses: tuple[AddressEvidence, ...]
    hostnames: tuple[str, ...]


@dataclass(frozen=True)
class ServiceEvidence:
    host: str
    port: int | None
    protocol: str
    service: str
    product: str | None = None
    version: str | None = None


@dataclass(frozen=True)
class SurfaceFinding:
    id: str
    rule_id: str
    priority: str
    title: str
    observation: str
    evidence: tuple[ServiceEvidence, ...]


@dataclass(frozen=True)
class SurfaceAnalysis:
    hosts_analyzed: int
    services_observed: int
    hosts: list[HostEvidence]
    services: list[ServiceEvidence]
    findings: list[SurfaceFinding]


_RULES = (
    {
        "id": "legacy-service-observed",
        "services": {"ftp", "telnet"},
        "priority": "review",
        "title": "FTP or Telnet service observed",
        "observation": (
            "The imported scan labels this service as FTP or Telnet. This observation alone "
            "does not establish the authentication method, exposure, or deployment risk."
        ),
    },
    {
        "id": "remote-admin-service-observed",
        "services": {"ssh", "rdp", "vnc"},
        "priority": "info",
        "title": "Remote administration service observed",
        "observation": (
            "The imported scan labels this as a remote administration service. Confirm that "
            "access is authorized and appropriately restricted for this environment."
        ),
    },
    {
        "id": "web-service-observed",
        "services": {"http"},
        "priority": "info",
        "title": "HTTP service observed",
        "observation": (
            "The imported scan labels this service as HTTP. A scan label alone does not "
            "establish whether application traffic is protected elsewhere."
        ),
    },
)


def read_imported_scan_json(input_path: Path) -> dict:
    if not input_path.exists() or not input_path.is_file():
        raise SummaryInputError(f"Input file does not exist: {input_path}")
    if input_path.suffix.lower() != ".json":
        raise SummaryInputError(
            f"Unsupported input file type for {input_path.name}; expected .json"
        )
    try:
        payload = json.loads(input_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise SummaryInputError(f"Failed to read input file '{input_path}': {exc}") from exc
    except UnicodeDecodeError as exc:
        raise SummaryInputError(f"Input file is not valid UTF-8: {input_path}") from exc
    except json.JSONDecodeError as exc:
        raise SummaryInputError(f"Invalid JSON in {input_path}: {exc}") from exc

    if not isinstance(payload, dict) or not isinstance(payload.get("hosts"), list):
        raise SummaryInputError("Imported scan JSON must contain a hosts array")
    return payload


def _first_address(host: dict, index: int) -> str:
    addresses = host.get("addresses")
    address_entries = addresses if isinstance(addresses, list) else []
    host_addresses = sorted(
        {
            address["address"]
            for address in address_entries
            if isinstance(address, dict)
            and address.get("type") != "mac"
            and isinstance(address.get("address"), str)
            and address["address"]
        },
        key=lambda value: (value.casefold(), value),
    )
    if host_addresses:
        return host_addresses[0]
    hostnames = host.get("hostnames")
    hostname_entries = hostnames if isinstance(hostnames, list) else []
    names = sorted(
        {
            hostname["name"]
            for hostname in hostname_entries
            if isinstance(hostname, dict)
            and isinstance(hostname.get("name"), str)
            and hostname["name"]
        },
        key=lambda value: (value.casefold(), value),
    )
    if names:
        return names[0]
    return f"host-{index}"


def _host_evidence(host: dict, index: int) -> HostEvidence:
    addresses = host.get("addresses")
    address_evidence = []
    address_entries = addresses if isinstance(addresses, list) else []
    for address in address_entries:
        if not isinstance(address, dict):
            continue
        value = address.get("address")
        if not isinstance(value, str) or not value:
            continue
        address_evidence.append(
            AddressEvidence(
                address=value,
                address_type=(
                    address.get("type") if isinstance(address.get("type"), str) else "unknown"
                ),
                vendor=(
                    address.get("vendor")
                    if isinstance(address.get("vendor"), str) and address.get("vendor")
                    else None
                ),
            )
        )
    address_evidence.sort(
        key=lambda item: (
            item.address_type.casefold(),
            item.address.casefold(),
            item.address,
        )
    )

    raw_hostnames = host.get("hostnames")
    hostname_entries = raw_hostnames if isinstance(raw_hostnames, list) else []
    hostnames = sorted(
        {
            entry["name"]
            for entry in hostname_entries
            if isinstance(entry, dict)
            and isinstance(entry.get("name"), str)
            and entry["name"]
        },
        key=lambda value: (value.casefold(), value),
    )
    return HostEvidence(
        identity=_first_address(host, index),
        addresses=tuple(address_evidence),
        hostnames=tuple(hostnames),
    )


def _services_for_host(host: dict, host_index: int) -> list[ServiceEvidence]:
    services = []
    host_identity = _first_address(host, host_index)
    ports = host.get("ports")
    port_entries = ports if isinstance(ports, list) else []
    for port in port_entries:
        if not isinstance(port, dict) or port.get("state") != "open":
            continue
        raw_port = port.get("port")
        service_data = port.get("service")
        service_data = service_data if isinstance(service_data, dict) else {}
        service_name = service_data.get("name")
        services.append(
            ServiceEvidence(
                host=host_identity,
                port=raw_port if type(raw_port) is int else None,
                protocol=(
                    port.get("protocol")
                    if isinstance(port.get("protocol"), str)
                    else "unknown"
                ),
                service=(
                    service_name.strip()
                    if isinstance(service_name, str) and service_name.strip()
                    else "unknown"
                ),
                product=(
                    service_data.get("product")
                    if isinstance(service_data.get("product"), str)
                    and service_data.get("product")
                    else None
                ),
                version=(
                    service_data.get("version")
                    if isinstance(service_data.get("version"), str)
                    and service_data.get("version")
                    else None
                ),
            )
        )
    return services


def _finding_id(rule_id: str, evidence: tuple[ServiceEvidence, ...]) -> str:
    stable_evidence = json.dumps(
        [asdict(item) for item in evidence], sort_keys=True, separators=(",", ":")
    )
    digest = hashlib.sha256(f"{rule_id}:{stable_evidence}".encode()).hexdigest()
    return f"{rule_id}-{digest[:12]}"


def analyze_surface_payload(payload: dict) -> SurfaceAnalysis:
    """Derive deterministic observations directly from an imported JSON payload."""
    if not isinstance(payload, dict) or not isinstance(payload.get("hosts"), list):
        raise SummaryInputError("Imported scan JSON must contain a hosts array")

    valid_hosts = [host for host in payload["hosts"] if isinstance(host, dict)]

    hosts = [
        _host_evidence(host, index)
        for index, host in enumerate(valid_hosts, start=1)
    ]

    services = [
        service
        for index, host in enumerate(valid_hosts, start=1)
        for service in _services_for_host(host, index)
    ]

    services.sort(
        key=lambda service: (
            service.host.casefold(),
            service.host,
            service.port if service.port is not None else -1,
            service.protocol.casefold(),
            service.protocol,
            service.service.casefold(),
            service.service,
            service.product or "",
            service.version or "",
        )
    )

    findings = []

    for rule in _RULES:
        matching = tuple(
            service
            for service in services
            if service.service.casefold() in rule["services"]
        )

        if not matching:
            continue

        findings.append(
            SurfaceFinding(
                id=_finding_id(rule["id"], matching),
                rule_id=rule["id"],
                priority=rule["priority"],
                title=rule["title"],
                observation=rule["observation"],
                evidence=matching,
            )
        )

    return SurfaceAnalysis(
        hosts_analyzed=len(valid_hosts),
        services_observed=len(services),
        hosts=hosts,
        services=services,
        findings=findings,
    )


def analyze_surface(input_path: Path) -> SurfaceAnalysis:
    """Analyze an imported scan JSON file without network activity."""
    return analyze_surface_payload(read_imported_scan_json(input_path))


def format_analysis_json(result: SurfaceAnalysis) -> str:
    return json.dumps(asdict(result), indent=2, sort_keys=True)


def format_analysis_markdown(result: SurfaceAnalysis) -> str:
    lines = [
        "# RECONMIND Surface Analysis",
        "",
        f"- Hosts analyzed: {result.hosts_analyzed}",
        f"- Open services observed: {result.services_observed}",
        f"- Review observations: {len(result.findings)}",
        "",
        "> These are deterministic observations from imported scan data, not confirmed "
        "vulnerabilities. No network activity was performed.",
    ]
    for finding in result.findings:
        lines.extend(
            [
                "",
                f"## {finding.title}",
                "",
                f"- Rule: `{finding.rule_id}`",
                f"- Priority: {finding.priority}",
                f"- Observation: {finding.observation}",
                "",
                "| Host | Port | Protocol | Service | Product | Version |",
                "| --- | ---: | --- | --- | --- | --- |",
            ]
        )
        for item in finding.evidence:
            host = html.escape(item.host.replace("|", r"\|").replace("\n", " "))
            protocol = html.escape(item.protocol.replace("|", r"\|").replace("\n", " "))
            service = html.escape(item.service.replace("|", r"\|").replace("\n", " "))
            product = html.escape((item.product or "-").replace("|", r"\|").replace("\n", " "))
            version = html.escape((item.version or "-").replace("|", r"\|").replace("\n", " "))
            port = str(item.port) if item.port is not None else "-"
            lines.append(
                f"| {host} | {port} | {protocol} | {service} | {product} | {version} |"
            )
    lines.append("")
    return "\n".join(lines)


def format_surface_analysis(result: SurfaceAnalysis, output_format: str) -> str:
    if output_format == "json":
        return format_analysis_json(result)
    if output_format == "markdown":
        return format_analysis_markdown(result)
    raise SummaryError(f"Unsupported surface analysis format: {output_format}")
