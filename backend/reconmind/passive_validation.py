from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from html import escape
from pathlib import Path

from reconmind.surface_analysis import read_imported_scan_json


@dataclass(frozen=True)
class ValidationCheck:
    check_id: str
    status: str
    message: str
    evidence: tuple[str, ...] = ()


@dataclass(frozen=True)
class ValidationResult:
    hosts_checked: int
    services_checked: int
    status: str
    checks: list[ValidationCheck]


def validate_imported_artifact(input_path: Path) -> ValidationResult:
    """Check imported artifact structure and metadata without contacting any host."""
    payload = read_imported_scan_json(input_path)
    hosts = []
    checks: list[ValidationCheck] = []
    services_checked = 0

    for host_index, host in enumerate(payload["hosts"], start=1):
        if isinstance(host, dict):
            hosts.append((host_index, host))
        else:
            checks.append(
                ValidationCheck(
                    check_id="host-record",
                    status="error",
                    message=f"Host record {host_index} is not a JSON object.",
                    evidence=(f"host_index={host_index}",),
                )
            )

    scan = payload.get("scan")
    scanner = scan.get("scanner") if isinstance(scan, dict) else None
    if not isinstance(scanner, str) or not scanner.strip():
        checks.append(
            ValidationCheck(
                check_id="scan-metadata",
                status="warning",
                message="Scanner metadata is absent; the artifact source cannot be confirmed.",
            )
        )
    else:
        checks.append(
            ValidationCheck(
                check_id="scan-metadata",
                status="pass",
                message="Scanner metadata is present in the imported artifact.",
            )
        )

    for host_index, host in hosts:
        addresses = host.get("addresses")
        has_address = isinstance(addresses, list) and any(
            isinstance(address, dict)
            and address.get("type") != "mac"
            and isinstance(address.get("address"), str)
            and address["address"].strip()
            for address in addresses
        )
        hostnames = host.get("hostnames")
        has_hostname = isinstance(hostnames, list) and any(
            isinstance(hostname, dict)
            and isinstance(hostname.get("name"), str)
            and hostname["name"].strip()
            for hostname in hostnames
        )
        if not has_address and not has_hostname:
            checks.append(
                ValidationCheck(
                    check_id="host-identity",
                    status="warning",
                    message=f"Host record {host_index} has no address or hostname.",
                    evidence=(f"host_index={host_index}",),
                )
            )

        ports = host.get("ports")
        if not isinstance(ports, list):
            checks.append(
                ValidationCheck(
                    check_id="host-ports",
                    status="warning",
                    message=f"Host record {host_index} has no ports array.",
                    evidence=(f"host_index={host_index}",),
                )
            )
            continue
        for port_index, port in enumerate(ports, start=1):
            if not isinstance(port, dict):
                checks.append(
                    ValidationCheck(
                        check_id="port-record",
                        status="warning",
                        message=f"Port record {port_index} on host {host_index} is not an object.",
                        evidence=(f"host_index={host_index}", f"port_index={port_index}"),
                    )
                )
                continue
            if port.get("state") != "open":
                continue
            services_checked += 1
            port_number = port.get("port")
            service = port.get("service")
            service = service if isinstance(service, dict) else {}
            evidence = (f"host_index={host_index}", f"port_index={port_index}")
            if type(port_number) is not int or not 1 <= port_number <= 65535:
                checks.append(
                    ValidationCheck(
                        check_id="open-port-range",
                        status="error",
                        message="An open service has a missing or invalid port number.",
                        evidence=evidence,
                    )
                )
            if not isinstance(port.get("protocol"), str) or not port["protocol"].strip():
                checks.append(
                    ValidationCheck(
                        check_id="open-service-protocol",
                        status="warning",
                        message="An open service has no protocol label.",
                        evidence=evidence,
                    )
                )
            if not isinstance(service.get("name"), str) or not service["name"].strip():
                checks.append(
                    ValidationCheck(
                        check_id="open-service-name",
                        status="warning",
                        message="An open service has no service-name label.",
                        evidence=evidence,
                    )
                )

    overall_status = (
        "error"
        if any(check.status == "error" for check in checks)
        else "warning"
        if any(check.status == "warning" for check in checks)
        else "pass"
    )
    return ValidationResult(
        hosts_checked=len(hosts),
        services_checked=services_checked,
        status=overall_status,
        checks=checks,
    )


def format_validation_json(result: ValidationResult) -> str:
    return json.dumps(asdict(result), indent=2, sort_keys=True)


def format_validation_markdown(result: ValidationResult) -> str:
    lines = [
        "# RECONMIND Passive Artifact Validation",
        "",
        f"- Overall status: **{result.status.upper()}**",
        f"- Hosts checked: {result.hosts_checked}",
        f"- Open service records checked: {result.services_checked}",
        "",
        "> Checks inspect imported JSON only. No targets were contacted or probed.",
        "",
        "| Check | Status | Result |",
        "| --- | --- | --- |",
    ]
    for check in result.checks:
        message = escape(check.message.replace("|", r"\|").replace("\n", " "))
        lines.append(f"| `{check.check_id}` | {check.status} | {message} |")
    if not result.checks:
        lines.append("| - | pass | No validation issues found. |")
    lines.append("")
    return "\n".join(lines)
