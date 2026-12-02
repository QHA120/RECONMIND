import json
from pathlib import Path

from reconmind.cli import main
from reconmind.passive_validation import validate_imported_artifact


def _write_artifact(tmp_path: Path, payload: dict) -> Path:
    input_path = tmp_path / "scan.json"
    input_path.write_text(json.dumps(payload), encoding="utf-8")
    return input_path


def test_validation_reports_missing_metadata_and_invalid_open_port(tmp_path: Path) -> None:
    input_path = _write_artifact(
        tmp_path,
        {
            "hosts": [
                {
                    "addresses": [],
                    "ports": [
                        {
                            "state": "open",
                            "protocol": "",
                            "service": {},
                        }
                    ],
                }
            ]
        },
    )

    result = validate_imported_artifact(input_path)

    assert result.hosts_checked == 1
    assert result.services_checked == 1
    assert result.status == "error"
    assert {check.check_id for check in result.checks} == {
        "scan-metadata",
        "host-identity",
        "open-port-range",
        "open-service-protocol",
        "open-service-name",
    }


def test_validation_flags_malformed_host_and_port_records(tmp_path: Path) -> None:
    input_path = _write_artifact(
        tmp_path,
        {"scan": {"scanner": "nmap"}, "hosts": [None, {"ports": [None]}]},
    )

    result = validate_imported_artifact(input_path)

    assert result.hosts_checked == 1
    assert result.status == "error"
    assert {check.check_id for check in result.checks} == {
        "host-record",
        "host-identity",
        "port-record",
        "scan-metadata",
    }


def test_validation_cli_writes_markdown_report(tmp_path: Path, capsys) -> None:
    input_path = _write_artifact(
        tmp_path,
        {
            "scan": {"scanner": "nmap"},
            "hosts": [
                {
                    "addresses": [{"address": "192.0.2.10", "type": "ipv4"}],
                    "ports": [
                        {
                            "port": 22,
                            "protocol": "tcp",
                            "state": "open",
                            "service": {"name": "ssh"},
                        }
                    ],
                }
            ],
        },
    )
    output_path = tmp_path / "reports" / "validation.md"

    exit_code = main(
        [
            "--log-level",
            "ERROR",
            "validate",
            "--input",
            str(input_path),
            "--output",
            str(output_path),
        ]
    )

    captured = capsys.readouterr()
    report = output_path.read_text(encoding="utf-8")
    assert exit_code == 0
    assert captured.out == ""
    assert captured.err == ""
    assert "No targets were contacted or probed." in report
    assert "Overall status: **PASS**" in report


def test_validation_error_returns_nonzero_and_prints_report(
    tmp_path: Path, capsys
) -> None:
    input_path = _write_artifact(
        tmp_path,
        {"scan": {"scanner": "nmap"}, "hosts": [{"ports": [{"port": 70000, "state": "open"}]}]},
    )

    exit_code = main(
        [
            "--log-level",
            "ERROR",
            "validate",
            "--input",
            str(input_path),
            "--format",
            "json",
        ]
    )

    captured = capsys.readouterr()
    report = json.loads(captured.out)
    assert exit_code == 1
    assert captured.err == ""
    assert report["status"] == "error"
    assert "open-port-range" in {check["check_id"] for check in report["checks"]}
