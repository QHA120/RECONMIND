import json
from pathlib import Path

import pytest
from reconmind.cli import main
from reconmind.summarize import SummaryInputError
from reconmind.surface_analysis import analyze_surface, format_analysis_json


def _write_artifact(tmp_path: Path, payload: dict) -> Path:
    input_path = tmp_path / "scan.json"
    input_path.write_text(json.dumps(payload), encoding="utf-8")
    return input_path


def test_analysis_reports_only_open_known_observations_and_is_deterministic(
    tmp_path: Path,
) -> None:
    input_path = _write_artifact(
        tmp_path,
        {
            "hosts": [
                {
                    "addresses": [{"address": "192.0.2.10", "type": "ipv4"}],
                    "ports": [
                        {
                            "port": 23,
                            "protocol": "tcp",
                            "state": "open",
                            "service": {"name": "telnet"},
                        },
                        {
                            "port": 22,
                            "protocol": "tcp",
                            "state": "open",
                            "service": {"name": "ssh", "product": "OpenSSH", "version": "9.2"},
                        },
                        {
                            "port": 443,
                            "protocol": "tcp",
                            "state": "closed",
                            "service": {"name": "https"},
                        },
                    ],
                },
                {"addresses": [], "ports": []},
            ]
        },
    )

    result = analyze_surface(input_path)

    assert result.hosts_analyzed == 2
    assert result.services_observed == 2
    assert [finding.rule_id for finding in result.findings] == [
        "legacy-service-observed",
        "remote-admin-service-observed",
    ]
    legacy_finding = result.findings[0]
    assert legacy_finding.evidence[0].host == "192.0.2.10"
    assert legacy_finding.evidence[0].port == 23
    assert "does not establish" in legacy_finding.observation
    assert format_analysis_json(result) == format_analysis_json(analyze_surface(input_path))


def test_analysis_does_not_create_findings_for_unmatched_service(tmp_path: Path) -> None:
    input_path = _write_artifact(
        tmp_path,
        {
            "hosts": [
                {
                    "addresses": [{"address": "192.0.2.20", "type": "ipv4"}],
                    "ports": [
                        {
                            "port": 53,
                            "protocol": "udp",
                            "state": "open",
                            "service": {"name": "domain"},
                        }
                    ],
                }
            ]
        },
    )

    result = analyze_surface(input_path)

    assert result.services_observed == 1
    assert result.findings == []


def test_analysis_rejects_artifact_without_hosts_array(tmp_path: Path) -> None:
    input_path = _write_artifact(tmp_path, {"scan": {}})

    with pytest.raises(SummaryInputError, match="hosts array"):
        analyze_surface(input_path)


def test_analysis_reports_invalid_utf8_artifact(tmp_path: Path) -> None:
    input_path = tmp_path / "invalid.json"
    input_path.write_bytes(b"\xff")

    with pytest.raises(SummaryInputError, match="valid UTF-8"):
        analyze_surface(input_path)


def test_cli_analyze_emits_json_and_writes_markdown(
    tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    input_path = _write_artifact(
        tmp_path,
        {
            "hosts": [
                {
                    "addresses": [{"address": "192.0.2.30", "type": "ipv4"}],
                    "ports": [
                        {
                            "port": 21,
                            "protocol": "tcp",
                            "state": "open",
                            "service": {"name": "ftp"},
                        }
                    ],
                }
            ]
        },
    )

    exit_code = main(
        ["--log-level", "ERROR", "analyze", "--input", str(input_path), "--format", "json"]
    )

    captured = capsys.readouterr()
    report = json.loads(captured.out)
    assert exit_code == 0
    assert captured.err == ""
    assert report["findings"][0]["evidence"][0]["port"] == 21

    output_path = tmp_path / "reports" / "analysis.md"
    exit_code = main(
        [
            "--log-level",
            "ERROR",
            "analyze",
            "--input",
            str(input_path),
            "--output",
            str(output_path),
        ]
    )
    assert exit_code == 0
    assert "No network activity was performed." in output_path.read_text(encoding="utf-8")
