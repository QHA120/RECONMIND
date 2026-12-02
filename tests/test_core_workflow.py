import hashlib
import json
from pathlib import Path

from reconmind.cli import main

FIXTURE = Path(__file__).parent / "fixtures" / "sanitized_nmap.xml"


def test_import_analyze_graph_validate_and_review_workflow(
    tmp_path: Path, capsys
) -> None:
    imported_path = tmp_path / "scan.json"
    analysis_path = tmp_path / "analysis.json"
    graph_path = tmp_path / "graph.json"
    validation_path = tmp_path / "validation.json"
    ledger_path = tmp_path / "reviews.json"
    report_path = tmp_path / "evidence-report.json"
    database_path = tmp_path / "local-scans.sqlite3"

    commands = [
        [
            "import-nmap",
            "--input",
            str(FIXTURE),
            "--output",
            str(imported_path),
        ],
        [
            "analyze",
            "--input",
            str(imported_path),
            "--format",
            "json",
            "--output",
            str(analysis_path),
        ],
        ["graph", "--input", str(imported_path), "--output", str(graph_path)],
        [
            "validate",
            "--input",
            str(imported_path),
            "--format",
            "json",
            "--output",
            str(validation_path),
        ],
    ]
    for command in commands:
        assert main(["--log-level", "ERROR", *command]) == 0

    findings = json.loads(analysis_path.read_text(encoding="utf-8"))["findings"]
    assert findings
    finding_id = findings[0]["id"]
    assert (
        main(
            [
                "--log-level",
                "ERROR",
                "review",
                "--analysis",
                str(analysis_path),
                "--ledger",
                str(ledger_path),
                "--finding",
                finding_id,
                "--decision",
                "acknowledged",
                "--reviewer",
                "lab-reviewer",
                "--rationale",
                "Checked against imported lab evidence.",
            ]
        )
        == 0
    )
    assert (
        main(
            [
                "--log-level",
                "ERROR",
                "report",
                "--input",
                str(imported_path),
                "--reviews",
                str(ledger_path),
                "--format",
                "json",
                "--output",
                str(report_path),
            ]
        )
        == 0
    )
    for _ in range(2):
        assert (
            main(
                [
                    "--log-level",
                    "ERROR",
                    "store",
                    "add",
                    "--input",
                    str(imported_path),
                    "--database",
                    str(database_path),
                ]
            )
            == 0
        )

    capsys.readouterr()
    graph = json.loads(graph_path.read_text(encoding="utf-8"))
    validation = json.loads(validation_path.read_text(encoding="utf-8"))
    reviews = json.loads(ledger_path.read_text(encoding="utf-8"))
    evidence_report = json.loads(report_path.read_text(encoding="utf-8"))
    assert graph["nodes"] and graph["edges"]
    assert validation["status"] == "pass"
    assert reviews["reviews"][0]["finding_id"] == finding_id
    assert evidence_report["artifact"]["sha256"] == hashlib.sha256(
        imported_path.read_bytes()
    ).hexdigest()
    assert evidence_report["analysis_sha256"] == reviews["reviews"][0]["analysis_sha256"]
    assert evidence_report["reviews"][0]["finding_id"] == finding_id
