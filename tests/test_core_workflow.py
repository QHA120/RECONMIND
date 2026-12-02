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

    capsys.readouterr()
    graph = json.loads(graph_path.read_text(encoding="utf-8"))
    validation = json.loads(validation_path.read_text(encoding="utf-8"))
    reviews = json.loads(ledger_path.read_text(encoding="utf-8"))
    assert graph["nodes"] and graph["edges"]
    assert validation["status"] == "pass"
    assert reviews["reviews"][0]["finding_id"] == finding_id
