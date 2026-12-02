import json
from pathlib import Path

from reconmind.cli import main


def test_review_cli_appends_traceable_human_decisions(
    tmp_path: Path, capsys
) -> None:
    analysis_path = tmp_path / "analysis.json"
    analysis_path.write_text(
        json.dumps({"findings": [{"id": "finding-123", "rule_id": "observed-rule"}]}),
        encoding="utf-8",
    )
    ledger_path = tmp_path / "reviews" / "ledger.json"

    for decision in ["acknowledged", "needs_review"]:
        exit_code = main(
            [
                "--log-level",
                "ERROR",
                "review",
                "--analysis",
                str(analysis_path),
                "--ledger",
                str(ledger_path),
                "--finding",
                "finding-123",
                "--decision",
                decision,
                "--reviewer",
                "analyst",
                "--rationale",
                "Reviewed against the authorized lab scope.",
            ]
        )
        assert exit_code == 0

    captured = capsys.readouterr()
    ledger = json.loads(ledger_path.read_text(encoding="utf-8"))
    assert captured.err == ""
    assert len(ledger["reviews"]) == 2
    assert [entry["decision"] for entry in ledger["reviews"]] == [
        "acknowledged",
        "needs_review",
    ]
    assert all(entry["analysis_sha256"] for entry in ledger["reviews"])
    assert all(entry["reviewer"] == "analyst" for entry in ledger["reviews"])


def test_review_rejects_unknown_finding_without_creating_ledger(
    tmp_path: Path, capsys
) -> None:
    analysis_path = tmp_path / "analysis.json"
    analysis_path.write_text(json.dumps({"findings": []}), encoding="utf-8")
    ledger_path = tmp_path / "ledger.json"

    exit_code = main(
        [
            "--log-level",
            "ERROR",
            "review",
            "--analysis",
            str(analysis_path),
            "--ledger",
            str(ledger_path),
            "--finding",
            "unknown",
            "--decision",
            "acknowledged",
            "--reviewer",
            "analyst",
            "--rationale",
            "Reviewed.",
        ]
    )

    captured = capsys.readouterr()
    assert exit_code == 2
    assert not ledger_path.exists()
    assert "does not exist in the analysis report" in captured.err
