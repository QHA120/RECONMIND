import json
from pathlib import Path

import pytest
from reconmind.cli import main
from reconmind.storage import StorageError, get_scan, list_scans, store_scan

FIXTURE = Path(__file__).parent / "fixtures" / "sanitized_nmap.xml"


def _import_fixture(tmp_path: Path) -> Path:
    from reconmind.nmap_import import parse_nmap_xml, write_import_json

    output = tmp_path / "scan.json"
    write_import_json(parse_nmap_xml(FIXTURE).payload, output)
    return output


def test_store_is_idempotent_and_cli_can_list_and_show(tmp_path: Path, capsys) -> None:
    artifact = _import_fixture(tmp_path)
    database = tmp_path / "store" / "scans.sqlite3"

    first = store_scan(artifact, database)
    duplicate = store_scan(artifact, database)

    assert first.created is True
    assert duplicate.created is False
    assert first.id == duplicate.id
    assert len(list_scans(database)) == 1
    stored = get_scan(first.id, database)
    assert stored["payload"] == json.loads(artifact.read_text(encoding="utf-8"))

    assert main(
        ["--log-level", "ERROR", "store", "list", "--database", str(database)]
    ) == 0
    listed = json.loads(capsys.readouterr().out)
    assert len(listed) == 1
    assert listed[0]["artifact_sha256"] == first.artifact_sha256

    assert main(
        [
            "--log-level",
            "ERROR",
            "store",
            "show",
            "--id",
            str(first.id),
            "--database",
            str(database),
        ]
    ) == 0
    shown = json.loads(capsys.readouterr().out)
    assert shown["payload"] == stored["payload"]


def test_store_rejects_missing_scan_id(tmp_path: Path) -> None:
    with pytest.raises(StorageError, match="was not found"):
        get_scan(1, tmp_path / "empty.sqlite3")


def test_store_cli_reports_invalid_input(tmp_path: Path, capsys) -> None:
    missing = tmp_path / "missing.json"
    exit_code = main(
        [
            "--log-level",
            "ERROR",
            "store",
            "add",
            "--input",
            str(missing),
            "--database",
            str(tmp_path / "scans.sqlite3"),
        ]
    )
    assert exit_code == 2
    assert "Input file does not exist" in capsys.readouterr().err
