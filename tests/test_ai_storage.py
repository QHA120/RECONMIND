import sqlite3
from pathlib import Path

from reconmind.nmap_import import parse_nmap_xml
from reconmind.storage import (
    check_database_health,
    get_cached_ai_analysis,
    list_ai_analyses,
    store_ai_analysis,
    store_scan_payload,
)

FIXTURE = Path(__file__).parent / "fixtures" / "sanitized_nmap.xml"


def _save_scan(database_path: Path):
    payload = parse_nmap_xml(FIXTURE).payload
    stored = store_scan_payload(
        payload,
        database_path,
        original_filename="ai-storage-test.json",
    )
    return stored


def _analysis_args(stored):
    return {
        "scan_id": stored.id,
        "artifact_sha256": stored.artifact_sha256,
        "analysis_sha256": "b" * 64,
        "provider": "openrouter",
        "requested_model": "openrouter/free",
        "actual_model": "nvidia/nemotron-3.5-lightning:free",
        "summary": "Two services were observed.",
        "observations": ("SSH service observed.", "HTTP service observed."),
        "recommendations": ("Review service access controls.",),
        "limitations": ("No exploitation was performed.",),
        "hosts_analyzed": 1,
        "services_observed": 2,
        "findings_analyzed": 2,
    }


def test_ai_analysis_round_trip_and_cache(tmp_path):
    database_path = tmp_path / "ai-history.sqlite3"
    stored = _save_scan(database_path)
    arguments = _analysis_args(stored)

    first = store_ai_analysis(**arguments, database_path=database_path)

    assert first["cached"] is False
    assert first["scan_id"] == stored.id
    assert first["ai"]["provider"] == "openrouter"
    assert first["ai"]["model"] == "nvidia/nemotron-3.5-lightning:free"
    assert first["ai"]["observations"] == [
        "SSH service observed.",
        "HTTP service observed.",
    ]

    cached = get_cached_ai_analysis(
        stored.id,
        arguments["analysis_sha256"],
        arguments["provider"],
        arguments["requested_model"],
        database_path,
    )

    assert cached is not None
    assert cached["cached"] is True
    assert cached["id"] == first["id"]
    assert cached["ai"]["summary"] == first["ai"]["summary"]

    duplicate = store_ai_analysis(**arguments, database_path=database_path)
    assert duplicate["cached"] is True
    assert duplicate["id"] == first["id"]

    history = list_ai_analyses(stored.id, database_path)
    assert len(history) == 1
    assert history[0]["id"] == first["id"]


def test_ai_analysis_schema_migrates_v2_database(tmp_path):
    database_path = tmp_path / "migration.sqlite3"
    stored = _save_scan(database_path)

    connection = sqlite3.connect(database_path)
    try:
        connection.execute("DROP TABLE ai_analyses")
        connection.execute("PRAGMA user_version = 2")
        connection.commit()
    finally:
        connection.close()

    health = check_database_health(database_path)

    assert health["schema_version"] == 3
    assert health["scan_count"] == 1

    history = list_ai_analyses(stored.id, database_path)
    assert history == []

    connection = sqlite3.connect(database_path)
    try:
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        assert version == 3
    finally:
        connection.close()


def test_ai_analysis_cache_is_scoped_to_provider_and_model(tmp_path):
    database_path = tmp_path / "scope.sqlite3"
    stored = _save_scan(database_path)
    arguments = _analysis_args(stored)

    store_ai_analysis(**arguments, database_path=database_path)

    assert get_cached_ai_analysis(
        stored.id,
        arguments["analysis_sha256"],
        "google-gemini",
        arguments["requested_model"],
        database_path,
    ) is None

    assert get_cached_ai_analysis(
        stored.id,
        arguments["analysis_sha256"],
        arguments["provider"],
        "another-model",
        database_path,
    ) is None
