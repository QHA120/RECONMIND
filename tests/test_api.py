import json
import sqlite3
from pathlib import Path

from fastapi.testclient import TestClient
from reconmind.ai import AIAnalysisResponse
from reconmind.api import MAX_UPLOAD_BYTES, create_app
from reconmind.nmap_import import parse_nmap_xml, write_import_json
from reconmind.summarize import build_summary, format_summary

FIXTURE = Path(__file__).parent / "fixtures" / "sanitized_nmap.xml"


def _nmap_payload() -> dict:
    return parse_nmap_xml(FIXTURE).payload


def _summary_payload(tmp_path: Path) -> dict:
    imported = tmp_path / "imported.json"
    write_import_json(_nmap_payload(), imported)
    summary = build_summary(imported)
    return json.loads(format_summary(summary, "json"))


def test_health_and_empty_history(tmp_path: Path) -> None:
    db_path = tmp_path / "reconmind.sqlite3"
    client = TestClient(create_app(database_path=db_path), base_url="http://127.0.0.1")

    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.headers["cache-control"] == "no-store"
    assert health.headers["x-content-type-options"] == "nosniff"
    body = health.json()
    assert body["application"] == "RECONMIND"
    assert body["api_status"] == "ok"
    assert body["database"]["status"] == "connected"
    assert body["database"]["scan_count"] == 0

    scans = client.get("/api/scans")
    assert scans.status_code == 200
    assert scans.json() == {"scans": [], "total": 0}


def test_database_unavailable_returns_503(tmp_path: Path) -> None:
    invalid_db = tmp_path / "not-a-file"
    invalid_db.mkdir()
    client = TestClient(create_app(database_path=invalid_db), base_url="http://127.0.0.1")

    health = client.get("/api/health")
    assert health.status_code == 503
    detail = health.json()["detail"]
    assert str(invalid_db) not in detail


def test_import_nmap_and_summary_json_list_retrieve_and_duplicate(tmp_path: Path) -> None:
    db_path = tmp_path / "scans.sqlite3"
    client = TestClient(create_app(database_path=db_path), base_url="http://127.0.0.1")

    nmap_payload = _nmap_payload()
    first = client.post(
        "/api/scans",
        json={"filename": "sanitized_nmap.json", "artifact": nmap_payload},
    )
    assert first.status_code == 201
    first_data = first.json()
    assert first_data["created"] is True
    assert first_data["duplicate"] is False
    scan_id = first_data["scan"]["id"]
    assert first_data["scan"]["original_filename"] == "sanitized_nmap.json"
    assert first_data["scan"]["scanner"] == "nmap"
    assert first_data["scan"]["host_count"] == 1
    assert first_data["scan"]["service_count"] == 2
    assert len(first_data["scan"]["artifact_sha256"]) == 64

    # Duplicate submission reuses existing scan ID and keeps count unchanged.
    dup = client.post(
        "/api/scans",
        json={"filename": "different_name.json", "artifact": nmap_payload},
    )
    assert dup.status_code == 200
    dup_data = dup.json()
    assert dup_data["created"] is False
    assert dup_data["duplicate"] is True
    assert dup_data["scan"]["id"] == scan_id

    # Summary JSON format import creates a second distinct record.
    summary_payload = _summary_payload(tmp_path)
    second = client.post(
        "/api/scans",
        json={"filename": "summary_report.json", "artifact": summary_payload},
    )
    assert second.status_code == 201
    second_data = second.json()
    assert second_data["scan"]["id"] != scan_id
    assert second_data["scan"]["original_filename"] == "summary_report.json"
    assert second_data["scan"]["source_type"] == "nmap_xml"
    assert second_data["scan"]["host_count"] == 1
    assert second_data["scan"]["service_count"] == 2

    listing = client.get("/api/scans")
    assert listing.status_code == 200
    listed = listing.json()
    assert listed["total"] == 2
    assert [item["id"] for item in listed["scans"]] == [second_data["scan"]["id"], scan_id]

    fetched = client.get(f"/api/scans/{scan_id}")
    assert fetched.status_code == 200
    fetched_data = fetched.json()
    assert fetched_data["scan"]["id"] == scan_id
    assert fetched_data["payload"] == nmap_payload


def test_unknown_scan_id_returns_404_without_db_path(tmp_path: Path) -> None:
    db_path = tmp_path / "secret-dir" / "scans.sqlite3"
    client = TestClient(create_app(database_path=db_path), base_url="http://127.0.0.1")

    res = client.get("/api/scans/999")
    assert res.status_code == 404
    assert "secret-dir" not in res.text


def test_persistence_across_app_restart(tmp_path: Path) -> None:
    db_path = tmp_path / "persisted.sqlite3"
    nmap_payload = _nmap_payload()

    app_one = create_app(database_path=db_path)
    res_create = TestClient(app_one, base_url="http://127.0.0.1").post(
        "/api/scans",
        json={"filename": "restart_test.json", "artifact": nmap_payload},
    )
    assert res_create.status_code == 201
    scan_id = res_create.json()["scan"]["id"]

    # Create a fresh FastAPI application instance pointing to the same SQLite DB.
    app_two = create_app(database_path=db_path)
    client_two = TestClient(app_two, base_url="http://127.0.0.1")
    listed = client_two.get("/api/scans")
    assert listed.status_code == 200
    assert listed.json()["total"] == 1
    assert listed.json()["scans"][0]["original_filename"] == "restart_test.json"

    retrieved = client_two.get(f"/api/scans/{scan_id}")
    assert retrieved.status_code == 200
    assert retrieved.json()["payload"] == nmap_payload


def test_rejects_malformed_json_invalid_structure_traversal_cors_and_oversize(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "security.sqlite3"
    client = TestClient(create_app(database_path=db_path), base_url="http://127.0.0.1")

    bad_json = client.post(
        "/api/scans",
        content=b"{malformed json",
        headers={"content-type": "application/json"},
    )
    assert bad_json.status_code == 400

    missing_hosts = client.post(
        "/api/scans",
        json={"filename": "bad.json", "artifact": {"not_hosts": []}},
    )
    assert missing_hosts.status_code == 422

    bad_host_entry = client.post(
        "/api/scans",
        json={"filename": "bad.json", "artifact": {"hosts": ["not-an-object"]}},
    )
    assert bad_host_entry.status_code == 422

    bad_port = client.post(
        "/api/scans",
        json={
            "filename": "bad.json",
            "artifact": {"hosts": [{"ports": [{"port": 99999}]}]},
        },
    )
    assert bad_port.status_code == 422

    traversal = client.post(
        "/api/scans",
        json={"filename": "../escape.json", "artifact": _nmap_payload()},
    )
    assert traversal.status_code == 422

    cross_origin = client.post(
        "/api/scans",
        json={"filename": "ok.json", "artifact": _nmap_payload()},
        headers={"Origin": "https://evil.example"},
    )
    assert cross_origin.status_code == 403

    cross_site = client.post(
        "/api/scans",
        json={"filename": "ok.json", "artifact": _nmap_payload()},
        headers={"Sec-Fetch-Site": "cross-site"},
    )
    assert cross_site.status_code == 403

    oversized_body = b"{" + (b" " * (MAX_UPLOAD_BYTES + 10)) + b"}"
    oversized = client.post(
        "/api/scans",
        content=oversized_body,
        headers={"content-type": "application/json"},
    )
    assert oversized.status_code == 413


def test_frontend_static_serving_and_csp(tmp_path: Path) -> None:
    db_path = tmp_path / "web_test.sqlite3"
    client = TestClient(create_app(database_path=db_path), base_url="http://127.0.0.1")

    index = client.get("/")
    assert index.status_code == 200
    assert "connect-src 'self'" in index.text
    assert "Save to Local History" in index.text

    js = client.get("/dashboard.js")
    assert js.status_code == 200
    assert "/api/scans" in js.text

    css = client.get("/dashboard.css")
    assert css.status_code == 200

    # Ensure database files are never exposed via static hosting.
    assert client.get("/data/reconmind.sqlite3").status_code == 404
    assert client.get("/web_test.sqlite3").status_code == 404


def test_v1_database_migrates_cleanly_to_v2(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy_v1.sqlite3"
    payload = _nmap_payload()
    payload_json = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    conn = sqlite3.connect(db_path)
    conn.executescript(
        """
        CREATE TABLE scans (
            id INTEGER PRIMARY KEY,
            artifact_sha256 TEXT NOT NULL UNIQUE CHECK (length(artifact_sha256) = 64),
            source_type TEXT,
            scanner TEXT,
            imported_at TEXT,
            host_count INTEGER NOT NULL CHECK (host_count >= 0),
            stored_at TEXT NOT NULL,
            payload_json TEXT NOT NULL
        );
        PRAGMA user_version = 1;
        """
    )
    conn.execute(
        """
        INSERT INTO scans (
            artifact_sha256, source_type, scanner, imported_at, host_count, stored_at, payload_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            "a" * 64,
            "nmap_xml",
            "nmap",
            "2026-12-02T00:00:00+00:00",
            1,
            "2026-12-02T00:00:00+00:00",
            payload_json,
        ),
    )
    conn.commit()
    conn.close()

    client = TestClient(create_app(database_path=db_path), base_url="http://127.0.0.1")
    listing = client.get("/api/scans")
    assert listing.status_code == 200
    scans = listing.json()["scans"]
    assert len(scans) == 1
    assert scans[0]["service_count"] == 2
    assert scans[0]["original_filename"] is None


def test_ai_status_defaults_to_openrouter(tmp_path, monkeypatch):
    monkeypatch.delenv("RECONMIND_AI_PROVIDER", raising=False)
    monkeypatch.delenv("RECONMIND_OPENROUTER_MODEL", raising=False)
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("RECONMIND_AI_EXTERNAL_ANALYSIS", raising=False)

    client = TestClient(create_app(database_path=tmp_path / "ai-status.sqlite3"), base_url="http://127.0.0.1")
    response = client.get("/api/ai/status")

    assert response.status_code == 200
    data = response.json()
    assert data["provider"] == "openrouter"
    assert data["model"] == "openrouter/free"
    assert data["api_key_configured"] is False
    assert data["external_analysis_enabled"] is False
    assert data["available"] is False


def test_ai_status_supports_gemini_alternative(tmp_path, monkeypatch):
    monkeypatch.setenv("RECONMIND_AI_PROVIDER", "gemini")
    monkeypatch.setenv("GEMINI_API_KEY", "test-gemini-key")
    monkeypatch.setenv("RECONMIND_GEMINI_MODEL", "test-gemini-model")
    monkeypatch.setenv("RECONMIND_AI_EXTERNAL_ANALYSIS", "false")

    client = TestClient(create_app(database_path=tmp_path / "gemini-status.sqlite3"), base_url="http://127.0.0.1")
    response = client.get("/api/ai/status")

    assert response.status_code == 200
    data = response.json()
    assert data["provider"] == "google-gemini"
    assert data["model"] == "test-gemini-model"
    assert data["api_key_configured"] is True
    assert data["available"] is False


def test_ai_analysis_uses_selected_openrouter_provider(tmp_path, monkeypatch):
    monkeypatch.setenv("RECONMIND_AI_PROVIDER", "openrouter")
    monkeypatch.setenv("OPENROUTER_API_KEY", "test-openrouter-key")
    monkeypatch.setenv("RECONMIND_AI_EXTERNAL_ANALYSIS", "true")

    calls = {"analyze": False}

    class FakeOpenRouterProvider:
        @property
        def name(self):
            return "openrouter"

        def analyze(self, request):
            calls["analyze"] = True
            return AIAnalysisResponse(
                provider=self.name,
                summary="Test analysis completed.",
                observations=("SSH service observed.",),
                limitations=("No exploitation was performed.",),
                recommendations=("Review SSH access controls.",),
            )

    def fake_from_environment(cls):
        return FakeOpenRouterProvider()

    monkeypatch.setattr(
        "reconmind.api.OpenRouterProvider.from_environment",
        classmethod(fake_from_environment),
    )

    client = TestClient(create_app(database_path=tmp_path / "ai-analysis.sqlite3"), base_url="http://127.0.0.1")

    stored = client.post(
        "/api/scans",
        json={
            "filename": "openrouter-test.json",
            "artifact": _nmap_payload(),
        },
    )
    assert stored.status_code in (200, 201)
    scan_id = stored.json()["scan"]["id"]

    response = client.post(
        f"/api/scans/{scan_id}/ai-analysis",
        json={"confirm_external_analysis": True},
    )

    assert response.status_code == 200, response.text
    assert response.json()["scan_id"] == scan_id
    assert calls["analyze"] is True



def test_api_rejects_excessive_host_count(tmp_path: Path) -> None:
    from reconmind.api import MAX_HOSTS

    client = TestClient(create_app(database_path=tmp_path / "host-limit.sqlite3"), base_url="http://127.0.0.1")
    response = client.post(
        "/api/scans",
        json={
            "filename": "too-many-hosts.json",
            "artifact": {"hosts": [{} for _ in range(MAX_HOSTS + 1)]},
        },
    )

    assert response.status_code == 422
    assert "maximum" in response.json()["detail"]


def test_api_rejects_excessive_json_depth(tmp_path: Path) -> None:
    from reconmind.api import MAX_JSON_DEPTH

    client = TestClient(create_app(database_path=tmp_path / "depth-limit.sqlite3"), base_url="http://127.0.0.1")
    nested = "[" * (MAX_JSON_DEPTH + 1) + "0" + "]" * (MAX_JSON_DEPTH + 1)
    body = (
        '{"filename":"deep.json","artifact":{"hosts":[],"extra":'
        + nested
        + "}}"
    )

    response = client.post(
        "/api/scans",
        content=body,
        headers={"content-type": "application/json"},
    )

    assert response.status_code == 422
    assert "nesting depth" in response.json()["detail"]


def test_api_rejects_extreme_json_nesting(tmp_path: Path) -> None:
    client = TestClient(create_app(database_path=tmp_path / "recursion-limit.sqlite3"), base_url="http://127.0.0.1")
    nested = "[" * 1_100 + "0" + "]" * 1_100
    body = (
        '{"filename":"too-deep.json","artifact":{"hosts":[],"extra":'
        + nested
        + "}}"
    )

    response = client.post(
        "/api/scans",
        content=body,
        headers={"content-type": "application/json"},
    )

    assert response.status_code == 422
    assert "nesting depth" in response.json()["detail"]
