from pathlib import Path

from fastapi.testclient import TestClient
from reconmind.ai import AIAnalysisResponse
from reconmind.api import create_app
from reconmind.nmap_import import parse_nmap_xml

FIXTURE = Path(__file__).parent / "fixtures" / "sanitized_nmap.xml"


def _payload():
    return parse_nmap_xml(FIXTURE).payload


class FakeOpenRouterProvider:
    name = "openrouter"
    model = "openrouter/free"
    actual_model = "nvidia/nemotron-3.5-lightning:free"

    def __init__(self, calls):
        self.calls = calls

    def analyze(self, request):
        self.calls.append(request.analysis_sha256)

        return AIAnalysisResponse(
            provider=self.name,
            summary="Two services were observed.",
            observations=("SSH service observed.",),
            recommendations=("Review SSH access controls.",),
            limitations=("No exploitation was performed.",),
        )


def _configure_provider(monkeypatch, calls):
    monkeypatch.setenv("RECONMIND_AI_PROVIDER", "openrouter")
    monkeypatch.setenv("OPENROUTER_API_KEY", "test-openrouter-key")
    monkeypatch.setenv("RECONMIND_OPENROUTER_MODEL", "openrouter/free")
    monkeypatch.setenv("RECONMIND_AI_EXTERNAL_ANALYSIS", "true")

    def fake_provider(cls):
        return FakeOpenRouterProvider(calls)

    monkeypatch.setattr(
        "reconmind.api.OpenRouterProvider.from_environment",
        classmethod(fake_provider),
    )


def _save_scan(client):
    response = client.post(
        "/api/scans",
        json={
            "filename": "ai-history-test.json",
            "artifact": _payload(),
        },
    )
    assert response.status_code in (200, 201)
    return response.json()["scan"]["id"]


def test_ai_analysis_is_persisted_and_reused_from_cache(tmp_path, monkeypatch):
    calls = []
    _configure_provider(monkeypatch, calls)

    database_path = tmp_path / "ai-api-history.sqlite3"
    client = TestClient(create_app(database_path=database_path), base_url="http://127.0.0.1")
    scan_id = _save_scan(client)

    body = {"confirm_external_analysis": True}

    first = client.post(
        f"/api/scans/{scan_id}/ai-analysis",
        json=body,
    )

    assert first.status_code == 200, first.text
    first_data = first.json()

    assert first_data["cached"] is False
    assert first_data["ai"]["provider"] == "openrouter"
    assert first_data["ai"]["model"] == "nvidia/nemotron-3.5-lightning:free"
    assert len(calls) == 1

    # A saved result can be retrieved even after external analysis is disabled.
    monkeypatch.setenv("RECONMIND_AI_EXTERNAL_ANALYSIS", "false")

    second = client.post(
        f"/api/scans/{scan_id}/ai-analysis",
        json=body,
    )

    assert second.status_code == 200, second.text
    second_data = second.json()

    assert second_data["cached"] is True
    assert second_data["ai_analysis_id"] == first_data["ai_analysis_id"]
    assert second_data["ai"]["summary"] == first_data["ai"]["summary"]
    assert len(calls) == 1

    history = client.get(f"/api/scans/{scan_id}/ai-analyses")

    assert history.status_code == 200
    history_data = history.json()
    assert history_data["total"] == 1
    assert history_data["analyses"][0]["id"] == first_data["ai_analysis_id"]


def test_ai_history_returns_404_for_unknown_scan(tmp_path):
    client = TestClient(create_app(database_path=tmp_path / "missing.sqlite3"), base_url="http://127.0.0.1")

    response = client.get("/api/scans/999/ai-analyses")

    assert response.status_code == 404
