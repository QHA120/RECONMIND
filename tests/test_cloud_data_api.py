from __future__ import annotations

from contextlib import contextmanager
from types import SimpleNamespace

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
from reconmind import api, cloud_data_api
from reconmind.ai import AIAnalysisResponse
from reconmind.cloud_api import CloudSessionContext
from reconmind.storage import StorageError, StoredScan
from reconmind.supabase_data_client import (
    SupabaseDataAPIError,
    SupabaseDataAPIUnavailable,
)

TOKEN = "verified-user-access-token"
CSRF = "test-csrf-token"
ARTIFACT_HASH = "a" * 64
ANALYSIS_HASH = "b" * 64
ORIGIN = {"Origin": "https://testserver"}
WRITE_HEADERS = {**ORIGIN, "X-CSRF-Token": CSRF}

ARTIFACT = {
    "hosts": [
        {
            "addresses": ["192.0.2.10"],
            "ports": [{"port": 443, "state": "open", "service": "https"}],
        }
    ]
}


def make_scan(
    scan_id: int = 1,
    *,
    created: bool = True,
) -> StoredScan:
    return StoredScan(
        id=scan_id,
        artifact_sha256=ARTIFACT_HASH,
        source_type="nmap",
        scanner="nmap",
        imported_at=None,
        host_count=1,
        stored_at="2026-12-03T12:00:00+00:00",
        created=created,
        original_filename="sample.json",
        service_count=1,
    )


def make_analysis(cached: bool = True) -> dict:
    return {
        "id": 7,
        "scan_id": 1,
        "artifact_sha256": ARTIFACT_HASH,
        "analysis_sha256": ANALYSIS_HASH,
        "created_at": "2026-12-03T12:00:00+00:00",
        "analysis": {
            "hosts_analyzed": 1,
            "services_observed": 1,
            "findings_analyzed": 2,
        },
        "ai": {
            "provider": "openrouter",
            "model": "openrouter/free",
            "summary": "Test summary.",
            "observations": ["Observation"],
            "recommendations": ["Recommendation"],
            "limitations": ["Limitation"],
        },
        "cached": cached,
    }


class FakeScans:
    def __init__(self):
        self.scans = [make_scan(1), make_scan(2)]
        self.records = {
            1: {
                "id": 1,
                "artifact_sha256": ARTIFACT_HASH,
                "payload": ARTIFACT,
                "original_filename": "sample.json",
            }
        }
        self.list_calls = []
        self.get_calls = []
        self.store_calls = []
        self.list_error = None
        self.get_error = None
        self.store_error = None
        self.created_scan = make_scan(3)

    def list_scans(self, *, access_token):
        self.list_calls.append(access_token)
        if self.list_error:
            raise self.list_error
        return list(self.scans)

    def get_scan(self, scan_id, *, access_token):
        self.get_calls.append((scan_id, access_token))
        if self.get_error:
            raise self.get_error
        if scan_id not in self.records:
            raise StorageError(f"Scan ID {scan_id} was not found.")
        return dict(self.records[scan_id])

    def store_scan_payload(
        self,
        payload,
        *,
        access_token,
        original_filename=None,
    ):
        self.store_calls.append(
            (payload, access_token, original_filename)
        )
        if self.store_error:
            raise self.store_error
        return self.created_scan


class FakeAIAnalyses:
    def __init__(self):
        self.history = [make_analysis()]
        self.cached = None
        self.list_calls = []
        self.cache_calls = []
        self.store_calls = []
        self.list_error = None
        self.cache_error = None
        self.store_error = None
        self.saved = make_analysis(cached=False)

    def list_ai_analyses(self, scan_id, *, access_token):
        self.list_calls.append((scan_id, access_token))
        if self.list_error:
            raise self.list_error
        return list(self.history)

    def get_cached_ai_analysis(
        self,
        scan_id,
        analysis_sha256,
        provider,
        requested_model,
        *,
        access_token,
    ):
        self.cache_calls.append(
            (
                scan_id,
                analysis_sha256,
                provider,
                requested_model,
                access_token,
            )
        )
        if self.cache_error:
            raise self.cache_error
        return self.cached

    def store_ai_analysis(self, **kwargs):
        self.store_calls.append(kwargs)
        if self.store_error:
            raise self.store_error
        return self.saved


class FakePool:
    @contextmanager
    def connection(self, *, timeout):
        yield SimpleNamespace(execute=lambda query: None)


class FakeRuntime:
    def __init__(self):
        self.pool = FakePool()
        self.scans = FakeScans()
        self.ai_analyses = FakeAIAnalyses()


@pytest.fixture
def cloud_client(monkeypatch):
    runtime = FakeRuntime()
    context = CloudSessionContext(
        snapshot=SimpleNamespace(access_token=TOKEN),
        user_id="11111111-1111-4111-8111-111111111111",
        user={"id": "11111111-1111-4111-8111-111111111111"},
    )

    def get_context(request):
        return context

    def csrf_check(request, session_context):
        if request.headers.get("x-csrf-token") != CSRF:
            raise HTTPException(
                status_code=403,
                detail="CSRF verification failed.",
            )

    monkeypatch.setattr(
        cloud_data_api,
        "get_cloud_session_context",
        get_context,
    )
    monkeypatch.setattr(
        cloud_data_api,
        "require_cloud_csrf",
        csrf_check,
    )
    monkeypatch.setattr(
        api,
        "_get_ai_provider_settings",
        lambda: {
            "provider": "openrouter",
            "model": "openrouter/free",
            "api_key_configured": False,
            "external_analysis_enabled": False,
            "available": False,
        },
    )

    app = FastAPI()
    app.state.cloud_runtime = runtime
    app.include_router(cloud_data_api.create_cloud_data_router())

    with TestClient(app, base_url="https://testserver") as client:
        yield client, runtime, context


def test_cloud_health_checks_database(cloud_client):
    client, _, _ = cloud_client

    response = client.get("/api/health")

    assert response.status_code == 200
    assert response.json()["api_status"] == "ok"
    assert response.json()["mode"] == "cloud"
    assert response.json()["database"]["status"] == "connected"


def test_scan_history_uses_authenticated_access_token(cloud_client):
    client, runtime, _ = cloud_client

    response = client.get("/api/scans")

    assert response.status_code == 200
    assert response.json()["total"] == 2
    assert [item["id"] for item in response.json()["scans"]] == [2, 1]
    assert runtime.scans.list_calls == [TOKEN]


def test_scan_history_maps_data_api_unavailable_to_503(cloud_client):
    client, runtime, _ = cloud_client
    runtime.scans.list_error = SupabaseDataAPIUnavailable("offline")

    response = client.get("/api/scans")

    assert response.status_code == 503
    assert response.headers["retry-after"] == "2"


def test_scan_history_maps_permission_error_to_403(cloud_client):
    client, runtime, _ = cloud_client
    runtime.scans.list_error = SupabaseDataAPIError(403, "42501")

    response = client.get("/api/scans")

    assert response.status_code == 403


def test_scan_upload_requires_csrf(cloud_client):
    client, runtime, _ = cloud_client

    response = client.post(
        "/api/scans",
        json={"filename": "sample.json", "artifact": ARTIFACT},
        headers=ORIGIN,
    )

    assert response.status_code == 403
    assert runtime.scans.store_calls == []


def test_scan_upload_rejects_cross_origin_request(cloud_client):
    client, runtime, _ = cloud_client

    response = client.post(
        "/api/scans",
        json={"filename": "sample.json", "artifact": ARTIFACT},
        headers={
            "Origin": "https://attacker.example",
            "X-CSRF-Token": CSRF,
        },
    )

    assert response.status_code == 403
    assert runtime.scans.store_calls == []


def test_scan_upload_stores_with_user_access_token(cloud_client):
    client, runtime, _ = cloud_client

    response = client.post(
        "/api/scans",
        json={"filename": "sample.json", "artifact": ARTIFACT},
        headers=WRITE_HEADERS,
    )

    assert response.status_code == 201
    assert response.json()["created"] is True
    assert response.json()["scan"]["id"] == 3
    assert runtime.scans.store_calls == [
        (ARTIFACT, TOKEN, "sample.json")
    ]


def test_duplicate_scan_upload_returns_existing_record(cloud_client):
    client, runtime, _ = cloud_client
    runtime.scans.created_scan = make_scan(1, created=False)

    response = client.post(
        "/api/scans",
        json={"filename": "sample.json", "artifact": ARTIFACT},
        headers=WRITE_HEADERS,
    )

    assert response.status_code == 200
    assert response.json()["duplicate"] is True


@pytest.mark.parametrize(
    "body",
    [
        {"filename": "../sample.json", "artifact": ARTIFACT},
        {"filename": "sample.txt", "artifact": ARTIFACT},
        {"filename": "sample.json", "artifact": {"hosts": "invalid"}},
        {"filename": "sample.json", "artifact": ARTIFACT, "user_id": "forged"},
    ],
)
def test_scan_upload_rejects_invalid_artifact_or_filename(
    cloud_client,
    body,
):
    client, runtime, _ = cloud_client

    response = client.post(
        "/api/scans",
        json=body,
        headers=WRITE_HEADERS,
    )

    assert response.status_code == 422
    assert runtime.scans.store_calls == []


def test_scan_upload_maps_supabase_unavailable(cloud_client):
    client, runtime, _ = cloud_client
    runtime.scans.store_error = SupabaseDataAPIUnavailable("offline")

    response = client.post(
        "/api/scans",
        json={"filename": "sample.json", "artifact": ARTIFACT},
        headers=WRITE_HEADERS,
    )

    assert response.status_code == 503


def test_scan_detail_returns_payload(cloud_client):
    client, runtime, _ = cloud_client

    response = client.get("/api/scans/1")

    assert response.status_code == 200
    assert response.json()["scan"]["artifact_sha256"] == ARTIFACT_HASH
    assert response.json()["payload"] == ARTIFACT
    assert runtime.scans.get_calls == [(1, TOKEN)]


def test_scan_detail_returns_404_for_missing_user_scan(cloud_client):
    client, _, _ = cloud_client

    response = client.get("/api/scans/999")

    assert response.status_code == 404


def test_scan_detail_rejects_nonpositive_id(cloud_client):
    client, runtime, _ = cloud_client

    response = client.get("/api/scans/0")

    assert response.status_code == 422
    assert runtime.scans.get_calls == []


def test_ai_status_requires_cloud_session(cloud_client):
    client, _, _ = cloud_client

    response = client.get("/api/ai/status")

    assert response.status_code == 200
    assert response.json()["provider"] == "openrouter"


def test_ai_history_checks_parent_scan_first(cloud_client):
    client, runtime, _ = cloud_client

    response = client.get("/api/scans/1/ai-analyses")

    assert response.status_code == 200
    assert response.json()["total"] == 1
    assert runtime.scans.get_calls == [(1, TOKEN)]
    assert runtime.ai_analyses.list_calls == [(1, TOKEN)]


def test_ai_history_does_not_list_when_parent_scan_is_missing(cloud_client):
    client, runtime, _ = cloud_client

    response = client.get("/api/scans/999/ai-analyses")

    assert response.status_code == 404
    assert runtime.ai_analyses.list_calls == []


def test_ai_analysis_requires_csrf(cloud_client):
    client, runtime, _ = cloud_client

    response = client.post(
        "/api/scans/1/ai-analysis",
        json={"confirm_external_analysis": True},
        headers=ORIGIN,
    )

    assert response.status_code == 403
    assert runtime.scans.get_calls == []


def test_ai_analysis_requires_explicit_external_consent(cloud_client):
    client, runtime, _ = cloud_client

    response = client.post(
        "/api/scans/1/ai-analysis",
        json={"confirm_external_analysis": False},
        headers=WRITE_HEADERS,
    )

    assert response.status_code == 400
    assert runtime.scans.get_calls == []


def test_cached_ai_analysis_is_returned_without_provider_key(
    cloud_client,
):
    client, runtime, _ = cloud_client
    runtime.ai_analyses.cached = make_analysis(cached=True)

    response = client.post(
        "/api/scans/1/ai-analysis",
        json={"confirm_external_analysis": True},
        headers=WRITE_HEADERS,
    )

    assert response.status_code == 200
    assert response.json()["cached"] is True
    assert response.json()["ai_analysis_id"] == 7
    assert runtime.ai_analyses.store_calls == []


def test_new_ai_analysis_is_blocked_when_external_analysis_disabled(
    cloud_client,
):
    client, runtime, _ = cloud_client

    response = client.post(
        "/api/scans/1/ai-analysis",
        json={"confirm_external_analysis": True},
        headers=WRITE_HEADERS,
    )

    assert response.status_code == 503
    assert runtime.ai_analyses.store_calls == []


def test_ai_cache_lookup_uses_authenticated_user_token(cloud_client):
    client, runtime, _ = cloud_client

    response = client.post(
        "/api/scans/1/ai-analysis",
        json={"confirm_external_analysis": True},
        headers=WRITE_HEADERS,
    )

    assert response.status_code == 503
    assert len(runtime.ai_analyses.cache_calls) == 1
    assert runtime.ai_analyses.cache_calls[0][-1] == TOKEN


def test_ai_cache_failure_maps_data_api_unavailable(cloud_client):
    client, runtime, _ = cloud_client
    runtime.ai_analyses.cache_error = SupabaseDataAPIUnavailable("offline")

    response = client.post(
        "/api/scans/1/ai-analysis",
        json={"confirm_external_analysis": True},
        headers=WRITE_HEADERS,
    )

    assert response.status_code == 503


def test_ai_history_data_api_error_is_mapped(cloud_client):
    client, runtime, _ = cloud_client
    runtime.ai_analyses.list_error = SupabaseDataAPIError(403, "42501")

    response = client.get("/api/scans/1/ai-analyses")

    assert response.status_code == 403


class SuccessfulFakeProvider:
    name = "openrouter"
    model = "openrouter/free"

    def __init__(self):
        self.requests = []

    def analyze(self, request):
        self.requests.append(request)
        return AIAnalysisResponse(
            provider="openrouter",
            summary="The scan contains one observed service.",
            observations=("HTTPS is exposed.",),
            recommendations=("Review the HTTPS configuration.",),
            limitations=("Only imported scan evidence was analyzed.",),
        )


def enable_external_ai(monkeypatch):
    monkeypatch.setattr(
        api,
        "_get_ai_provider_settings",
        lambda: {
            "provider": "openrouter",
            "model": "openrouter/free",
            "api_key_configured": True,
            "external_analysis_enabled": True,
            "available": True,
        },
    )


def test_new_ai_analysis_runs_provider_and_persists_for_user(
    cloud_client,
    monkeypatch,
):
    client, runtime, _ = cloud_client
    provider = SuccessfulFakeProvider()
    enable_external_ai(monkeypatch)
    monkeypatch.setattr(
        api,
        "_create_ai_provider",
        lambda provider_name: provider,
    )

    response = client.post(
        "/api/scans/1/ai-analysis",
        json={"confirm_external_analysis": True},
        headers=WRITE_HEADERS,
    )

    assert response.status_code == 200
    result = response.json()
    assert result["scan_id"] == 1
    assert result["artifact_sha256"] == ARTIFACT_HASH
    assert result["ai_analysis_id"] == 7
    assert result["cached"] is False
    assert result["ai"]["provider"] == "openrouter"

    assert len(provider.requests) == 1
    assert len(runtime.ai_analyses.store_calls) == 1

    saved = runtime.ai_analyses.store_calls[0]
    assert saved["scan_id"] == 1
    assert saved["artifact_sha256"] == ARTIFACT_HASH
    assert saved["provider"] == "openrouter"
    assert saved["requested_model"] == "openrouter/free"
    assert saved["actual_model"] == "openrouter/free"
    assert saved["access_token"] == TOKEN


def test_ai_analysis_save_failure_returns_safe_error(
    cloud_client,
    monkeypatch,
):
    client, runtime, _ = cloud_client
    provider = SuccessfulFakeProvider()
    enable_external_ai(monkeypatch)
    monkeypatch.setattr(
        api,
        "_create_ai_provider",
        lambda provider_name: provider,
    )
    runtime.ai_analyses.store_error = StorageError("internal database detail")

    response = client.post(
        "/api/scans/1/ai-analysis",
        json={"confirm_external_analysis": True},
        headers=WRITE_HEADERS,
    )

    assert response.status_code == 500
    assert response.json()["detail"] == (
        "AI analysis completed but could not be saved."
    )
    assert "internal database detail" not in response.text
    assert len(provider.requests) == 1
    assert len(runtime.ai_analyses.store_calls) == 1
