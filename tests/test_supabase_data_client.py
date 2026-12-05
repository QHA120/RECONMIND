from __future__ import annotations

import httpx
import pytest
from reconmind.supabase_data_client import (
    SupabaseDataAPIClient,
    SupabaseDataAPIError,
    SupabaseDataAPIUnavailable,
)

PROJECT_URL = "https" + "://" + "unit-test.supabase.co"
PUBLISHABLE_KEY = "test-publishable-key"
USER_TOKEN = "test-user-access-token"


def _make_client(handler):
    http_client = httpx.Client(
        transport=httpx.MockTransport(handler)
    )
    client = SupabaseDataAPIClient(
        PROJECT_URL,
        PUBLISHABLE_KEY,
        http_client=http_client,
    )
    return client, http_client


def test_get_uses_publishable_key_and_user_access_token():
    def handler(request):
        assert request.method == "GET"
        assert request.url.path == "/rest/v1/reconmind_scans"
        assert request.headers["apikey"] == PUBLISHABLE_KEY
        assert request.headers["Authorization"] == f"Bearer {USER_TOKEN}"
        assert request.url.params["select"] == "id,user_id"
        return httpx.Response(
            200,
            json=[{"id": 10, "user_id": "test-user"}],
        )

    client, http_client = _make_client(handler)
    try:
        rows = client.request(
            "GET",
            "reconmind_scans",
            access_token=USER_TOKEN,
            params={"select": "id,user_id"},
        )
    finally:
        http_client.close()

    assert rows == [{"id": 10, "user_id": "test-user"}]


def test_post_sends_json_and_representation_preference():
    payload = {
        "artifact_sha256": "a" * 64,
        "host_count": 0,
        "payload": {"hosts": []},
    }

    def handler(request):
        assert request.method == "POST"
        assert request.headers["apikey"] == PUBLISHABLE_KEY
        assert request.headers["Authorization"] == f"Bearer {USER_TOKEN}"
        assert request.headers["Prefer"] == "return=representation"
        assert request.read() == httpx.Request(
            "POST",
            PROJECT_URL + "/rest/v1/reconmind_scans",
            json=payload,
        ).read()

        return httpx.Response(
            201,
            json=[{"id": 7, "artifact_sha256": "a" * 64}],
        )

    client, http_client = _make_client(handler)
    try:
        rows = client.request(
            "POST",
            "reconmind_scans",
            access_token=USER_TOKEN,
            body=payload,
        )
    finally:
        http_client.close()

    assert rows[0]["id"] == 7


def test_rls_denial_preserves_status_and_error_code():
    def handler(request):
        return httpx.Response(
            403,
            json={"code": "42501", "message": "permission denied"},
        )

    client, http_client = _make_client(handler)
    try:
        with pytest.raises(SupabaseDataAPIError) as captured:
            client.request(
                "POST",
                "reconmind_scans",
                access_token=USER_TOKEN,
                body={"payload": {"hosts": []}},
            )
    finally:
        http_client.close()

    assert captured.value.status_code == 403
    assert captured.value.code == "42501"
    assert "permission denied" not in str(captured.value)


def test_duplicate_record_error_preserves_database_code():
    def handler(request):
        return httpx.Response(
            409,
            json={"code": "23505", "message": "duplicate key"},
        )

    client, http_client = _make_client(handler)
    try:
        with pytest.raises(SupabaseDataAPIError) as captured:
            client.request(
                "POST",
                "reconmind_scans",
                access_token=USER_TOKEN,
                body={"payload": {"hosts": []}},
            )
    finally:
        http_client.close()

    assert captured.value.status_code == 409
    assert captured.value.code == "23505"


def test_network_failure_becomes_service_unavailable():
    def handler(request):
        raise httpx.ConnectError("simulated failure", request=request)

    client, http_client = _make_client(handler)
    try:
        with pytest.raises(SupabaseDataAPIUnavailable):
            client.request(
                "GET",
                "reconmind_scans",
                access_token=USER_TOKEN,
            )
    finally:
        http_client.close()


def test_invalid_success_json_is_rejected():
    def handler(request):
        return httpx.Response(200, text="not-json")

    client, http_client = _make_client(handler)
    try:
        with pytest.raises(SupabaseDataAPIUnavailable):
            client.request(
                "GET",
                "reconmind_scans",
                access_token=USER_TOKEN,
            )
    finally:
        http_client.close()


@pytest.mark.parametrize(
    "url",
    [
        "http" + "://" + "unit-test.supabase.co",
        PROJECT_URL + ":8443",
        PROJECT_URL + ":99999",
        PROJECT_URL + "/other-path",
        PROJECT_URL + "?unexpected=value",
    ],
)
def test_client_rejects_invalid_project_urls(url):
    with pytest.raises(ValueError):
        SupabaseDataAPIClient(url, PUBLISHABLE_KEY)


def test_client_rejects_unknown_table_without_network_request():
    def handler(request):
        pytest.fail("Unknown table must be rejected before network access.")

    client, http_client = _make_client(handler)
    try:
        with pytest.raises(ValueError):
            client.request(
                "GET",
                "users",
                access_token=USER_TOKEN,
            )
    finally:
        http_client.close()


def test_client_rejects_unsupported_method_without_network_request():
    def handler(request):
        pytest.fail("Unsupported method must be rejected before network access.")

    client, http_client = _make_client(handler)
    try:
        with pytest.raises(ValueError):
            client.request(
                "DELETE",
                "reconmind_scans",
                access_token=USER_TOKEN,
            )
    finally:
        http_client.close()


def test_client_rejects_missing_access_token():
    def handler(request):
        pytest.fail("Missing token must be rejected before network access.")

    client, http_client = _make_client(handler)
    try:
        with pytest.raises(ValueError):
            client.request(
                "GET",
                "reconmind_scans",
                access_token="",
            )
    finally:
        http_client.close()


def test_client_rejects_get_body():
    def handler(request):
        pytest.fail("GET body must be rejected before network access.")

    client, http_client = _make_client(handler)
    try:
        with pytest.raises(ValueError):
            client.request(
                "GET",
                "reconmind_scans",
                access_token=USER_TOKEN,
                body={"unexpected": True},
            )
    finally:
        http_client.close()


def test_204_response_returns_empty_list():
    def handler(request):
        return httpx.Response(204)

    client, http_client = _make_client(handler)
    try:
        rows = client.request(
            "GET",
            "reconmind_scans",
            access_token=USER_TOKEN,
        )
    finally:
        http_client.close()

    assert rows == []
