from __future__ import annotations

import httpx
import pytest
from reconmind.auth import AuthServiceUnavailable
from reconmind.supabase_auth_client import (
    AuthRateLimited,
    AuthRequestRejected,
    AuthSession,
    SupabaseAuthClient,
)

PROJECT_URL = "https" + "://" + "unit-test.supabase.co"
PUBLISHABLE_KEY = "test-publishable-key"
USER_ID = "11111111-2222-4333-8444-555555555555"


def _make_client(handler):
    http_client = httpx.Client(transport=httpx.MockTransport(handler))
    client = SupabaseAuthClient(
        PROJECT_URL,
        PUBLISHABLE_KEY,
        http_client=http_client,
    )
    return client, http_client


def test_default_timeout_is_thirty_seconds():
    client, http_client = _make_client(
        lambda request: httpx.Response(200, json={})
    )
    try:
        assert client.timeout_seconds == 30.0
    finally:
        http_client.close()


@pytest.mark.parametrize(
    "url",
    [
        PROJECT_URL + ":8443",
        PROJECT_URL + ":99999",
    ],
)
def test_supabase_auth_client_rejects_nonstandard_https_ports(url):
    with pytest.raises(ValueError):
        SupabaseAuthClient(url, PUBLISHABLE_KEY)


def _session_payload():
    return {
        "access_token": "test-access-token",
        "refresh_token": "test-refresh-token",
        "expires_in": 3600,
        "token_type": "bearer",
        "user": {
            "id": USER_ID,
            "email": "tester@example.test",
        },
    }


def test_password_sign_in_uses_supabase_token_endpoint():
    def handler(request: httpx.Request):
        assert request.method == "POST"
        assert request.url.path == "/auth/v1/token"
        assert request.url.params["grant_type"] == "password"
        assert request.headers["apikey"] == PUBLISHABLE_KEY
        assert request.headers["content-type"] == "application/json"
        assert request.read()
        return httpx.Response(200, json=_session_payload())

    client, http_client = _make_client(handler)
    try:
        session = client.sign_in_with_password(
            "tester@example.test",
            "test-password",
        )
    finally:
        http_client.close()

    assert session.access_token == "test-access-token"
    assert session.refresh_token == "test-refresh-token"
    assert session.expires_in == 3600
    assert session.user["id"] == USER_ID


def test_invalid_password_is_rejected_without_exposing_provider_body():
    def handler(request: httpx.Request):
        return httpx.Response(
            400,
            json={"msg": "Invalid login credentials", "internal": "not-for-client"},
        )

    client, http_client = _make_client(handler)
    try:
        with pytest.raises(AuthRequestRejected) as exc:
            client.sign_in_with_password("tester@example.test", "wrong-password")
    finally:
        http_client.close()

    assert "not-for-client" not in str(exc.value)


def test_rate_limit_is_reported_with_retry_after():
    def handler(request: httpx.Request):
        return httpx.Response(429, headers={"Retry-After": "30"})

    client, http_client = _make_client(handler)
    try:
        with pytest.raises(AuthRateLimited) as exc:
            client.sign_in_with_password("tester@example.test", "password")
    finally:
        http_client.close()

    assert exc.value.retry_after == 30.0


def test_signup_without_email_confirmation_session():
    def handler(request: httpx.Request):
        assert request.url.path == "/auth/v1/signup"
        return httpx.Response(
            200,
            json={
                "id": USER_ID,
                "email": "tester@example.test",
                "confirmation_sent_at": "2026-12-03T00:00:00Z",
            },
        )

    client, http_client = _make_client(handler)
    try:
        result = client.sign_up_with_password(
            "tester@example.test",
            "test-password",
        )
    finally:
        http_client.close()

    assert result.user["id"] == USER_ID
    assert result.session is None


def test_signup_with_immediate_session():
    payload = _session_payload()

    def handler(request: httpx.Request):
        return httpx.Response(
            200,
            json={
                **payload,
                "user": payload["user"],
            },
        )

    client, http_client = _make_client(handler)
    try:
        result = client.sign_up_with_password(
            "tester@example.test",
            "test-password",
        )
    finally:
        http_client.close()

    assert result.session is not None
    assert result.session.user["id"] == USER_ID


def test_refresh_uses_refresh_grant_and_returns_rotated_tokens():
    def handler(request: httpx.Request):
        assert request.url.path == "/auth/v1/token"
        assert request.url.params["grant_type"] == "refresh_token"
        assert b"test-old-refresh-token" in request.read()

        return httpx.Response(
            200,
            json={
                "access_token": "new-access-token",
                "refresh_token": "new-refresh-token",
                "expires_in": 3600,
                "token_type": "bearer",
                "user": {"id": USER_ID},
            },
        )

    client, http_client = _make_client(handler)
    try:
        session = client.refresh_session("test-old-refresh-token")
    finally:
        http_client.close()

    assert session.access_token == "new-access-token"
    assert session.refresh_token == "new-refresh-token"


@pytest.mark.parametrize(
    "user",
    [
        None,
        {},
        {"id": ""},
        {"id": "not-a-uuid"},
    ],
)
def test_refresh_rejects_response_without_valid_user_identity(user):
    def handler(request: httpx.Request):
        return httpx.Response(
            200,
            json={
                **_session_payload(),
                "user": user,
            },
        )

    client, http_client = _make_client(handler)
    try:
        with pytest.raises(AuthServiceUnavailable):
            client.refresh_session("test-old-refresh-token")
    finally:
        http_client.close()


def test_local_sign_out_uses_only_current_session_scope():
    def handler(request: httpx.Request):
        assert request.url.path == "/auth/v1/logout"
        assert request.url.params["scope"] == "local"
        assert request.headers["apikey"] == PUBLISHABLE_KEY
        assert request.headers["Authorization"] == "Bearer test-access-token"
        return httpx.Response(204)

    client, http_client = _make_client(handler)
    try:
        client.sign_out_local("test-access-token")
    finally:
        http_client.close()


def test_network_failure_is_service_unavailable():
    def handler(request: httpx.Request):
        raise httpx.ConnectError("simulated network failure", request=request)

    client, http_client = _make_client(handler)
    try:
        with pytest.raises(AuthServiceUnavailable):
            client.sign_in_with_password("tester@example.test", "password")
    finally:
        http_client.close()


def test_invalid_session_response_is_rejected():
    def handler(request: httpx.Request):
        return httpx.Response(
            200,
            json={
                "access_token": "access",
                "refresh_token": "refresh",
                "expires_in": -1,
                "token_type": "bearer",
                "user": {"id": USER_ID},
            },
        )

    client, http_client = _make_client(handler)
    try:
        with pytest.raises(AuthServiceUnavailable):
            client.sign_in_with_password("tester@example.test", "password")
    finally:
        http_client.close()


def test_auth_session_repr_hides_access_and_refresh_tokens():
    session = AuthSession(
        access_token="sensitive-access-token",
        refresh_token="sensitive-refresh-token",
        expires_in=3600,
        token_type="bearer",
    )

    rendered = repr(session)

    assert "sensitive-access-token" not in rendered
    assert "sensitive-refresh-token" not in rendered
    assert "expires_in=3600" in rendered
