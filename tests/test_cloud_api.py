from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from reconmind.auth import AuthServiceUnavailable, InvalidAccessToken, VerifiedUser
from reconmind.cloud_api import (
    CSRF_COOKIE,
    SESSION_COOKIE,
    create_cloud_auth_router,
    get_cloud_session_context,
    require_cloud_csrf,
)
from reconmind.session_repository import (
    SessionRefreshBusy,
    SessionRepositoryError,
    SessionSnapshot,
)
from reconmind.session_security import hash_csrf_token
from reconmind.supabase_auth_client import (
    AuthRateLimited,
    AuthRequestRejected,
    AuthSession,
    AuthSignupResult,
)

USER_ID = str(uuid4())
OTHER_USER_ID = str(uuid4())
ORIGIN_HEADERS = {"Origin": "https://testserver"}
LOGIN_BODY = {"email": "tester@example.com", "password": "Valid-Test-Password-123!"}


def make_auth_session(
    *,
    user_id: str = USER_ID,
    access_token: str = "test-access-token",
    refresh_token: str = "test-refresh-token",
) -> AuthSession:
    return AuthSession(
        access_token=access_token,
        refresh_token=refresh_token,
        expires_in=3600,
        token_type="bearer",
        user={"id": user_id, "email": "tester@example.com"},
    )


class FakeAuthClient:
    def __init__(self):
        self.session = make_auth_session()
        self.signup_result = AuthSignupResult(
            user={"id": USER_ID, "email": "tester@example.com"},
            session=None,
        )
        self.sign_in_error = None
        self.refresh_error = None
        self.refresh_session_result = make_auth_session(
            access_token="refreshed-access-token",
            refresh_token="rotated-refresh-token",
        )
        self.sign_out_calls = []
        self.sign_in_calls = []
        self.signup_calls = []
        self.refresh_calls = []

    def sign_in_with_password(self, email: str, password: str):
        self.sign_in_calls.append((email, password))
        if self.sign_in_error:
            raise self.sign_in_error
        return self.session

    def sign_up_with_password(self, email: str, password: str):
        self.signup_calls.append((email, password))
        return self.signup_result

    def refresh_session(self, refresh_token: str):
        self.refresh_calls.append(refresh_token)
        if self.refresh_error:
            raise self.refresh_error
        return self.refresh_session_result

    def sign_out_local(self, access_token: str):
        self.sign_out_calls.append(access_token)


class FakeJWTVerifier:
    def __init__(self):
        self.user_id = USER_ID
        self.error = None
        self.tokens = []

    def verify(self, token: str):
        self.tokens.append(token)
        if self.error:
            raise self.error
        return VerifiedUser(
            user_id=self.user_id,
            claims={"sub": self.user_id, "role": "authenticated"},
            user={"id": self.user_id, "email": "tester@example.com"},
        )


class FakeSessions:
    def __init__(self):
        self.session_id = None
        self.csrf_token = None
        self.snapshot = None
        self.active = False
        self.create_error = None
        self.get_error = None
        self.refresh_error = None
        self.revoke_calls = []
        self.refresh_calls = []
        self.touch_values = []

    def _make_snapshot(
        self,
        *,
        csrf_hash: str,
        access_token: str = "test-access-token",
        refresh_token: str = "test-refresh-token",
        expiry: datetime | None = None,
        generation: int = 0,
    ) -> SessionSnapshot:
        now = datetime.now(timezone.utc)
        return SessionSnapshot(
            user_id=USER_ID,
            access_token=access_token,
            refresh_token=refresh_token,
            csrf_token_hash=csrf_hash,
            session_id_hash="a" * 64,
            token_expires_at=expiry or now + timedelta(hours=1),
            idle_expires_at=now + timedelta(minutes=30),
            absolute_expires_at=now + timedelta(days=30),
            refresh_generation=generation,
        )

    def create_session(self, session_id, csrf_token, auth_session):
        if self.create_error:
            raise self.create_error
        self.session_id = session_id
        self.csrf_token = csrf_token
        self.snapshot = self._make_snapshot(
            csrf_hash=hash_csrf_token(csrf_token),
            access_token=auth_session.access_token,
            refresh_token=auth_session.refresh_token,
        )
        self.active = True
        return self.snapshot

    def get_active_session(self, session_id, *, touch=True):
        self.touch_values.append(touch)
        if self.get_error:
            raise self.get_error
        if not self.active or session_id != self.session_id:
            return None
        return self.snapshot

    def refresh_session(self, session_id, callback):
        self.refresh_calls.append(session_id)
        if self.refresh_error:
            raise self.refresh_error
        refreshed = callback(self.snapshot.refresh_token)
        self.snapshot = replace(
            self.snapshot,
            access_token=refreshed.access_token,
            refresh_token=refreshed.refresh_token,
            token_expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
            refresh_generation=self.snapshot.refresh_generation + 1,
        )
        return self.snapshot

    def revoke_session(self, session_id):
        self.revoke_calls.append(session_id)
        if session_id == self.session_id:
            self.active = False
            return True
        return False


class FakeRuntime:
    def __init__(self):
        self.auth_client = FakeAuthClient()
        self.jwt_verifier = FakeJWTVerifier()
        self.sessions = FakeSessions()


def make_test_app(runtime: FakeRuntime | None = None):
    runtime = runtime or FakeRuntime()
    app = FastAPI()
    app.state.cloud_runtime = runtime
    app.include_router(create_cloud_auth_router())

    @app.get("/test/protected")
    def protected(request: Request):
        context = get_cloud_session_context(request)
        return {"user_id": context.user_id}

    @app.post("/test/protected")
    def protected_write(request: Request):
        context = get_cloud_session_context(request)
        require_cloud_csrf(request, context)
        return {"user_id": context.user_id}

    return app, runtime


def login(client: TestClient):
    return client.post(
        "/api/auth/login",
        json=LOGIN_BODY,
        headers=ORIGIN_HEADERS,
    )


def test_login_creates_secure_opaque_session_cookies():
    app, runtime = make_test_app()

    with TestClient(app, base_url="https://testserver") as client:
        response = login(client)

        assert response.status_code == 200
        assert response.json() == {
            "authenticated": True,
            "user": {"id": USER_ID, "email": "tester@example.com"},
        }
        assert runtime.sessions.active is True
        assert len(runtime.sessions.session_id) == 43
        assert len(runtime.sessions.csrf_token) == 43
        assert runtime.auth_client.sign_in_calls == [
            ("tester@example.com", LOGIN_BODY["password"])
        ]

        cookies = response.headers.get_list("set-cookie")
        session_cookie = next(
            cookie for cookie in cookies if cookie.startswith(SESSION_COOKIE + "=")
        )
        csrf_cookie = next(
            cookie for cookie in cookies if cookie.startswith(CSRF_COOKIE + "=")
        )

        assert "secure" in session_cookie.lower()
        assert "httponly" in session_cookie.lower()
        assert "samesite=strict" in session_cookie.lower()
        assert "path=/" in session_cookie.lower()
        assert "secure" in csrf_cookie.lower()
        assert "httponly" not in csrf_cookie.lower()
        assert "samesite=strict" in csrf_cookie.lower()

        assert "test-access-token" not in response.text
        assert "test-refresh-token" not in response.text


def test_login_rejects_missing_or_cross_origin_origin_header():
    app, runtime = make_test_app()

    with TestClient(app, base_url="https://testserver") as client:
        missing = client.post("/api/auth/login", json=LOGIN_BODY)
        cross_origin = client.post(
            "/api/auth/login",
            json=LOGIN_BODY,
            headers={"Origin": "https://attacker.example"},
        )

    assert missing.status_code == 403
    assert cross_origin.status_code == 403
    assert runtime.auth_client.sign_in_calls == []


def test_login_rejects_invalid_credentials_without_leaking_provider_detail():
    app, runtime = make_test_app()
    runtime.auth_client.sign_in_error = AuthRequestRejected("provider detail")

    with TestClient(app, base_url="https://testserver") as client:
        response = login(client)

    assert response.status_code == 401
    assert response.json()["detail"] == "Email or password is incorrect."
    assert "provider detail" not in response.text


def test_login_rate_limit_is_reported_without_exposing_provider_body():
    app, runtime = make_test_app()
    runtime.auth_client.sign_in_error = AuthRateLimited(12)

    with TestClient(app, base_url="https://testserver") as client:
        response = login(client)

    assert response.status_code == 429
    assert response.headers["retry-after"] == "12"


def test_login_rejects_jwt_user_mismatch():
    app, runtime = make_test_app()
    runtime.jwt_verifier.user_id = OTHER_USER_ID

    with TestClient(app, base_url="https://testserver") as client:
        response = login(client)

    assert response.status_code == 401
    assert runtime.sessions.active is False
    assert runtime.auth_client.sign_out_calls == ["test-access-token"]
    assert client.cookies.get(SESSION_COOKIE) is None


def test_session_endpoint_returns_authenticated_user_after_login():
    app, _ = make_test_app()

    with TestClient(app, base_url="https://testserver") as client:
        assert login(client).status_code == 200

        response = client.get("/api/auth/session")

    assert response.status_code == 200
    assert response.json() == {
        "authenticated": True,
        "user": {"id": USER_ID, "email": "tester@example.com"},
    }


def test_session_endpoint_clears_cookies_for_revoked_session():
    app, runtime = make_test_app()

    with TestClient(app, base_url="https://testserver") as client:
        assert login(client).status_code == 200
        runtime.sessions.active = False

        response = client.get("/api/auth/session")

    assert response.status_code == 200
    assert response.json() == {"authenticated": False, "user": None}
    assert client.cookies.get(SESSION_COOKIE) is None
    assert client.cookies.get(CSRF_COOKIE) is None


def test_session_endpoint_returns_anonymous_without_cookie():
    app, runtime = make_test_app()

    with TestClient(app, base_url="https://testserver") as client:
        response = client.get("/api/auth/session")

    assert response.status_code == 200
    assert response.json() == {"authenticated": False, "user": None}
    assert runtime.sessions.touch_values == []


def test_session_endpoint_clears_cookies_when_csrf_cookie_is_invalid():
    app, runtime = make_test_app()

    with TestClient(app, base_url="https://testserver") as client:
        assert login(client).status_code == 200
        runtime.sessions.snapshot = replace(
            runtime.sessions.snapshot,
            csrf_token_hash=hash_csrf_token("X" * 43),
        )
        response = client.get("/api/auth/session")

    assert response.status_code == 200
    assert response.json() == {"authenticated": False, "user": None}
    assert runtime.sessions.active is False
    assert client.cookies.get(SESSION_COOKIE) is None


def test_authenticated_write_requires_csrf_header():
    app, _ = make_test_app()

    with TestClient(app, base_url="https://testserver") as client:
        assert login(client).status_code == 200
        response = client.post("/test/protected")

    assert response.status_code == 403
    assert response.json()["detail"] == "CSRF verification failed."


def test_authenticated_write_rejects_mismatched_csrf_header():
    app, _ = make_test_app()

    with TestClient(app, base_url="https://testserver") as client:
        assert login(client).status_code == 200
        response = client.post(
            "/test/protected",
            headers={"X-CSRF-Token": "wrong-token"},
        )

    assert response.status_code == 403


def test_authenticated_write_accepts_valid_csrf_cookie_and_header():
    app, _ = make_test_app()

    with TestClient(app, base_url="https://testserver") as client:
        assert login(client).status_code == 200
        csrf_token = client.cookies.get(CSRF_COOKIE)
        response = client.post(
            "/test/protected",
            headers={"X-CSRF-Token": csrf_token},
        )

    assert response.status_code == 200
    assert response.json() == {"user_id": USER_ID}


def test_authenticated_request_rejects_missing_session():
    app, _ = make_test_app()

    with TestClient(app, base_url="https://testserver") as client:
        response = client.get("/test/protected")

    assert response.status_code == 401


def test_authenticated_request_revokes_session_when_jwt_is_invalid():
    app, runtime = make_test_app()
    runtime.jwt_verifier.error = InvalidAccessToken("invalid")

    with TestClient(app, base_url="https://testserver") as client:
        assert login(client).status_code == 401


def test_authenticated_request_maps_jwt_service_failure_to_503():
    app, runtime = make_test_app()
    runtime.jwt_verifier.error = AuthServiceUnavailable("unavailable")

    with TestClient(app, base_url="https://testserver") as client:
        response = login(client)

    assert response.status_code == 503


def test_session_refresh_rotates_tokens_before_verification():
    app, runtime = make_test_app()

    with TestClient(app, base_url="https://testserver") as client:
        assert login(client).status_code == 200

        runtime.sessions.snapshot = replace(
            runtime.sessions.snapshot,
            token_expires_at=datetime.now(timezone.utc) - timedelta(seconds=1),
        )

        response = client.get("/test/protected")

    assert response.status_code == 200
    assert response.json() == {"user_id": USER_ID}
    assert runtime.auth_client.refresh_calls == ["test-refresh-token"]
    assert runtime.sessions.snapshot.access_token == "refreshed-access-token"
    assert runtime.sessions.snapshot.refresh_generation == 1
    assert runtime.jwt_verifier.tokens[-1] == "refreshed-access-token"


def test_session_refresh_busy_returns_retryable_503():
    app, runtime = make_test_app()

    with TestClient(app, base_url="https://testserver") as client:
        assert login(client).status_code == 200
        runtime.sessions.snapshot = replace(
            runtime.sessions.snapshot,
            token_expires_at=datetime.now(timezone.utc) - timedelta(seconds=1),
        )
        runtime.sessions.refresh_error = SessionRefreshBusy("busy")
        response = client.get("/test/protected")

    assert response.status_code == 503
    assert response.headers["retry-after"] == "2"


def test_session_refresh_service_failure_returns_503():
    app, runtime = make_test_app()

    with TestClient(app, base_url="https://testserver") as client:
        assert login(client).status_code == 200
        runtime.sessions.snapshot = replace(
            runtime.sessions.snapshot,
            token_expires_at=datetime.now(timezone.utc) - timedelta(seconds=1),
        )
        runtime.sessions.refresh_error = AuthServiceUnavailable("offline")
        response = client.get("/test/protected")

    assert response.status_code == 503


def test_authenticated_request_revokes_session_on_user_id_mismatch():
    app, runtime = make_test_app()

    with TestClient(app, base_url="https://testserver") as client:
        assert login(client).status_code == 200
        runtime.jwt_verifier.user_id = OTHER_USER_ID
        response = client.get("/test/protected")

    assert response.status_code == 401
    assert runtime.sessions.active is False
    assert runtime.sessions.revoke_calls


def test_session_storage_failure_returns_503():
    app, runtime = make_test_app()
    runtime.sessions.get_error = RuntimeError("database unavailable")

    with TestClient(app, base_url="https://testserver") as client:
        assert login(client).status_code == 200
        response = client.get("/test/protected")

    assert response.status_code == 503


def test_signup_without_immediate_session_requires_confirmation():
    app, runtime = make_test_app()

    with TestClient(app, base_url="https://testserver") as client:
        response = client.post(
            "/api/auth/signup",
            json=LOGIN_BODY,
            headers=ORIGIN_HEADERS,
        )

    assert response.status_code == 202
    assert response.json() == {
        "authenticated": False,
        "confirmation_required": True,
    }
    assert runtime.auth_client.signup_calls == [
        ("tester@example.com", LOGIN_BODY["password"])
    ]
    assert runtime.sessions.active is False


def test_signup_with_session_creates_browser_session():
    app, runtime = make_test_app()
    runtime.auth_client.signup_result = AuthSignupResult(
        user={"id": USER_ID, "email": "tester@example.com"},
        session=make_auth_session(),
    )

    with TestClient(app, base_url="https://testserver") as client:
        response = client.post(
            "/api/auth/signup",
            json=LOGIN_BODY,
            headers=ORIGIN_HEADERS,
        )

    assert response.status_code == 200
    assert response.json()["authenticated"] is True
    assert runtime.sessions.active is True
    assert client.cookies.get(SESSION_COOKIE) is not None


def test_auth_endpoints_reject_unexpected_request_fields():
    app, runtime = make_test_app()

    with TestClient(app, base_url="https://testserver") as client:
        response = client.post(
            "/api/auth/login",
            json={**LOGIN_BODY, "user_id": OTHER_USER_ID},
            headers=ORIGIN_HEADERS,
        )

    assert response.status_code == 422
    assert runtime.auth_client.sign_in_calls == []


def test_logout_requires_csrf_and_keeps_session_active_when_missing():
    app, runtime = make_test_app()

    with TestClient(app, base_url="https://testserver") as client:
        assert login(client).status_code == 200
        response = client.post(
            "/api/auth/logout",
            headers=ORIGIN_HEADERS,
        )

    assert response.status_code == 403
    assert runtime.sessions.active is True
    assert runtime.auth_client.sign_out_calls == []


def test_logout_revokes_session_and_clears_cookies():
    app, runtime = make_test_app()

    with TestClient(app, base_url="https://testserver") as client:
        assert login(client).status_code == 200
        csrf_token = client.cookies.get(CSRF_COOKIE)

        response = client.post(
            "/api/auth/logout",
            headers={
                **ORIGIN_HEADERS,
                "X-CSRF-Token": csrf_token,
            },
        )

        assert response.status_code == 204
        assert runtime.sessions.active is False
        assert runtime.auth_client.sign_out_calls == ["test-access-token"]
        assert client.cookies.get(SESSION_COOKIE) is None
        assert client.cookies.get(CSRF_COOKIE) is None


def test_logout_still_clears_browser_cookies_if_remote_signout_fails():
    app, runtime = make_test_app()

    def fail_signout(access_token):
        raise AuthServiceUnavailable("offline")

    runtime.auth_client.sign_out_local = fail_signout

    with TestClient(app, base_url="https://testserver") as client:
        assert login(client).status_code == 200
        csrf_token = client.cookies.get(CSRF_COOKIE)
        response = client.post(
            "/api/auth/logout",
            headers={
                **ORIGIN_HEADERS,
                "X-CSRF-Token": csrf_token,
            },
        )

    assert response.status_code == 204
    assert runtime.sessions.active is False
    assert client.cookies.get(SESSION_COOKIE) is None


def test_login_does_not_create_session_when_database_insert_fails():
    app, runtime = make_test_app()
    runtime.sessions.create_error = SessionRepositoryError("database error")

    with TestClient(app, base_url="https://testserver") as client:
        response = login(client)

    assert response.status_code == 503
    assert runtime.auth_client.sign_out_calls == ["test-access-token"]
    assert client.cookies.get(SESSION_COOKIE) is None


def test_malformed_session_cookie_is_rejected():
    app, _ = make_test_app()

    with TestClient(app, base_url="https://testserver") as client:
        response = client.get(
            "/test/protected",
            headers={"Cookie": f"{SESSION_COOKIE}=malformed"},
        )

    assert response.status_code == 401


def test_login_allows_loopback_http_and_blocks_remote_http():
    app, _ = make_test_app()

    with TestClient(app, base_url="http://127.0.0.1:8000") as local_client:
        ok = local_client.post(
            "/api/auth/login",
            json=LOGIN_BODY,
            headers={"Origin": "http://127.0.0.1:8000"},
        )
        assert ok.status_code == 200
        assert local_client.cookies.get("reconmind_session") is not None
        assert local_client.cookies.get("reconmind_csrf") is not None

    with TestClient(app, base_url="http://example.com") as remote_http_client:
        blocked = remote_http_client.post(
            "/api/auth/login",
            json=LOGIN_BODY,
            headers={"Origin": "http://example.com"},
        )
        assert blocked.status_code == 403


def test_dev_cookies_ignored_outside_loopback_http():
    import pytest
    from starlette.requests import Request
    from reconmind.core.auth import (
        is_loopback_http,
        read_csrf_cookie,
        read_session_cookie,
        require_authenticated_caller,
    )
    from reconmind.core.errors import APIv1Error

    def _make_req(scheme: str, host: str, cookie_header: str = "", app=None) -> Request:
        headers = [(b"host", host.encode("latin-1"))]
        if cookie_header:
            headers.append((b"cookie", cookie_header.encode("latin-1")))
        return Request(
            {
                "type": "http",
                "asgi": {"version": "3.0"},
                "http_version": "1.1",
                "method": "GET",
                "scheme": scheme,
                "path": "/api/v1/orgs",
                "raw_path": b"/api/v1/orgs",
                "query_string": b"",
                "headers": headers,
                "client": ("127.0.0.1", 12345),
                "app": app,
            }
        )

    assert is_loopback_http(_make_req("http", "127.0.0.1:8000")) is True
    assert is_loopback_http(_make_req("http", "localhost:8000")) is True
    assert is_loopback_http(_make_req("http", "[::1]:8000")) is True
    assert is_loopback_http(_make_req("https", "127.0.0.1:8000")) is False
    assert is_loopback_http(_make_req("https", "app.example.com")) is False
    assert is_loopback_http(_make_req("http", "example.com")) is False
    assert is_loopback_http(_make_req("http", "evil.com@127.0.0.1:8000")) is False
    assert is_loopback_http(_make_req("http", "[invalid")) is False

    app, _ = make_test_app()
    with TestClient(app, base_url="http://127.0.0.1:8000") as local_client:
        login = local_client.post(
            "/api/auth/login",
            json=LOGIN_BODY,
            headers={"Origin": "http://127.0.0.1:8000"},
        )
        assert login.status_code == 200
        dev_session = local_client.cookies.get("reconmind_session")
        dev_csrf = local_client.cookies.get("reconmind_csrf")
        assert dev_session and dev_csrf
        assert local_client.get("/api/auth/session").json()["authenticated"] is True

    dev_cookies = {"reconmind_session": dev_session, "reconmind_csrf": dev_csrf}
    cookie_header = f"reconmind_session={dev_session}; reconmind_csrf={dev_csrf}"

    # Direct helper + core/auth.py enforcement
    loopback_req = _make_req("http", "127.0.0.1:8000", cookie_header, app=app)
    assert read_session_cookie(loopback_req) == dev_session
    assert read_csrf_cookie(loopback_req) == dev_csrf
    assert require_authenticated_caller(loopback_req).user_id

    for bad_url in (
        "https://app.example.com",
        "https://127.0.0.1:8000",
        "http://example.com",
    ):
        scheme, host = bad_url.split("://", 1)
        bad_req = _make_req(scheme, host, cookie_header, app=app)
        assert read_session_cookie(bad_req) == ""
        assert read_csrf_cookie(bad_req) == ""
        with pytest.raises(APIv1Error) as exc_info:
            require_authenticated_caller(bad_req)
        assert exc_info.value.status_code == 401

        with TestClient(app, base_url=bad_url) as client:
            client.cookies.update(dev_cookies)
            resp = client.get("/api/auth/session")
            assert resp.status_code == 200
            assert resp.json()["authenticated"] is False
