from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID

import httpx

from reconmind.auth import AuthServiceUnavailable


class AuthRequestRejected(Exception):
    """Supabase rejected an authentication request."""


class AuthRateLimited(Exception):
    """Supabase rate-limited an authentication request."""

    def __init__(self, retry_after: float | None = None) -> None:
        super().__init__("Supabase authentication rate limit reached.")
        self.retry_after = retry_after


@dataclass(frozen=True)
class AuthSession:
    access_token: str = field(repr=False)
    refresh_token: str = field(repr=False)
    expires_in: int
    token_type: str
    user: dict[str, Any] | None = None


@dataclass(frozen=True)
class AuthSignupResult:
    user: dict[str, Any]
    session: AuthSession | None


class SupabaseAuthClient:
    """Server-side client for Supabase Auth password and session operations."""

    def __init__(
        self,
        supabase_url: str,
        publishable_key: str,
        *,
        http_client: httpx.Client | None = None,
        timeout_seconds: float = 30.0,
    ) -> None:
        try:
            parsed = urlsplit(supabase_url.strip())
            port = parsed.port
        except ValueError as exc:
            raise ValueError("SUPABASE_URL is invalid.") from exc

        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path not in ("", "/")
            or parsed.query
            or parsed.fragment
            or port not in (None, 443)
        ):
            raise ValueError("SUPABASE_URL must be an HTTPS project URL.")

        if not publishable_key.strip():
            raise ValueError("SUPABASE_PUBLISHABLE_KEY is required.")

        if timeout_seconds <= 0:
            raise ValueError("HTTP timeout must be positive.")

        self.auth_url = f"https://{parsed.netloc}/auth/v1"
        self.publishable_key = publishable_key.strip()
        self.timeout_seconds = timeout_seconds

        self._http = http_client or httpx.Client(follow_redirects=False)
        self._owns_http_client = http_client is None

    def close(self) -> None:
        if self._owns_http_client:
            self._http.close()

    def _request(
        self,
        endpoint: str,
        *,
        method: str = "POST",
        params: dict[str, str] | None = None,
        body: dict[str, Any] | None = None,
        access_token: str | None = None,
        expected_statuses: tuple[int, ...] = (200,),
    ) -> dict[str, Any]:
        headers = {
            "apikey": self.publishable_key,
            "Accept": "application/json",
        }

        if body is not None:
            headers["Content-Type"] = "application/json"

        if access_token is not None:
            headers["Authorization"] = f"Bearer {access_token}"

        try:
            response = self._http.request(
                method,
                f"{self.auth_url}/{endpoint.lstrip('/')}",
                params=params,
                json=body,
                headers=headers,
                timeout=self.timeout_seconds,
            )
        except httpx.RequestError as exc:
            raise AuthServiceUnavailable(
                "Supabase Auth could not be reached."
            ) from exc

        if response.status_code == 429:
            retry_after: float | None = None
            raw_retry_after = response.headers.get("Retry-After")
            if raw_retry_after:
                try:
                    retry_after = max(0.0, float(raw_retry_after))
                except ValueError:
                    retry_after = None
            raise AuthRateLimited(retry_after)

        if response.status_code in (400, 401, 403, 422):
            raise AuthRequestRejected("Supabase rejected the authentication request.")

        if response.status_code not in expected_statuses:
            raise AuthServiceUnavailable(
                "Supabase Auth returned an unexpected response."
            )

        if response.status_code == 204:
            return {}

        try:
            payload = response.json()
        except ValueError as exc:
            raise AuthServiceUnavailable(
                "Supabase Auth returned invalid JSON."
            ) from exc

        if not isinstance(payload, dict):
            raise AuthServiceUnavailable(
                "Supabase Auth returned an invalid response."
            )

        return payload

    @staticmethod
    def _parse_session(payload: dict[str, Any]) -> AuthSession | None:
        access_token = payload.get("access_token")
        refresh_token = payload.get("refresh_token")

        if access_token is None and refresh_token is None:
            return None

        if (
            not isinstance(access_token, str)
            or not access_token
            or len(access_token) > 16_384
            or not isinstance(refresh_token, str)
            or not refresh_token
            or len(refresh_token) > 16_384
        ):
            raise AuthServiceUnavailable(
                "Supabase Auth returned invalid session tokens."
            )

        expires_in = payload.get("expires_in")
        if (
            isinstance(expires_in, bool)
            or not isinstance(expires_in, (int, float))
            or expires_in <= 0
            or expires_in > 31 * 24 * 60 * 60
        ):
            raise AuthServiceUnavailable(
                "Supabase Auth returned an invalid session expiry."
            )

        token_type = payload.get("token_type")
        if not isinstance(token_type, str) or token_type.lower() != "bearer":
            raise AuthServiceUnavailable(
                "Supabase Auth returned an unsupported token type."
            )

        user = payload.get("user")
        if user is not None and not isinstance(user, dict):
            raise AuthServiceUnavailable(
                "Supabase Auth returned invalid user data."
            )

        return AuthSession(
            access_token=access_token,
            refresh_token=refresh_token,
            expires_in=int(expires_in),
            token_type="bearer",
            user=user,
        )

    def sign_in_with_password(self, email: str, password: str) -> AuthSession:
        payload = self._request(
            "token",
            params={"grant_type": "password"},
            body={"email": email, "password": password},
        )

        session = self._parse_session(payload)
        if session is None or not isinstance(session.user, dict):
            raise AuthServiceUnavailable(
                "Supabase Auth did not return a complete sign-in session."
            )

        user_id = session.user.get("id")
        if not isinstance(user_id, str) or not user_id.strip():
            raise AuthServiceUnavailable(
                "Supabase Auth returned no valid user identifier."
            )

        return session

    def sign_up_with_password(self, email: str, password: str) -> AuthSignupResult:
        payload = self._request(
            "signup",
            body={"email": email, "password": password},
            expected_statuses=(200, 201),
        )

        user = payload.get("user")
        if not isinstance(user, dict):
            user = payload if isinstance(payload.get("id"), str) else None

        if (
            not isinstance(user, dict)
            or not isinstance(user.get("id"), str)
            or not user["id"].strip()
        ):
            raise AuthServiceUnavailable(
                "Supabase Auth returned no valid signup user."
            )

        return AuthSignupResult(
            user=user,
            session=self._parse_session(payload),
        )

    def refresh_session(self, refresh_token: str) -> AuthSession:
        if (
            not isinstance(refresh_token, str)
            or not refresh_token
            or len(refresh_token) > 16_384
        ):
            raise AuthRequestRejected("Refresh token is missing or invalid.")

        payload = self._request(
            "token",
            params={"grant_type": "refresh_token"},
            body={"refresh_token": refresh_token},
        )

        session = self._parse_session(payload)
        if session is None:
            raise AuthServiceUnavailable(
                "Supabase Auth did not return refreshed session tokens."
            )

        user_id = (
            session.user.get("id")
            if isinstance(session.user, dict)
            else None
        )
        if not isinstance(user_id, str) or not user_id.strip():
            raise AuthServiceUnavailable(
                "Supabase Auth did not return a valid refreshed user."
            )
        try:
            UUID(user_id)
        except ValueError as exc:
            raise AuthServiceUnavailable(
                "Supabase Auth returned an invalid refreshed user identifier."
            ) from exc

        return session

    def sign_out_local(self, access_token: str) -> None:
        if (
            not isinstance(access_token, str)
            or not access_token
            or len(access_token) > 16_384
        ):
            raise AuthRequestRejected("Access token is missing or invalid.")

        self._request(
            "logout",
            params={"scope": "local"},
            access_token=access_token,
            expected_statuses=(200, 204),
        )
