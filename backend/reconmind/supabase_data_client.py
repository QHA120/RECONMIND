from __future__ import annotations

from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit

import httpx

_ALLOWED_TABLES = frozenset({
    "reconmind_scans",
    "reconmind_ai_analyses",
})

_ALLOWED_ORG_TABLES = frozenset({
    "organizations",
    "memberships",
    "projects",
    "subscriptions",
    "usage_counters",
    "audit_log",
    "scans",
    "import_jobs",
    "assets",
    "findings",
    "finding_events",
    "enrichment_cache",
    "ai_threads",
    "ai_messages",
    "reports",
    "posture_shares",
})

_ALLOWED_METHODS = frozenset({"GET", "POST"})
_ALLOWED_ORG_METHODS = frozenset({"GET", "POST", "PATCH", "DELETE"})
_ALLOWED_RPCS = frozenset({"create_organization_with_admin"})


class SupabaseDataAPIUnavailable(Exception):
    """The Supabase Data API could not be reached or returned unusable data."""


class SupabaseDataAPIError(Exception):
    """Supabase Data API rejected a request."""

    def __init__(
        self,
        status_code: int,
        code: str | None = None,
    ) -> None:
        self.status_code = status_code
        self.code = code
        safe_code = code if code else "unknown"
        super().__init__(
            f"Supabase Data API rejected the request "
            f"(HTTP {status_code}, code {safe_code})."
        )


def _validate_access_token(access_token: str) -> None:
    if (
        not isinstance(access_token, str)
        or not access_token
        or access_token != access_token.strip()
        or len(access_token) > 16_384
        or any(ord(char) < 33 or ord(char) > 126 for char in access_token)
    ):
        raise ValueError("User access token is missing or invalid.")


class SupabaseDataAPIClient:
    """Minimal authenticated client for RECONMIND cloud data tables."""

    def __init__(
        self,
        supabase_url: str,
        publishable_key: str,
        *,
        http_client: httpx.Client | None = None,
        timeout_seconds: float = 10.0,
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

        if not isinstance(publishable_key, str) or not publishable_key.strip():
            raise ValueError("SUPABASE_PUBLISHABLE_KEY is required.")

        if timeout_seconds <= 0:
            raise ValueError("HTTP timeout must be positive.")

        self.rest_url = f"https://{parsed.netloc}/rest/v1"
        self.publishable_key = publishable_key.strip()
        self.timeout_seconds = timeout_seconds

        self._http = http_client or httpx.Client(
            follow_redirects=False,
            timeout=timeout_seconds,
        )
        self._owns_http_client = http_client is None

    def close(self) -> None:
        """Close the HTTP client only when this instance owns it."""
        if self._owns_http_client:
            self._http.close()

    def _execute(
        self,
        method: str,
        url: str,
        *,
        access_token: str,
        params: Mapping[str, str] | None = None,
        body: Mapping[str, Any] | None = None,
        extra_headers: Mapping[str, str] | None = None,
    ) -> Any:
        _validate_access_token(access_token)

        if params is not None and (
            not isinstance(params, Mapping)
            or any(
                not isinstance(key, str)
                or not isinstance(value, str)
                for key, value in params.items()
            )
        ):
            raise ValueError("Supabase query parameters are invalid.")

        headers = {
            "apikey": self.publishable_key,
            "Authorization": f"Bearer {access_token}",
            "Accept": "application/json",
        }

        if extra_headers:
            headers.update(extra_headers)

        if body is not None:
            headers["Content-Type"] = "application/json"
            headers.setdefault("Prefer", "return=representation")

        try:
            response = self._http.request(
                method,
                url,
                params=dict(params) if params is not None else None,
                json=dict(body) if body is not None else None,
                headers=headers,
                timeout=self.timeout_seconds,
            )
        except httpx.RequestError:
            raise SupabaseDataAPIUnavailable(
                "Supabase Data API could not be reached."
            ) from None

        if response.status_code == 204:
            return []

        if response.status_code not in (200, 201):
            code = None

            try:
                error_payload = response.json()
                if isinstance(error_payload, dict):
                    raw_code = error_payload.get("code")
                    if isinstance(raw_code, str) and len(raw_code) <= 64:
                        code = raw_code
            except ValueError:
                pass

            if response.status_code in (408, 429) or response.status_code >= 500:
                raise SupabaseDataAPIUnavailable(
                    f"Supabase Data API is temporarily unavailable "
                    f"(HTTP {response.status_code})."
                )

            raise SupabaseDataAPIError(response.status_code, code)

        try:
            return response.json()
        except ValueError:
            raise SupabaseDataAPIUnavailable(
                "Supabase Data API returned invalid JSON."
            ) from None

    def request(
        self,
        method: str,
        table: str,
        *,
        access_token: str,
        params: Mapping[str, str] | None = None,
        body: Mapping[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Send one authenticated request to an allow-listed legacy data table."""
        method = method.upper()

        if method not in _ALLOWED_METHODS:
            raise ValueError("Unsupported Supabase Data API method.")

        if table not in _ALLOWED_TABLES:
            raise ValueError("Supabase Data API table is not allow-listed.")

        if method == "GET" and body is not None:
            raise ValueError("GET requests cannot contain a body.")

        if method == "POST" and (not isinstance(body, Mapping) or not body):
            raise ValueError("POST requests require a non-empty JSON object.")

        payload = self._execute(
            method,
            f"{self.rest_url}/{table}",
            access_token=access_token,
            params=params,
            body=body,
        )

        if not isinstance(payload, list) or any(
            not isinstance(row, dict) for row in payload
        ):
            raise SupabaseDataAPIUnavailable(
                "Supabase Data API returned an unexpected response."
            )

        return payload

    def org_request(
        self,
        method: str,
        table: str,
        *,
        access_token: str,
        params: Mapping[str, str] | None = None,
        body: Mapping[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Send an RLS-enforced request to an organization-scoped table."""
        method = method.upper()

        if method not in _ALLOWED_ORG_METHODS:
            raise ValueError("Unsupported Supabase organization API method.")

        if table not in _ALLOWED_ORG_TABLES:
            raise ValueError("Supabase organization table is not allow-listed.")

        if method in {"GET", "DELETE"} and body is not None:
            raise ValueError(f"{method} requests cannot contain a body.")

        if method in {"POST", "PATCH"} and (
            not isinstance(body, Mapping) or not body
        ):
            raise ValueError(f"{method} requests require a non-empty JSON object.")

        extra_headers = {"Prefer": "return=representation"} if method == "DELETE" else None
        payload = self._execute(
            method,
            f"{self.rest_url}/{table}",
            access_token=access_token,
            params=params,
            body=body,
            extra_headers=extra_headers,
        )

        if not isinstance(payload, list) or any(
            not isinstance(row, dict) for row in payload
        ):
            raise SupabaseDataAPIUnavailable(
                "Supabase Data API returned an unexpected response."
            )

        return payload

    def rpc(
        self,
        function_name: str,
        *,
        access_token: str,
        body: Mapping[str, Any] | None = None,
    ) -> Any:
        """Invoke an allow-listed PostgREST RPC under the caller's JWT."""
        if function_name not in _ALLOWED_RPCS:
            raise ValueError("Supabase RPC function is not allow-listed.")

        return self._execute(
            "POST",
            f"{self.rest_url}/rpc/{function_name}",
            access_token=access_token,
            body=body or {},
            extra_headers={
                "Accept-Profile": "reconmind_private",
                "Content-Profile": "reconmind_private",
            },
        )
