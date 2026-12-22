from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID

import httpx
import jwt


class InvalidAccessToken(Exception):
    """The supplied access token is invalid or expired."""


class AuthServiceUnavailable(Exception):
    """Supabase could not be reached or returned an unusable response."""


@dataclass(frozen=True)
class VerifiedUser:
    user_id: str
    claims: dict[str, Any]
    user: dict[str, Any]


class SupabaseJWTVerifier:
    """Verify Supabase user access tokens without using the JWT signing secret."""

    def __init__(
        self,
        supabase_url: str,
        publishable_key: str,
        *,
        http_client: httpx.Client | None = None,
        timeout_seconds: float = 5.0,
        jwks_ttl_seconds: float = 600.0,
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

        if timeout_seconds <= 0 or jwks_ttl_seconds <= 0:
            raise ValueError("Timeout and JWKS cache duration must be positive.")

        self.project_origin = f"https://{parsed.netloc}"
        self.issuer = self.project_origin + "/auth/v1"
        self.publishable_key = publishable_key.strip()
        self.timeout_seconds = timeout_seconds
        self.jwks_ttl_seconds = jwks_ttl_seconds

        self._http = http_client or httpx.Client(follow_redirects=False)
        self._owns_http_client = http_client is None

        self._jwks: dict[str, Any] | None = None
        self._jwks_loaded_at = 0.0
        self._jwks_lock = threading.Lock()

    def close(self) -> None:
        if self._owns_http_client:
            self._http.close()

    def _get_jwks(self, *, force_refresh: bool = False) -> dict[str, Any]:
        with self._jwks_lock:
            now = time.monotonic()

            if (
                not force_refresh
                and self._jwks is not None
                and now - self._jwks_loaded_at < self.jwks_ttl_seconds
            ):
                return self._jwks

            endpoint = self.issuer + "/.well-known/jwks.json"

            try:
                response = self._http.get(
                    endpoint,
                    headers={
                        "apikey": self.publishable_key,
                        "Accept": "application/json",
                    },
                    timeout=self.timeout_seconds,
                )
            except httpx.RequestError as exc:
                raise AuthServiceUnavailable(
                    "Supabase signing keys could not be reached."
                ) from exc

            if response.status_code != 200:
                raise AuthServiceUnavailable(
                    "Supabase signing keys could not be retrieved."
                )

            try:
                document = response.json()
            except ValueError as exc:
                raise AuthServiceUnavailable(
                    "Supabase returned an invalid signing-key response."
                ) from exc

            keys = document.get("keys") if isinstance(document, dict) else None
            if not isinstance(keys, list) or not keys or len(keys) > 100:
                raise AuthServiceUnavailable(
                    "Supabase returned an unusable signing-key set."
                )

            self._jwks = document
            self._jwks_loaded_at = time.monotonic()
            return document

    @staticmethod
    def _find_es256_key(
        jwks: dict[str, Any],
        key_id: str,
    ) -> dict[str, Any] | None:
        matches = [
            item
            for item in jwks["keys"]
            if isinstance(item, dict) and item.get("kid") == key_id
        ]

        if len(matches) > 1:
            raise InvalidAccessToken("The signing key identifier is ambiguous.")

        if not matches:
            return None

        key = matches[0]

        if (
            key.get("kty") != "EC"
            or key.get("crv") != "P-256"
            or key.get("alg") not in (None, "ES256")
            or key.get("use") not in (None, "sig")
            or (
                "key_ops" in key
                and (
                    not isinstance(key["key_ops"], list)
                    or any(
                        not isinstance(operation, str)
                        for operation in key["key_ops"]
                    )
                    or "verify" not in key["key_ops"]
                )
            )
        ):
            raise InvalidAccessToken("The signing key is not an accepted ES256 key.")

        return key

    def _verify_es256(self, token: str, header: dict[str, Any]) -> VerifiedUser:
        key_id = header.get("kid")
        if not isinstance(key_id, str) or not key_id:
            raise InvalidAccessToken("The access token has no signing-key identifier.")

        jwks = self._get_jwks()
        jwk_data = self._find_es256_key(jwks, key_id)

        # Refresh once to handle key rotation or a previously cached JWKS.
        if jwk_data is None:
            jwks = self._get_jwks(force_refresh=True)
            jwk_data = self._find_es256_key(jwks, key_id)

        if jwk_data is None:
            raise InvalidAccessToken("The access token uses an unknown signing key.")

        try:
            public_key = jwt.PyJWK.from_dict(
                jwk_data,
                algorithm="ES256",
            ).key

            claims = jwt.decode(
                token,
                public_key,
                algorithms=["ES256"],
                issuer=self.issuer,
                audience="authenticated",
                options={"require": ["exp", "iss", "aud", "sub"]},
            )
        except jwt.PyJWTError as exc:
            raise InvalidAccessToken("The access token could not be verified.") from exc
        except (TypeError, ValueError, KeyError) as exc:
            raise InvalidAccessToken("The signing key is invalid.") from exc

        user_id = claims.get("sub")
        if (
            not isinstance(user_id, str)
            or not user_id.strip()
            or claims.get("role") != "authenticated"
        ):
            raise InvalidAccessToken("The access token is not a valid user token.")

        try:
            UUID(user_id)
        except ValueError as exc:
            raise InvalidAccessToken(
                "The access token user identifier is invalid."
            ) from exc

        # The JWT signature and standard claims have already been verified.
        # Only expose the email when it comes from this verified claim set.
        public_user = {"id": user_id}
        email = claims.get("email")
        if isinstance(email, str) and email.strip():
            public_user["email"] = email.strip()

        return VerifiedUser(
            user_id=user_id,
            claims=claims,
            user=public_user,
        )

    def _verify_hs256(self, token: str) -> VerifiedUser:
        # Supabase recommends server-side Auth validation for legacy HS256 tokens.
        # The legacy signing secret is deliberately never read or stored here.
        endpoint = self.issuer + "/user"

        try:
            response = self._http.get(
                endpoint,
                headers={
                    "apikey": self.publishable_key,
                    "Authorization": f"Bearer {token}",
                    "Accept": "application/json",
                },
                timeout=self.timeout_seconds,
            )
        except httpx.RequestError as exc:
            raise AuthServiceUnavailable(
                "Supabase Auth could not be reached."
            ) from exc

        if response.status_code in (401, 403):
            raise InvalidAccessToken("Supabase rejected the access token.")

        if response.status_code != 200:
            raise AuthServiceUnavailable(
                "Supabase Auth could not verify the access token."
            )

        try:
            user = response.json()
        except ValueError as exc:
            raise AuthServiceUnavailable(
                "Supabase Auth returned an invalid user response."
            ) from exc

        user_id = user.get("id") if isinstance(user, dict) else None
        if not isinstance(user_id, str) or not user_id.strip():
            raise AuthServiceUnavailable(
                "Supabase Auth returned no valid user identifier."
            )

        try:
            UUID(user_id)
        except ValueError as exc:
            raise AuthServiceUnavailable(
                "Supabase Auth returned an invalid user identifier."
            ) from exc

        # Only the ID returned by the authenticated Auth endpoint is trusted.
        return VerifiedUser(
            user_id=user_id,
            claims={"sub": user_id, "role": "authenticated"},
            user=user,
        )

    def verify(self, token: str) -> VerifiedUser:
        if not isinstance(token, str) or not token or len(token) > 16_384:
            raise InvalidAccessToken("The access token is missing or malformed.")

        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as exc:
            raise InvalidAccessToken("The access token is malformed.") from exc

        algorithm = header.get("alg")

        if algorithm == "ES256":
            return self._verify_es256(token, header)

        if algorithm == "HS256":
            return self._verify_hs256(token)

        raise InvalidAccessToken("The access token uses an unsupported algorithm.")
