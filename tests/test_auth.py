from __future__ import annotations

import base64
import time
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from reconmind.auth import (
    AuthServiceUnavailable,
    InvalidAccessToken,
    SupabaseJWTVerifier,
)

PROJECT_URL = "https" + "://" + "unit-test.supabase.co"
ISSUER = PROJECT_URL + "/auth/v1"
PUBLISHABLE_KEY = "test-publishable-key"
USER_ID = "11111111-2222-4333-8444-555555555555"


def _b64url_integer(value: int) -> str:
    raw = value.to_bytes(32, byteorder="big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _make_key_pair() -> tuple[ec.EllipticCurvePrivateKey, dict[str, Any]]:
    private_key = ec.generate_private_key(ec.SECP256R1())
    numbers = private_key.public_key().public_numbers()

    jwk = {
        "kty": "EC",
        "crv": "P-256",
        "x": _b64url_integer(numbers.x),
        "y": _b64url_integer(numbers.y),
        "kid": "test-es256-key",
        "alg": "ES256",
        "use": "sig",
        "key_ops": ["verify"],
    }
    return private_key, jwk


def _make_es256_token(
    private_key: ec.EllipticCurvePrivateKey,
    *,
    kid: str = "test-es256-key",
    overrides: dict[str, Any] | None = None,
) -> str:
    now = int(time.time())
    claims: dict[str, Any] = {
        "iss": ISSUER,
        "aud": "authenticated",
        "sub": USER_ID,
        "role": "authenticated",
        "iat": now,
        "exp": now + 300,
    }

    if overrides:
        claims.update(overrides)

    return jwt.encode(
        claims,
        private_key,
        algorithm="ES256",
        headers={"kid": kid},
    )


def _make_verifier(
    handler: Any,
) -> tuple[SupabaseJWTVerifier, httpx.Client]:
    client = httpx.Client(transport=httpx.MockTransport(handler))
    verifier = SupabaseJWTVerifier(
        PROJECT_URL,
        PUBLISHABLE_KEY,
        http_client=client,
    )
    return verifier, client


def test_valid_es256_token_is_verified_using_jwks() -> None:
    private_key, jwk = _make_key_pair()
    token = _make_es256_token(private_key)
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        assert request.url.path == "/auth/v1/.well-known/jwks.json"
        assert request.headers["apikey"] == PUBLISHABLE_KEY
        return httpx.Response(200, json={"keys": [jwk]})

    verifier, client = _make_verifier(handler)
    try:
        user = verifier.verify(token)
    finally:
        client.close()

    assert user.user_id == USER_ID
    assert user.claims["role"] == "authenticated"
    assert user.user == {"id": USER_ID}
    assert len(requests) == 1


def test_es256_exposes_email_from_verified_claims() -> None:
    private_key, jwk = _make_key_pair()
    token = _make_es256_token(
        private_key,
        overrides={"email": "tester@example.test"},
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"keys": [jwk]})

    verifier, client = _make_verifier(handler)
    try:
        user = verifier.verify(token)
    finally:
        client.close()

    assert user.user_id == USER_ID
    assert user.claims["email"] == "tester@example.test"
    assert user.user == {
        "id": USER_ID,
        "email": "tester@example.test",
    }


@pytest.mark.parametrize("email", [None, "", "   ", 123, [], {}])
def test_es256_does_not_expose_invalid_email_claim(email: Any) -> None:
    private_key, jwk = _make_key_pair()
    token = _make_es256_token(
        private_key,
        overrides={"email": email},
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"keys": [jwk]})

    verifier, client = _make_verifier(handler)
    try:
        user = verifier.verify(token)
    finally:
        client.close()

    assert user.user_id == USER_ID
    assert user.user == {"id": USER_ID}


@pytest.mark.parametrize(
    "overrides",
    [
        {"iss": "https" + "://" + "wrong.example/auth/v1"},
        {"aud": "anon"},
        {"exp": int(time.time()) - 60},
        {"sub": ""},
        {"sub": "not-a-uuid"},
        {"role": "anon"},
    ],
)
def test_es256_rejects_invalid_claims(overrides: dict[str, Any]) -> None:
    private_key, jwk = _make_key_pair()
    token = _make_es256_token(private_key, overrides=overrides)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"keys": [jwk]})

    verifier, client = _make_verifier(handler)
    try:
        with pytest.raises(InvalidAccessToken):
            verifier.verify(token)
    finally:
        client.close()


def test_es256_rejects_invalid_signature() -> None:
    trusted_private_key, jwk = _make_key_pair()
    untrusted_private_key, _ = _make_key_pair()
    token = _make_es256_token(untrusted_private_key)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"keys": [jwk]})

    verifier, client = _make_verifier(handler)
    try:
        with pytest.raises(InvalidAccessToken):
            verifier.verify(token)
    finally:
        client.close()

    assert trusted_private_key is not untrusted_private_key


def test_es256_refreshes_jwks_once_for_unknown_key_id() -> None:
    private_key, jwk = _make_key_pair()
    rotated_jwk = {**jwk, "kid": "rotated-test-key"}
    token = _make_es256_token(private_key, kid="rotated-test-key")
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        keys = [jwk] if calls == 1 else [rotated_jwk]
        return httpx.Response(200, json={"keys": keys})

    verifier, client = _make_verifier(handler)
    try:
        user = verifier.verify(token)
    finally:
        client.close()

    assert user.user_id == USER_ID
    assert calls == 2


def test_es256_rejects_duplicate_key_identifiers() -> None:
    private_key, jwk = _make_key_pair()
    token = _make_es256_token(private_key)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"keys": [jwk, jwk]})

    verifier, client = _make_verifier(handler)
    try:
        with pytest.raises(InvalidAccessToken):
            verifier.verify(token)
    finally:
        client.close()


@pytest.mark.parametrize(
    "key_ops",
    [
        7,
        "verify",
        {"verify": True},
        ["sign"],
        ["verify", 7],
    ],
)
def test_es256_rejects_malformed_jwks_key_operations(key_ops: Any) -> None:
    private_key, jwk = _make_key_pair()
    token = _make_es256_token(private_key)
    malformed_jwk = {**jwk, "key_ops": key_ops}

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"keys": [malformed_jwk]})

    verifier, client = _make_verifier(handler)
    try:
        with pytest.raises(InvalidAccessToken):
            verifier.verify(token)
    finally:
        client.close()


def test_jwks_server_error_is_not_reported_as_invalid_credentials() -> None:
    private_key, _ = _make_key_pair()
    token = _make_es256_token(private_key)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503)

    verifier, client = _make_verifier(handler)
    try:
        with pytest.raises(AuthServiceUnavailable):
            verifier.verify(token)
    finally:
        client.close()


def test_valid_hs256_token_is_checked_by_supabase_auth() -> None:
    token = jwt.encode(
        {"sub": USER_ID, "exp": int(time.time()) + 300},
        "test-only-legacy-secret-key-used-only-in-unit-tests",
        algorithm="HS256",
    )
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        assert request.url.path == "/auth/v1/user"
        assert request.headers["apikey"] == PUBLISHABLE_KEY
        assert request.headers["Authorization"] == f"Bearer {token}"
        return httpx.Response(200, json={"id": USER_ID, "email": "user@example.test"})

    verifier, client = _make_verifier(handler)
    try:
        user = verifier.verify(token)
    finally:
        client.close()

    assert user.user_id == USER_ID
    assert user.claims == {"sub": USER_ID, "role": "authenticated"}
    assert user.user["id"] == USER_ID
    assert len(requests) == 1


def test_hs256_rejected_by_supabase_auth_returns_invalid_token() -> None:
    token = jwt.encode(
        {"sub": USER_ID},
        "test-only-legacy-secret-key-used-only-in-unit-tests",
        algorithm="HS256",
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401)

    verifier, client = _make_verifier(handler)
    try:
        with pytest.raises(InvalidAccessToken):
            verifier.verify(token)
    finally:
        client.close()


def test_hs256_auth_server_error_returns_service_unavailable() -> None:
    token = jwt.encode(
        {"sub": USER_ID},
        "test-only-legacy-secret-key-used-only-in-unit-tests",
        algorithm="HS256",
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503)

    verifier, client = _make_verifier(handler)
    try:
        with pytest.raises(AuthServiceUnavailable):
            verifier.verify(token)
    finally:
        client.close()


def test_unsupported_algorithm_is_rejected_without_network_request() -> None:
    token = jwt.encode(
        {"sub": USER_ID},
        "x" * 80,
        algorithm="HS512",
    )

    def handler(request: httpx.Request) -> httpx.Response:
        pytest.fail("No network request should be made for an unsupported algorithm.")

    verifier, client = _make_verifier(handler)
    try:
        with pytest.raises(InvalidAccessToken):
            verifier.verify(token)
    finally:
        client.close()


@pytest.mark.parametrize("token", ["", "not-a-jwt", "x" * 16_385])
def test_malformed_or_oversized_tokens_are_rejected(token: str) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        pytest.fail("No network request should be made for malformed tokens.")

    verifier, client = _make_verifier(handler)
    try:
        with pytest.raises(InvalidAccessToken):
            verifier.verify(token)
    finally:
        client.close()


@pytest.mark.parametrize(
    "url",
    [
        "http" + "://" + "unit-test.supabase.co",
        PROJECT_URL + ":8443",
        PROJECT_URL + ":99999",
    ],
)
def test_supabase_url_must_be_https_project_origin(url: str) -> None:
    with pytest.raises(ValueError):
        SupabaseJWTVerifier(url, PUBLISHABLE_KEY)


def test_hs256_network_failure_returns_service_unavailable() -> None:
    token = jwt.encode(
        {"sub": USER_ID},
        "test-only-legacy-secret-key-used-only-in-unit-tests",
        algorithm="HS256",
    )

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("test network failure", request=request)

    verifier, client = _make_verifier(handler)
    try:
        with pytest.raises(AuthServiceUnavailable):
            verifier.verify(token)
    finally:
        client.close()
