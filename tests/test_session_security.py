from __future__ import annotations

import base64
import json

import pytest
from reconmind.session_security import (
    SessionTokenCipher,
    generate_session_secrets,
    hash_csrf_token,
    hash_session_id,
    verify_csrf_token,
)

USER_ID = "11111111-2222-4333-8444-555555555555"
OTHER_USER_ID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"


def _make_cipher():
    return SessionTokenCipher({1: b"A" * 32}, active_key_version=1)


def _make_context():
    secrets = generate_session_secrets()
    return secrets, hash_session_id(secrets.session_id)


def test_generated_session_and_csrf_secrets_are_independent():
    first = generate_session_secrets()
    second = generate_session_secrets()

    assert len(first.session_id) == 43
    assert len(first.csrf_token) == 43
    assert first.session_id != first.csrf_token
    assert first.session_id != second.session_id
    assert first.csrf_token != second.csrf_token
    assert first.session_id not in repr(first)
    assert first.csrf_token not in repr(first)


def test_session_id_is_stored_as_sha256_hash():
    secrets, digest = _make_context()

    assert len(digest) == 64
    assert secrets.session_id not in digest
    assert hash_session_id(secrets.session_id) == digest


@pytest.mark.parametrize("value", ["", "short", "not valid!!", "x" * 60])
def test_malformed_session_ids_are_rejected(value):
    with pytest.raises(ValueError):
        hash_session_id(value)


def test_csrf_hash_verifies_with_constant_time_helper():
    secrets = generate_session_secrets()
    digest = hash_csrf_token(secrets.csrf_token)

    assert verify_csrf_token(secrets.csrf_token, digest) is True
    assert verify_csrf_token("wrong-token", digest) is False
    assert verify_csrf_token(secrets.csrf_token, "invalid-hash") is False


def test_access_and_refresh_tokens_encrypt_and_decrypt():
    cipher = _make_cipher()
    _, session_hash = _make_context()

    for token_type in ("access", "refresh"):
        token = f"test-{token_type}-token-value"
        encrypted = cipher.encrypt(
            token,
            session_id_hash=session_hash,
            user_id=USER_ID,
            token_type=token_type,
        )
        assert len(encrypted) >= 28
        assert token.encode("ascii") not in encrypted

        decrypted = cipher.decrypt(
            encrypted,
            key_version=1,
            session_id_hash=session_hash,
            user_id=USER_ID,
            token_type=token_type,
        )
        assert decrypted == token


def test_encryption_uses_a_fresh_random_nonce():
    cipher = _make_cipher()
    _, session_hash = _make_context()
    token = "same-token-value"

    first = cipher.encrypt(
        token,
        session_id_hash=session_hash,
        user_id=USER_ID,
        token_type="access",
    )
    second = cipher.encrypt(
        token,
        session_id_hash=session_hash,
        user_id=USER_ID,
        token_type="access",
    )

    assert first != second


@pytest.mark.parametrize(
    "context",
    [
        {"user_id": OTHER_USER_ID},
        {"token_type": "refresh"},
    ],
)
def test_ciphertext_cannot_be_reused_for_another_context(context):
    cipher = _make_cipher()
    _, session_hash = _make_context()

    encrypted = cipher.encrypt(
        "sensitive-token",
        session_id_hash=session_hash,
        user_id=USER_ID,
        token_type="access",
    )

    decrypt_context = {
        "user_id": USER_ID,
        "token_type": "access",
        **context,
    }

    with pytest.raises(ValueError):
        cipher.decrypt(
            encrypted,
            key_version=1,
            session_id_hash=session_hash,
            **decrypt_context,
        )


def test_ciphertext_cannot_be_reused_for_another_session():
    cipher = _make_cipher()
    _, first_hash = _make_context()
    _, second_hash = _make_context()

    encrypted = cipher.encrypt(
        "sensitive-token",
        session_id_hash=first_hash,
        user_id=USER_ID,
        token_type="access",
    )

    with pytest.raises(ValueError):
        cipher.decrypt(
            encrypted,
            key_version=1,
            session_id_hash=second_hash,
            user_id=USER_ID,
            token_type="access",
        )


def test_tampered_ciphertext_is_rejected():
    cipher = _make_cipher()
    _, session_hash = _make_context()

    encrypted = cipher.encrypt(
        "sensitive-token",
        session_id_hash=session_hash,
        user_id=USER_ID,
        token_type="access",
    )
    tampered = encrypted[:-1] + bytes([encrypted[-1] ^ 1])

    with pytest.raises(ValueError):
        cipher.decrypt(
            tampered,
            key_version=1,
            session_id_hash=session_hash,
            user_id=USER_ID,
            token_type="access",
        )


def test_key_rotation_can_decrypt_old_tokens_and_encrypt_with_new_key():
    old_key = b"A" * 32
    new_key = b"B" * 32

    old_cipher = SessionTokenCipher({1: old_key}, active_key_version=1)
    rotating_cipher = SessionTokenCipher(
        {1: old_key, 2: new_key},
        active_key_version=2,
    )
    _, session_hash = _make_context()

    old_encrypted = old_cipher.encrypt(
        "old-session-token",
        session_id_hash=session_hash,
        user_id=USER_ID,
        token_type="refresh",
    )
    new_encrypted = rotating_cipher.encrypt(
        "new-session-token",
        session_id_hash=session_hash,
        user_id=USER_ID,
        token_type="refresh",
    )

    assert rotating_cipher.decrypt(
        old_encrypted,
        key_version=1,
        session_id_hash=session_hash,
        user_id=USER_ID,
        token_type="refresh",
    ) == "old-session-token"

    assert rotating_cipher.decrypt(
        new_encrypted,
        key_version=2,
        session_id_hash=session_hash,
        user_id=USER_ID,
        token_type="refresh",
    ) == "new-session-token"


def test_environment_keyring_configuration(monkeypatch):
    first_key = base64.urlsafe_b64encode(b"A" * 32).decode("ascii")
    second_key = base64.urlsafe_b64encode(b"B" * 32).decode("ascii")

    monkeypatch.setenv(
        "RECONMIND_SESSION_ENCRYPTION_KEYS",
        json.dumps({"1": first_key, "2": second_key}),
    )
    monkeypatch.setenv("RECONMIND_SESSION_ACTIVE_KEY_VERSION", "2")

    cipher = SessionTokenCipher.from_environment()
    assert cipher.active_key_version == 2


def test_environment_keyring_rejects_oversized_key_version(monkeypatch):
    encoded_key = base64.urlsafe_b64encode(b"A" * 32).decode("ascii")
    monkeypatch.setenv(
        "RECONMIND_SESSION_ENCRYPTION_KEYS",
        json.dumps({"9" * 5000: encoded_key}),
    )
    monkeypatch.setenv("RECONMIND_SESSION_ACTIVE_KEY_VERSION", "1")

    with pytest.raises(RuntimeError):
        SessionTokenCipher.from_environment()


def test_environment_keyring_rejects_oversized_active_version(monkeypatch):
    encoded_key = base64.urlsafe_b64encode(b"A" * 32).decode("ascii")
    monkeypatch.setenv(
        "RECONMIND_SESSION_ENCRYPTION_KEYS",
        json.dumps({"1": encoded_key}),
    )
    monkeypatch.setenv(
        "RECONMIND_SESSION_ACTIVE_KEY_VERSION",
        "9" * 5000,
    )

    with pytest.raises(RuntimeError):
        SessionTokenCipher.from_environment()


def test_missing_environment_keyring_is_rejected(monkeypatch):
    monkeypatch.delenv("RECONMIND_SESSION_ENCRYPTION_KEYS", raising=False)

    with pytest.raises(RuntimeError):
        SessionTokenCipher.from_environment()


def test_invalid_environment_key_is_rejected(monkeypatch):
    monkeypatch.setenv(
        "RECONMIND_SESSION_ENCRYPTION_KEYS",
        json.dumps({"1": "not-a-valid-key"}),
    )
    monkeypatch.setenv("RECONMIND_SESSION_ACTIVE_KEY_VERSION", "1")

    with pytest.raises(RuntimeError):
        SessionTokenCipher.from_environment()


def test_active_key_must_exist_in_keyring():
    with pytest.raises(ValueError):
        SessionTokenCipher({1: b"A" * 32}, active_key_version=2)


def test_key_must_contain_exactly_32_bytes():
    with pytest.raises(ValueError):
        SessionTokenCipher({1: b"too-short"}, active_key_version=1)
