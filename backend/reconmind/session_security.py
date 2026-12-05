from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
_SESSION_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_TOKEN_TYPES = frozenset({"access", "refresh"})
_MAX_TOKEN_LENGTH = 16_384
_MAX_KEY_VERSION = 32_767


@dataclass(frozen=True)
class GeneratedSessionSecrets:
    session_id: str = field(repr=False)
    csrf_token: str = field(repr=False)


def generate_session_secrets() -> GeneratedSessionSecrets:
    """Generate independent opaque session and CSRF tokens."""
    return GeneratedSessionSecrets(
        session_id=secrets.token_urlsafe(32),
        csrf_token=secrets.token_urlsafe(32),
    )


def hash_session_id(session_id: str) -> str:
    """Return the database-safe SHA-256 hash of an opaque session ID."""
    if not isinstance(session_id, str) or not _SESSION_ID_RE.fullmatch(session_id):
        raise ValueError("Session identifier is malformed.")
    return hashlib.sha256(session_id.encode("ascii")).hexdigest()


def hash_csrf_token(csrf_token: str) -> str:
    """Hash a high-entropy CSRF token before storing it."""
    if not isinstance(csrf_token, str) or not _SESSION_ID_RE.fullmatch(csrf_token):
        raise ValueError("CSRF token is malformed.")
    return hashlib.sha256(csrf_token.encode("ascii")).hexdigest()


def verify_csrf_token(csrf_token: str, expected_hash: str) -> bool:
    """Constant-time comparison of a supplied CSRF token to its stored hash."""
    if not isinstance(expected_hash, str):
        return False
    if not _SESSION_HASH_RE.fullmatch(expected_hash):
        return False
    try:
        actual_hash = hash_csrf_token(csrf_token)
    except ValueError:
        return False
    return hmac.compare_digest(actual_hash, expected_hash)


def _validate_session_hash(session_id_hash: str) -> None:
    if (
        not isinstance(session_id_hash, str)
        or not _SESSION_HASH_RE.fullmatch(session_id_hash)
    ):
        raise ValueError("Session identifier hash is malformed.")


def _validate_user_id(user_id: str) -> str:
    if not isinstance(user_id, str):
        raise ValueError("User identifier is malformed.")
    try:
        return str(uuid.UUID(user_id))
    except (ValueError, AttributeError) as exc:
        raise ValueError("User identifier is malformed.") from exc


def _associated_data(
    *,
    key_version: int,
    session_id_hash: str,
    user_id: str,
    token_type: str,
) -> bytes:
    _validate_session_hash(session_id_hash)
    canonical_user_id = _validate_user_id(user_id)

    if token_type not in _TOKEN_TYPES:
        raise ValueError("Unsupported session token type.")

    return (
        f"RECONMIND|session-token|v1|{key_version}|"
        f"{session_id_hash}|{canonical_user_id}|{token_type}"
    ).encode("ascii")


class SessionTokenCipher:
    """AES-256-GCM encryption with session-bound authenticated context."""

    def __init__(
        self,
        keys: Mapping[int, bytes],
        active_key_version: int,
    ) -> None:
        if (
            isinstance(active_key_version, bool)
            or not isinstance(active_key_version, int)
            or not 1 <= active_key_version <= _MAX_KEY_VERSION
        ):
            raise ValueError("Active encryption key version is invalid.")

        if not keys or len(keys) > 16:
            raise ValueError("An encryption keyring with 1 to 16 keys is required.")

        aeads: dict[int, AESGCM] = {}

        for version, key in keys.items():
            if (
                isinstance(version, bool)
                or not isinstance(version, int)
                or not 1 <= version <= _MAX_KEY_VERSION
            ):
                raise ValueError("Encryption key version is invalid.")

            if not isinstance(key, bytes) or len(key) != 32:
                raise ValueError("Each encryption key must contain exactly 32 bytes.")

            aeads[version] = AESGCM(key)

        if active_key_version not in aeads:
            raise ValueError("The active encryption key is missing from the keyring.")

        self._aeads = aeads
        self.active_key_version = active_key_version

    @classmethod
    def from_environment(cls) -> SessionTokenCipher:
        raw_keyring = os.environ.get("RECONMIND_SESSION_ENCRYPTION_KEYS", "")
        raw_active_version = os.environ.get(
            "RECONMIND_SESSION_ACTIVE_KEY_VERSION", "1"
        )

        if not raw_keyring or len(raw_keyring) > 16_384:
            raise RuntimeError("Session encryption keyring is not configured.")

        try:
            document = json.loads(raw_keyring)
        except json.JSONDecodeError as exc:
            raise RuntimeError("Session encryption keyring is invalid JSON.") from exc

        if not isinstance(document, dict) or not document:
            raise RuntimeError("Session encryption keyring must be a non-empty object.")

        keys: dict[int, bytes] = {}

        for raw_version, encoded_key in document.items():
            if (
                not isinstance(raw_version, str)
                or len(raw_version) > 5
                or not raw_version.isascii()
                or not raw_version.isdigit()
                or raw_version.startswith("0")
                or not isinstance(encoded_key, str)
            ):
                raise RuntimeError("Session encryption keyring entry is invalid.")

            version = int(raw_version)
            if version in keys or not 1 <= version <= _MAX_KEY_VERSION:
                raise RuntimeError("Session encryption key version is invalid.")

            try:
                key = base64.b64decode(
                    encoded_key.encode("ascii"),
                    altchars=b"-_",
                    validate=True,
                )
            except (ValueError, UnicodeEncodeError) as exc:
                raise RuntimeError("Session encryption key encoding is invalid.") from exc

            if (
                len(key) != 32
                or base64.urlsafe_b64encode(key).decode("ascii") != encoded_key
            ):
                raise RuntimeError("Session encryption key must be canonical base64.")

            keys[version] = key

        if (
            len(raw_active_version) > 5
            or not raw_active_version.isascii()
            or not raw_active_version.isdigit()
            or raw_active_version.startswith("0")
        ):
            raise RuntimeError("Active session encryption key version is invalid.")

        active_version = int(raw_active_version)

        try:
            return cls(keys, active_version)
        except ValueError as exc:
            raise RuntimeError("Session encryption keyring configuration is invalid.") from exc

    def encrypt(
        self,
        token: str,
        *,
        session_id_hash: str,
        user_id: str,
        token_type: str,
    ) -> bytes:
        if (
            not isinstance(token, str)
            or not token
            or len(token) > _MAX_TOKEN_LENGTH
        ):
            raise ValueError("Session token is empty or too large.")

        try:
            plaintext = token.encode("ascii")
        except UnicodeEncodeError as exc:
            raise ValueError("Session token must be ASCII.") from exc

        version = self.active_key_version
        aad = _associated_data(
            key_version=version,
            session_id_hash=session_id_hash,
            user_id=user_id,
            token_type=token_type,
        )
        nonce = secrets.token_bytes(12)
        encrypted = self._aeads[version].encrypt(nonce, plaintext, aad)
        return nonce + encrypted

    def decrypt(
        self,
        ciphertext: bytes,
        *,
        key_version: int,
        session_id_hash: str,
        user_id: str,
        token_type: str,
    ) -> str:
        if not isinstance(ciphertext, bytes) or len(ciphertext) < 28:
            raise ValueError("Encrypted session token is malformed.")

        if isinstance(key_version, bool) or key_version not in self._aeads:
            raise ValueError("Session encryption key version is unavailable.")

        aad = _associated_data(
            key_version=key_version,
            session_id_hash=session_id_hash,
            user_id=user_id,
            token_type=token_type,
        )

        nonce, encrypted = ciphertext[:12], ciphertext[12:]

        try:
            plaintext = self._aeads[key_version].decrypt(nonce, encrypted, aad)
            token = plaintext.decode("ascii")
        except (InvalidTag, UnicodeDecodeError) as exc:
            raise ValueError("Encrypted session token could not be verified.") from exc

        if not token or len(token) > _MAX_TOKEN_LENGTH:
            raise ValueError("Decrypted session token is invalid.")

        return token
