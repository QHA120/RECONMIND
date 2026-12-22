from __future__ import annotations

import hashlib
import math
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from uuid import UUID

from reconmind.session_security import (
    SessionTokenCipher,
    hash_csrf_token,
    hash_session_id,
)
from reconmind.supabase_auth_client import (
    AuthRequestRejected,
    AuthSession,
)


class SessionRepositoryError(Exception):
    """Raised when a stored session cannot be safely processed."""


class SessionRefreshBusy(SessionRepositoryError):
    """Raised when another request is refreshing this session."""


@dataclass(frozen=True)
class SessionSnapshot:
    user_id: str
    access_token: str = field(repr=False)
    refresh_token: str = field(repr=False)
    csrf_token_hash: str = field(repr=False)
    session_id_hash: str = field(repr=False)
    token_expires_at: datetime
    idle_expires_at: datetime
    absolute_expires_at: datetime
    refresh_generation: int


_SELECT_ACTIVE_SESSION = """
SELECT
    user_id,
    access_token_ciphertext,
    refresh_token_ciphertext,
    csrf_token_hash,
    token_expires_at,
    idle_expires_at,
    absolute_expires_at,
    refresh_generation,
    encryption_key_version
FROM public.reconmind_sessions
WHERE session_id_hash = %s
  AND revoked_at IS NULL
  AND idle_expires_at > now()
  AND absolute_expires_at > now()
"""

class PostgresSessionRepository:
    """PostgreSQL-backed server-side sessions.

    A refresh operation holds a session-level PostgreSQL advisory lock
    while contacting Supabase. The lock remains held across transaction
    commits, allowing the network request to run without an open database
    transaction. This serializes refresh attempts for the same session so
    concurrent requests cannot independently consume the same refresh token.
    """

    def __init__(
        self,
        pool,
        cipher: SessionTokenCipher,
        *,
        idle_timeout_seconds: int = 1800,
        absolute_timeout_seconds: int = 30 * 24 * 60 * 60,
        clock: Callable[[], datetime] | None = None,
        refresh_lock_timeout_seconds: float = 5.0,
        refresh_lock_poll_interval_seconds: float = 0.05,
    ) -> None:
        if (
            isinstance(idle_timeout_seconds, bool)
            or not isinstance(idle_timeout_seconds, int)
            or idle_timeout_seconds <= 0
        ):
            raise ValueError("Idle session timeout must be a positive integer.")

        if (
            isinstance(absolute_timeout_seconds, bool)
            or not isinstance(absolute_timeout_seconds, int)
            or absolute_timeout_seconds <= 0
            or absolute_timeout_seconds > 90 * 24 * 60 * 60
        ):
            raise ValueError("Absolute session timeout is invalid.")

        if idle_timeout_seconds > absolute_timeout_seconds:
            raise ValueError("Idle timeout cannot exceed absolute timeout.")

        self._pool = pool
        self._cipher = cipher
        self._idle_timeout_seconds = idle_timeout_seconds
        self._absolute_timeout_seconds = absolute_timeout_seconds
        self._clock = clock or (lambda: datetime.now(timezone.utc))

        if (
            isinstance(refresh_lock_timeout_seconds, bool)
            or not isinstance(refresh_lock_timeout_seconds, (int, float))
            or not math.isfinite(refresh_lock_timeout_seconds)
            or not 0 < refresh_lock_timeout_seconds <= 30
        ):
            raise ValueError("Refresh lock timeout must be between 0 and 30 seconds.")

        if (
            isinstance(refresh_lock_poll_interval_seconds, bool)
            or not isinstance(refresh_lock_poll_interval_seconds, (int, float))
            or not math.isfinite(refresh_lock_poll_interval_seconds)
            or not 0 < refresh_lock_poll_interval_seconds <= 1
        ):
            raise ValueError("Refresh lock polling interval must be between 0 and 1 second.")

        self._refresh_lock_timeout_seconds = float(refresh_lock_timeout_seconds)
        self._refresh_lock_poll_interval_seconds = float(
            refresh_lock_poll_interval_seconds
        )

    def _now(self) -> datetime:
        value = self._clock()
        if value.tzinfo is None or value.utcoffset() is None:
            raise SessionRepositoryError("Session clock must return a timezone-aware value.")
        return value.astimezone(timezone.utc)

    @staticmethod
    def _canonical_user_id(value: object) -> str:
        if not isinstance(value, str):
            raise SessionRepositoryError("Supabase returned an invalid user identifier.")
        try:
            return str(UUID(value))
        except ValueError as exc:
            raise SessionRepositoryError(
                "Supabase returned an invalid user identifier."
            ) from exc

    @staticmethod
    def _validate_expiry(value: object) -> int:
        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or not 1 <= value <= 31 * 24 * 60 * 60
        ):
            raise SessionRepositoryError("Supabase returned an invalid token expiry.")
        return value

    def _decrypt_row(
        self,
        row,
        session_id_hash: str,
        *,
        idle_expires_at: datetime | None = None,
    ) -> SessionSnapshot:
        user_id = self._canonical_user_id(str(row[0]))
        key_version = int(row[8])

        try:
            access_token = self._cipher.decrypt(
                bytes(row[1]),
                key_version=key_version,
                session_id_hash=session_id_hash,
                user_id=user_id,
                token_type="access",
            )
            refresh_token = self._cipher.decrypt(
                bytes(row[2]),
                key_version=key_version,
                session_id_hash=session_id_hash,
                user_id=user_id,
                token_type="refresh",
            )
        except (ValueError, TypeError) as exc:
            raise SessionRepositoryError(
                "Stored session tokens failed integrity verification."
            ) from exc

        return SessionSnapshot(
            user_id=user_id,
            access_token=access_token,
            refresh_token=refresh_token,
            csrf_token_hash=str(row[3]).strip(),
            session_id_hash=session_id_hash,
            token_expires_at=row[4],
            idle_expires_at=idle_expires_at or row[5],
            absolute_expires_at=row[6],
            refresh_generation=int(row[7]),
        )

    def create_session(
        self,
        session_id: str,
        csrf_token: str,
        auth_session: AuthSession,
    ) -> SessionSnapshot:
        """Create a session using only identity returned by Supabase Auth."""
        if not isinstance(auth_session, AuthSession):
            raise SessionRepositoryError("A verified Supabase session is required.")

        user = auth_session.user
        user_id = self._canonical_user_id(
            user.get("id") if isinstance(user, dict) else None
        )
        expires_in = self._validate_expiry(auth_session.expires_in)

        session_hash = hash_session_id(session_id)
        csrf_hash = hash_csrf_token(csrf_token)

        now = self._now()
        absolute_expiry = now + timedelta(
            seconds=self._absolute_timeout_seconds
        )
        idle_expiry = min(
            now + timedelta(seconds=self._idle_timeout_seconds),
            absolute_expiry,
        )
        token_expiry = now + timedelta(seconds=expires_in)

        key_version = self._cipher.active_key_version

        access_ciphertext = self._cipher.encrypt(
            auth_session.access_token,
            session_id_hash=session_hash,
            user_id=user_id,
            token_type="access",
        )
        refresh_ciphertext = self._cipher.encrypt(
            auth_session.refresh_token,
            session_id_hash=session_hash,
            user_id=user_id,
            token_type="refresh",
        )

        with self._pool.connection() as connection:
            with connection.transaction():
                connection.execute(
                    """
                    INSERT INTO public.reconmind_sessions (
                        session_id_hash,
                        user_id,
                        access_token_ciphertext,
                        refresh_token_ciphertext,
                        csrf_token_hash,
                        token_expires_at,
                        idle_expires_at,
                        absolute_expires_at,
                        encryption_key_version
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        session_hash,
                        user_id,
                        access_ciphertext,
                        refresh_ciphertext,
                        csrf_hash,
                        token_expiry,
                        idle_expiry,
                        absolute_expiry,
                        key_version,
                    ),
                )

        return SessionSnapshot(
            user_id=user_id,
            access_token=auth_session.access_token,
            refresh_token=auth_session.refresh_token,
            csrf_token_hash=csrf_hash,
            session_id_hash=session_hash,
            token_expires_at=token_expiry,
            idle_expires_at=idle_expiry,
            absolute_expires_at=absolute_expiry,
            refresh_generation=0,
        )

    def get_active_session(
        self,
        session_id: str,
        *,
        touch: bool = True,
    ) -> SessionSnapshot | None:
        """Retrieve a non-revoked session and optionally extend its idle expiry."""
        session_hash = hash_session_id(session_id)

        with self._pool.connection() as connection:
            with connection.transaction():
                row = connection.execute(
                    _SELECT_ACTIVE_SESSION,
                    (session_hash,),
                ).fetchone()

                if row is None:
                    return None

                idle_expiry = row[5]

                if touch:
                    updated = connection.execute(
                        """
                        UPDATE public.reconmind_sessions
                        SET
                            last_used_at = now(),
                            updated_at = now(),
                            idle_expires_at = LEAST(
                                now() + (%s * INTERVAL '1 second'),
                                absolute_expires_at
                            )
                        WHERE session_id_hash = %s
                          AND revoked_at IS NULL
                          AND idle_expires_at > now()
                          AND absolute_expires_at > now()
                        RETURNING idle_expires_at
                        """,
                        (self._idle_timeout_seconds, session_hash),
                    ).fetchone()

                    if updated is None:
                        return None

                    idle_expiry = updated[0]

                return self._decrypt_row(
                    row,
                    session_hash,
                    idle_expires_at=idle_expiry,
                )

    @staticmethod
    def _refresh_lock_key(session_hash: str) -> int:
        """Derive a stable signed 64-bit key for one session."""
        digest = hashlib.sha256(
            b"RECONMIND-refresh-lock:" + bytes.fromhex(session_hash)
        ).digest()
        return int.from_bytes(digest[:8], byteorder="big", signed=True)

    def _acquire_refresh_lock(self, connection, session_hash: str) -> int:
        lock_key = self._refresh_lock_key(session_hash)
        deadline = time.monotonic() + self._refresh_lock_timeout_seconds

        while True:
            try:
                row = connection.execute(
                    "SELECT pg_try_advisory_lock(%s)",
                    (lock_key,),
                ).fetchone()
                acquired = bool(row and row[0])

                # Session-level advisory locks survive transaction commits.
                # This commits the lock acquisition before any network request.
                connection.commit()
            except Exception:
                # The lock result may be uncertain after a connection failure.
                # Closing the connection ensures PostgreSQL releases its lock.
                try:
                    connection.close()
                except Exception:
                    pass
                raise SessionRepositoryError(
                    "Could not establish the session refresh lock."
                ) from None

            if acquired:
                return lock_key

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise SessionRefreshBusy(
                    "Another request is refreshing this session."
                )

            time.sleep(
                min(self._refresh_lock_poll_interval_seconds, remaining)
            )

    @staticmethod
    def _release_refresh_lock(connection, lock_key: int) -> None:
        try:
            row = connection.execute(
                "SELECT pg_advisory_unlock(%s)",
                (lock_key,),
            ).fetchone()
            connection.commit()
        except Exception:
            try:
                connection.close()
            except Exception:
                pass
            raise SessionRepositoryError(
                "Could not safely release the session refresh lock."
            ) from None

        if row is None or row[0] is not True:
            try:
                connection.close()
            except Exception:
                pass
            raise SessionRepositoryError(
                "The session refresh lock was not held at release time."
            )

    @contextmanager
    def _refresh_advisory_lock(
        self,
        connection,
        session_hash: str,
    ) -> Iterator[None]:
        lock_key = self._acquire_refresh_lock(connection, session_hash)

        try:
            yield
        except BaseException:
            try:
                self._release_refresh_lock(connection, lock_key)
            except SessionRepositoryError:
                pass
            raise
        else:
            self._release_refresh_lock(connection, lock_key)

    def refresh_session(
        self,
        session_id: str,
        refresh_callback: Callable[[str], AuthSession],
    ) -> SessionSnapshot | None:
        """Refresh one session under a cross-worker PostgreSQL advisory lock.

        The database transaction is committed before calling Supabase.
        The PostgreSQL session lock remains held until token rotation is saved
        or the operation fails.
        """
        session_hash = hash_session_id(session_id)

        with self._pool.connection() as connection:
            with self._refresh_advisory_lock(connection, session_hash):
                # Read and decrypt in a short database transaction.
                with connection.transaction():
                    row = connection.execute(
                        _SELECT_ACTIVE_SESSION,
                        (session_hash,),
                    ).fetchone()

                    if row is None:
                        return None

                    current = self._decrypt_row(row, session_hash)

                # No database transaction is open during the network request.
                try:
                    refreshed = refresh_callback(current.refresh_token)
                except AuthRequestRejected:
                    with connection.transaction():
                        connection.execute(
                            """
                            UPDATE public.reconmind_sessions
                            SET revoked_at = COALESCE(revoked_at, now()),
                                updated_at = now()
                            WHERE session_id_hash = %s
                              AND revoked_at IS NULL
                            """,
                            (session_hash,),
                        )
                    return None

                if not isinstance(refreshed, AuthSession):
                    raise SessionRepositoryError(
                        "Supabase returned an invalid refreshed session."
                    )

                refreshed_user_id = (
                    refreshed.user.get("id")
                    if isinstance(refreshed.user, dict)
                    else None
                )

                try:
                    if not isinstance(refreshed_user_id, str):
                        raise SessionRepositoryError(
                            "Supabase refresh response did not contain a user."
                        )
                    refreshed_user_id = self._canonical_user_id(refreshed_user_id)
                except SessionRepositoryError:
                    with connection.transaction():
                        connection.execute(
                            """
                            UPDATE public.reconmind_sessions
                            SET revoked_at = COALESCE(revoked_at, now()),
                                updated_at = now()
                            WHERE session_id_hash = %s
                              AND revoked_at IS NULL
                            """,
                            (session_hash,),
                        )
                    return None

                if refreshed_user_id != current.user_id:
                    with connection.transaction():
                        connection.execute(
                            """
                            UPDATE public.reconmind_sessions
                            SET revoked_at = COALESCE(revoked_at, now()),
                                updated_at = now()
                            WHERE session_id_hash = %s
                              AND revoked_at IS NULL
                            """,
                            (session_hash,),
                        )
                    return None

                expires_in = self._validate_expiry(refreshed.expires_in)
                token_expiry = self._now() + timedelta(seconds=expires_in)
                key_version = self._cipher.active_key_version

                access_ciphertext = self._cipher.encrypt(
                    refreshed.access_token,
                    session_id_hash=session_hash,
                    user_id=current.user_id,
                    token_type="access",
                )
                refresh_ciphertext = self._cipher.encrypt(
                    refreshed.refresh_token,
                    session_id_hash=session_hash,
                    user_id=current.user_id,
                    token_type="refresh",
                )

                # Do not overwrite a revoked, expired, or independently changed
                # session. The generation check is an additional safeguard.
                with connection.transaction():
                    updated = connection.execute(
                        """
                        UPDATE public.reconmind_sessions
                        SET
                            access_token_ciphertext = %s,
                            refresh_token_ciphertext = %s,
                            token_expires_at = %s,
                            encryption_key_version = %s,
                            refresh_generation = refresh_generation + 1,
                            last_used_at = now(),
                            updated_at = now(),
                            idle_expires_at = LEAST(
                                now() + (%s * INTERVAL '1 second'),
                                absolute_expires_at
                            )
                        WHERE session_id_hash = %s
                          AND revoked_at IS NULL
                          AND idle_expires_at > now()
                          AND absolute_expires_at > now()
                          AND refresh_generation = %s
                        RETURNING
                            idle_expires_at,
                            refresh_generation,
                            absolute_expires_at
                        """,
                        (
                            access_ciphertext,
                            refresh_ciphertext,
                            token_expiry,
                            key_version,
                            self._idle_timeout_seconds,
                            session_hash,
                            current.refresh_generation,
                        ),
                    ).fetchone()

                    if updated is None:
                        return None

                return SessionSnapshot(
                    user_id=current.user_id,
                    access_token=refreshed.access_token,
                    refresh_token=refreshed.refresh_token,
                    csrf_token_hash=current.csrf_token_hash,
                    session_id_hash=session_hash,
                    token_expires_at=token_expiry,
                    idle_expires_at=updated[0],
                    absolute_expires_at=updated[2],
                    refresh_generation=int(updated[1]),
                )

    def revoke_session(self, session_id: str) -> bool:
        """Revoke one session without exposing or returning its tokens."""
        session_hash = hash_session_id(session_id)

        with self._pool.connection() as connection:
            with connection.transaction():
                cursor = connection.execute(
                    """
                    UPDATE public.reconmind_sessions
                    SET revoked_at = COALESCE(revoked_at, now()),
                        updated_at = now()
                    WHERE session_id_hash = %s
                      AND revoked_at IS NULL
                    """,
                    (session_hash,),
                )
                return cursor.rowcount > 0

    def revoke_user_sessions(self, user_id: str) -> int:
        """Revoke every active session belonging to one verified user."""
        canonical_user_id = self._canonical_user_id(user_id)

        with self._pool.connection() as connection:
            with connection.transaction():
                cursor = connection.execute(
                    """
                    UPDATE public.reconmind_sessions
                    SET revoked_at = now(),
                        updated_at = now()
                    WHERE user_id = %s
                      AND revoked_at IS NULL
                    """,
                    (canonical_user_id,),
                )
                return cursor.rowcount
