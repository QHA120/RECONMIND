from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

import pytest
from reconmind.auth import AuthServiceUnavailable
from reconmind.session_repository import (
    PostgresSessionRepository,
    SessionRefreshBusy,
    SessionRepositoryError,
)
from reconmind.session_security import (
    SessionTokenCipher,
    generate_session_secrets,
    hash_csrf_token,
    hash_session_id,
)
from reconmind.supabase_auth_client import (
    AuthRequestRejected,
    AuthSession,
)

USER_ID = "11111111-2222-4333-8444-555555555555"
OTHER_USER_ID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"


class FakeCursor:
    def __init__(self, row=None, rowcount=1):
        self._row = row
        self.rowcount = rowcount

    def fetchone(self):
        return self._row


class FakeConnection:
    def __init__(
        self,
        select_row=None,
        *,
        lock_available=True,
        fail_lock_acquire=False,
        fail_lock_release=False,
        fail_commit_on_call=None,
        lock_release_result=None,
    ):
        self.select_row = select_row
        self.queries = []
        self.absolute_expiry = datetime.now(timezone.utc) + timedelta(days=30)
        self.refresh_generation = 3
        self.lock_available = lock_available
        self.fail_lock_acquire = fail_lock_acquire
        self.fail_lock_release = fail_lock_release
        self.fail_commit_on_call = fail_commit_on_call
        self.lock_release_result = lock_release_result
        self.locked = False
        self.active_transactions = 0
        self.commit_count = 0
        self.closed = False

    @contextmanager
    def transaction(self):
        self.active_transactions += 1
        try:
            yield self
        finally:
            self.active_transactions -= 1

    def commit(self):
        self.commit_count += 1
        if self.commit_count == self.fail_commit_on_call:
            raise RuntimeError("Simulated database commit failure.")

    def close(self):
        self.closed = True
        self.locked = False

    def execute(self, query, params=()):
        params = tuple(params)
        self.queries.append((query, params))
        normalized = " ".join(query.split()).upper()

        if "PG_TRY_ADVISORY_LOCK" in normalized:
            if self.fail_lock_acquire:
                raise RuntimeError("Simulated advisory lock acquisition failure.")
            acquired = self.lock_available and not self.locked
            if acquired:
                self.locked = True
            return FakeCursor((acquired,))

        if "PG_ADVISORY_UNLOCK" in normalized:
            if self.fail_lock_release:
                raise RuntimeError("Simulated advisory lock release failure.")
            was_locked = self.locked
            self.locked = False
            if self.lock_release_result is not None:
                return FakeCursor((self.lock_release_result,))
            return FakeCursor((was_locked,))

        if normalized.startswith("SELECT") and (
            "FROM PUBLIC.RECONMIND_SESSIONS" in normalized
        ):
            return FakeCursor(self.select_row)

        if "RETURNING IDLE_EXPIRES_AT, REFRESH_GENERATION" in normalized:
            return FakeCursor(
                (
                    datetime.now(timezone.utc) + timedelta(minutes=30),
                    self.refresh_generation + 1,
                    self.absolute_expiry,
                )
            )

        if "RETURNING IDLE_EXPIRES_AT" in normalized:
            return FakeCursor(
                (datetime.now(timezone.utc) + timedelta(minutes=30),)
            )

        return FakeCursor(rowcount=1)

class FakePool:
    def __init__(self, connection):
        self.fake_connection = connection

    @contextmanager
    def connection(self):
        yield self.fake_connection


@pytest.fixture
def cipher():
    return SessionTokenCipher({1: b"A" * 32}, active_key_version=1)


@pytest.fixture
def repository(cipher):
    connection = FakeConnection()
    pool = FakePool(connection)
    return PostgresSessionRepository(pool, cipher), connection


def _auth_session(
    access="test-access-token",
    refresh="test-refresh-token",
    user_id=USER_ID,
):
    return AuthSession(
        access_token=access,
        refresh_token=refresh,
        expires_in=3600,
        token_type="bearer",
        user={"id": user_id},
    )


def _active_row(cipher, session_id, csrf_token):
    session_hash = hash_session_id(session_id)
    csrf_hash = hash_csrf_token(csrf_token)
    now = datetime.now(timezone.utc)
    expiry = now + timedelta(hours=1)
    idle = now + timedelta(minutes=30)
    absolute = now + timedelta(days=30)

    access = cipher.encrypt(
        "old-access-token",
        session_id_hash=session_hash,
        user_id=USER_ID,
        token_type="access",
    )
    refresh = cipher.encrypt(
        "old-refresh-token",
        session_id_hash=session_hash,
        user_id=USER_ID,
        token_type="refresh",
    )

    return (
        USER_ID,
        access,
        refresh,
        csrf_hash,
        expiry,
        idle,
        absolute,
        3,
        1,
    )


def test_create_session_stores_hashes_and_encrypted_tokens(cipher):
    connection = FakeConnection()
    repository = PostgresSessionRepository(FakePool(connection), cipher)
    secrets = generate_session_secrets()

    result = repository.create_session(
        secrets.session_id,
        secrets.csrf_token,
        _auth_session(),
    )

    assert result.user_id == USER_ID
    assert result.access_token == "test-access-token"
    assert result.refresh_token == "test-refresh-token"
    assert result.session_id_hash == hash_session_id(secrets.session_id)
    assert result.csrf_token_hash == hash_csrf_token(secrets.csrf_token)
    assert result.refresh_generation == 0

    query, params = connection.queries[0]
    assert "INSERT INTO public.reconmind_sessions" in query
    assert params[0] == result.session_id_hash
    assert params[1] == USER_ID
    assert isinstance(params[2], bytes)
    assert isinstance(params[3], bytes)
    assert b"test-access-token" not in params[2]
    assert b"test-refresh-token" not in params[3]
    assert secrets.session_id not in params[0]


def test_create_session_requires_supabase_user_identity(repository):
    store, connection = repository
    secrets = generate_session_secrets()
    invalid = AuthSession(
        access_token="access",
        refresh_token="refresh",
        expires_in=3600,
        token_type="bearer",
        user=None,
    )

    with pytest.raises(SessionRepositoryError):
        store.create_session(secrets.session_id, secrets.csrf_token, invalid)

    assert connection.queries == []


def test_create_session_rejects_invalid_expiry(repository):
    store, connection = repository
    secrets = generate_session_secrets()
    invalid = AuthSession(
        access_token="access",
        refresh_token="refresh",
        expires_in=-1,
        token_type="bearer",
        user={"id": USER_ID},
    )

    with pytest.raises(SessionRepositoryError):
        store.create_session(secrets.session_id, secrets.csrf_token, invalid)

    assert connection.queries == []


def test_get_active_session_decrypts_and_touches_session(cipher):
    secrets = generate_session_secrets()
    row = _active_row(cipher, secrets.session_id, secrets.csrf_token)
    connection = FakeConnection(select_row=row)
    repository = PostgresSessionRepository(FakePool(connection), cipher)

    result = repository.get_active_session(secrets.session_id)

    assert result is not None
    assert result.user_id == USER_ID
    assert result.access_token == "old-access-token"
    assert result.refresh_token == "old-refresh-token"
    assert result.csrf_token_hash == hash_csrf_token(secrets.csrf_token)
    assert result.refresh_generation == 3

    assert "FOR UPDATE" not in connection.queries[0][0]
    assert "last_used_at = now()" in connection.queries[1][0]
    assert "idle_expires_at > now()" in connection.queries[1][0]
    assert "absolute_expires_at > now()" in connection.queries[1][0]


def test_get_active_session_can_skip_idle_touch(cipher):
    secrets = generate_session_secrets()
    row = _active_row(cipher, secrets.session_id, secrets.csrf_token)
    connection = FakeConnection(select_row=row)
    repository = PostgresSessionRepository(FakePool(connection), cipher)

    result = repository.get_active_session(secrets.session_id, touch=False)

    assert result is not None
    assert len(connection.queries) == 1


def test_missing_session_returns_none(repository):
    store, connection = repository
    secrets = generate_session_secrets()

    assert store.get_active_session(secrets.session_id) is None
    assert len(connection.queries) == 1


def test_refresh_rotates_tokens_while_advisory_lock_is_held(cipher):
    secrets = generate_session_secrets()
    row = _active_row(cipher, secrets.session_id, secrets.csrf_token)
    connection = FakeConnection(select_row=row)
    repository = PostgresSessionRepository(FakePool(connection), cipher)

    def refresh_callback(old_refresh):
        assert old_refresh == "old-refresh-token"
        assert connection.locked is True
        assert connection.active_transactions == 0
        return _auth_session(
            access="rotated-access-token",
            refresh="rotated-refresh-token",
        )

    result = repository.refresh_session(secrets.session_id, refresh_callback)

    assert result is not None
    assert result.access_token == "rotated-access-token"
    assert result.refresh_token == "rotated-refresh-token"
    assert result.refresh_generation == 4
    assert "pg_try_advisory_lock" in connection.queries[0][0].lower()
    assert "FROM public.reconmind_sessions" in connection.queries[1][0]
    assert "FOR UPDATE" not in connection.queries[1][0]
    assert "refresh_generation = refresh_generation + 1" in connection.queries[2][0]
    assert "pg_advisory_unlock" in connection.queries[-1][0].lower()
    assert connection.locked is False

    update_params = connection.queries[2][1]
    assert b"rotated-access-token" not in update_params[0]
    assert b"rotated-refresh-token" not in update_params[1]

def test_rejected_refresh_revokes_session(cipher):
    secrets = generate_session_secrets()
    row = _active_row(cipher, secrets.session_id, secrets.csrf_token)
    connection = FakeConnection(select_row=row)
    repository = PostgresSessionRepository(FakePool(connection), cipher)

    def rejected(_refresh_token):
        raise AuthRequestRejected("invalid refresh")

    result = repository.refresh_session(secrets.session_id, rejected)

    assert result is None
    assert len(connection.queries) == 4
    assert "SET revoked_at = COALESCE" in connection.queries[2][0]
    assert "pg_advisory_unlock" in connection.queries[-1][0].lower()
    assert connection.locked is False
    assert connection.active_transactions == 0

def test_transient_refresh_failure_does_not_update_session(cipher):
    secrets = generate_session_secrets()
    row = _active_row(cipher, secrets.session_id, secrets.csrf_token)
    connection = FakeConnection(select_row=row)
    repository = PostgresSessionRepository(FakePool(connection), cipher)

    def unavailable(_refresh_token):
        assert connection.locked is True
        assert connection.active_transactions == 0
        raise AuthServiceUnavailable("temporary outage")

    with pytest.raises(AuthServiceUnavailable):
        repository.refresh_session(secrets.session_id, unavailable)

    assert len(connection.queries) == 3
    assert "pg_advisory_unlock" in connection.queries[-1][0].lower()
    assert connection.locked is False
    assert connection.active_transactions == 0
    assert not any(
        query.lstrip().upper().startswith("UPDATE")
        for query, _ in connection.queries
    )

def test_refresh_cannot_change_session_user(cipher):
    secrets = generate_session_secrets()
    row = _active_row(cipher, secrets.session_id, secrets.csrf_token)
    connection = FakeConnection(select_row=row)
    repository = PostgresSessionRepository(FakePool(connection), cipher)

    def changed_user(_refresh_token):
        return _auth_session(user_id=OTHER_USER_ID)

    result = repository.refresh_session(secrets.session_id, changed_user)

    assert result is None
    assert len(connection.queries) == 4
    assert "SET revoked_at = COALESCE" in connection.queries[2][0]
    assert "pg_advisory_unlock" in connection.queries[-1][0].lower()
    assert connection.locked is False

def test_revoke_one_session(repository):
    store, connection = repository
    secrets = generate_session_secrets()

    assert store.revoke_session(secrets.session_id) is True
    query, params = connection.queries[0]

    assert "UPDATE public.reconmind_sessions" in query
    assert "revoked_at = COALESCE" in query
    assert params == (hash_session_id(secrets.session_id),)


def test_revoke_all_sessions_for_user(repository):
    store, connection = repository

    assert store.revoke_user_sessions(USER_ID) == 1
    query, params = connection.queries[0]

    assert "WHERE user_id = %s" in query
    assert params == (USER_ID,)


def test_user_revoke_rejects_invalid_uuid(repository):
    store, connection = repository

    with pytest.raises(SessionRepositoryError):
        store.revoke_user_sessions("not-a-user-id")

    assert connection.queries == []


def test_repository_rejects_invalid_session_identifier(repository):
    store, connection = repository

    with pytest.raises(ValueError):
        store.get_active_session("invalid")

    assert connection.queries == []


def test_session_snapshot_does_not_expose_tokens(cipher):
    secrets = generate_session_secrets()
    row = _active_row(cipher, secrets.session_id, secrets.csrf_token)
    connection = FakeConnection(select_row=row)
    repository = PostgresSessionRepository(FakePool(connection), cipher)

    result = repository.get_active_session(secrets.session_id)

    rendered = repr(result)
    assert "old-access-token" not in rendered
    assert "old-refresh-token" not in rendered


def test_refresh_with_missing_user_identity_revokes_session(cipher):
    secrets = generate_session_secrets()
    row = _active_row(cipher, secrets.session_id, secrets.csrf_token)
    connection = FakeConnection(select_row=row)
    repository = PostgresSessionRepository(FakePool(connection), cipher)

    def missing_user(_refresh_token):
        return AuthSession(
            access_token="rotated-access-token",
            refresh_token="rotated-refresh-token",
            expires_in=3600,
            token_type="bearer",
            user=None,
        )

    result = repository.refresh_session(secrets.session_id, missing_user)

    assert result is None
    assert len(connection.queries) == 4
    assert "pg_try_advisory_lock" in connection.queries[0][0].lower()
    assert "SET revoked_at = COALESCE" in connection.queries[2][0]
    assert "pg_advisory_unlock" in connection.queries[-1][0].lower()
    assert connection.locked is False


def test_refresh_lock_contention_times_out(cipher):
    secrets = generate_session_secrets()
    row = _active_row(cipher, secrets.session_id, secrets.csrf_token)
    connection = FakeConnection(select_row=row, lock_available=False)
    repository = PostgresSessionRepository(
        FakePool(connection),
        cipher,
        refresh_lock_timeout_seconds=0.02,
        refresh_lock_poll_interval_seconds=0.005,
    )
    callback_called = False

    def forbidden_refresh(_token):
        nonlocal callback_called
        callback_called = True
        raise AssertionError("Refresh callback must not run without the lock.")

    with pytest.raises(SessionRefreshBusy):
        repository.refresh_session(secrets.session_id, forbidden_refresh)

    assert callback_called is False
    assert connection.locked is False
    assert connection.active_transactions == 0
    assert connection.commit_count >= 1


def test_supabase_refresh_callback_runs_without_open_transaction(cipher):
    secrets = generate_session_secrets()
    row = _active_row(cipher, secrets.session_id, secrets.csrf_token)
    connection = FakeConnection(select_row=row)
    repository = PostgresSessionRepository(FakePool(connection), cipher)

    def refresh_callback(_token):
        assert connection.locked is True
        assert connection.active_transactions == 0
        return _auth_session(
            access="new-access-token",
            refresh="new-refresh-token",
        )

    result = repository.refresh_session(
        secrets.session_id,
        refresh_callback,
    )

    assert result is not None
    assert connection.active_transactions == 0
    assert connection.locked is False



def test_refresh_lock_acquisition_error_closes_connection(cipher):
    connection = FakeConnection(fail_lock_acquire=True)
    repository = PostgresSessionRepository(FakePool(connection), cipher)
    secrets = generate_session_secrets()

    with pytest.raises(SessionRepositoryError, match="Could not establish"):
        repository.refresh_session(
            secrets.session_id,
            lambda _token: pytest.fail("Refresh callback must not run."),
        )

    assert connection.closed is True
    assert connection.locked is False
    assert len(connection.queries) == 1


def test_refresh_lock_commit_error_closes_connection(cipher):
    connection = FakeConnection(fail_commit_on_call=1)
    repository = PostgresSessionRepository(FakePool(connection), cipher)
    secrets = generate_session_secrets()

    with pytest.raises(SessionRepositoryError, match="Could not establish"):
        repository.refresh_session(
            secrets.session_id,
            lambda _token: pytest.fail("Refresh callback must not run."),
        )

    assert connection.closed is True
    assert connection.locked is False
    assert connection.commit_count == 1


def test_refresh_lock_release_error_closes_connection(cipher):
    connection = FakeConnection(
        select_row=None,
        fail_lock_release=True,
    )
    repository = PostgresSessionRepository(FakePool(connection), cipher)
    secrets = generate_session_secrets()

    with pytest.raises(SessionRepositoryError, match="Could not safely release"):
        repository.refresh_session(
            secrets.session_id,
            lambda _token: pytest.fail("Refresh callback must not run."),
        )

    assert connection.closed is True
    assert connection.locked is False
    assert connection.active_transactions == 0


def test_refresh_lock_unexpected_unlock_result_closes_connection(cipher):
    connection = FakeConnection(
        select_row=None,
        lock_release_result=False,
    )
    repository = PostgresSessionRepository(FakePool(connection), cipher)
    secrets = generate_session_secrets()

    with pytest.raises(SessionRepositoryError, match="was not held"):
        repository.refresh_session(
            secrets.session_id,
            lambda _token: pytest.fail("Refresh callback must not run."),
        )

    assert connection.closed is True
    assert connection.locked is False
    assert connection.active_transactions == 0


def test_lock_release_failure_preserves_original_refresh_error(cipher):
    secrets = generate_session_secrets()
    row = _active_row(cipher, secrets.session_id, secrets.csrf_token)
    connection = FakeConnection(
        select_row=row,
        fail_lock_release=True,
    )
    repository = PostgresSessionRepository(FakePool(connection), cipher)

    def unavailable(_token):
        raise AuthServiceUnavailable("temporary outage")

    with pytest.raises(AuthServiceUnavailable, match="temporary outage"):
        repository.refresh_session(secrets.session_id, unavailable)

    assert connection.closed is True
    assert connection.locked is False
    assert connection.active_transactions == 0
    assert not any(
        query.lstrip().upper().startswith("UPDATE")
        for query, _ in connection.queries
    )


def test_refresh_lock_key_is_stable_and_session_specific():
    first = generate_session_secrets()
    second = generate_session_secrets()

    first_hash = hash_session_id(first.session_id)
    second_hash = hash_session_id(second.session_id)

    assert (
        PostgresSessionRepository._refresh_lock_key(first_hash)
        == PostgresSessionRepository._refresh_lock_key(first_hash)
    )
    assert (
        PostgresSessionRepository._refresh_lock_key(first_hash)
        != PostgresSessionRepository._refresh_lock_key(second_hash)
    )
