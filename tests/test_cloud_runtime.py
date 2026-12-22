from __future__ import annotations

from contextlib import contextmanager

import pytest
from reconmind import cloud_runtime


class FakeResource:
    def __init__(
        self,
        name: str,
        events: list[str],
        *,
        fail_close: bool = False,
    ):
        self.name = name
        self.events = events
        self.fail_close = fail_close

    def close(self) -> None:
        self.events.append(f"close:{self.name}")
        if self.fail_close:
            raise RuntimeError(f"{self.name} close failed")


class FakeConnection:
    def __init__(self, events: list[str]):
        self.events = events

    def execute(self, query: str) -> None:
        self.events.append(f"query:{query}")


class FakePool(FakeResource):
    def __init__(self, events: list[str], *, fail_open: bool = False):
        super().__init__("pool", events)
        self.fail_open = fail_open

    def open(self, *, wait: bool, timeout: float) -> None:
        self.events.append(f"open:{wait}:{timeout}")
        if self.fail_open:
            raise RuntimeError("database unavailable")

    @contextmanager
    def connection(self, *, timeout: float):
        self.events.append(f"connection:{timeout}")
        yield FakeConnection(self.events)


def configure_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SUPABASE_URL", "https://unit-test.supabase.co")
    monkeypatch.setenv("SUPABASE_PUBLISHABLE_KEY", "test-publishable-key")
    monkeypatch.setenv(
        "RECONMIND_DATABASE_URL",
        "postgresql://reconmind_app:unused@localhost:5432/postgres",
    )
    monkeypatch.setenv("RECONMIND_DATABASE_SSLROOTCERT", "/tmp/test-ca.crt")


def configure_fakes(
    monkeypatch: pytest.MonkeyPatch,
    *,
    pool: FakePool | None = None,
    fail_jwt_constructor: bool = False,
    fail_data_constructor: bool = False,
    data_resource: FakeResource | None = None,
):
    if pool is not None:
        events = pool.events
    elif data_resource is not None:
        events = data_resource.events
    else:
        events = []

    fake_pool = pool or FakePool(events)
    auth = FakeResource("auth", events)
    verifier = FakeResource("verifier", events)
    data = data_resource or FakeResource("data", events)

    monkeypatch.setattr(
        cloud_runtime.SessionTokenCipher,
        "from_environment",
        staticmethod(lambda: object()),
    )
    monkeypatch.setattr(
        cloud_runtime,
        "build_postgres_pool",
        lambda *args, **kwargs: fake_pool,
    )
    monkeypatch.setattr(
        cloud_runtime,
        "SupabaseAuthClient",
        lambda *args, **kwargs: auth,
    )

    def make_verifier(*args, **kwargs):
        if fail_jwt_constructor:
            raise ValueError("invalid JWT configuration")
        return verifier

    def make_data_client(*args, **kwargs):
        if fail_data_constructor:
            raise ValueError("invalid Data API configuration")
        return data

    monkeypatch.setattr(cloud_runtime, "SupabaseJWTVerifier", make_verifier)
    monkeypatch.setattr(cloud_runtime, "SupabaseDataAPIClient", make_data_client)
    monkeypatch.setattr(
        cloud_runtime,
        "CloudScanRepository",
        lambda client: object(),
    )
    monkeypatch.setattr(
        cloud_runtime,
        "CloudAIAnalysisRepository",
        lambda client: object(),
    )
    return events, fake_pool, auth, verifier, data


def test_runtime_starts_and_verifies_session_store(monkeypatch):
    configure_environment(monkeypatch)
    events, pool, auth, verifier, data = configure_fakes(monkeypatch)

    runtime = cloud_runtime.create_cloud_runtime(startup_timeout_seconds=7)

    assert runtime.pool is pool
    assert runtime.auth_client is auth
    assert runtime.jwt_verifier is verifier
    assert runtime.data_client is data
    assert events[:3] == [
        "open:True:7.0",
        "connection:7.0",
        "query:SELECT 1 FROM public.reconmind_sessions LIMIT 0",
    ]

    runtime.close()

    assert events[-4:] == [
        "close:data",
        "close:verifier",
        "close:auth",
        "close:pool",
    ]


def test_missing_required_setting_fails_before_creating_pool(monkeypatch):
    configure_environment(monkeypatch)
    monkeypatch.delenv("SUPABASE_URL")
    pool_calls: list[bool] = []

    monkeypatch.setattr(
        cloud_runtime,
        "build_postgres_pool",
        lambda *args, **kwargs: pool_calls.append(True),
    )

    with pytest.raises(
        cloud_runtime.CloudRuntimeConfigurationError,
        match="SUPABASE_URL",
    ):
        cloud_runtime.create_cloud_runtime()

    assert pool_calls == []


@pytest.mark.parametrize(
    "timeout",
    [0, -1, 61, float("inf"), float("nan"), True],
)
def test_invalid_startup_timeout_is_rejected(timeout):
    with pytest.raises(cloud_runtime.CloudRuntimeConfigurationError):
        cloud_runtime.create_cloud_runtime(startup_timeout_seconds=timeout)


def test_invalid_encryption_configuration_fails_before_pool_creation(
    monkeypatch,
):
    configure_environment(monkeypatch)
    pool_calls: list[bool] = []

    def invalid_cipher():
        raise ValueError("invalid keyring")

    monkeypatch.setattr(
        cloud_runtime.SessionTokenCipher,
        "from_environment",
        staticmethod(invalid_cipher),
    )
    monkeypatch.setattr(
        cloud_runtime,
        "build_postgres_pool",
        lambda *args, **kwargs: pool_calls.append(True),
    )

    with pytest.raises(cloud_runtime.CloudRuntimeConfigurationError):
        cloud_runtime.create_cloud_runtime()

    assert pool_calls == []


def test_constructor_failure_closes_resources_already_created(monkeypatch):
    configure_environment(monkeypatch)
    events, _, _, _, _ = configure_fakes(
        monkeypatch,
        fail_jwt_constructor=True,
    )

    with pytest.raises(cloud_runtime.CloudRuntimeConfigurationError):
        cloud_runtime.create_cloud_runtime()

    assert events[-2:] == ["close:auth", "close:pool"]


def test_data_client_constructor_failure_closes_prior_resources(monkeypatch):
    configure_environment(monkeypatch)
    events, _, _, _, _ = configure_fakes(
        monkeypatch,
        fail_data_constructor=True,
    )

    with pytest.raises(cloud_runtime.CloudRuntimeConfigurationError):
        cloud_runtime.create_cloud_runtime()

    assert events[-3:] == [
        "close:verifier",
        "close:auth",
        "close:pool",
    ]


def test_database_startup_failure_closes_all_created_resources(monkeypatch):
    configure_environment(monkeypatch)
    events: list[str] = []
    pool = FakePool(events, fail_open=True)
    configure_fakes(monkeypatch, pool=pool)

    with pytest.raises(cloud_runtime.CloudRuntimeStartupError):
        cloud_runtime.create_cloud_runtime()

    assert events[-4:] == [
        "close:data",
        "close:verifier",
        "close:auth",
        "close:pool",
    ]


def test_runtime_close_is_idempotent(monkeypatch):
    configure_environment(monkeypatch)
    events, _, _, _, _ = configure_fakes(monkeypatch)
    runtime = cloud_runtime.create_cloud_runtime()

    runtime.close()
    first_close_events = list(events)
    runtime.close()

    assert events == first_close_events


def test_close_attempts_remaining_resources_when_one_close_fails(monkeypatch):
    configure_environment(monkeypatch)
    events: list[str] = []
    failing_data = FakeResource("data", events, fail_close=True)
    configure_fakes(monkeypatch, data_resource=failing_data)
    runtime = cloud_runtime.create_cloud_runtime()

    with pytest.raises(cloud_runtime.CloudRuntimeStartupError):
        runtime.close()

    assert events[-4:] == [
        "close:data",
        "close:verifier",
        "close:auth",
        "close:pool",
    ]

    close_events = list(events)
    runtime.close()
    assert events == close_events
