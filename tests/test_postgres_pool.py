from __future__ import annotations

from pathlib import Path

import pytest
from reconmind.postgres_pool import (
    PostgresConfigurationError,
    build_postgres_pool,
)

DATABASE_URL = (
    "postgresql://reconmind_app.projectref:"
    "test-only-password@pooler.example.test:5432/postgres"
)


class FakePool:
    def __init__(self, **kwargs):
        self.kwargs = kwargs


@pytest.fixture
def certificate(tmp_path: Path) -> Path:
    path = tmp_path / "supabase-root.crt"
    path.write_text("test certificate placeholder")
    return path


def test_build_pool_uses_restricted_role_and_verified_tls(certificate):
    pool = build_postgres_pool(
        DATABASE_URL,
        certificate,
        pool_class=FakePool,
    )

    assert pool.kwargs["open"] is False
    assert pool.kwargs["min_size"] == 1
    assert pool.kwargs["max_size"] == 4
    assert pool.kwargs["kwargs"]["sslmode"] == "verify-full"
    assert pool.kwargs["kwargs"]["sslrootcert"] == str(certificate.resolve())
    assert pool.kwargs["kwargs"]["application_name"] == "RECONMIND"


def test_custom_login_role_without_pooler_suffix_is_accepted(certificate):
    url = (
        "postgresql://reconmind_app:test-only-password@"
        "db.example.test:5432/postgres"
    )

    pool = build_postgres_pool(url, certificate, pool_class=FakePool)
    assert pool.kwargs["open"] is False


@pytest.mark.parametrize(
    "database_url",
    [
        "",
        "not-a-url",
        "https://example.test/database",
        (
            "postgresql://postgres:test-password@"
            "db.example.test:5432/postgres"
        ),
        (
            "postgresql://service_role:test-password@"
            "db.example.test:5432/postgres"
        ),
        (
            "postgresql://reconmind_backend:test-password@"
            "db.example.test:5432/postgres"
        ),
        (
            "postgresql://reconmind_app@"
            "db.example.test:5432/postgres"
        ),
    ],
)
def test_rejects_invalid_or_privileged_database_urls(database_url, certificate):
    with pytest.raises(PostgresConfigurationError):
        build_postgres_pool(
            database_url,
            certificate,
            pool_class=FakePool,
        )


def test_rejects_missing_certificate():
    with pytest.raises(PostgresConfigurationError):
        build_postgres_pool(
            DATABASE_URL,
            "/path/that/does/not/exist/supabase-root.crt",
            pool_class=FakePool,
        )


def test_rejects_certificate_directory(tmp_path):
    with pytest.raises(PostgresConfigurationError):
        build_postgres_pool(
            DATABASE_URL,
            tmp_path,
            pool_class=FakePool,
        )


@pytest.mark.parametrize(
    "options",
    [
        {"min_size": 0},
        {"min_size": 5, "max_size": 4},
        {"max_size": 21},
        {"timeout": 0},
        {"timeout": 61},
    ],
)
def test_rejects_unsafe_pool_limits(certificate, options):
    with pytest.raises(PostgresConfigurationError):
        build_postgres_pool(
            DATABASE_URL,
            certificate,
            pool_class=FakePool,
            **options,
        )


def test_pool_errors_do_not_expose_connection_details(certificate):
    class FailingPool:
        def __init__(self, **kwargs):
            raise RuntimeError("sensitive connection details")

    with pytest.raises(PostgresConfigurationError) as exc:
        build_postgres_pool(
            DATABASE_URL,
            certificate,
            pool_class=FailingPool,
        )

    assert "sensitive connection details" not in str(exc.value)
    assert "test-only-password" not in str(exc.value)
