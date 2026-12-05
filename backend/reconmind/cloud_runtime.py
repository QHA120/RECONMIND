from __future__ import annotations

import math
import os
from dataclasses import dataclass, field
from typing import Any

from reconmind.auth import SupabaseJWTVerifier
from reconmind.cloud_ai_storage import CloudAIAnalysisRepository
from reconmind.cloud_storage import CloudScanRepository
from reconmind.postgres_pool import build_postgres_pool
from reconmind.session_repository import PostgresSessionRepository
from reconmind.session_security import SessionTokenCipher
from reconmind.supabase_auth_client import SupabaseAuthClient
from reconmind.supabase_data_client import SupabaseDataAPIClient


class CloudRuntimeConfigurationError(RuntimeError):
    """Cloud runtime configuration is missing or invalid."""


class CloudRuntimeStartupError(RuntimeError):
    """A required cloud service could not be initialized."""


def _required_setting(name: str) -> str:
    value = os.environ.get(name, "")
    if not isinstance(value, str) or not value.strip():
        raise CloudRuntimeConfigurationError(
            f"Required cloud setting {name} is missing."
        )
    return value.strip()


def _close_quietly(resources: list[Any]) -> None:
    for resource in reversed(resources):
        try:
            resource.close()
        except Exception:
            pass


@dataclass
class CloudRuntime:
    """Resources shared by the authenticated cloud application."""

    pool: Any = field(repr=False)
    auth_client: SupabaseAuthClient = field(repr=False)
    jwt_verifier: SupabaseJWTVerifier = field(repr=False)
    data_client: SupabaseDataAPIClient = field(repr=False)
    sessions: PostgresSessionRepository = field(repr=False)
    scans: CloudScanRepository = field(repr=False)
    ai_analyses: CloudAIAnalysisRepository = field(repr=False)
    _closed: bool = field(default=False, init=False, repr=False)

    def close(self) -> None:
        """Close owned resources once, continuing after individual failures."""
        if self._closed:
            return

        self._closed = True
        resources = (
            self.data_client,
            self.jwt_verifier,
            self.auth_client,
            self.pool,
        )
        errors: list[Exception] = []

        for resource in resources:
            try:
                resource.close()
            except Exception as exc:
                errors.append(exc)

        if errors:
            raise CloudRuntimeStartupError(
                "One or more cloud resources could not be closed."
            ) from errors[0]


def create_cloud_runtime(
    *,
    startup_timeout_seconds: float = 10.0,
) -> CloudRuntime:
    """Create and verify cloud resources for explicitly enabled cloud mode."""
    if (
        isinstance(startup_timeout_seconds, bool)
        or not isinstance(startup_timeout_seconds, (int, float))
        or not math.isfinite(startup_timeout_seconds)
        or not 0 < startup_timeout_seconds <= 60
    ):
        raise CloudRuntimeConfigurationError(
            "Cloud startup timeout must be between 0 and 60 seconds."
        )

    supabase_url = _required_setting("SUPABASE_URL")
    publishable_key = _required_setting("SUPABASE_PUBLISHABLE_KEY")
    database_url = _required_setting("RECONMIND_DATABASE_URL")
    ssl_root_cert = _required_setting("RECONMIND_DATABASE_SSLROOTCERT")

    try:
        cipher = SessionTokenCipher.from_environment()
    except Exception as exc:
        raise CloudRuntimeConfigurationError(
            "Session encryption configuration is invalid."
        ) from exc

    try:
        pool = build_postgres_pool(
            database_url,
            ssl_root_cert,
        )
    except Exception as exc:
        raise CloudRuntimeConfigurationError(
            "Restricted PostgreSQL pool configuration is invalid."
        ) from exc

    resources: list[Any] = [pool]

    try:
        auth_client = SupabaseAuthClient(
            supabase_url,
            publishable_key,
        )
        resources.append(auth_client)

        jwt_verifier = SupabaseJWTVerifier(
            supabase_url,
            publishable_key,
        )
        resources.append(jwt_verifier)

        data_client = SupabaseDataAPIClient(
            supabase_url,
            publishable_key,
        )
        resources.append(data_client)

        sessions = PostgresSessionRepository(
            pool,
            cipher,
        )
        scans = CloudScanRepository(data_client)
        ai_analyses = CloudAIAnalysisRepository(data_client)

    except Exception as exc:
        _close_quietly(resources)
        raise CloudRuntimeConfigurationError(
            "Cloud clients or repositories could not be configured."
        ) from exc

    try:
        pool.open(
            wait=True,
            timeout=float(startup_timeout_seconds),
        )

        with pool.connection(
            timeout=float(startup_timeout_seconds)
        ) as connection:
            connection.execute(
                "SELECT 1 FROM public.reconmind_sessions LIMIT 0"
            )

    except Exception as exc:
        _close_quietly(resources)
        raise CloudRuntimeStartupError(
            "Cloud database could not be opened or the session store could not be verified."
        ) from exc

    return CloudRuntime(
        pool=pool,
        auth_client=auth_client,
        jwt_verifier=jwt_verifier,
        data_client=data_client,
        sessions=sessions,
        scans=scans,
        ai_analyses=ai_analyses,
    )
