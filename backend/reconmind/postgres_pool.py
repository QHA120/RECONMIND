from __future__ import annotations

from pathlib import Path
from urllib.parse import urlsplit

from psycopg.conninfo import conninfo_to_dict
from psycopg_pool import ConnectionPool


class PostgresConfigurationError(Exception):
    """Raised when cloud PostgreSQL configuration is unsafe or incomplete."""


def build_postgres_pool(
    database_url: str,
    ssl_root_cert: str | Path,
    *,
    min_size: int = 1,
    max_size: int = 4,
    timeout: float = 5.0,
    pool_class=None,
):
    """Build a closed, TLS-verifying pool for the restricted RECONMIND role.

    The returned pool is not opened. The FastAPI lifespan will open and
    verify it when cloud mode is explicitly enabled.
    """
    if not isinstance(database_url, str) or not database_url.strip():
        raise PostgresConfigurationError("Database connection URL is required.")

    try:
        parsed = urlsplit(database_url)
        info = conninfo_to_dict(database_url)
    except (ValueError, TypeError) as exc:
        raise PostgresConfigurationError(
            "Database connection URL is malformed."
        ) from exc
    except Exception as exc:
        raise PostgresConfigurationError(
            "Database connection URL could not be parsed."
        ) from exc

    if parsed.scheme not in {"postgres", "postgresql"}:
        raise PostgresConfigurationError(
            "Database URL must use PostgreSQL."
        )

    if parsed.fragment:
        raise PostgresConfigurationError(
            "Database URL must not contain a fragment."
        )

    username = info.get("user", "")
    allowed_username = (
        username == "reconmind_app"
        or username.startswith("reconmind_app.")
    )

    if not allowed_username:
        raise PostgresConfigurationError(
            "Database URL must use the restricted reconmind_app role."
        )

    if not info.get("password"):
        raise PostgresConfigurationError(
            "Database URL must include the restricted role's password."
        )

    if not info.get("host") or not info.get("dbname"):
        raise PostgresConfigurationError(
            "Database URL must include a host and database name."
        )

    if isinstance(min_size, bool) or not isinstance(min_size, int) or min_size < 1:
        raise PostgresConfigurationError("Pool minimum size must be at least 1.")

    if (
        isinstance(max_size, bool)
        or not isinstance(max_size, int)
        or max_size < min_size
        or max_size > 20
    ):
        raise PostgresConfigurationError(
            "Pool maximum size must be between min_size and 20."
        )

    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or timeout <= 0
        or timeout > 60
    ):
        raise PostgresConfigurationError("Pool timeout must be between 0 and 60 seconds.")

    try:
        cert_path = Path(ssl_root_cert).expanduser().resolve(strict=True)
    except (OSError, TypeError, ValueError) as exc:
        raise PostgresConfigurationError(
            "Supabase root certificate could not be located."
        ) from exc

    if not cert_path.is_file() or cert_path.stat().st_size > 1_000_000:
        raise PostgresConfigurationError(
            "Supabase root certificate must be a file no larger than 1 MB."
        )

    selected_pool_class = pool_class or ConnectionPool

    try:
        return selected_pool_class(
            conninfo=database_url,
            min_size=min_size,
            max_size=max_size,
            timeout=float(timeout),
            open=False,
            kwargs={
                "sslmode": "verify-full",
                "sslrootcert": str(cert_path),
                "connect_timeout": 5,
                "application_name": "RECONMIND",
            },
        )
    except Exception as exc:
        raise PostgresConfigurationError(
            "PostgreSQL connection pool could not be configured."
        ) from exc
