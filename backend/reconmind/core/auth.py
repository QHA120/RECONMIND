from __future__ import annotations

from dataclasses import dataclass, field

from fastapi import Request, status

from reconmind.core.errors import APIv1Error
from reconmind.sqlite_data_client import LOCAL_USER_EMAIL, LOCAL_USER_ID


@dataclass(frozen=True)
class AuthenticatedCaller:
    user_id: str
    email: str | None
    access_token: str = field(repr=False)


def is_local_mode(request: Request) -> bool:
    return getattr(request.app.state, "local_runtime", None) is not None


def get_runtime(request: Request):
    runtime = getattr(request.app.state, "local_runtime", None)
    if runtime is None:
        raise APIv1Error(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "service_unavailable",
            "Local workspace runtime is unavailable.",
        )
    return runtime


def require_authenticated_caller(request: Request) -> AuthenticatedCaller:
    """Return the local open-source workspace caller."""
    _ = get_runtime(request)
    return AuthenticatedCaller(
        user_id=LOCAL_USER_ID,
        email=LOCAL_USER_EMAIL,
        access_token="local-session",
    )
