from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from fastapi import Request, status

from reconmind.auth import AuthServiceUnavailable, InvalidAccessToken
from reconmind.core.errors import APIv1Error
from reconmind.core.rate_limit import enforce_rate_limit
from reconmind.session_repository import SessionRepositoryError


@dataclass(frozen=True)
class AuthenticatedCaller:
    user_id: str
    email: str | None
    access_token: str = field(repr=False)


def get_cloud_runtime(request: Request):
    runtime = getattr(request.app.state, "cloud_runtime", None)
    if runtime is None:
        raise APIv1Error(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "service_unavailable",
            "Cloud services are unavailable.",
        )
    return runtime


def require_authenticated_caller(request: Request) -> AuthenticatedCaller:
    """Verify Authorization: Bearer <Supabase JWT> (or active cloud session)."""
    runtime = get_cloud_runtime(request)

    auth_header = request.headers.get("authorization", "")
    bearer_token = ""
    if auth_header:
        parts = auth_header.split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
            raise APIv1Error(
                status.HTTP_401_UNAUTHORIZED,
                "unauthorized",
                "Authorization header must use Bearer <token> format.",
            )
        bearer_token = parts[1].strip()

    if bearer_token:
        try:
            verified = runtime.jwt_verifier.verify_access_token(bearer_token)
        except InvalidAccessToken as exc:
            raise APIv1Error(
                status.HTTP_401_UNAUTHORIZED,
                "unauthorized",
                "Invalid or expired access token.",
            ) from exc
        except AuthServiceUnavailable as exc:
            raise APIv1Error(
                status.HTTP_503_SERVICE_UNAVAILABLE,
                "auth_unavailable",
                "Authentication service is temporarily unavailable.",
            ) from exc

        email = verified.user.get("email")
        if not isinstance(email, str):
            email = None

        enforce_rate_limit(request, user_id=verified.user_id)
        return AuthenticatedCaller(
            user_id=verified.user_id,
            email=email,
            access_token=bearer_token,
        )

    session_cookie = request.cookies.get("__Host-reconmind_session", "")
    if session_cookie:
        try:
            snapshot = runtime.sessions.load_active_session(
                session_cookie,
                now=datetime.now(timezone.utc),
            )
        except SessionRepositoryError as exc:
            raise APIv1Error(
                status.HTTP_503_SERVICE_UNAVAILABLE,
                "auth_unavailable",
                "Session store is temporarily unavailable.",
            ) from exc

        if snapshot is not None and snapshot.access_token:
            enforce_rate_limit(request, user_id=snapshot.user_id)
            return AuthenticatedCaller(
                user_id=snapshot.user_id,
                email=None,
                access_token=snapshot.access_token,
            )

    enforce_rate_limit(request)
    raise APIv1Error(
        status.HTTP_401_UNAUTHORIZED,
        "unauthorized",
        "Authentication required.",
    )
