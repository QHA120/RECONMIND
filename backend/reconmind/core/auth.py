from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urlsplit

from fastapi import Request, status

from reconmind.auth import AuthServiceUnavailable, InvalidAccessToken
from reconmind.core.errors import APIv1Error
from reconmind.core.rate_limit import enforce_rate_limit
from reconmind.session_repository import SessionRepositoryError

SESSION_COOKIE = "__Host-reconmind_session"
CSRF_COOKIE = "__Host-reconmind_csrf"
DEV_SESSION_COOKIE = "reconmind_session"
DEV_CSRF_COOKIE = "reconmind_csrf"
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def is_loopback_http(request: Request) -> bool:
    if request.url.scheme != "http":
        return False
    host_header = request.headers.get("host", "")
    if not host_header or any(ch in host_header for ch in ("@", "/", "\\", "?")):
        return False
    try:
        hostname = (urlsplit(f"http://{host_header}").hostname or "").lower()
    except ValueError:
        return False
    return hostname in _LOOPBACK_HOSTS


def read_session_cookie(request: Request) -> str:
    cookie = request.cookies.get(SESSION_COOKIE, "")
    if cookie:
        return cookie
    if is_loopback_http(request):
        return request.cookies.get(DEV_SESSION_COOKIE, "")
    return ""


def read_csrf_cookie(request: Request) -> str:
    cookie = request.cookies.get(CSRF_COOKIE, "")
    if cookie:
        return cookie
    if is_loopback_http(request):
        return request.cookies.get(DEV_CSRF_COOKIE, "")
    return ""


@dataclass(frozen=True)
class AuthenticatedCaller:
    user_id: str
    email: str | None
    access_token: str = field(repr=False)


def is_local_mode(request: Request) -> bool:
    return (
        getattr(request.app.state, "mode", None) == "local"
        and getattr(request.app.state, "local_runtime", None) is not None
    )


def get_cloud_runtime(request: Request):
    runtime = getattr(request.app.state, "cloud_runtime", None)
    if runtime is not None:
        return runtime
    if is_local_mode(request):
        return request.app.state.local_runtime
    raise APIv1Error(
        status.HTTP_503_SERVICE_UNAVAILABLE,
        "service_unavailable",
        "Cloud services are unavailable.",
    )


def require_authenticated_caller(request: Request) -> AuthenticatedCaller:
    """Verify Authorization: Bearer <Supabase JWT> (or return local OSS caller)."""
    if is_local_mode(request):
        from reconmind.sqlite_data_client import LOCAL_USER_EMAIL, LOCAL_USER_ID

        return AuthenticatedCaller(
            user_id=LOCAL_USER_ID,
            email=LOCAL_USER_EMAIL,
            access_token="local-session",
        )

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

    session_cookie = read_session_cookie(request)
    if session_cookie:
        try:
            snapshot = runtime.sessions.get_active_session(session_cookie)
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
