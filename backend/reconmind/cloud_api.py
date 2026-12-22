from __future__ import annotations

import hmac
import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit
from uuid import UUID

from fastapi import APIRouter, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse

from reconmind.auth import (
    AuthServiceUnavailable,
    InvalidAccessToken,
)
from reconmind.session_repository import (
    SessionRefreshBusy,
    SessionRepositoryError,
    SessionSnapshot,
)
from reconmind.session_security import (
    generate_session_secrets,
    verify_csrf_token,
)
from reconmind.supabase_auth_client import (
    AuthRateLimited,
    AuthRequestRejected,
    AuthSession,
    AuthSignupResult,
)

SESSION_COOKIE = "__Host-reconmind_session"
CSRF_COOKIE = "__Host-reconmind_csrf"
DEV_SESSION_COOKIE = "reconmind_session"
DEV_CSRF_COOKIE = "reconmind_csrf"
_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1", "[::1]"}

SESSION_MAX_AGE_SECONDS = 30 * 24 * 60 * 60
ACCESS_TOKEN_REFRESH_MARGIN_SECONDS = 60
MAX_AUTH_BODY_BYTES = 16 * 1024


@dataclass(frozen=True)
class CloudSessionContext:
    snapshot: SessionSnapshot = field(repr=False)
    user_id: str
    user: dict


def _runtime(request: Request):
    runtime = getattr(request.app.state, "cloud_runtime", None)
    if runtime is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Cloud services are unavailable.",
        )
    return runtime


def _is_loopback_http(request: Request) -> bool:
    if request.url.scheme != "http":
        return False
    host_header = request.headers.get("host", "")
    hostname = (urlsplit(f"http://{host_header}").hostname or "").lower()
    return hostname in _LOOPBACK_HOSTS


def _read_session_cookie(request: Request) -> str:
    return (
        request.cookies.get(SESSION_COOKIE)
        or request.cookies.get(DEV_SESSION_COOKIE)
        or ""
    )


def _read_csrf_cookie(request: Request) -> str:
    return (
        request.cookies.get(CSRF_COOKIE)
        or request.cookies.get(DEV_CSRF_COOKIE)
        or ""
    )


def _enforce_cloud_same_origin(request: Request) -> None:
    """Require same-origin browser requests for authentication writes."""
    fetch_site = request.headers.get("sec-fetch-site")
    if fetch_site and fetch_site.lower() not in {"same-origin", "none"}:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cross-site requests are not permitted.",
        )

    origin = request.headers.get("origin")
    request_host = request.headers.get("host", "")

    if not origin or not request_host:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="A same-origin request is required.",
        )

    allowed_schemes = {"https", "http"} if _is_loopback_http(request) else {"https"}

    try:
        parsed = urlsplit(origin)
        valid_origin = (
            parsed.scheme in allowed_schemes
            and parsed.netloc.lower() == request_host.lower()
            and parsed.username is None
            and parsed.password is None
            and parsed.path in ("", "/")
            and not parsed.query
            and not parsed.fragment
        )
    except ValueError:
        valid_origin = False

    if not valid_origin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cross-origin requests are not permitted.",
        )


async def _read_auth_body(request: Request) -> dict:
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            declared_size = int(content_length)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid Content-Length header.",
            ) from exc

        if declared_size < 0 or declared_size > MAX_AUTH_BODY_BYTES:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail="Authentication request body is too large.",
            )

    content_type = request.headers.get("content-type", "")
    if content_type.split(";", 1)[0].strip().lower() != "application/json":
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail="Authentication requests must use JSON.",
        )

    chunks: list[bytes] = []
    total = 0

    async for chunk in request.stream():
        total += len(chunk)
        if total > MAX_AUTH_BODY_BYTES:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail="Authentication request body is too large.",
            )
        chunks.append(chunk)

    try:
        payload = json.loads(b"".join(chunks).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Malformed authentication request.",
        ) from exc

    if not isinstance(payload, dict):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Authentication request must be a JSON object.",
        )

    return payload


def _validate_credentials(payload: dict) -> tuple[str, str]:
    if set(payload) != {"email", "password"}:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Request must contain only email and password.",
        )

    email = payload.get("email")
    password = payload.get("password")

    if (
        not isinstance(email, str)
        or not email.strip()
        or len(email) > 320
        or "\r" in email
        or "\n" in email
    ):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Email or password is invalid.",
        )

    if (
        not isinstance(password, str)
        or not password
        or len(password) > 1024
    ):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Email or password is invalid.",
        )

    return email.strip(), password


def _map_auth_error(exc: Exception, *, signup: bool = False) -> HTTPException:
    if isinstance(exc, AuthRateLimited):
        headers = {}
        if exc.retry_after is not None:
            headers["Retry-After"] = str(max(1, int(exc.retry_after)))
        return HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many authentication attempts. Try again later.",
            headers=headers,
        )

    if isinstance(exc, AuthRequestRejected):
        return HTTPException(
            status_code=(
                status.HTTP_400_BAD_REQUEST
                if signup
                else status.HTTP_401_UNAUTHORIZED
            ),
            detail=(
                "Unable to create this account."
                if signup
                else "Email or password is incorrect."
            ),
        )

    return HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="Authentication service is temporarily unavailable.",
    )


def _canonical_user_id(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        return str(UUID(value))
    except ValueError:
        return None


def _set_session_cookies(
    response: Response,
    *,
    session_id: str,
    csrf_token: str,
    loopback_http: bool = False,
) -> None:
    if loopback_http:
        response.set_cookie(
            key=DEV_SESSION_COOKIE,
            value=session_id,
            max_age=SESSION_MAX_AGE_SECONDS,
            path="/",
            secure=False,
            httponly=True,
            samesite="lax",
        )
        response.set_cookie(
            key=DEV_CSRF_COOKIE,
            value=csrf_token,
            max_age=SESSION_MAX_AGE_SECONDS,
            path="/",
            secure=False,
            httponly=False,
            samesite="lax",
        )
        return

    response.set_cookie(
        key=SESSION_COOKIE,
        value=session_id,
        max_age=SESSION_MAX_AGE_SECONDS,
        path="/",
        secure=True,
        httponly=True,
        samesite="strict",
    )
    response.set_cookie(
        key=CSRF_COOKIE,
        value=csrf_token,
        max_age=SESSION_MAX_AGE_SECONDS,
        path="/",
        secure=True,
        httponly=False,
        samesite="strict",
    )


def _clear_session_cookies(response: Response) -> None:
    for s_key, c_key, is_secure, same_site in (
        (SESSION_COOKIE, CSRF_COOKIE, True, "strict"),
        (DEV_SESSION_COOKIE, DEV_CSRF_COOKIE, False, "lax"),
    ):
        response.delete_cookie(
            key=s_key,
            path="/",
            secure=is_secure,
            httponly=True,
            samesite=same_site,
        )
        response.delete_cookie(
            key=c_key,
            path="/",
            secure=is_secure,
            httponly=False,
            samesite=same_site,
        )


def _public_user(user_id: str, user: dict) -> dict:
    email = user.get("email")
    result = {"id": user_id}
    if isinstance(email, str):
        result["email"] = email
    return result


def _best_effort_sign_out(runtime, access_token: str) -> None:
    """Invalidate a temporary Supabase session when app-session setup fails."""
    try:
        runtime.auth_client.sign_out_local(access_token)
    except Exception:
        pass


def _create_browser_session(
    request: Request,
    auth_session: AuthSession,
) -> JSONResponse:
    runtime = _runtime(request)

    auth_user_id = (
        auth_session.user.get("id")
        if isinstance(auth_session.user, dict)
        else None
    )
    canonical_auth_user_id = _canonical_user_id(auth_user_id)

    if canonical_auth_user_id is None:
        _best_effort_sign_out(runtime, auth_session.access_token)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication service returned an invalid user.",
        )

    try:
        verified = runtime.jwt_verifier.verify(auth_session.access_token)
    except InvalidAccessToken as exc:
        _best_effort_sign_out(runtime, auth_session.access_token)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication could not be verified.",
        ) from exc
    except AuthServiceUnavailable as exc:
        _best_effort_sign_out(runtime, auth_session.access_token)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication service is temporarily unavailable.",
        ) from exc

    verified_user_id = _canonical_user_id(verified.user_id)
    if verified_user_id is None or verified_user_id != canonical_auth_user_id:
        _best_effort_sign_out(runtime, auth_session.access_token)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication could not be verified.",
        )

    secrets = generate_session_secrets()

    try:
        runtime.sessions.create_session(
            secrets.session_id,
            secrets.csrf_token,
            auth_session,
        )
    except Exception as exc:
        _best_effort_sign_out(runtime, auth_session.access_token)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Could not create a secure application session.",
        ) from exc

    user = _public_user(verified_user_id, verified.user)
    response = JSONResponse(
        status_code=status.HTTP_200_OK,
        content={
            "authenticated": True,
            "user": user,
        },
    )
    _set_session_cookies(
        response,
        session_id=secrets.session_id,
        csrf_token=secrets.csrf_token,
        loopback_http=_is_loopback_http(request),
    )
    return response


def _revoke_quietly(runtime, session_id: str) -> None:
    try:
        runtime.sessions.revoke_session(session_id)
    except Exception:
        pass


def get_cloud_session_context(request: Request) -> CloudSessionContext:
    """Load, refresh and verify the browser's server-side session."""
    runtime = _runtime(request)
    session_id = _read_session_cookie(request)

    if not session_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication is required.",
        )

    try:
        snapshot = runtime.sessions.get_active_session(session_id, touch=True)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication is required.",
        ) from exc
    except SessionRepositoryError as exc:
        _revoke_quietly(runtime, session_id)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication is required.",
        ) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Session storage is temporarily unavailable.",
        ) from exc

    if snapshot is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication is required.",
        )

    refresh_before = datetime.now(timezone.utc) + timedelta(
        seconds=ACCESS_TOKEN_REFRESH_MARGIN_SECONDS
    )

    if snapshot.token_expires_at <= refresh_before:
        try:
            refreshed = runtime.sessions.refresh_session(
                session_id,
                runtime.auth_client.refresh_session,
            )
        except AuthRateLimited as exc:
            headers = {}
            if exc.retry_after is not None:
                headers["Retry-After"] = str(max(1, int(exc.retry_after)))
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Authentication service rate limit reached.",
                headers=headers,
            ) from exc
        except (AuthServiceUnavailable, SessionRefreshBusy) as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Session refresh is temporarily unavailable.",
                headers={"Retry-After": "2"},
            ) from exc
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Session refresh is temporarily unavailable.",
            ) from exc

        if refreshed is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication is required.",
            )
        snapshot = refreshed

    try:
        verified = runtime.jwt_verifier.verify(snapshot.access_token)
    except InvalidAccessToken as exc:
        _revoke_quietly(runtime, session_id)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication is required.",
        ) from exc
    except AuthServiceUnavailable as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication verification is temporarily unavailable.",
        ) from exc

    verified_user_id = _canonical_user_id(verified.user_id)
    stored_user_id = _canonical_user_id(snapshot.user_id)

    if (
        verified_user_id is None
        or stored_user_id is None
        or verified_user_id != stored_user_id
    ):
        _revoke_quietly(runtime, session_id)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication is required.",
        )

    return CloudSessionContext(
        snapshot=snapshot,
        user_id=verified_user_id,
        user=verified.user,
    )


def require_cloud_csrf(
    request: Request,
    context: CloudSessionContext,
) -> None:
    cookie_token = _read_csrf_cookie(request)
    header_token = request.headers.get("x-csrf-token", "")

    if (
        not cookie_token
        or not header_token
        or not hmac.compare_digest(cookie_token, header_token)
        or not verify_csrf_token(
            header_token,
            context.snapshot.csrf_token_hash,
        )
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF verification failed.",
        )


def create_cloud_auth_router() -> APIRouter:
    router = APIRouter()

    @router.post("/api/auth/signup")
    async def api_auth_signup(request: Request) -> Response:
        _enforce_cloud_same_origin(request)
        payload = await _read_auth_body(request)
        email, password = _validate_credentials(payload)
        runtime = _runtime(request)

        try:
            result: AuthSignupResult = (
                runtime.auth_client.sign_up_with_password(email, password)
            )
        except (AuthRequestRejected, AuthRateLimited, AuthServiceUnavailable) as exc:
            raise _map_auth_error(exc, signup=True) from exc

        if result.session is None:
            return JSONResponse(
                status_code=status.HTTP_202_ACCEPTED,
                content={
                    "authenticated": False,
                    "confirmation_required": True,
                },
            )

        return _create_browser_session(request, result.session)

    @router.post("/api/auth/login")
    async def api_auth_login(request: Request) -> Response:
        _enforce_cloud_same_origin(request)
        payload = await _read_auth_body(request)
        email, password = _validate_credentials(payload)
        runtime = _runtime(request)

        try:
            auth_session = runtime.auth_client.sign_in_with_password(
                email,
                password,
            )
        except (AuthRequestRejected, AuthRateLimited, AuthServiceUnavailable) as exc:
            raise _map_auth_error(exc) from exc

        return _create_browser_session(request, auth_session)

    @router.get("/api/auth/session")
    def api_auth_session(request: Request) -> dict:
        if not _read_session_cookie(request):
            return {"authenticated": False, "user": None}

        try:
            context = get_cloud_session_context(request)
        except HTTPException as exc:
            if exc.status_code == status.HTTP_401_UNAUTHORIZED:
                response = JSONResponse(
                    content={"authenticated": False, "user": None},
                )
                _clear_session_cookies(response)
                return response
            raise

        csrf_cookie = _read_csrf_cookie(request)
        if not verify_csrf_token(
            csrf_cookie,
            context.snapshot.csrf_token_hash,
        ):
            session_id = _read_session_cookie(request)
            _revoke_quietly(_runtime(request), session_id)
            response = JSONResponse(
                content={"authenticated": False, "user": None},
            )
            _clear_session_cookies(response)
            return response

        return {
            "authenticated": True,
            "user": _public_user(context.user_id, context.user),
        }

    @router.post("/api/auth/logout")
    def api_auth_logout(request: Request) -> Response:
        _enforce_cloud_same_origin(request)
        runtime = _runtime(request)
        session_id = _read_session_cookie(request)

        if session_id:
            try:
                snapshot = runtime.sessions.get_active_session(
                    session_id,
                    touch=False,
                )
            except ValueError:
                snapshot = None
            except SessionRepositoryError:
                _revoke_quietly(runtime, session_id)
                snapshot = None
            except Exception as exc:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Session storage is temporarily unavailable.",
                ) from exc

            if snapshot is not None:
                context = CloudSessionContext(
                    snapshot=snapshot,
                    user_id=snapshot.user_id,
                    user={},
                )
                require_cloud_csrf(request, context)

                try:
                    runtime.sessions.revoke_session(session_id)
                except Exception as exc:
                    raise HTTPException(
                        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                        detail="Could not revoke the application session.",
                    ) from exc

                try:
                    runtime.auth_client.sign_out_local(snapshot.access_token)
                except Exception:
                    # Local session revocation remains authoritative even if
                    # the remote sign-out request is unavailable.
                    pass

        response = Response(status_code=status.HTTP_204_NO_CONTENT)
        _clear_session_cookies(response)
        return response

    return router
