from __future__ import annotations

import asyncio
import json
import os
import re
from contextlib import asynccontextmanager
from dataclasses import asdict
from pathlib import Path
from urllib.parse import urlparse

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request, Response, status
from fastapi import Path as ApiPath
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from reconmind import __version__
from reconmind.ai import build_ai_analysis_request, run_analysis_provider
from reconmind.core.errors import APIv1Error
from reconmind.gemini_provider import GeminiProvider, GeminiProviderError
from reconmind.openrouter_provider import OpenRouterProvider, OpenRouterProviderError
from reconmind.storage import (
    DEFAULT_DATABASE_PATH,
    StorageError,
    check_database_health,
    get_cached_ai_analysis,
    get_scan,
    list_ai_analyses,
    list_scans,
    store_ai_analysis,
    store_scan_payload,
)
from reconmind.summarize import SummaryError
from reconmind.surface_analysis import analyze_surface_payload

MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MB
MAX_HOSTS = 5_000
MAX_PORTS_PER_HOST = 65_535
MAX_TOTAL_PORTS = 100_000
MAX_ADDRESSES_PER_HOST = 32
MAX_HOSTNAMES_PER_HOST = 256
MAX_OPEN_SERVICES_PER_HOST = 65_535
MAX_OPEN_PORTS_PER_HOST = 65_535
MAX_JSON_DEPTH = 64
DEFAULT_WEB_DIR = Path(__file__).resolve().parents[2] / "web"
_SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._ -]{0,195}\.json$", re.IGNORECASE)
load_dotenv(
    dotenv_path=Path(__file__).resolve().parents[2] / ".env",
    override=False,
)



def _get_ai_provider_settings() -> dict[str, str | bool]:
    selected = os.environ.get("RECONMIND_AI_PROVIDER", "openrouter")
    selected = selected.strip().lower() or "openrouter"

    if selected in {"gemini", "google-gemini"}:
        provider = "google-gemini"
        model = os.environ.get(
            "RECONMIND_GEMINI_MODEL",
            "gemini-3.8-flash",
        ).strip()
        key_configured = bool(os.environ.get("GEMINI_API_KEY", "").strip())

    elif selected == "openrouter":
        provider = "openrouter"
        model = os.environ.get(
            "RECONMIND_OPENROUTER_MODEL",
            "openrouter/free",
        ).strip()
        key_configured = bool(os.environ.get("OPENROUTER_API_KEY", "").strip())

    else:
        provider = selected
        model = ""
        key_configured = False

    external_enabled = (
        os.environ.get("RECONMIND_AI_EXTERNAL_ANALYSIS", "")
        .strip()
        .lower() == "true"
    )

    return {
        "provider": provider,
        "model": model,
        "api_key_configured": key_configured,
        "external_analysis_enabled": external_enabled,
        "available": key_configured and external_enabled,
    }


def _create_ai_provider(provider_name: str):
    if provider_name == "openrouter":
        return OpenRouterProvider.from_environment()

    if provider_name == "google-gemini":
        return GeminiProvider.from_environment()

    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="The selected AI provider is not supported.",
    )


def _resolve_database_path(database_path: Path | None) -> Path:
    if database_path is not None:
        return database_path
    env_path = os.environ.get("RECONMIND_DB_PATH")
    if env_path and env_path.strip():
        return Path(env_path.strip())
    return DEFAULT_DATABASE_PATH


def sanitize_filename(raw_filename: object) -> str:
    if not isinstance(raw_filename, str):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="filename must be a string ending in .json.",
        )
    candidate = raw_filename.strip()
    if (
        not candidate
        or "\x00" in candidate
        or "/" in candidate
        or "\\" in candidate
        or ".." in candidate
    ):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Invalid filename: path separators and traversal sequences are not allowed.",
        )
    if not _SAFE_FILENAME_RE.match(candidate):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Filename must use safe characters and end with .json.",
        )
    return candidate


def validate_artifact_structure(artifact: object) -> dict:
    if not isinstance(artifact, dict):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Artifact payload must be a JSON object.",
        )
    hosts = artifact.get("hosts")
    if not isinstance(hosts, list):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Artifact JSON must contain a hosts array.",
        )

    if len(hosts) > MAX_HOSTS:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Artifact exceeds the maximum of {MAX_HOSTS} hosts.",
        )

    # Iterative traversal avoids recursive Python calls on nested JSON.
    pending = [(artifact, 0)]
    while pending:
        value, depth = pending.pop()
        if depth > MAX_JSON_DEPTH:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Artifact exceeds the maximum JSON nesting depth of {MAX_JSON_DEPTH}.",
            )
        if isinstance(value, dict):
            pending.extend((item, depth + 1) for item in value.values())
        elif isinstance(value, list):
            pending.extend((item, depth + 1) for item in value)

    total_ports = 0

    for key in ("scan", "source", "scan_metadata"):
        if key in artifact and artifact[key] is not None and not isinstance(artifact[key], dict):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Artifact field '{key}' must be an object when present.",
            )

    for index, host in enumerate(hosts, start=1):
        if not isinstance(host, dict):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Host entry {index} must be a JSON object.",
            )
        for list_field, maximum in (
            ("addresses", MAX_ADDRESSES_PER_HOST),
            ("hostnames", MAX_HOSTNAMES_PER_HOST),
        ):
            if list_field in host and host[list_field] is not None:
                if not isinstance(host[list_field], list):
                    raise HTTPException(
                        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                        detail=f"Host {index} field '{list_field}' must be an array.",
                    )
                if len(host[list_field]) > maximum:
                    raise HTTPException(
                        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                        detail=(
                            f"Host {index} exceeds the maximum of "
                            f"{maximum} '{list_field}' entries."
                        ),
                    )
        if "ports" in host and host["ports"] is not None:
            if not isinstance(host["ports"], list):
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail=f"Host {index} field 'ports' must be an array.",
                )
            if len(host["ports"]) > MAX_PORTS_PER_HOST:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail=f"Host {index} exceeds the maximum of {MAX_PORTS_PER_HOST} ports.",
                )
            total_ports += len(host["ports"])
            if total_ports > MAX_TOTAL_PORTS:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail=f"Artifact exceeds the maximum of {MAX_TOTAL_PORTS} total ports.",
                )
            for port_entry in host["ports"]:
                if not isinstance(port_entry, dict):
                    raise HTTPException(
                        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                        detail=f"Host {index} contains a non-object port entry.",
                    )
                port_num = port_entry.get("port")
                if port_num is not None and (
                    type(port_num) is not int or not 1 <= port_num <= 65535
                ):
                    raise HTTPException(
                        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                        detail=f"Host {index} contains an invalid port number.",
                    )
        if "open_services" in host and host["open_services"] is not None:
            if (
                not isinstance(host["open_services"], list)
                or len(host["open_services"]) > MAX_OPEN_SERVICES_PER_HOST
                or any(not isinstance(svc, dict) for svc in host["open_services"])
            ):
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail=f"Host {index} field 'open_services' must be an array of objects.",
                )
        if "open_ports" in host and host["open_ports"] is not None:
            if (
                not isinstance(host["open_ports"], list)
                or len(host["open_ports"]) > MAX_OPEN_PORTS_PER_HOST
                or any(not isinstance(item, str) for item in host["open_ports"])
            ):
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail=f"Host {index} field 'open_ports' must be an array of strings.",
                )

    return artifact


def _enforce_same_origin_write(request: Request) -> None:
    sec_fetch_site = request.headers.get("sec-fetch-site")
    if sec_fetch_site and sec_fetch_site.lower() not in {"same-origin", "none"}:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cross-site write requests are not permitted.",
        )

    origin = request.headers.get("origin")
    if origin:
        parsed = urlparse(origin)
        request_host = request.headers.get("host", "")
        if parsed.scheme not in {"http", "https"} or parsed.netloc != request_host:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cross-origin write requests are not permitted.",
            )


async def _read_limited_json_body(request: Request) -> dict:
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            declared_size = int(content_length)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid Content-Length header.",
            ) from exc
        if declared_size > MAX_UPLOAD_BYTES:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail="Request body exceeds the 10 MB limit.",
            )

    chunks: list[bytes] = []
    total_bytes = 0
    async for chunk in request.stream():
        total_bytes += len(chunk)
        if total_bytes > MAX_UPLOAD_BYTES:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail="Request body exceeds the 10 MB limit.",
            )
        chunks.append(chunk)

    raw_bytes = b"".join(chunks)
    if not raw_bytes:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Request body cannot be empty.",
        )

    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Malformed UTF-8 request body.",
        ) from exc

    try:
        parsed = json.loads(raw_text)
    except RecursionError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Artifact exceeds the maximum JSON nesting depth.",
        ) from exc
    except json.JSONDecodeError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Malformed JSON request body.",
        ) from exc

    if not isinstance(parsed, dict):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Request body must be a JSON object.",
        )
    return parsed


def _scan_summary_dict(scan_record) -> dict:
    data = asdict(scan_record)
    return {
        "id": data["id"],
        "original_filename": data["original_filename"],
        "imported_at": data["imported_at"],
        "stored_at": data["stored_at"],
        "scanner": data["scanner"],
        "source_type": data["source_type"],
        "host_count": data["host_count"],
        "service_count": data["service_count"],
        "artifact_sha256": data["artifact_sha256"],
    }


def create_app(
    database_path: Path | None = None,
    web_dir: Path | None = None,
    *,
    mode: str | None = None,
) -> FastAPI:
    """Create the local or explicitly selected cloud RECONMIND application."""
    requested_mode = (
        os.environ.get("RECONMIND_MODE", "local")
        if mode is None
        else mode
    )

    if not isinstance(requested_mode, str):
        raise ValueError("RECONMIND_MODE must be 'local' or 'cloud'.")

    selected_mode = requested_mode.strip().lower()
    if selected_mode not in {"local", "cloud"}:
        raise ValueError("RECONMIND_MODE must be 'local' or 'cloud'.")

    db_path = _resolve_database_path(database_path)
    static_dir = web_dir if web_dir is not None else DEFAULT_WEB_DIR

    @asynccontextmanager
    async def app_lifespan(app: FastAPI):
        if selected_mode == "local":
            yield
            return

        from reconmind.cloud_runtime import create_cloud_runtime

        runtime = await asyncio.to_thread(create_cloud_runtime)
        app.state.cloud_runtime = runtime

        try:
            yield
        finally:
            app.state.cloud_runtime = None
            await asyncio.to_thread(runtime.close)

    fastapi_app = FastAPI(
        title=(
            "RECONMIND Cloud API"
            if selected_mode == "cloud"
            else "RECONMIND Local API"
        ),
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=app_lifespan,
    )
    fastapi_app.state.mode = selected_mode
    fastapi_app.state.cloud_runtime = None
    fastapi_app.state.local_runtime = None

    @fastapi_app.exception_handler(APIv1Error)
    async def handle_api_v1_error(request: Request, exc: APIv1Error):
        return exc.to_response()
    @fastapi_app.middleware("http")
    async def add_security_headers(request: Request, call_next):
        response: Response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if selected_mode == "cloud":
            response.headers["Strict-Transport-Security"] = (
                "max-age=63072000; includeSubDomains; preload"
            )
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    if selected_mode == "cloud":
        from reconmind.cloud_api import create_cloud_auth_router
        from reconmind.cloud_data_api import create_cloud_data_router
        from reconmind.v1 import create_v1_router

        fastapi_app.include_router(create_cloud_auth_router())
        fastapi_app.include_router(create_cloud_data_router())
        fastapi_app.include_router(create_v1_router())

        if static_dir.is_dir():
            fastapi_app.mount(
                "/",
                StaticFiles(directory=str(static_dir), html=True),
                name="dashboard",
            )

        return fastapi_app

    from reconmind.sqlite_data_client import LocalRuntime
    from reconmind.v1 import create_v1_router

    fastapi_app.state.local_runtime = LocalRuntime(db_path)
    fastapi_app.include_router(create_v1_router())

    @fastapi_app.get("/api/health")
    def api_health() -> dict:
        try:
            db_health = check_database_health(db_path)
        except StorageError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Database unavailable.",
            ) from exc
        return {
            "application": "RECONMIND",
            "version": __version__,
            "api_status": "ok",
            "database": db_health,
        }

    @fastapi_app.get("/api/scans")
    def api_list_scans() -> dict:
        try:
            scans = list_scans(db_path)
        except StorageError as exc:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Failed to list stored scans.",
            ) from exc
        ordered = [_scan_summary_dict(item) for item in reversed(scans)]
        return {"scans": ordered, "total": len(ordered)}

    @fastapi_app.post("/api/scans")
    async def api_create_scan(request: Request) -> JSONResponse:
        _enforce_same_origin_write(request)
        body = await _read_limited_json_body(request)

        allowed_keys = {"filename", "artifact"}
        unknown_keys = set(body.keys()) - allowed_keys
        if unknown_keys or "filename" not in body or "artifact" not in body:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Request body must contain only 'filename' and 'artifact'.",
            )

        clean_filename = sanitize_filename(body["filename"])
        artifact = validate_artifact_structure(body["artifact"])

        try:
            stored = store_scan_payload(
                artifact, db_path, original_filename=clean_filename
            )
        except StorageError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=str(exc),
            ) from exc

        payload = {
            "scan": _scan_summary_dict(stored),
            "created": stored.created,
            "duplicate": not stored.created,
        }
        status_code = status.HTTP_201_CREATED if stored.created else status.HTTP_200_OK
        return JSONResponse(status_code=status_code, content=payload)

    @fastapi_app.get("/api/scans/{scan_id}")
    def api_get_scan(scan_id: int = ApiPath(..., ge=1)) -> dict:
        try:
            record = get_scan(scan_id, db_path)
        except StorageError as exc:
            if "was not found" in str(exc):
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail=f"Scan {scan_id} was not found.",
                ) from exc
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Failed to retrieve stored scan.",
            ) from exc
        return {
            "scan": {
                "id": record["id"],
                "original_filename": record["original_filename"],
                "imported_at": record["imported_at"],
                "stored_at": record["stored_at"],
                "scanner": record["scanner"],
                "source_type": record["source_type"],
                "host_count": record["host_count"],
                "service_count": record["service_count"],
                "artifact_sha256": record["artifact_sha256"],
            },
            "payload": record["payload"],
        }


    @fastapi_app.get("/api/ai/status")
    def api_ai_status() -> dict:
        return _get_ai_provider_settings()


    @fastapi_app.get("/api/scans/{scan_id}/ai-analyses")
    def api_list_scan_ai_analyses(
        scan_id: int = ApiPath(..., ge=1),
    ) -> dict:
        try:
            get_scan(scan_id, db_path)
            analyses = list_ai_analyses(scan_id, db_path)
        except StorageError as exc:
            if "was not found" in str(exc):
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Requested scan was not found.",
                ) from exc
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Could not retrieve AI analysis history.",
            ) from exc

        return {
            "scan_id": scan_id,
            "analyses": analyses,
            "total": len(analyses),
        }


    @fastapi_app.post("/api/scans/{scan_id}/ai-analysis")
    async def api_scan_ai_analysis(
        request: Request,
        scan_id: int = ApiPath(..., ge=1),
    ) -> dict:
        _enforce_same_origin_write(request)
        body = await _read_limited_json_body(request)

        if body != {"confirm_external_analysis": True}:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Explicit external AI analysis confirmation is required.",
            )

        settings = _get_ai_provider_settings()
        provider_name = str(settings["provider"])
        requested_model = str(settings["model"])

        try:
            record = get_scan(scan_id, db_path)
        except StorageError as exc:
            if "was not found" in str(exc):
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Requested scan was not found.",
                ) from exc
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Could not retrieve stored scan.",
            ) from exc

        try:
            analysis = analyze_surface_payload(record["payload"])
        except SummaryError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Stored scan could not be analyzed.",
            ) from exc

        ai_request = build_ai_analysis_request(analysis)

        # Return a previous result before checking external AI availability.
        # This allows users to retrieve cached results without another API call.
        try:
            cached = get_cached_ai_analysis(
                scan_id,
                ai_request.analysis_sha256,
                provider_name,
                requested_model,
                db_path,
            )
        except StorageError as exc:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Could not check AI analysis history.",
            ) from exc

        if cached is not None:
            return {
                "scan_id": scan_id,
                "artifact_sha256": cached["artifact_sha256"],
                "analysis_sha256": cached["analysis_sha256"],
                "analysis": cached["analysis"],
                "ai": cached["ai"],
                "ai_analysis_id": cached["id"],
                "created_at": cached["created_at"],
                "cached": True,
            }

        if not settings["api_key_configured"]:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Selected AI provider API key is not configured.",
            )

        if not settings["external_analysis_enabled"]:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="External AI analysis is disabled.",
            )

        try:
            provider = _create_ai_provider(provider_name)
            result = await asyncio.to_thread(
                run_analysis_provider,
                provider,
                ai_request,
            )
        except (GeminiProviderError, OpenRouterProviderError) as exc:
            if exc.status_code == 429:
                http_status = status.HTTP_429_TOO_MANY_REQUESTS
            elif exc.status_code in (408, 504):
                http_status = status.HTTP_504_GATEWAY_TIMEOUT
            elif exc.status_code == 503:
                http_status = status.HTTP_503_SERVICE_UNAVAILABLE
            else:
                http_status = status.HTTP_502_BAD_GATEWAY

            raise HTTPException(
                status_code=http_status,
                detail=str(exc),
            ) from exc
        except (TypeError, ValueError) as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="AI provider returned an invalid analysis.",
            ) from exc

        actual_model = (
            getattr(provider, "actual_model", None)
            or getattr(provider, "model", None)
            or requested_model
        )

        try:
            saved = store_ai_analysis(
                scan_id=scan_id,
                artifact_sha256=record["artifact_sha256"],
                analysis_sha256=ai_request.analysis_sha256,
                provider=result.provider,
                requested_model=requested_model,
                actual_model=actual_model,
                summary=result.summary,
                observations=result.observations,
                recommendations=result.recommendations,
                limitations=result.limitations,
                hosts_analyzed=analysis.hosts_analyzed,
                services_observed=analysis.services_observed,
                findings_analyzed=len(analysis.findings),
                database_path=db_path,
            )
        except StorageError as exc:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="AI analysis completed but could not be saved.",
            ) from exc

        return {
            "scan_id": scan_id,
            "artifact_sha256": saved["artifact_sha256"],
            "analysis_sha256": saved["analysis_sha256"],
            "analysis": saved["analysis"],
            "ai": saved["ai"],
            "ai_analysis_id": saved["id"],
            "created_at": saved["created_at"],
            "cached": saved["cached"],
        }

    if static_dir.is_dir():
        fastapi_app.mount(
            "/",
            StaticFiles(directory=str(static_dir), html=True),
            name="dashboard",
        )

    return fastapi_app


app = create_app()
