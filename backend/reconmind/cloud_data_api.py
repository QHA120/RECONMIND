from __future__ import annotations

import asyncio

from fastapi import APIRouter, HTTPException, Request, status
from fastapi.responses import JSONResponse

from reconmind.ai import build_ai_analysis_request, run_analysis_provider
from reconmind.cloud_api import (
    _enforce_cloud_same_origin,
    get_cloud_session_context,
    require_cloud_csrf,
)
from reconmind.gemini_provider import GeminiProviderError
from reconmind.openrouter_provider import OpenRouterProviderError
from reconmind.storage import StorageError, StoredScan
from reconmind.summarize import SummaryError
from reconmind.supabase_data_client import (
    SupabaseDataAPIError,
    SupabaseDataAPIUnavailable,
)
from reconmind.surface_analysis import analyze_surface_payload


def _scan_summary(scan: StoredScan) -> dict:
    return {
        "id": scan.id,
        "original_filename": scan.original_filename,
        "imported_at": scan.imported_at,
        "stored_at": scan.stored_at,
        "scanner": scan.scanner,
        "source_type": scan.source_type,
        "host_count": scan.host_count,
        "service_count": scan.service_count,
        "artifact_sha256": scan.artifact_sha256,
    }


def _data_api_error(exc: Exception) -> HTTPException:
    if isinstance(exc, SupabaseDataAPIUnavailable):
        return HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Cloud data service is temporarily unavailable.",
            headers={"Retry-After": "2"},
        )

    if isinstance(exc, SupabaseDataAPIError):
        if exc.status_code == status.HTTP_401_UNAUTHORIZED:
            return HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication is required.",
            )
        if exc.status_code == status.HTTP_403_FORBIDDEN:
            return HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cloud data access was denied.",
            )
        if exc.status_code in (400, 409, 422):
            return HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Cloud data request was rejected.",
            )

    return HTTPException(
        status_code=status.HTTP_502_BAD_GATEWAY,
        detail="Cloud data service returned an unexpected response.",
    )


def create_cloud_data_router() -> APIRouter:
    """Create authenticated scan and AI routes backed by Supabase RLS."""
    # Import shared validation helpers only when cloud mode is configured.
    # This avoids changing or initializing the local API during module import.
    from reconmind.api import (
        _read_limited_json_body,
        sanitize_filename,
        validate_artifact_structure,
    )

    router = APIRouter()

    @router.get("/api/health")
    def api_health(request: Request) -> dict:
        runtime = getattr(request.app.state, "cloud_runtime", None)
        if runtime is None:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Cloud services are unavailable.",
            )

        try:
            with runtime.pool.connection(timeout=3.0) as connection:
                connection.execute("SELECT 1")
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Cloud database unavailable.",
            ) from exc

        from reconmind import __version__

        return {
            "application": "RECONMIND",
            "version": __version__,
            "api_status": "ok",
            "database": {"status": "connected"},
            "mode": "cloud",
        }

    @router.get("/api/scans")
    def api_list_scans(request: Request) -> dict:
        context = get_cloud_session_context(request)
        runtime = request.app.state.cloud_runtime

        try:
            scans = runtime.scans.list_scans(
                access_token=context.snapshot.access_token,
            )
        except (SupabaseDataAPIError, SupabaseDataAPIUnavailable) as exc:
            raise _data_api_error(exc) from exc
        except StorageError as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="Could not retrieve cloud scan history.",
            ) from exc

        ordered = [_scan_summary(scan) for scan in reversed(scans)]
        return {"scans": ordered, "total": len(ordered)}

    @router.post("/api/scans")
    async def api_create_scan(request: Request) -> JSONResponse:
        _enforce_cloud_same_origin(request)
        context = get_cloud_session_context(request)
        require_cloud_csrf(request, context)

        body = await _read_limited_json_body(request)
        allowed_keys = {"filename", "artifact"}

        if (
            set(body) != allowed_keys
            or "filename" not in body
            or "artifact" not in body
        ):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Request body must contain only 'filename' and 'artifact'.",
            )

        clean_filename = sanitize_filename(body["filename"])
        artifact = validate_artifact_structure(body["artifact"])
        runtime = request.app.state.cloud_runtime

        try:
            stored = runtime.scans.store_scan_payload(
                artifact,
                access_token=context.snapshot.access_token,
                original_filename=clean_filename,
            )
        except SupabaseDataAPIError as exc:
            raise _data_api_error(exc) from exc
        except SupabaseDataAPIUnavailable as exc:
            raise _data_api_error(exc) from exc
        except StorageError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Imported scan artifact could not be stored.",
            ) from exc

        payload = {
            "scan": _scan_summary(stored),
            "created": stored.created,
            "duplicate": not stored.created,
        }
        response_status = (
            status.HTTP_201_CREATED
            if stored.created
            else status.HTTP_200_OK
        )
        return JSONResponse(
            status_code=response_status,
            content=payload,
        )

    @router.get("/api/scans/{scan_id}")
    def api_get_scan(
        request: Request,
        scan_id: int,
    ) -> dict:
        if scan_id < 1:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Scan ID must be positive.",
            )

        context = get_cloud_session_context(request)
        runtime = request.app.state.cloud_runtime

        try:
            record = runtime.scans.get_scan(
                scan_id,
                access_token=context.snapshot.access_token,
            )
        except StorageError as exc:
            if "was not found" in str(exc):
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Requested scan was not found.",
                ) from exc
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="Could not retrieve the requested scan.",
            ) from exc
        except (SupabaseDataAPIError, SupabaseDataAPIUnavailable) as exc:
            raise _data_api_error(exc) from exc

        return {
            "scan": {
                key: record.get(key)
                for key in (
                    "id",
                    "original_filename",
                    "imported_at",
                    "stored_at",
                    "scanner",
                    "source_type",
                    "host_count",
                    "service_count",
                    "artifact_sha256",
                )
            },
            "payload": record["payload"],
        }

    @router.get("/api/ai/status")
    def api_ai_status(request: Request) -> dict:
        get_cloud_session_context(request)
        from reconmind.api import _get_ai_provider_settings

        return _get_ai_provider_settings()

    @router.get("/api/scans/{scan_id}/ai-analyses")
    def api_list_scan_ai_analyses(
        request: Request,
        scan_id: int,
    ) -> dict:
        if scan_id < 1:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Scan ID must be positive.",
            )

        context = get_cloud_session_context(request)
        runtime = request.app.state.cloud_runtime

        # Check ownership of the parent scan before returning its AI history.
        try:
            runtime.scans.get_scan(
                scan_id,
                access_token=context.snapshot.access_token,
            )
            analyses = runtime.ai_analyses.list_ai_analyses(
                scan_id,
                access_token=context.snapshot.access_token,
            )
        except StorageError as exc:
            if "was not found" in str(exc):
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Requested scan was not found.",
                ) from exc
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="Could not retrieve AI analysis history.",
            ) from exc
        except (SupabaseDataAPIError, SupabaseDataAPIUnavailable) as exc:
            raise _data_api_error(exc) from exc

        return {
            "scan_id": scan_id,
            "analyses": analyses,
            "total": len(analyses),
        }

    @router.post("/api/scans/{scan_id}/ai-analysis")
    async def api_scan_ai_analysis(
        request: Request,
        scan_id: int,
    ) -> dict:
        _enforce_cloud_same_origin(request)
        context = get_cloud_session_context(request)
        require_cloud_csrf(request, context)

        if scan_id < 1:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Scan ID must be positive.",
            )

        body = await _read_limited_json_body(request)
        if body != {"confirm_external_analysis": True}:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Explicit external AI analysis confirmation is required.",
            )

        runtime = request.app.state.cloud_runtime
        from reconmind.api import _get_ai_provider_settings

        settings = _get_ai_provider_settings()
        provider_name = str(settings["provider"])
        requested_model = str(settings["model"])

        try:
            record = runtime.scans.get_scan(
                scan_id,
                access_token=context.snapshot.access_token,
            )
        except StorageError as exc:
            if "was not found" in str(exc):
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Requested scan was not found.",
                ) from exc
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="Could not retrieve stored scan.",
            ) from exc
        except (SupabaseDataAPIError, SupabaseDataAPIUnavailable) as exc:
            raise _data_api_error(exc) from exc

        try:
            analysis = analyze_surface_payload(record["payload"])
        except SummaryError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Stored scan could not be analyzed.",
            ) from exc

        ai_request = build_ai_analysis_request(analysis)

        # Cache lookup occurs before checking provider availability or making
        # another external request, preserving local API behavior.
        try:
            cached = runtime.ai_analyses.get_cached_ai_analysis(
                scan_id,
                ai_request.analysis_sha256,
                provider_name,
                requested_model,
                access_token=context.snapshot.access_token,
            )
        except (SupabaseDataAPIError, SupabaseDataAPIUnavailable) as exc:
            raise _data_api_error(exc) from exc
        except StorageError as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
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
            from reconmind.api import _create_ai_provider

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
            saved = runtime.ai_analyses.store_ai_analysis(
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
                access_token=context.snapshot.access_token,
            )
        except (SupabaseDataAPIError, SupabaseDataAPIUnavailable) as exc:
            raise _data_api_error(exc) from exc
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

    return router
