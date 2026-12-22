from __future__ import annotations

import base64
from typing import Any

from fastapi import APIRouter, File, Form, Query, Request, UploadFile, status
from fastapi.responses import JSONResponse

from reconmind.core.audit import record_audit_event
from reconmind.core.auth import get_cloud_runtime, require_authenticated_caller
from reconmind.core.errors import APIv1Error
from reconmind.core.org_context import parse_uuid_str, require_org_context
from reconmind.enrichment.service import enrich_scan_findings
from reconmind.importers.detect import MAX_IMPORT_BYTES, ImportValidationError
from reconmind.importers.pipeline import run_import_pipeline
from reconmind.supabase_data_client import (
    SupabaseDataAPIError,
    SupabaseDataAPIUnavailable,
)

router = APIRouter(tags=["scans"])

_SCAN_SELECT = (
    "id,org_id,project_id,source_tool,original_filename,file_hash,"
    "scanned_at,status,finding_count,asset_count,created_at"
)


def _encode_cursor(offset: int) -> str:
    return base64.urlsafe_b64encode(str(offset).encode("ascii")).decode("ascii")


def _decode_cursor(cursor: str | None) -> int:
    if not cursor:
        return 0
    try:
        offset = int(base64.urlsafe_b64decode(cursor.encode("ascii")).decode("ascii"))
    except Exception as exc:
        raise APIv1Error(
            status.HTTP_400_BAD_REQUEST,
            "invalid_cursor",
            "Pagination cursor is invalid.",
        ) from exc
    if offset < 0:
        raise APIv1Error(
            status.HTTP_400_BAD_REQUEST,
            "invalid_cursor",
            "Pagination cursor is invalid.",
        )
    return offset


@router.post("/scans/upload")
async def upload_scan(
    request: Request,
    file: UploadFile = File(...),
    project_id: str | None = Form(default=None),
    project_id_query: str | None = Query(default=None, alias="project_id"),
) -> JSONResponse:
    caller = require_authenticated_caller(request)
    ctx = require_org_context(request, caller, min_role="analyst")

    raw_project_id = project_id or project_id_query
    if not raw_project_id:
        raise APIv1Error(
            status.HTTP_400_BAD_REQUEST,
            "missing_project_id",
            "project_id is required when uploading a scan.",
        )
    normalized_project_id = parse_uuid_str(raw_project_id, field_name="project_id")

    runtime = get_cloud_runtime(request)

    try:
        projects = runtime.data_client.org_request(
            "GET",
            "projects",
            access_token=caller.access_token,
            params={
                "select": "id,org_id",
                "id": f"eq.{normalized_project_id}",
                "org_id": f"eq.{ctx.org_id}",
                "limit": "1",
            },
        )
    except SupabaseDataAPIError as exc:
        raise APIv1Error(
            status.HTTP_403_FORBIDDEN,
            "forbidden",
            "Access to target project was denied.",
        ) from exc
    except SupabaseDataAPIUnavailable as exc:
        raise APIv1Error(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "database_unavailable",
            "Projects service is temporarily unavailable.",
        ) from exc

    if not projects:
        raise APIv1Error(
            status.HTTP_404_NOT_FOUND,
            "project_not_found",
            "Project was not found in the active organization.",
        )

    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await file.read(1024 * 1024)
        if not chunk:
            break
        total += len(chunk)
        if total > MAX_IMPORT_BYTES:
            raise APIv1Error(
                status.HTTP_413_CONTENT_TOO_LARGE,
                "file_too_large",
                "Uploaded scan file exceeds the 50 MB limit.",
            )
        chunks.append(chunk)

    raw_bytes = b"".join(chunks)
    safe_name = (file.filename or "upload.scan").replace("\\", "/").split("/")[-1][:260]

    try:
        result = run_import_pipeline(
            data_client=runtime.data_client,
            ctx=ctx,
            project_id=normalized_project_id,
            original_filename=safe_name,
            raw_bytes=raw_bytes,
        )
    except ImportValidationError as exc:
        raise APIv1Error(exc.status_code, exc.code, exc.message) from exc

    if not result.duplicate:
        record_audit_event(
            request,
            caller=caller,
            org_id=ctx.org_id,
            action="scan.uploaded",
            target=f"scan:{result.scan['id']}",
        )

    response_status = status.HTTP_200_OK if result.duplicate else status.HTTP_201_CREATED
    return JSONResponse(
        status_code=response_status,
        content={
            "scan_id": result.scan["id"],
            "job_id": result.job["id"],
            "duplicate": result.duplicate,
            "scan": result.scan,
            "job": result.job,
        },
    )


@router.get("/scans")
def list_scans_v1(
    request: Request,
    project_id: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = Query(default=None),
) -> dict[str, Any]:
    caller = require_authenticated_caller(request)
    ctx = require_org_context(request, caller, min_role="viewer")
    offset = _decode_cursor(cursor)
    runtime = get_cloud_runtime(request)

    params: dict[str, str] = {
        "select": _SCAN_SELECT,
        "org_id": f"eq.{ctx.org_id}",
        "order": "created_at.desc,id.desc",
        "limit": str(limit + 1),
        "offset": str(offset),
    }
    if project_id:
        pid = parse_uuid_str(project_id, field_name="project_id")
        params["project_id"] = f"eq.{pid}"

    try:
        rows = runtime.data_client.org_request(
            "GET",
            "scans",
            access_token=caller.access_token,
            params=params,
        )
    except SupabaseDataAPIError as exc:
        raise APIv1Error(
            status.HTTP_403_FORBIDDEN,
            "forbidden",
            "Could not list scans.",
        ) from exc
    except SupabaseDataAPIUnavailable as exc:
        raise APIv1Error(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "database_unavailable",
            "Scans service is temporarily unavailable.",
        ) from exc

    has_more = len(rows) > limit
    page = rows[:limit]
    return {
        "scans": page,
        "next_cursor": _encode_cursor(offset + limit) if has_more else None,
    }


@router.get("/scans/{scan_id}")
def get_scan_v1(request: Request, scan_id: str) -> dict[str, Any]:
    caller = require_authenticated_caller(request)
    ctx = require_org_context(request, caller, min_role="viewer")
    sid = parse_uuid_str(scan_id, field_name="scan_id")
    runtime = get_cloud_runtime(request)

    try:
        rows = runtime.data_client.org_request(
            "GET",
            "scans",
            access_token=caller.access_token,
            params={
                "select": "*",
                "id": f"eq.{sid}",
                "org_id": f"eq.{ctx.org_id}",
                "limit": "1",
            },
        )
    except SupabaseDataAPIError as exc:
        raise APIv1Error(
            status.HTTP_403_FORBIDDEN,
            "forbidden",
            "Could not retrieve scan.",
        ) from exc
    except SupabaseDataAPIUnavailable as exc:
        raise APIv1Error(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "database_unavailable",
            "Scans service is temporarily unavailable.",
        ) from exc

    if not rows:
        raise APIv1Error(status.HTTP_404_NOT_FOUND, "not_found", "Scan was not found.")
    return {"scan": rows[0]}


@router.get("/jobs/{job_id}")
def get_import_job_v1(request: Request, job_id: str) -> dict[str, Any]:
    caller = require_authenticated_caller(request)
    ctx = require_org_context(request, caller, min_role="viewer")
    jid = parse_uuid_str(job_id, field_name="job_id")
    runtime = get_cloud_runtime(request)

    try:
        rows = runtime.data_client.org_request(
            "GET",
            "import_jobs",
            access_token=caller.access_token,
            params={
                "select": "*",
                "id": f"eq.{jid}",
                "org_id": f"eq.{ctx.org_id}",
                "limit": "1",
            },
        )
    except SupabaseDataAPIError as exc:
        raise APIv1Error(
            status.HTTP_403_FORBIDDEN,
            "forbidden",
            "Could not retrieve import job.",
        ) from exc
    except SupabaseDataAPIUnavailable as exc:
        raise APIv1Error(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "database_unavailable",
            "Jobs service is temporarily unavailable.",
        ) from exc

    if not rows:
        raise APIv1Error(status.HTTP_404_NOT_FOUND, "not_found", "Import job was not found.")
    return {"job": rows[0]}



@router.post("/scans/{scan_id}/enrich")
def enrich_scan_v1(request: Request, scan_id: str) -> dict[str, Any]:
    caller = require_authenticated_caller(request)
    ctx = require_org_context(request, caller, min_role="analyst")
    sid = parse_uuid_str(scan_id, field_name="scan_id")
    runtime = get_cloud_runtime(request)

    rows = runtime.data_client.org_request(
        "GET",
        "scans",
        access_token=caller.access_token,
        params={"select": "id", "id": f"eq.{sid}", "org_id": f"eq.{ctx.org_id}", "limit": "1"},
    )
    if not rows:
        raise APIv1Error(status.HTTP_404_NOT_FOUND, "not_found", "Scan was not found.")

    overall_status, enriched_rows = enrich_scan_findings(
        data_client=runtime.data_client,
        access_token=caller.access_token,
        org_id=ctx.org_id,
        scan_id=sid,
        force_refresh=True,
    )
    record_audit_event(
        request,
        caller=caller,
        org_id=ctx.org_id,
        action="scan.enriched",
        target=f"scan:{sid}",
    )
    return {
        "scan_id": sid,
        "enrichment_status": overall_status,
        "enriched_findings": len(enriched_rows),
    }
