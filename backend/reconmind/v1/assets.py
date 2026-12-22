from __future__ import annotations

import base64
from datetime import datetime, timezone
from typing import Any, Literal

from fastapi import APIRouter, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field

from reconmind.core.audit import record_audit_event
from reconmind.core.auth import get_cloud_runtime, require_authenticated_caller
from reconmind.core.errors import APIv1Error
from reconmind.core.org_context import parse_uuid_str, require_org_context
from reconmind.scoring.priority import compute_priority_breakdown
from reconmind.supabase_data_client import (
    SupabaseDataAPIError,
    SupabaseDataAPIUnavailable,
)

router = APIRouter(tags=["assets"])


class UpdateAssetRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    hostname: str | None = Field(default=None, max_length=255)
    os: str | None = Field(default=None, max_length=255)
    owner: str | None = Field(default=None, max_length=255)
    criticality: int | None = Field(default=None, ge=1, le=5)
    exposure: Literal["internet", "internal", "unknown"] | None = None
    tags: list[str] | None = Field(default=None, max_length=50)


class BulkUpdateAssetsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    asset_ids: list[str] = Field(..., min_length=1, max_length=200)
    owner: str | None = Field(default=None, max_length=255)
    criticality: int | None = Field(default=None, ge=1, le=5)
    exposure: Literal["internet", "internal", "unknown"] | None = None
    tags: list[str] | None = Field(default=None, max_length=50)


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


def _rescore_asset_findings(
    *,
    data_client: Any,
    access_token: str,
    org_id: str,
    asset: dict[str, Any],
) -> int:
    org_rows = data_client.org_request(
        "GET",
        "organizations",
        access_token=access_token,
        params={"select": "score_weights", "id": f"eq.{org_id}", "limit": "1"},
    )
    weights = org_rows[0].get("score_weights") if org_rows else None

    findings = data_client.org_request(
        "GET",
        "findings",
        access_token=access_token,
        params={
            "select": "id,in_kev,epss,cvss,severity",
            "org_id": f"eq.{org_id}",
            "asset_id": f"eq.{asset['id']}",
        },
    )
    now_iso = datetime.now(timezone.utc).isoformat()
    criticality = int(asset.get("criticality", 3))
    exposure = str(asset.get("exposure", "unknown"))

    for f in findings:
        breakdown = compute_priority_breakdown(
            in_kev=bool(f.get("in_kev", False)),
            epss=float(f.get("epss") or 0.0),
            cvss=f.get("cvss"),
            severity=str(f.get("severity") or "info"),
            criticality=criticality,
            exposure=exposure,
            weights=weights,
        )
        data_client.org_request(
            "PATCH",
            "findings",
            access_token=access_token,
            params={"id": f"eq.{f['id']}"},
            body={
                "priority_score": breakdown["score"],
                "score_breakdown": breakdown,
                "updated_at": now_iso,
            },
        )
    return len(findings)


@router.get("/assets")
def list_assets(
    request: Request,
    exposure: Literal["internet", "internal", "unknown"] | None = Query(default=None),
    tag: str | None = Query(default=None),
    min_criticality: int | None = Query(default=None, ge=1, le=5),
    search: str | None = Query(default=None, max_length=120),
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = Query(default=None),
) -> dict[str, Any]:
    caller = require_authenticated_caller(request)
    ctx = require_org_context(request, caller, min_role="viewer")
    offset = _decode_cursor(cursor)
    runtime = get_cloud_runtime(request)

    params: dict[str, str] = {
        "select": "*",
        "org_id": f"eq.{ctx.org_id}",
        "order": "last_seen.desc,id.desc",
    }
    if exposure:
        params["exposure"] = f"eq.{exposure}"

    try:
        rows = runtime.data_client.org_request(
            "GET",
            "assets",
            access_token=caller.access_token,
            params=params,
        )
    except SupabaseDataAPIError as exc:
        raise APIv1Error(
            status.HTTP_403_FORBIDDEN,
            "forbidden",
            "Could not list assets.",
        ) from exc
    except SupabaseDataAPIUnavailable as exc:
        raise APIv1Error(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "database_unavailable",
            "Assets service is temporarily unavailable.",
        ) from exc

    filtered = rows
    if min_criticality is not None:
        filtered = [r for r in filtered if int(r.get("criticality", 3)) >= min_criticality]
    if tag:
        cleaned_tag = tag.strip().lower()
        filtered = [
            r
            for r in filtered
            if any(str(t).lower() == cleaned_tag for t in (r.get("tags") or []))
        ]
    if search:
        q = search.strip().lower()
        filtered = [
            r
            for r in filtered
            if q in str(r.get("ip") or "").lower()
            or q in str(r.get("hostname") or "").lower()
            or q in str(r.get("owner") or "").lower()
        ]

    page = filtered[offset : offset + limit]
    next_cursor = _encode_cursor(offset + limit) if len(filtered) > offset + limit else None
    return {
        "assets": page,
        "next_cursor": next_cursor,
    }


@router.get("/assets/{asset_id}")
def get_asset(request: Request, asset_id: str) -> dict[str, Any]:
    caller = require_authenticated_caller(request)
    ctx = require_org_context(request, caller, min_role="viewer")
    aid = parse_uuid_str(asset_id, field_name="asset_id")
    runtime = get_cloud_runtime(request)

    try:
        assets = runtime.data_client.org_request(
            "GET",
            "assets",
            access_token=caller.access_token,
            params={
                "select": "*",
                "id": f"eq.{aid}",
                "org_id": f"eq.{ctx.org_id}",
                "limit": "1",
            },
        )
        findings = runtime.data_client.org_request(
            "GET",
            "findings",
            access_token=caller.access_token,
            params={
                "select": (
                    "id,title,port,protocol,service,severity,"
                    "status,priority_score,cve_ids,category"
                ),
                "org_id": f"eq.{ctx.org_id}",
                "asset_id": f"eq.{aid}",
                "order": "priority_score.desc",
            },
        )
    except SupabaseDataAPIError as exc:
        raise APIv1Error(
            status.HTTP_403_FORBIDDEN,
            "forbidden",
            "Could not retrieve asset.",
        ) from exc
    except SupabaseDataAPIUnavailable as exc:
        raise APIv1Error(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "database_unavailable",
            "Assets service is temporarily unavailable.",
        ) from exc

    if not assets:
        raise APIv1Error(status.HTTP_404_NOT_FOUND, "not_found", "Asset was not found.")

    return {
        "asset": assets[0],
        "findings": findings,
    }


@router.patch("/assets/{asset_id}")
def update_asset(
    request: Request,
    asset_id: str,
    payload: UpdateAssetRequest,
) -> dict[str, Any]:
    caller = require_authenticated_caller(request)
    ctx = require_org_context(request, caller, min_role="analyst")
    aid = parse_uuid_str(asset_id, field_name="asset_id")

    patch_body: dict[str, Any] = {}
    if payload.hostname is not None:
        patch_body["hostname"] = payload.hostname.strip().lower() or None
    if payload.os is not None:
        patch_body["os"] = payload.os.strip() or None
    if payload.owner is not None:
        patch_body["owner"] = payload.owner.strip() or None
    if payload.criticality is not None:
        patch_body["criticality"] = payload.criticality
    if payload.exposure is not None:
        patch_body["exposure"] = payload.exposure
    if payload.tags is not None:
        patch_body["tags"] = [t.strip() for t in payload.tags if t.strip()]

    if not patch_body:
        raise APIv1Error(
            status.HTTP_400_BAD_REQUEST,
            "empty_update",
            "At least one asset field must be provided.",
        )

    patch_body["updated_at"] = datetime.now(timezone.utc).isoformat()
    runtime = get_cloud_runtime(request)

    try:
        updated = runtime.data_client.org_request(
            "PATCH",
            "assets",
            access_token=caller.access_token,
            params={"id": f"eq.{aid}", "org_id": f"eq.{ctx.org_id}"},
            body=patch_body,
        )
    except SupabaseDataAPIError as exc:
        raise APIv1Error(
            status.HTTP_403_FORBIDDEN,
            "forbidden",
            "Could not update asset.",
        ) from exc
    except SupabaseDataAPIUnavailable as exc:
        raise APIv1Error(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "database_unavailable",
            "Assets service is temporarily unavailable.",
        ) from exc

    if not updated:
        raise APIv1Error(status.HTTP_404_NOT_FOUND, "not_found", "Asset was not found.")

    asset_obj = updated[0]
    rescored_count = 0
    if "criticality" in patch_body or "exposure" in patch_body:
        rescored_count = _rescore_asset_findings(
            data_client=runtime.data_client,
            access_token=caller.access_token,
            org_id=ctx.org_id,
            asset=asset_obj,
        )

    record_audit_event(
        request,
        caller=caller,
        org_id=ctx.org_id,
        action="asset.updated",
        target=f"asset:{aid}",
    )

    return {"asset": asset_obj, "rescored_findings": rescored_count}


@router.post("/assets/bulk")
def bulk_update_assets(
    request: Request,
    payload: BulkUpdateAssetsRequest,
) -> dict[str, Any]:
    caller = require_authenticated_caller(request)
    ctx = require_org_context(request, caller, min_role="analyst")

    patch_body: dict[str, Any] = {}
    if payload.owner is not None:
        patch_body["owner"] = payload.owner.strip() or None
    if payload.criticality is not None:
        patch_body["criticality"] = payload.criticality
    if payload.exposure is not None:
        patch_body["exposure"] = payload.exposure
    if payload.tags is not None:
        patch_body["tags"] = [t.strip() for t in payload.tags if t.strip()]

    if not patch_body:
        raise APIv1Error(
            status.HTTP_400_BAD_REQUEST,
            "empty_update",
            "At least one asset field must be provided for bulk update.",
        )

    normalized_ids = [
        parse_uuid_str(raw_id, field_name="asset_ids") for raw_id in payload.asset_ids
    ]
    patch_body["updated_at"] = datetime.now(timezone.utc).isoformat()
    runtime = get_cloud_runtime(request)

    updated_count = 0
    rescored_total = 0
    for aid in normalized_ids:
        updated = runtime.data_client.org_request(
            "PATCH",
            "assets",
            access_token=caller.access_token,
            params={"id": f"eq.{aid}", "org_id": f"eq.{ctx.org_id}"},
            body=patch_body,
        )
        if updated:
            updated_count += 1
            if "criticality" in patch_body or "exposure" in patch_body:
                rescored_total += _rescore_asset_findings(
                    data_client=runtime.data_client,
                    access_token=caller.access_token,
                    org_id=ctx.org_id,
                    asset=updated[0],
                )

    record_audit_event(
        request,
        caller=caller,
        org_id=ctx.org_id,
        action="asset.bulk_updated",
        target=f"assets:count={updated_count}",
    )

    return {"updated": updated_count, "rescored_findings": rescored_total}


@router.get("/assets/{asset_id}/timeline")
def get_asset_timeline(request: Request, asset_id: str) -> dict[str, Any]:
    caller = require_authenticated_caller(request)
    ctx = require_org_context(request, caller, min_role="viewer")
    aid = parse_uuid_str(asset_id, field_name="asset_id")
    runtime = get_cloud_runtime(request)

    try:
        assets = runtime.data_client.org_request(
            "GET",
            "assets",
            access_token=caller.access_token,
            params={"select": "id", "id": f"eq.{aid}", "org_id": f"eq.{ctx.org_id}", "limit": "1"},
        )
        if not assets:
            raise APIv1Error(status.HTTP_404_NOT_FOUND, "not_found", "Asset was not found.")

        events = runtime.data_client.org_request(
            "GET",
            "finding_events",
            access_token=caller.access_token,
            params={
                "select": "id,org_id,project_id,asset_id,finding_id,type,scan_id,actor_id,note,at",
                "org_id": f"eq.{ctx.org_id}",
                "asset_id": f"eq.{aid}",
                "order": "at.asc,id.asc",
            },
        )
    except APIv1Error:
        raise
    except SupabaseDataAPIError as exc:
        raise APIv1Error(
            status.HTTP_403_FORBIDDEN,
            "forbidden",
            "Could not retrieve asset timeline.",
        ) from exc
    except SupabaseDataAPIUnavailable as exc:
        raise APIv1Error(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "database_unavailable",
            "Timeline service is temporarily unavailable.",
        ) from exc

    return {"asset_id": aid, "timeline": events}
