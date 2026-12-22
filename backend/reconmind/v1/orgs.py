from __future__ import annotations

import base64
from datetime import datetime, timezone
from typing import Any, Literal

from fastapi import APIRouter, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field, field_validator

from reconmind.core.audit import record_audit_event
from reconmind.core.auth import get_cloud_runtime, require_authenticated_caller
from reconmind.core.errors import APIv1Error
from reconmind.core.org_context import (
    PLAN_LIMITS,
    enforce_branding_access,
    enforce_member_limit,
    parse_uuid_str,
    require_org_context,
)
from reconmind.core.rate_limit import client_ip_from_request
from reconmind.scoring.priority import compute_priority_breakdown
from reconmind.supabase_data_client import (
    SupabaseDataAPIError,
    SupabaseDataAPIUnavailable,
)

router = APIRouter(tags=["organizations"])

ALLOWED_ROLES = ("admin", "analyst", "viewer")


class CreateOrgRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=1, max_length=120)

    @field_validator("name")
    @classmethod
    def _strip_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Organization name cannot be blank.")
        return cleaned


class AddMemberRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    user_id: str = Field(..., min_length=32, max_length=64)
    role: Literal["admin", "analyst", "viewer"] = "viewer"
    invited_email: str | None = Field(default=None, max_length=254)


class UpdateMemberRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: Literal["admin", "analyst", "viewer"]


class UpdateOrgSettingsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=120)
    ai_mode: Literal["off", "redacted", "raw"] | None = None
    retention_days: int | None = Field(default=None, ge=1, le=3650)
    branding: dict[str, Any] | None = None
    score_weights: dict[str, float] | None = None

    @field_validator("name")
    @classmethod
    def _strip_optional_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Organization name cannot be blank.")
        return cleaned


class DeleteOrgDataRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    confirm_org_name: str = Field(..., min_length=1, max_length=120)


def _current_period() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m")


def _encode_cursor(offset: int) -> str:
    return base64.urlsafe_b64encode(str(offset).encode("ascii")).decode("ascii")


def _decode_cursor(cursor: str | None) -> int:
    if not cursor:
        return 0
    try:
        raw = base64.urlsafe_b64decode(cursor.encode("ascii")).decode("ascii")
        offset = int(raw)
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


@router.get("/orgs")
def list_my_organizations(request: Request) -> dict[str, Any]:
    caller = require_authenticated_caller(request)
    runtime = get_cloud_runtime(request)

    try:
        memberships = runtime.data_client.org_request(
            "GET",
            "memberships",
            access_token=caller.access_token,
            params={
                "select": "org_id,role",
                "user_id": f"eq.{caller.user_id}",
            },
        )
        orgs = runtime.data_client.org_request(
            "GET",
            "organizations",
            access_token=caller.access_token,
            params={
                "select": "id,name,plan,ai_mode,retention_days,created_at",
                "order": "created_at.asc",
            },
        )
    except SupabaseDataAPIError as exc:
        raise APIv1Error(
            status.HTTP_403_FORBIDDEN,
            "forbidden",
            "Could not list organizations.",
        ) from exc
    except SupabaseDataAPIUnavailable as exc:
        raise APIv1Error(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "database_unavailable",
            "Organization directory is temporarily unavailable.",
        ) from exc

    role_by_org = {
        str(row.get("org_id")): str(row.get("role"))
        for row in memberships
        if row.get("org_id")
    }
    items = []
    for org in orgs:
        oid = str(org.get("id"))
        if oid in role_by_org:
            items.append({**org, "role": role_by_org[oid]})

    return {"organizations": items, "total": len(items)}


@router.post("/orgs", status_code=status.HTTP_201_CREATED)
def create_organization(
    request: Request,
    payload: CreateOrgRequest,
) -> dict[str, Any]:
    caller = require_authenticated_caller(request)
    runtime = get_cloud_runtime(request)
    ip = client_ip_from_request(request)

    try:
        created = runtime.data_client.rpc(
            "create_organization_with_admin",
            access_token=caller.access_token,
            body={"org_name": payload.name, "actor_ip": ip},
        )
    except SupabaseDataAPIError as exc:
        raise APIv1Error(
            status.HTTP_400_BAD_REQUEST,
            "org_create_failed",
            "Organization could not be created.",
        ) from exc
    except SupabaseDataAPIUnavailable as exc:
        raise APIv1Error(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "database_unavailable",
            "Organization service is temporarily unavailable.",
        ) from exc

    org_row = created[0] if isinstance(created, list) and created else created
    if not isinstance(org_row, dict) or "id" not in org_row:
        raise APIv1Error(
            status.HTTP_502_BAD_GATEWAY,
            "invalid_response",
            "Unexpected response while creating organization.",
        )

    return {
        "organization": org_row,
        "role": "admin",
        "limits": PLAN_LIMITS.get(str(org_row.get("plan", "free")), PLAN_LIMITS["free"]),
    }


@router.get("/orgs/{org_id}")
def get_organization(request: Request, org_id: str) -> dict[str, Any]:
    caller = require_authenticated_caller(request)
    ctx = require_org_context(
        request,
        caller,
        expected_org_id=org_id,
        min_role="admin",
    )
    runtime = get_cloud_runtime(request)

    try:
        org_rows = runtime.data_client.org_request(
            "GET",
            "organizations",
            access_token=caller.access_token,
            params={
                "select": (
                    "id,name,plan,retention_days,ai_mode,branding,"
                    "score_weights,created_at,updated_at"
                ),
                "id": f"eq.{ctx.org_id}",
                "limit": "1",
            },
        )
        usage_rows = runtime.data_client.org_request(
            "GET",
            "usage_counters",
            access_token=caller.access_token,
            params={
                "select": "period,scans_used,ai_calls_used",
                "org_id": f"eq.{ctx.org_id}",
                "period": f"eq.{_current_period()}",
                "limit": "1",
            },
        )
    except SupabaseDataAPIError as exc:
        raise APIv1Error(
            status.HTTP_403_FORBIDDEN,
            "forbidden",
            "Access to organization settings was denied.",
        ) from exc
    except SupabaseDataAPIUnavailable as exc:
        raise APIv1Error(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "database_unavailable",
            "Organization directory is temporarily unavailable.",
        ) from exc

    if not org_rows:
        raise APIv1Error(
            status.HTTP_404_NOT_FOUND,
            "not_found",
            "Organization was not found.",
        )

    usage = (
        usage_rows[0]
        if usage_rows
        else {"period": _current_period(), "scans_used": 0, "ai_calls_used": 0}
    )

    return {
        "organization": org_rows[0],
        "role": ctx.role,
        "limits": PLAN_LIMITS[ctx.plan],
        "usage": usage,
    }


@router.get("/orgs/{org_id}/members")
def list_org_members(request: Request, org_id: str) -> dict[str, Any]:
    caller = require_authenticated_caller(request)
    ctx = require_org_context(
        request,
        caller,
        expected_org_id=org_id,
        min_role="admin",
    )
    runtime = get_cloud_runtime(request)

    try:
        members = runtime.data_client.org_request(
            "GET",
            "memberships",
            access_token=caller.access_token,
            params={
                "select": "org_id,user_id,role,invited_email,created_at,updated_at",
                "org_id": f"eq.{ctx.org_id}",
                "order": "created_at.asc",
            },
        )
    except SupabaseDataAPIError as exc:
        raise APIv1Error(
            status.HTTP_403_FORBIDDEN,
            "forbidden",
            "Could not list organization members.",
        ) from exc
    except SupabaseDataAPIUnavailable as exc:
        raise APIv1Error(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "database_unavailable",
            "Organization directory is temporarily unavailable.",
        ) from exc

    return {"members": members, "total": len(members)}


@router.post("/orgs/{org_id}/members", status_code=status.HTTP_201_CREATED)
def add_org_member(
    request: Request,
    org_id: str,
    payload: AddMemberRequest,
) -> dict[str, Any]:
    caller = require_authenticated_caller(request)
    ctx = require_org_context(
        request,
        caller,
        expected_org_id=org_id,
        min_role="admin",
    )
    member_user_id = parse_uuid_str(payload.user_id, field_name="user_id")
    runtime = get_cloud_runtime(request)

    try:
        existing = runtime.data_client.org_request(
            "GET",
            "memberships",
            access_token=caller.access_token,
            params={
                "select": "user_id,role",
                "org_id": f"eq.{ctx.org_id}",
            },
        )
    except SupabaseDataAPIError as exc:
        raise APIv1Error(
            status.HTTP_403_FORBIDDEN,
            "forbidden",
            "Could not verify organization memberships.",
        ) from exc
    except SupabaseDataAPIUnavailable as exc:
        raise APIv1Error(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "database_unavailable",
            "Organization directory is temporarily unavailable.",
        ) from exc

    if any(str(row.get("user_id")) == member_user_id for row in existing):
        raise APIv1Error(
            status.HTTP_409_CONFLICT,
            "member_exists",
            "User is already a member of this organization.",
        )

    enforce_member_limit(ctx.plan, len(existing))

    insert_body: dict[str, Any] = {
        "org_id": ctx.org_id,
        "user_id": member_user_id,
        "role": payload.role,
    }
    if payload.invited_email:
        insert_body["invited_email"] = payload.invited_email.strip().lower()

    try:
        created = runtime.data_client.org_request(
            "POST",
            "memberships",
            access_token=caller.access_token,
            body=insert_body,
        )
    except SupabaseDataAPIError as exc:
        raise APIv1Error(
            status.HTTP_400_BAD_REQUEST,
            "member_add_failed",
            "Could not add member to organization.",
        ) from exc
    except SupabaseDataAPIUnavailable as exc:
        raise APIv1Error(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "database_unavailable",
            "Organization directory is temporarily unavailable.",
        ) from exc

    record_audit_event(
        request,
        caller=caller,
        org_id=ctx.org_id,
        action="member.added",
        target=f"user:{member_user_id}:role={payload.role}",
    )

    member_row = created[0] if created else insert_body
    return {"member": member_row}


@router.patch("/orgs/{org_id}/members/{user_id}")
def update_org_member_role(
    request: Request,
    org_id: str,
    user_id: str,
    payload: UpdateMemberRequest,
) -> dict[str, Any]:
    caller = require_authenticated_caller(request)
    ctx = require_org_context(
        request,
        caller,
        expected_org_id=org_id,
        min_role="admin",
    )
    target_user_id = parse_uuid_str(user_id, field_name="user_id")
    runtime = get_cloud_runtime(request)

    try:
        members = runtime.data_client.org_request(
            "GET",
            "memberships",
            access_token=caller.access_token,
            params={
                "select": "user_id,role",
                "org_id": f"eq.{ctx.org_id}",
            },
        )
    except SupabaseDataAPIError as exc:
        raise APIv1Error(
            status.HTTP_403_FORBIDDEN,
            "forbidden",
            "Could not inspect organization memberships.",
        ) from exc
    except SupabaseDataAPIUnavailable as exc:
        raise APIv1Error(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "database_unavailable",
            "Organization directory is temporarily unavailable.",
        ) from exc

    target_row = next(
        (row for row in members if str(row.get("user_id")) == target_user_id),
        None,
    )
    if target_row is None:
        raise APIv1Error(
            status.HTTP_404_NOT_FOUND,
            "not_found",
            "Organization member was not found.",
        )

    admin_count = sum(1 for row in members if row.get("role") == "admin")
    if target_row.get("role") == "admin" and payload.role != "admin" and admin_count <= 1:
        raise APIv1Error(
            status.HTTP_400_BAD_REQUEST,
            "last_admin_required",
            "An organization must retain at least one admin.",
        )

    try:
        updated = runtime.data_client.org_request(
            "PATCH",
            "memberships",
            access_token=caller.access_token,
            params={
                "org_id": f"eq.{ctx.org_id}",
                "user_id": f"eq.{target_user_id}",
            },
            body={
                "role": payload.role,
                "updated_at": datetime.now(timezone.utc).isoformat(),
            },
        )
    except SupabaseDataAPIError as exc:
        raise APIv1Error(
            status.HTTP_403_FORBIDDEN,
            "forbidden",
            "Could not update member role.",
        ) from exc
    except SupabaseDataAPIUnavailable as exc:
        raise APIv1Error(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "database_unavailable",
            "Organization directory is temporarily unavailable.",
        ) from exc

    record_audit_event(
        request,
        caller=caller,
        org_id=ctx.org_id,
        action="member.role_updated",
        target=f"user:{target_user_id}:role={payload.role}",
    )

    return {"member": updated[0] if updated else {"user_id": target_user_id, "role": payload.role}}


@router.delete("/orgs/{org_id}/members/{user_id}")
def remove_org_member(
    request: Request,
    org_id: str,
    user_id: str,
) -> dict[str, Any]:
    caller = require_authenticated_caller(request)
    ctx = require_org_context(
        request,
        caller,
        expected_org_id=org_id,
        min_role="admin",
    )
    target_user_id = parse_uuid_str(user_id, field_name="user_id")
    runtime = get_cloud_runtime(request)

    try:
        members = runtime.data_client.org_request(
            "GET",
            "memberships",
            access_token=caller.access_token,
            params={
                "select": "user_id,role",
                "org_id": f"eq.{ctx.org_id}",
            },
        )
    except SupabaseDataAPIError as exc:
        raise APIv1Error(
            status.HTTP_403_FORBIDDEN,
            "forbidden",
            "Could not inspect organization memberships.",
        ) from exc
    except SupabaseDataAPIUnavailable as exc:
        raise APIv1Error(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "database_unavailable",
            "Organization directory is temporarily unavailable.",
        ) from exc

    target_row = next(
        (row for row in members if str(row.get("user_id")) == target_user_id),
        None,
    )
    if target_row is None:
        raise APIv1Error(
            status.HTTP_404_NOT_FOUND,
            "not_found",
            "Organization member was not found.",
        )

    admin_count = sum(1 for row in members if row.get("role") == "admin")
    if target_row.get("role") == "admin" and admin_count <= 1:
        raise APIv1Error(
            status.HTTP_400_BAD_REQUEST,
            "last_admin_required",
            "Cannot remove the last remaining admin from the organization.",
        )

    try:
        runtime.data_client.org_request(
            "DELETE",
            "memberships",
            access_token=caller.access_token,
            params={
                "org_id": f"eq.{ctx.org_id}",
                "user_id": f"eq.{target_user_id}",
            },
        )
    except SupabaseDataAPIError as exc:
        raise APIv1Error(
            status.HTTP_403_FORBIDDEN,
            "forbidden",
            "Could not remove organization member.",
        ) from exc
    except SupabaseDataAPIUnavailable as exc:
        raise APIv1Error(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "database_unavailable",
            "Organization directory is temporarily unavailable.",
        ) from exc

    record_audit_event(
        request,
        caller=caller,
        org_id=ctx.org_id,
        action="member.removed",
        target=f"user:{target_user_id}",
    )

    return {"removed": True, "user_id": target_user_id}




def _rescore_org_findings(
    *,
    data_client: Any,
    access_token: str,
    org_id: str,
    weights: dict[str, float],
) -> int:
    findings = data_client.org_request(
        "GET",
        "findings",
        access_token=access_token,
        params={
            "select": "id,asset_id,in_kev,epss,cvss,severity",
            "org_id": f"eq.{org_id}",
        },
    )
    if not findings:
        return 0
    assets = data_client.org_request(
        "GET",
        "assets",
        access_token=access_token,
        params={"select": "id,criticality,exposure", "org_id": f"eq.{org_id}"},
    )
    asset_map = {str(a["id"]): a for a in assets}
    now_iso = datetime.now(timezone.utc).isoformat()
    for f in findings:
        asset_obj = asset_map.get(str(f.get("asset_id"))) or {}
        breakdown = compute_priority_breakdown(
            in_kev=bool(f.get("in_kev", False)),
            epss=float(f.get("epss") or 0.0),
            cvss=f.get("cvss"),
            severity=str(f.get("severity") or "info"),
            criticality=int(asset_obj.get("criticality", 3)),
            exposure=str(asset_obj.get("exposure", "unknown")),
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

@router.patch("/orgs/{org_id}/settings")
def update_org_settings(
    request: Request,
    org_id: str,
    payload: UpdateOrgSettingsRequest,
) -> dict[str, Any]:
    caller = require_authenticated_caller(request)
    ctx = require_org_context(
        request,
        caller,
        expected_org_id=org_id,
        min_role="admin",
    )

    patch_body: dict[str, Any] = {}
    if payload.name is not None:
        patch_body["name"] = payload.name
    if payload.ai_mode is not None:
        patch_body["ai_mode"] = payload.ai_mode
    if payload.retention_days is not None:
        patch_body["retention_days"] = payload.retention_days
    if payload.branding is not None:
        if payload.branding:
            enforce_branding_access(ctx.plan)
        patch_body["branding"] = payload.branding
    if payload.score_weights is not None:
        required_keys = {"kev", "epss", "cvss", "criticality", "exposure"}
        if set(payload.score_weights.keys()) != required_keys or any(
            not isinstance(v, (int, float)) or v < 0 or v > 1
            for v in payload.score_weights.values()
        ):
            raise APIv1Error(
                status.HTTP_400_BAD_REQUEST,
                "invalid_score_weights",
                "score_weights must define kev, epss, cvss, criticality, and exposure in [0, 1].",
            )
        patch_body["score_weights"] = payload.score_weights

    if not patch_body:
        raise APIv1Error(
            status.HTTP_400_BAD_REQUEST,
            "empty_update",
            "At least one setting field must be provided.",
        )

    patch_body["updated_at"] = datetime.now(timezone.utc).isoformat()
    runtime = get_cloud_runtime(request)

    try:
        updated = runtime.data_client.org_request(
            "PATCH",
            "organizations",
            access_token=caller.access_token,
            params={"id": f"eq.{ctx.org_id}"},
            body=patch_body,
        )
    except SupabaseDataAPIError as exc:
        raise APIv1Error(
            status.HTTP_403_FORBIDDEN,
            "forbidden",
            "Could not update organization settings.",
        ) from exc
    except SupabaseDataAPIUnavailable as exc:
        raise APIv1Error(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "database_unavailable",
            "Organization directory is temporarily unavailable.",
        ) from exc

    changed_fields = ",".join(sorted(k for k in patch_body if k != "updated_at"))
    record_audit_event(
        request,
        caller=caller,
        org_id=ctx.org_id,
        action="org.settings_updated",
        target=f"org:{ctx.org_id}:fields={changed_fields}",
    )

    rescored = 0
    if "score_weights" in patch_body:
        rescored = _rescore_org_findings(
            data_client=runtime.data_client,
            access_token=caller.access_token,
            org_id=ctx.org_id,
            weights=patch_body["score_weights"],
        )
    org_obj = updated[0] if updated else {"id": ctx.org_id, **patch_body}
    return {"organization": org_obj, "rescored_findings": rescored}


@router.get("/audit-log")
def list_audit_log(
    request: Request,
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = Query(default=None),
) -> dict[str, Any]:
    caller = require_authenticated_caller(request)
    ctx = require_org_context(request, caller, min_role="admin")
    offset = _decode_cursor(cursor)
    runtime = get_cloud_runtime(request)

    try:
        rows = runtime.data_client.org_request(
            "GET",
            "audit_log",
            access_token=caller.access_token,
            params={
                "select": "id,org_id,actor_id,action,target,ip,at",
                "org_id": f"eq.{ctx.org_id}",
                "order": "at.desc,id.desc",
                "limit": str(limit + 1),
                "offset": str(offset),
            },
        )
    except SupabaseDataAPIError as exc:
        raise APIv1Error(
            status.HTTP_403_FORBIDDEN,
            "forbidden",
            "Could not retrieve organization audit log.",
        ) from exc
    except SupabaseDataAPIUnavailable as exc:
        raise APIv1Error(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "database_unavailable",
            "Audit log is temporarily unavailable.",
        ) from exc

    has_more = len(rows) > limit
    page = rows[:limit]
    next_cursor = _encode_cursor(offset + limit) if has_more else None
    return {
        "audit_log": page,
        "next_cursor": next_cursor,
    }


@router.delete("/orgs/{org_id}/data")
def delete_organization_data(
    request: Request,
    org_id: str,
    payload: DeleteOrgDataRequest,
) -> dict[str, Any]:
    caller = require_authenticated_caller(request)
    ctx = require_org_context(
        request,
        caller,
        expected_org_id=org_id,
        min_role="admin",
    )

    if payload.confirm_org_name.strip() != ctx.org_name.strip():
        raise APIv1Error(
            status.HTTP_400_BAD_REQUEST,
            "confirmation_mismatch",
            "Typed confirmation must match the exact organization name.",
        )

    runtime = get_cloud_runtime(request)

    try:
        runtime.data_client.org_request(
            "DELETE",
            "projects",
            access_token=caller.access_token,
            params={"org_id": f"eq.{ctx.org_id}"},
        )
    except SupabaseDataAPIError as exc:
        raise APIv1Error(
            status.HTTP_403_FORBIDDEN,
            "forbidden",
            "Could not purge organization data.",
        ) from exc
    except SupabaseDataAPIUnavailable as exc:
        raise APIv1Error(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "database_unavailable",
            "Organization data service is temporarily unavailable.",
        ) from exc

    record_audit_event(
        request,
        caller=caller,
        org_id=ctx.org_id,
        action="org.data_deleted",
        target=f"org:{ctx.org_id}",
    )

    return {
        "deleted": True,
        "org_id": ctx.org_id,
    }
