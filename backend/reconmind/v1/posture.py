from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Request, status
from pydantic import BaseModel, ConfigDict, Field

from reconmind.core.audit import record_audit_event
from reconmind.core.auth import get_cloud_runtime, require_authenticated_caller
from reconmind.core.errors import APIv1Error, plan_limit_error
from reconmind.core.org_context import PLAN_LIMITS, parse_uuid_str, require_org_context
from reconmind.reporting.generator import generate_security_report

router = APIRouter(tags=["posture-and-retention"])


class CreatePostureShareRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(..., min_length=1, max_length=200)
    project_id: str | None = None
    expires_in_days: int = Field(default=14, ge=1, le=90)


@router.get("/posture/shares")
def list_posture_shares(request: Request) -> dict[str, Any]:
    caller = require_authenticated_caller(request)
    ctx = require_org_context(request, caller, min_role="viewer")
    runtime = get_cloud_runtime(request)

    rows = runtime.data_client.org_request(
        "GET",
        "posture_shares",
        access_token=caller.access_token,
        params={
            "select": (
                "id,org_id,project_id,share_token,title,snapshot,"
                "expires_at,revoked_at,created_by,created_at"
            ),
            "org_id": f"eq.{ctx.org_id}",
            "order": "created_at.desc",
        },
    )
    return {"shares": rows}


@router.post("/posture/shares", status_code=status.HTTP_201_CREATED)
def create_posture_share(
    request: Request,
    payload: CreatePostureShareRequest,
) -> dict[str, Any]:
    caller = require_authenticated_caller(request)
    ctx = require_org_context(request, caller, min_role="analyst")

    limits = PLAN_LIMITS.get(ctx.plan, PLAN_LIMITS["free"])
    if not bool(limits.get("shared_posture_pages", False)):
        raise plan_limit_error(
            "shared_posture_pages",
            f"Public executive posture shares require the team plan (current plan: {ctx.plan}).",
        )

    runtime = get_cloud_runtime(request)
    norm_project_id: str | None = None
    project_obj: dict[str, Any] | None = None
    if payload.project_id:
        norm_project_id = parse_uuid_str(payload.project_id, field_name="project_id")
        projs = runtime.data_client.org_request(
            "GET",
            "projects",
            access_token=caller.access_token,
            params={
                "select": "id,name",
                "id": f"eq.{norm_project_id}",
                "org_id": f"eq.{ctx.org_id}",
                "limit": "1",
            },
        )
        if not projs:
            raise APIv1Error(status.HTTP_404_NOT_FOUND, "not_found", "Project was not found.")
        project_obj = projs[0]

    f_params: dict[str, str] = {
        "select": "id,asset_id,title,severity,status,priority_score,in_kev,epss,cve_ids,techniques",
        "org_id": f"eq.{ctx.org_id}",
    }
    if norm_project_id:
        f_params["project_id"] = f"eq.{norm_project_id}"

    findings = runtime.data_client.org_request(
        "GET",
        "findings",
        access_token=caller.access_token,
        params=f_params,
    )
    assets = runtime.data_client.org_request(
        "GET",
        "assets",
        access_token=caller.access_token,
        params={"select": "id,criticality,exposure", "org_id": f"eq.{ctx.org_id}"},
    )

    exec_summary = generate_security_report(
        org={"id": ctx.org_id, "name": ctx.org_name},
        project=project_obj,
        assets=assets,
        findings=findings,
        report_type="executive",
        output_format="markdown",
        use_branding=False,
    )

    # Sanitized snapshot contains ONLY aggregate posture metrics — zero internal host IPs
    snapshot = {
        "organization": ctx.org_name,
        "scope": project_obj["name"] if project_obj else "All Projects",
        "summary": exec_summary["summary"],
        **exec_summary["metadata"],
    }

    now = datetime.now(timezone.utc)
    expires_at = (now + timedelta(days=payload.expires_in_days)).isoformat()
    share_token = secrets.token_urlsafe(32)

    created = runtime.data_client.org_request(
        "POST",
        "posture_shares",
        access_token=caller.access_token,
        body={
            "org_id": ctx.org_id,
            "project_id": norm_project_id,
            "share_token": share_token,
            "title": payload.title.strip(),
            "snapshot": snapshot,
            "expires_at": expires_at,
            "revoked_at": None,
            "created_by": caller.user_id,
        },
    )[0]

    record_audit_event(
        request,
        caller=caller,
        org_id=ctx.org_id,
        action="posture.share_created",
        target=f"share:{created['id']}",
    )

    return {
        "share": created,
        "public_path": f"/api/v1/public/posture/{share_token}",
    }


@router.delete("/posture/shares/{share_id}")
def revoke_posture_share(request: Request, share_id: str) -> dict[str, Any]:
    caller = require_authenticated_caller(request)
    ctx = require_org_context(request, caller, min_role="analyst")
    sid = parse_uuid_str(share_id, field_name="share_id")
    runtime = get_cloud_runtime(request)

    now_iso = datetime.now(timezone.utc).isoformat()
    updated = runtime.data_client.org_request(
        "PATCH",
        "posture_shares",
        access_token=caller.access_token,
        params={"id": f"eq.{sid}", "org_id": f"eq.{ctx.org_id}"},
        body={"revoked_at": now_iso},
    )
    if not updated:
        raise APIv1Error(status.HTTP_404_NOT_FOUND, "not_found", "Posture share was not found.")

    record_audit_event(
        request,
        caller=caller,
        org_id=ctx.org_id,
        action="posture.share_revoked",
        target=f"share:{sid}",
    )
    return {"revoked": True, "share": updated[0]}


@router.get("/public/posture/{share_token}")
def get_public_posture(request: Request, share_token: str) -> dict[str, Any]:
    token = share_token.strip()
    if len(token) < 24:
        raise APIv1Error(status.HTTP_404_NOT_FOUND, "not_found", "Posture share not found.")

    runtime = get_cloud_runtime(request)
    anon_key = getattr(runtime.data_client, "anon_key", "") or ""
    result = runtime.data_client.rpc(
        "get_public_posture_share",
        access_token=anon_key,
        body={"p_token": token},
    )
    if not result:
        raise APIv1Error(
            status.HTTP_404_NOT_FOUND,
            "not_found",
            "Posture share was not found, has been revoked, or has expired.",
        )
    return {"posture": result}


@router.post("/orgs/{org_id}/retention/sweep")
def run_retention_sweep(request: Request, org_id: str) -> dict[str, Any]:
    caller = require_authenticated_caller(request)
    ctx = require_org_context(
        request,
        caller,
        expected_org_id=org_id,
        min_role="admin",
    )
    runtime = get_cloud_runtime(request)

    orgs = runtime.data_client.org_request(
        "GET",
        "organizations",
        access_token=caller.access_token,
        params={"select": "id,retention_days", "id": f"eq.{ctx.org_id}", "limit": "1"},
    )
    retention_days = int(orgs[0].get("retention_days") or 30) if orgs else 30
    cutoff_iso = (datetime.now(timezone.utc) - timedelta(days=retention_days)).isoformat()

    deleted_scans = runtime.data_client.org_request(
        "DELETE",
        "scans",
        access_token=caller.access_token,
        params={"org_id": f"eq.{ctx.org_id}", "created_at": f"lt.{cutoff_iso}"},
    )
    deleted_threads = runtime.data_client.org_request(
        "DELETE",
        "ai_threads",
        access_token=caller.access_token,
        params={"org_id": f"eq.{ctx.org_id}", "updated_at": f"lt.{cutoff_iso}"},
    )
    deleted_reports = runtime.data_client.org_request(
        "DELETE",
        "reports",
        access_token=caller.access_token,
        params={"org_id": f"eq.{ctx.org_id}", "created_at": f"lt.{cutoff_iso}"},
    )

    counts = {
        "scans_purged": len(deleted_scans),
        "threads_purged": len(deleted_threads),
        "reports_purged": len(deleted_reports),
    }
    record_audit_event(
        request,
        caller=caller,
        org_id=ctx.org_id,
        action="org.retention_sweep",
        target=f"org:{ctx.org_id}:days={retention_days}:purged={sum(counts.values())}",
    )

    return {
        "org_id": ctx.org_id,
        "retention_days": retention_days,
        "cutoff": cutoff_iso,
        **counts,
    }
