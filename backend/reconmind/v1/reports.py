from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Query, Request, status
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict

from reconmind.core.audit import record_audit_event
from reconmind.core.auth import get_runtime, require_authenticated_caller
from reconmind.core.errors import APIv1Error
from reconmind.core.org_context import PLAN_LIMITS, parse_uuid_str, require_org_context
from reconmind.reporting.generator import generate_security_report

router = APIRouter(tags=["reports"])


class GenerateReportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    report_type: Literal["executive", "technical"] = "executive"
    format: Literal["markdown", "html", "json"] = "markdown"
    project_id: str | None = None


@router.get("/reports")
def list_reports(
    request: Request,
    project_id: str | None = Query(default=None),
    limit: int = Query(default=30, ge=1, le=100),
) -> dict[str, Any]:
    caller = require_authenticated_caller(request)
    ctx = require_org_context(request, caller, min_role="viewer")
    runtime = get_runtime(request)

    params: dict[str, str] = {
        "select": "id,org_id,project_id,report_type,title,format,"
        "summary,metadata,created_by,created_at",
        "org_id": f"eq.{ctx.org_id}",
        "order": "created_at.desc",
        "limit": str(limit),
    }
    if project_id:
        params["project_id"] = f"eq.{parse_uuid_str(project_id, field_name='project_id')}"

    rows = runtime.data_client.org_request(
        "GET",
        "reports",
        access_token=caller.access_token,
        params=params,
    )
    return {"reports": rows}


@router.post("/reports/generate", status_code=status.HTTP_201_CREATED)
def generate_report_v1(
    request: Request,
    payload: GenerateReportRequest,
) -> dict[str, Any]:
    caller = require_authenticated_caller(request)
    ctx = require_org_context(request, caller, min_role="analyst")
    runtime = get_runtime(request)

    org_rows = runtime.data_client.org_request(
        "GET",
        "organizations",
        access_token=caller.access_token,
        params={"select": "id,name,plan,branding", "id": f"eq.{ctx.org_id}", "limit": "1"},
    )
    org_obj = org_rows[0] if org_rows else {"id": ctx.org_id, "name": ctx.org_name, "branding": {}}

    project_obj: dict[str, Any] | None = None
    norm_project_id: str | None = None
    if payload.project_id:
        norm_project_id = parse_uuid_str(payload.project_id, field_name="project_id")
        proj_rows = runtime.data_client.org_request(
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
        if not proj_rows:
            raise APIv1Error(status.HTTP_404_NOT_FOUND, "not_found", "Project was not found.")
        project_obj = proj_rows[0]

    f_params: dict[str, str] = {
        "select": "id,asset_id,title,port,protocol,service,cve_ids,cwe_ids,cvss,severity,"
        "status,priority_score,score_breakdown,in_kev,epss,techniques,category",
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
        params={
            "select": "id,ip,hostname,os,criticality,exposure",
            "org_id": f"eq.{ctx.org_id}",
        },
    )

    use_branding = bool(PLAN_LIMITS.get(ctx.plan, PLAN_LIMITS["free"]).get("branding", False))
    rendered = generate_security_report(
        org=org_obj,
        project=project_obj,
        assets=assets,
        findings=findings,
        report_type=payload.report_type,
        output_format=payload.format,
        use_branding=use_branding,
    )

    saved = runtime.data_client.org_request(
        "POST",
        "reports",
        access_token=caller.access_token,
        body={
            "org_id": ctx.org_id,
            "project_id": norm_project_id,
            "report_type": rendered["report_type"],
            "title": rendered["title"],
            "format": rendered["format"],
            "summary": rendered["summary"],
            "content": rendered["content"],
            "metadata": rendered["metadata"],
            "created_by": caller.user_id,
        },
    )[0]

    record_audit_event(
        request,
        caller=caller,
        org_id=ctx.org_id,
        action="report.generated",
        target=f"report:{saved['id']}:type={payload.report_type}:fmt={payload.format}",
    )

    return {"report": saved}


@router.get("/reports/{report_id}")
def get_report(request: Request, report_id: str) -> dict[str, Any]:
    caller = require_authenticated_caller(request)
    ctx = require_org_context(request, caller, min_role="viewer")
    rid = parse_uuid_str(report_id, field_name="report_id")
    runtime = get_runtime(request)

    rows = runtime.data_client.org_request(
        "GET",
        "reports",
        access_token=caller.access_token,
        params={
            "select": "*",
            "id": f"eq.{rid}",
            "org_id": f"eq.{ctx.org_id}",
            "limit": "1",
        },
    )
    if not rows:
        raise APIv1Error(status.HTTP_404_NOT_FOUND, "not_found", "Report was not found.")
    return {"report": rows[0]}


@router.get("/reports/{report_id}/download")
def download_report(request: Request, report_id: str) -> Response:
    caller = require_authenticated_caller(request)
    ctx = require_org_context(request, caller, min_role="viewer")
    rid = parse_uuid_str(report_id, field_name="report_id")
    runtime = get_runtime(request)

    rows = runtime.data_client.org_request(
        "GET",
        "reports",
        access_token=caller.access_token,
        params={
            "select": "id,report_type,format,content",
            "id": f"eq.{rid}",
            "org_id": f"eq.{ctx.org_id}",
            "limit": "1",
        },
    )
    if not rows:
        raise APIv1Error(status.HTTP_404_NOT_FOUND, "not_found", "Report was not found.")

    rep = rows[0]
    fmt = str(rep.get("format") or "markdown")
    media_type = {
        "markdown": "text/markdown; charset=utf-8",
        "html": "text/html; charset=utf-8",
        "json": "application/json; charset=utf-8",
    }.get(fmt, "text/plain; charset=utf-8")
    ext = {"markdown": "md", "html": "html", "json": "json"}.get(fmt, "txt")
    raw_report_type = str(rep.get("report_type") or "")
    safe_report_type = (
        raw_report_type if raw_report_type in {"executive", "technical"} else "report"
    )
    filename = f"reconmind-{safe_report_type}-{rid[:8]}.{ext}"

    return Response(
        content=str(rep.get("content") or ""),
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
