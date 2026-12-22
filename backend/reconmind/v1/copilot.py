from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field

from reconmind.copilot.service import (
    enforce_and_increment_ai_quota,
    run_grounded_copilot_turn,
)
from reconmind.core.audit import record_audit_event
from reconmind.core.auth import get_cloud_runtime, require_authenticated_caller
from reconmind.core.errors import APIv1Error
from reconmind.core.org_context import parse_uuid_str, require_org_context
from reconmind.supabase_data_client import (
    SupabaseDataAPIError,
    SupabaseDataAPIUnavailable,
)

router = APIRouter(tags=["ai-copilot"])


class CreateThreadRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(..., min_length=1, max_length=200)
    project_id: str | None = None


class CopilotChatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    message: str = Field(..., min_length=1, max_length=4000)
    thread_id: str | None = None
    project_id: str | None = None


@router.get("/ai/threads")
def list_ai_threads(
    request: Request,
    project_id: str | None = Query(default=None),
    limit: int = Query(default=30, ge=1, le=100),
) -> dict[str, Any]:
    caller = require_authenticated_caller(request)
    ctx = require_org_context(request, caller, min_role="viewer")
    runtime = get_cloud_runtime(request)

    params: dict[str, str] = {
        "select": "id,org_id,project_id,title,ai_mode,created_by,created_at,updated_at",
        "org_id": f"eq.{ctx.org_id}",
        "order": "updated_at.desc",
        "limit": str(limit),
    }
    if project_id:
        params["project_id"] = f"eq.{parse_uuid_str(project_id, field_name='project_id')}"

    try:
        rows = runtime.data_client.org_request(
            "GET",
            "ai_threads",
            access_token=caller.access_token,
            params=params,
        )
    except SupabaseDataAPIError as exc:
        raise APIv1Error(
            status.HTTP_403_FORBIDDEN, "forbidden", "Could not list AI threads."
        ) from exc
    except SupabaseDataAPIUnavailable as exc:
        raise APIv1Error(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "database_unavailable",
            "AI thread store is temporarily unavailable.",
        ) from exc

    return {"threads": rows}


@router.post("/ai/threads", status_code=status.HTTP_201_CREATED)
def create_ai_thread(
    request: Request,
    payload: CreateThreadRequest,
) -> dict[str, Any]:
    caller = require_authenticated_caller(request)
    ctx = require_org_context(request, caller, min_role="analyst")
    runtime = get_cloud_runtime(request)

    org_rows = runtime.data_client.org_request(
        "GET",
        "organizations",
        access_token=caller.access_token,
        params={"select": "id,ai_mode", "id": f"eq.{ctx.org_id}", "limit": "1"},
    )
    ai_mode = str(org_rows[0].get("ai_mode") or "redacted") if org_rows else "redacted"
    if ai_mode == "off":
        raise APIv1Error(
            status.HTTP_403_FORBIDDEN,
            "ai_disabled",
            "AI Copilot is disabled by organization policy (ai_mode = off).",
        )

    norm_project_id = (
        parse_uuid_str(payload.project_id, field_name="project_id") if payload.project_id else None
    )
    created = runtime.data_client.org_request(
        "POST",
        "ai_threads",
        access_token=caller.access_token,
        body={
            "org_id": ctx.org_id,
            "project_id": norm_project_id,
            "title": payload.title.strip(),
            "ai_mode": ai_mode,
            "created_by": caller.user_id,
        },
    )
    return {"thread": created[0]}


@router.get("/ai/threads/{thread_id}")
def get_ai_thread(request: Request, thread_id: str) -> dict[str, Any]:
    caller = require_authenticated_caller(request)
    ctx = require_org_context(request, caller, min_role="viewer")
    tid = parse_uuid_str(thread_id, field_name="thread_id")
    runtime = get_cloud_runtime(request)

    threads = runtime.data_client.org_request(
        "GET",
        "ai_threads",
        access_token=caller.access_token,
        params={
            "select": "id,org_id,project_id,title,ai_mode,created_by,created_at,updated_at",
            "id": f"eq.{tid}",
            "org_id": f"eq.{ctx.org_id}",
            "limit": "1",
        },
    )
    if not threads:
        raise APIv1Error(status.HTTP_404_NOT_FOUND, "not_found", "AI thread was not found.")

    messages = runtime.data_client.org_request(
        "GET",
        "ai_messages",
        access_token=caller.access_token,
        params={
            "select": "id,role,content,citations,model_provider,created_at",
            "org_id": f"eq.{ctx.org_id}",
            "thread_id": f"eq.{tid}",
            "order": "created_at.asc",
        },
    )
    return {"thread": threads[0], "messages": messages}


@router.post("/ai/chat")
def copilot_chat(
    request: Request,
    payload: CopilotChatRequest,
) -> dict[str, Any]:
    caller = require_authenticated_caller(request)
    ctx = require_org_context(request, caller, min_role="analyst")
    runtime = get_cloud_runtime(request)

    org_rows = runtime.data_client.org_request(
        "GET",
        "organizations",
        access_token=caller.access_token,
        params={"select": "id,name,plan,ai_mode", "id": f"eq.{ctx.org_id}", "limit": "1"},
    )
    org_obj = org_rows[0] if org_rows else {"name": ctx.org_name, "ai_mode": "redacted"}
    ai_mode = str(org_obj.get("ai_mode") or "redacted").strip().lower()
    if ai_mode == "off":
        raise APIv1Error(
            status.HTTP_403_FORBIDDEN,
            "ai_disabled",
            "AI Copilot is disabled by organization policy (ai_mode = off).",
        )

    norm_project_id = (
        parse_uuid_str(payload.project_id, field_name="project_id") if payload.project_id else None
    )

    thread_obj: dict[str, Any]
    if payload.thread_id:
        tid = parse_uuid_str(payload.thread_id, field_name="thread_id")
        existing = runtime.data_client.org_request(
            "GET",
            "ai_threads",
            access_token=caller.access_token,
            params={
                "select": "id,org_id,project_id,title,ai_mode,created_at,updated_at",
                "id": f"eq.{tid}",
                "org_id": f"eq.{ctx.org_id}",
                "limit": "1",
            },
        )
        if not existing:
            raise APIv1Error(status.HTTP_404_NOT_FOUND, "not_found", "AI thread was not found.")
        thread_obj = existing[0]
        if not norm_project_id and thread_obj.get("project_id"):
            norm_project_id = str(thread_obj["project_id"])
    else:
        title_snippet = payload.message.strip()[:72]
        created_thread = runtime.data_client.org_request(
            "POST",
            "ai_threads",
            access_token=caller.access_token,
            body={
                "org_id": ctx.org_id,
                "project_id": norm_project_id,
                "title": title_snippet,
                "ai_mode": ai_mode,
                "created_by": caller.user_id,
            },
        )
        thread_obj = created_thread[0]

    # Enforce plan AI call quota & increment counter
    ai_calls_used = enforce_and_increment_ai_quota(
        data_client=runtime.data_client,
        access_token=caller.access_token,
        org_id=ctx.org_id,
        plan=ctx.plan,
    )

    f_params: dict[str, str] = {
        "select": "id,asset_id,title,port,protocol,service,cve_ids,cwe_ids,"
        "cvss,severity,status,priority_score,in_kev,epss,techniques,category",
        "org_id": f"eq.{ctx.org_id}",
        "status": "eq.open",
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

    result = run_grounded_copilot_turn(
        org_name=str(org_obj.get("name") or ctx.org_name),
        ai_mode=ai_mode,
        question=payload.message,
        findings=findings,
        assets=assets,
    )

    now_iso = datetime.now(timezone.utc).isoformat()
    user_msg = runtime.data_client.org_request(
        "POST",
        "ai_messages",
        access_token=caller.access_token,
        body={
            "org_id": ctx.org_id,
            "thread_id": thread_obj["id"],
            "role": "user",
            "content": payload.message.strip(),
            "redacted_prompt": result["redacted_prompt"],
            "citations": [],
            "model_provider": None,
            "created_by": caller.user_id,
        },
    )[0]

    assistant_msg = runtime.data_client.org_request(
        "POST",
        "ai_messages",
        access_token=caller.access_token,
        body={
            "org_id": ctx.org_id,
            "thread_id": thread_obj["id"],
            "role": "assistant",
            "content": result["answer"],
            "redacted_prompt": None,
            "citations": result["citations"],
            "model_provider": result["provider"],
            "created_by": None,
        },
    )[0]

    runtime.data_client.org_request(
        "PATCH",
        "ai_threads",
        access_token=caller.access_token,
        params={"id": f"eq.{thread_obj['id']}"},
        body={"updated_at": now_iso, "ai_mode": ai_mode},
    )

    record_audit_event(
        request,
        caller=caller,
        org_id=ctx.org_id,
        action="ai.chat_completed",
        target=f"thread:{thread_obj['id']}:mode={ai_mode}",
    )

    return {
        "thread": thread_obj,
        "user_message": user_msg,
        "assistant_message": assistant_msg,
        "ai_mode": ai_mode,
        "ai_calls_used": ai_calls_used,
    }
