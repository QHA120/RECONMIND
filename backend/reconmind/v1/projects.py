from __future__ import annotations

import base64
from typing import Any

from fastapi import APIRouter, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field, field_validator

from reconmind.core.audit import record_audit_event
from reconmind.core.auth import get_cloud_runtime, require_authenticated_caller
from reconmind.core.errors import APIv1Error
from reconmind.core.org_context import require_org_context
from reconmind.supabase_data_client import (
    SupabaseDataAPIError,
    SupabaseDataAPIUnavailable,
)

router = APIRouter(tags=["projects"])


class CreateProjectRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=1, max_length=120)
    description: str = Field(default="", max_length=2000)

    @field_validator("name")
    @classmethod
    def _strip_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Project name cannot be blank.")
        return cleaned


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


@router.get("/projects")
def list_projects(
    request: Request,
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = Query(default=None),
) -> dict[str, Any]:
    caller = require_authenticated_caller(request)
    ctx = require_org_context(request, caller, min_role="viewer")
    offset = _decode_cursor(cursor)
    runtime = get_cloud_runtime(request)

    try:
        rows = runtime.data_client.org_request(
            "GET",
            "projects",
            access_token=caller.access_token,
            params={
                "select": "id,org_id,name,description,created_by,created_at,updated_at",
                "org_id": f"eq.{ctx.org_id}",
                "order": "created_at.desc,id.desc",
                "limit": str(limit + 1),
                "offset": str(offset),
            },
        )
    except SupabaseDataAPIError as exc:
        raise APIv1Error(
            status.HTTP_403_FORBIDDEN,
            "forbidden",
            "Could not list organization projects.",
        ) from exc
    except SupabaseDataAPIUnavailable as exc:
        raise APIv1Error(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "database_unavailable",
            "Projects service is temporarily unavailable.",
        ) from exc

    has_more = len(rows) > limit
    page = rows[:limit]
    next_cursor = _encode_cursor(offset + limit) if has_more else None
    return {
        "projects": page,
        "next_cursor": next_cursor,
    }


@router.post("/projects", status_code=status.HTTP_201_CREATED)
def create_project(
    request: Request,
    payload: CreateProjectRequest,
) -> dict[str, Any]:
    caller = require_authenticated_caller(request)
    ctx = require_org_context(request, caller, min_role="analyst")
    runtime = get_cloud_runtime(request)

    try:
        created = runtime.data_client.org_request(
            "POST",
            "projects",
            access_token=caller.access_token,
            body={
                "org_id": ctx.org_id,
                "name": payload.name,
                "description": payload.description.strip(),
                "created_by": caller.user_id,
            },
        )
    except SupabaseDataAPIError as exc:
        if exc.code == "23505" or exc.status_code == 409:
            raise APIv1Error(
                status.HTTP_409_CONFLICT,
                "project_exists",
                "A project with that name already exists in this organization.",
            ) from exc
        raise APIv1Error(
            status.HTTP_403_FORBIDDEN,
            "forbidden",
            "Could not create project.",
        ) from exc
    except SupabaseDataAPIUnavailable as exc:
        raise APIv1Error(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "database_unavailable",
            "Projects service is temporarily unavailable.",
        ) from exc

    project = created[0] if created else {
        "org_id": ctx.org_id,
        "name": payload.name,
        "description": payload.description.strip(),
    }
    project_id = project.get("id", "unknown")

    record_audit_event(
        request,
        caller=caller,
        org_id=ctx.org_id,
        action="project.created",
        target=f"project:{project_id}",
    )

    return {"project": project}
