from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID

from fastapi import Request, status

from reconmind.core.auth import AuthenticatedCaller, get_cloud_runtime, is_local_mode
from reconmind.core.errors import APIv1Error, plan_limit_error
from reconmind.supabase_data_client import (
    SupabaseDataAPIError,
    SupabaseDataAPIUnavailable,
)

ROLE_RANK: dict[str, int] = {
    "viewer": 1,
    "analyst": 2,
    "admin": 3,
}

PLAN_LIMITS: dict[str, dict[str, int | bool]] = {
    "free": {
        "scans_per_month": 3,
        "ai_calls_per_month": 10,
        "max_members": 1,
        "branding": False,
        "shared_posture_pages": False,
    },
    "pro": {
        "scans_per_month": 1_000_000,
        "ai_calls_per_month": 300,
        "max_members": 1,
        "branding": True,
        "shared_posture_pages": False,
    },
    "team": {
        "scans_per_month": 1_000_000,
        "ai_calls_per_month": 1_000_000,
        "max_members": 100,
        "branding": True,
        "shared_posture_pages": True,
    },
}


@dataclass(frozen=True)
class OrgContext:
    org_id: str
    org_name: str
    plan: str
    role: str
    caller: AuthenticatedCaller


def parse_uuid_str(raw_value: str, *, field_name: str) -> str:
    try:
        parsed = UUID(str(raw_value).strip())
    except (ValueError, AttributeError) as exc:
        raise APIv1Error(
            status.HTTP_400_BAD_REQUEST,
            "invalid_uuid",
            f"{field_name} must be a valid UUID.",
        ) from exc
    return str(parsed)


def require_org_context(
    request: Request,
    caller: AuthenticatedCaller,
    *,
    expected_org_id: str | None = None,
    min_role: str = "viewer",
) -> OrgContext:
    """Resolve X-Org-Id, verify caller membership & role under RLS."""
    if min_role not in ROLE_RANK:
        raise ValueError(f"Unknown required role: {min_role}")

    header_org_id = request.headers.get("x-org-id", "").strip()
    if not header_org_id:
        if is_local_mode(request):
            if expected_org_id is not None:
                org_id = parse_uuid_str(expected_org_id, field_name="org_id")
            else:
                org_id = request.app.state.local_runtime.data_client.ensure_default_org_id()
        else:
            raise APIv1Error(
                status.HTTP_400_BAD_REQUEST,
                "missing_org_header",
                "X-Org-Id header is required.",
            )
    else:
        org_id = parse_uuid_str(header_org_id, field_name="X-Org-Id")

    if expected_org_id is not None:
        normalized_expected = parse_uuid_str(expected_org_id, field_name="org_id")
        if org_id != normalized_expected:
            raise APIv1Error(
                status.HTTP_400_BAD_REQUEST,
                "org_header_mismatch",
                "X-Org-Id header must match the target organization ID.",
            )

    runtime = get_cloud_runtime(request)

    try:
        membership_rows = runtime.data_client.org_request(
            "GET",
            "memberships",
            access_token=caller.access_token,
            params={
                "select": "org_id,user_id,role",
                "org_id": f"eq.{org_id}",
                "user_id": f"eq.{caller.user_id}",
                "limit": "1",
            },
        )
    except SupabaseDataAPIError as exc:
        raise APIv1Error(
            status.HTTP_403_FORBIDDEN,
            "forbidden",
            "Access to the requested organization was denied.",
        ) from exc
    except SupabaseDataAPIUnavailable as exc:
        raise APIv1Error(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "database_unavailable",
            "Organization directory is temporarily unavailable.",
        ) from exc

    if not membership_rows:
        raise APIv1Error(
            status.HTTP_403_FORBIDDEN,
            "forbidden",
            "You are not a member of this organization.",
        )

    role = str(membership_rows[0].get("role", "")).strip().lower()
    if ROLE_RANK.get(role, 0) < ROLE_RANK[min_role]:
        raise APIv1Error(
            status.HTTP_403_FORBIDDEN,
            "forbidden",
            f"Role '{min_role}' or higher is required for this action.",
        )

    try:
        org_rows = runtime.data_client.org_request(
            "GET",
            "organizations",
            access_token=caller.access_token,
            params={
                "select": "id,name,plan",
                "id": f"eq.{org_id}",
                "limit": "1",
            },
        )
    except SupabaseDataAPIError as exc:
        raise APIv1Error(
            status.HTTP_403_FORBIDDEN,
            "forbidden",
            "Access to the requested organization was denied.",
        ) from exc
    except SupabaseDataAPIUnavailable as exc:
        raise APIv1Error(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "database_unavailable",
            "Organization directory is temporarily unavailable.",
        ) from exc

    if not org_rows:
        raise APIv1Error(
            status.HTTP_403_FORBIDDEN,
            "forbidden",
            "Organization not found or access denied.",
        )

    org_row = org_rows[0]
    plan = str(org_row.get("plan", "free")).strip().lower()
    if plan not in PLAN_LIMITS:
        plan = "free"

    return OrgContext(
        org_id=org_id,
        org_name=str(org_row.get("name", "")),
        plan=plan,
        role=role,
        caller=caller,
    )


def enforce_member_limit(plan: str, current_member_count: int) -> None:
    limits = PLAN_LIMITS.get(plan, PLAN_LIMITS["free"])
    max_members = int(limits["max_members"])
    if current_member_count >= max_members:
        raise plan_limit_error(
            "max_members",
            f"The {plan} plan allows up to {max_members} organization member(s).",
        )


def enforce_branding_access(plan: str) -> None:
    limits = PLAN_LIMITS.get(plan, PLAN_LIMITS["free"])
    if not bool(limits["branding"]):
        raise plan_limit_error(
            "branding",
            f"Custom branding is not available on the {plan} plan.",
        )
