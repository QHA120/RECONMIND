from __future__ import annotations

from fastapi import Request, status

from reconmind.core.auth import AuthenticatedCaller, get_cloud_runtime
from reconmind.core.errors import APIv1Error
from reconmind.core.rate_limit import client_ip_from_request
from reconmind.supabase_data_client import (
    SupabaseDataAPIError,
    SupabaseDataAPIUnavailable,
)


def record_audit_event(
    request: Request,
    *,
    caller: AuthenticatedCaller,
    org_id: str,
    action: str,
    target: str,
) -> None:
    """Write an append-only audit_log row under the caller's RLS session."""
    runtime = get_cloud_runtime(request)
    ip = client_ip_from_request(request)

    try:
        runtime.data_client.org_request(
            "POST",
            "audit_log",
            access_token=caller.access_token,
            body={
                "org_id": org_id,
                "actor_id": caller.user_id,
                "action": action[:120],
                "target": target[:240],
                "ip": ip,
            },
        )
    except SupabaseDataAPIError as exc:
        raise APIv1Error(
            status.HTTP_403_FORBIDDEN,
            "audit_denied",
            "Could not record security audit event.",
        ) from exc
    except SupabaseDataAPIUnavailable as exc:
        raise APIv1Error(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "database_unavailable",
            "Audit logging service is temporarily unavailable.",
        ) from exc
