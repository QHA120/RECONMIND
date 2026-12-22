from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from fastapi import APIRouter, Request, status
from pydantic import BaseModel, ConfigDict

from reconmind.core.audit import record_audit_event
from reconmind.core.auth import get_cloud_runtime, require_authenticated_caller
from reconmind.core.errors import APIv1Error
from reconmind.core.org_context import PLAN_LIMITS, parse_uuid_str, require_org_context

router = APIRouter(tags=["billing"])


class CheckoutRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    plan: Literal["free", "pro", "team"]


def _current_period() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m")


def _apply_org_plan(
    *,
    data_client: Any,
    access_token: str,
    org_id: str,
    plan: str,
    sub_status: str = "active",
    stripe_customer_id: str | None = None,
    stripe_subscription_id: str | None = None,
) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()
    period_end = (now + timedelta(days=30)).isoformat()

    data_client.org_request(
        "PATCH",
        "organizations",
        access_token=access_token,
        params={"id": f"eq.{org_id}"},
        body={"plan": plan, "updated_at": now_iso},
    )

    existing = data_client.org_request(
        "GET",
        "subscriptions",
        access_token=access_token,
        params={"select": "org_id", "org_id": f"eq.{org_id}", "limit": "1"},
    )
    sub_payload: dict[str, Any] = {
        "plan": plan,
        "status": sub_status,
        "current_period_start": now_iso,
        "current_period_end": period_end,
        "updated_at": now_iso,
    }
    if stripe_customer_id is not None:
        sub_payload["stripe_customer_id"] = stripe_customer_id
    if stripe_subscription_id is not None:
        sub_payload["stripe_subscription_id"] = stripe_subscription_id

    if existing:
        rows = data_client.org_request(
            "PATCH",
            "subscriptions",
            access_token=access_token,
            params={"org_id": f"eq.{org_id}"},
            body=sub_payload,
        )
    else:
        rows = data_client.org_request(
            "POST",
            "subscriptions",
            access_token=access_token,
            body={"org_id": org_id, **sub_payload},
        )
    return rows[0] if rows else {"org_id": org_id, **sub_payload}


@router.get("/billing/subscription")
def get_subscription(request: Request) -> dict[str, Any]:
    caller = require_authenticated_caller(request)
    ctx = require_org_context(request, caller, min_role="viewer")
    runtime = get_cloud_runtime(request)
    period = _current_period()

    subs = runtime.data_client.org_request(
        "GET",
        "subscriptions",
        access_token=caller.access_token,
        params={
            "select": (
                "org_id,plan,stripe_customer_id,stripe_subscription_id,"
                "status,current_period_start,current_period_end,updated_at"
            ),
            "org_id": f"eq.{ctx.org_id}",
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
            "period": f"eq.{period}",
            "limit": "1",
        },
    )
    members = runtime.data_client.org_request(
        "GET",
        "memberships",
        access_token=caller.access_token,
        params={"select": "user_id", "org_id": f"eq.{ctx.org_id}"},
    )

    usage = usage_rows[0] if usage_rows else {"period": period, "scans_used": 0, "ai_calls_used": 0}
    sub = subs[0] if subs else {"org_id": ctx.org_id, "plan": ctx.plan, "status": "active"}
    return {
        "org_id": ctx.org_id,
        "plan": ctx.plan,
        "limits": PLAN_LIMITS.get(ctx.plan, PLAN_LIMITS["free"]),
        "subscription": sub,
        "usage": {
            "period": period,
            "scans_used": int(usage.get("scans_used", 0)),
            "ai_calls_used": int(usage.get("ai_calls_used", 0)),
            "members_used": len(members),
        },
    }


@router.post("/billing/checkout")
def checkout_plan(
    request: Request,
    payload: CheckoutRequest,
) -> dict[str, Any]:
    caller = require_authenticated_caller(request)
    ctx = require_org_context(request, caller, min_role="admin")
    runtime = get_cloud_runtime(request)

    sub = _apply_org_plan(
        data_client=runtime.data_client,
        access_token=caller.access_token,
        org_id=ctx.org_id,
        plan=payload.plan,
        sub_status="active",
    )

    record_audit_event(
        request,
        caller=caller,
        org_id=ctx.org_id,
        action="billing.plan_updated",
        target=f"org:{ctx.org_id}:plan={payload.plan}",
    )

    return {
        "org_id": ctx.org_id,
        "plan": payload.plan,
        "limits": PLAN_LIMITS[payload.plan],
        "subscription": sub,
    }


def _verify_stripe_signature(raw_body: bytes, sig_header: str, secret: str) -> None:
    parts: dict[str, str] = {}
    for item in sig_header.split(","):
        if "=" in item:
            k, v = item.strip().split("=", 1)
            parts[k] = v

    ts_raw = parts.get("t", "")
    v1_sig = parts.get("v1", "")
    if not ts_raw.isdigit() or not v1_sig:
        raise APIv1Error(
            status.HTTP_400_BAD_REQUEST,
            "invalid_signature",
            "Missing or malformed Stripe-Signature header.",
        )

    if abs(time.time() - int(ts_raw)) > 300:
        raise APIv1Error(
            status.HTTP_400_BAD_REQUEST,
            "invalid_signature",
            "Stripe webhook timestamp outside tolerance window.",
        )

    signed_payload = f"{ts_raw}.".encode() + raw_body
    expected = hmac.new(
        secret.encode("utf-8"),
        signed_payload,
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(expected, v1_sig):
        raise APIv1Error(
            status.HTTP_400_BAD_REQUEST,
            "invalid_signature",
            "Stripe webhook signature verification failed.",
        )


@router.post("/billing/webhook")
async def stripe_webhook(request: Request) -> dict[str, Any]:
    raw_body = await request.body()
    webhook_secret = os.environ.get("STRIPE_WEBHOOK_SECRET", "").strip()
    if webhook_secret:
        sig_header = request.headers.get("stripe-signature", "")
        _verify_stripe_signature(raw_body, sig_header, webhook_secret)

    try:
        event = json.loads(raw_body.decode("utf-8"))
    except Exception as exc:
        raise APIv1Error(
            status.HTTP_400_BAD_REQUEST,
            "invalid_payload",
            "Webhook payload must be valid JSON.",
        ) from exc

    if not isinstance(event, dict):
        raise APIv1Error(
            status.HTTP_400_BAD_REQUEST,
            "invalid_payload",
            "Webhook payload must be a JSON object.",
        )

    event_type = str(event.get("type") or "")
    data_obj = (event.get("data") or {}).get("object") or {}
    metadata = data_obj.get("metadata") or {}
    raw_org_id = str(metadata.get("org_id") or "").strip()

    if raw_org_id:
        org_id = parse_uuid_str(raw_org_id, field_name="org_id")
        runtime = get_cloud_runtime(request)
        admin_token = os.environ.get("SUPABASE_SERVICE_ROLE_KEY", "").strip()
        if not admin_token:
            auth_hdr = request.headers.get("authorization", "")
            if auth_hdr.lower().startswith("bearer "):
                admin_token = auth_hdr.split(None, 1)[1].strip()

        if admin_token:
            if event_type in {
                "checkout.session.completed",
                "customer.subscription.updated",
            }:
                target_plan = str(metadata.get("plan") or "pro").strip().lower()
                if target_plan not in PLAN_LIMITS:
                    target_plan = "pro"
                _apply_org_plan(
                    data_client=runtime.data_client,
                    access_token=admin_token,
                    org_id=org_id,
                    plan=target_plan,
                    sub_status="active",
                    stripe_customer_id=data_obj.get("customer"),
                    stripe_subscription_id=data_obj.get("subscription") or data_obj.get("id"),
                )
            elif event_type == "customer.subscription.deleted":
                _apply_org_plan(
                    data_client=runtime.data_client,
                    access_token=admin_token,
                    org_id=org_id,
                    plan="free",
                    sub_status="canceled",
                )

    return {"received": True, "event_type": event_type}
