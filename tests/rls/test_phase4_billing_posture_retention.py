from __future__ import annotations

import hashlib
import hmac
import json
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
from reconmind.api import create_app
from reconmind.auth import InvalidAccessToken, VerifiedUser
from reconmind.supabase_data_client import SupabaseDataAPIError

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES = REPO_ROOT / "tests/fixtures"
MIGRATION_P4 = REPO_ROOT / "supabase/migrations/202612100005_phase4_billing_posture_shares.sql"
ROLLBACK_P4 = (
    REPO_ROOT / "supabase/migrations/rollbacks/202612100005_phase4_billing_posture_shares_down.sql"
)

USER_A_ADMIN = "11111111-1111-4111-8111-111111111111"
USER_B_ADMIN = "44444444-4444-4444-8444-444444444444"

TOKENS: dict[str, tuple[str, str]] = {
    "token-a-admin": (USER_A_ADMIN, "admin@orga.test"),
    "token-b-admin": (USER_B_ADMIN, "admin@orgb.test"),
}


class FakeJWTVerifier:
    def verify_access_token(self, token: str) -> VerifiedUser:
        if token not in TOKENS:
            raise InvalidAccessToken("Invalid token")
        uid, email = TOKENS[token]
        return VerifiedUser(
            user_id=uid,
            claims={"sub": uid, "email": email},
            user={"id": uid, "email": email},
        )


class Phase4FakeRLSDatabase:
    def __init__(self) -> None:
        self.anon_key = "fake-anon-key"
        self.tables: dict[str, list[dict[str, Any]]] = {
            "organizations": [],
            "memberships": [],
            "projects": [],
            "subscriptions": [],
            "usage_counters": [],
            "audit_log": [],
            "scans": [],
            "import_jobs": [],
            "assets": [],
            "findings": [],
            "finding_events": [],
            "enrichment_cache": [],
            "ai_threads": [],
            "ai_messages": [],
            "reports": [],
            "posture_shares": [],
        }
        self._seq = 0

    def _caller_id(self, access_token: str) -> str:
        if access_token == "service-role-secret":
            return "service-role"
        if access_token not in TOKENS:
            raise SupabaseDataAPIError(401, "PGRST301")
        return TOKENS[access_token][0]

    def _is_member(self, user_id: str, org_id: str) -> bool:
        if user_id == "service-role":
            return True
        return any(
            r["org_id"] == org_id and r["user_id"] == user_id for r in self.tables["memberships"]
        )

    def _has_role(self, user_id: str, org_id: str, roles: set[str]) -> bool:
        if user_id == "service-role":
            return True
        return any(
            r["org_id"] == org_id and r["user_id"] == user_id and r["role"] in roles
            for r in self.tables["memberships"]
        )

    def _can_select(self, table: str, user_id: str, row: dict[str, Any]) -> bool:
        if table == "enrichment_cache":
            return True
        if table == "organizations":
            return self._is_member(user_id, row["id"]) or row.get("created_by") == user_id
        if table == "audit_log":
            return self._has_role(user_id, row["org_id"], {"admin"})
        return self._is_member(user_id, row["org_id"])

    def _can_write(self, table: str, user_id: str, row: dict[str, Any]) -> bool:
        if table == "enrichment_cache":
            return True
        if table in {"organizations", "memberships", "subscriptions"}:
            oid = row["id"] if table == "organizations" else row["org_id"]
            return self._has_role(user_id, oid, {"admin"})
        if table == "audit_log":
            return self._is_member(user_id, row["org_id"]) and row.get("actor_id") == user_id
        return self._has_role(user_id, row["org_id"], {"admin", "analyst"})

    def _matches_params(self, row: dict[str, Any], params: dict[str, str] | None) -> bool:
        if not params:
            return True
        for key, expr in params.items():
            if key in {"select", "order", "limit", "offset"}:
                continue
            if expr.startswith("eq.") and str(row.get(key)) != expr[3:]:
                return False
            if expr.startswith("lt.") and str(row.get(key) or "") >= expr[3:]:
                return False
        return True

    def rpc(
        self,
        function_name: str,
        *,
        access_token: str,
        body: dict[str, Any] | None = None,
    ) -> Any:
        payload = body or {}
        if function_name == "get_public_posture_share":
            token = str(payload.get("p_token") or "").strip()
            now_iso = datetime.now(timezone.utc).isoformat()
            for share in self.tables["posture_shares"]:
                if share["share_token"] == token and share.get("revoked_at") is None:
                    exp = share.get("expires_at")
                    if exp is None or str(exp) > now_iso:
                        return {
                            "title": share["title"],
                            "snapshot": share["snapshot"],
                            "expires_at": share["expires_at"],
                            "created_at": share["created_at"],
                        }
            return None

        uid = self._caller_id(access_token)
        assert function_name == "create_organization_with_admin"
        now = datetime.now(timezone.utc).isoformat()
        oid = str(uuid.uuid4())
        org = {
            "id": oid,
            "name": payload["org_name"].strip(),
            "plan": "free",
            "retention_days": 30,
            "ai_mode": "redacted",
            "branding": {},
            "score_weights": {
                "kev": 0.30,
                "epss": 0.25,
                "cvss": 0.20,
                "criticality": 0.15,
                "exposure": 0.10,
            },
            "created_by": uid,
            "created_at": now,
            "updated_at": now,
        }
        self.tables["organizations"].append(org)
        self.tables["memberships"].append(
            {
                "org_id": oid,
                "user_id": uid,
                "role": "admin",
                "created_at": now,
                "updated_at": now,
            }
        )
        self.tables["subscriptions"].append(
            {
                "org_id": oid,
                "plan": "free",
                "status": "active",
                "created_at": now,
                "updated_at": now,
            }
        )
        return dict(org)

    def org_request(
        self,
        method: str,
        table: str,
        *,
        access_token: str,
        params: dict[str, str] | None = None,
        body: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        uid = self._caller_id(access_token)
        rows = self.tables[table]

        if method == "GET":
            visible = [
                dict(r)
                for r in rows
                if self._can_select(table, uid, r) and self._matches_params(r, params)
            ]
            offset = int(params["offset"]) if params and "offset" in params else 0
            limit = int(params["limit"]) if params and "limit" in params else len(visible)
            return visible[offset : offset + limit]

        if method == "POST":
            assert body is not None
            new_row = dict(body)
            now = datetime.now(timezone.utc).isoformat()
            if table in {"audit_log", "finding_events"}:
                self._seq += 1
                new_row["id"] = self._seq
                new_row["at"] = now
            elif table != "enrichment_cache" and "id" not in new_row:
                new_row["id"] = str(uuid.uuid4())
                new_row.setdefault("created_at", now)
                new_row.setdefault("updated_at", now)

            if not self._can_write(table, uid, new_row):
                raise SupabaseDataAPIError(403, "42501")
            rows.append(new_row)
            return [dict(new_row)]

        if method == "PATCH":
            assert body is not None
            updated: list[dict[str, Any]] = []
            for row in rows:
                if self._matches_params(row, params):
                    if not self._can_write(table, uid, row):
                        raise SupabaseDataAPIError(403, "42501")
                    row.update(body)
                    updated.append(dict(row))
            return updated

        if method == "DELETE":
            kept: list[dict[str, Any]] = []
            deleted: list[dict[str, Any]] = []
            for row in rows:
                if self._matches_params(row, params):
                    if not self._can_write(table, uid, row):
                        raise SupabaseDataAPIError(403, "42501")
                    deleted.append(dict(row))
                else:
                    kept.append(row)
            self.tables[table] = kept
            return deleted

        raise ValueError(f"Unsupported method {method}")


class _FakeConn:
    def __enter__(self) -> _FakeConn:
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def execute(self, sql: str) -> None:
        return None


class _FakePool:
    def connection(self, timeout: float = 3.0) -> _FakeConn:
        return _FakeConn()


@dataclass
class FakeCloudRuntime:
    jwt_verifier: FakeJWTVerifier
    data_client: Phase4FakeRLSDatabase
    pool: _FakePool


def _build_client() -> tuple[TestClient, Phase4FakeRLSDatabase]:
    app = create_app(mode="cloud")
    db = Phase4FakeRLSDatabase()
    app.state.cloud_runtime = FakeCloudRuntime(
        jwt_verifier=FakeJWTVerifier(),
        data_client=db,
        pool=_FakePool(),
    )
    return TestClient(app), db


def _auth(token: str, org_id: str | None = None) -> dict[str, str]:
    headers = {"Authorization": f"Bearer {token}"}
    if org_id:
        headers["X-Org-Id"] = org_id
    return headers


def test_phase4_migration_forced_rls_and_rollback() -> None:
    sql = MIGRATION_P4.read_text(encoding="utf-8")
    rollback = ROLLBACK_P4.read_text(encoding="utf-8")
    assert "ALTER TABLE public.posture_shares ENABLE ROW LEVEL SECURITY;" in sql
    assert "ALTER TABLE public.posture_shares FORCE ROW LEVEL SECURITY;" in sql
    assert "SET search_path = public, pg_temp" in sql
    assert "DROP TABLE IF EXISTS public.posture_shares CASCADE;" in rollback


def test_billing_webhook_posture_shares_and_retention_sweep(monkeypatch) -> None:
    monkeypatch.setenv("RECONMIND_ENRICHMENT_ENABLED", "false")
    monkeypatch.setenv("STRIPE_WEBHOOK_SECRET", "whsec_test_secret")
    monkeypatch.setenv("SUPABASE_SERVICE_ROLE_KEY", "service-role-secret")

    client, db = _build_client()

    # Cloud liveness probe
    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["mode"] == "cloud"

    org_a = client.post(
        "/api/v1/orgs", headers=_auth("token-a-admin"), json={"name": "Acme Corp"}
    ).json()["organization"]["id"]
    proj_a = client.post(
        "/api/v1/projects", headers=_auth("token-a-admin", org_a), json={"name": "Core API"}
    ).json()["project"]["id"]
    org_b = client.post(
        "/api/v1/orgs", headers=_auth("token-b-admin"), json={"name": "Other Org"}
    ).json()["organization"]["id"]

    # Free plan blocks shared_posture_pages with HTTP 402 plan_limit
    blocked = client.post(
        "/api/v1/posture/shares",
        headers=_auth("token-a-admin", org_a),
        json={"title": "Board Posture"},
    )
    assert blocked.status_code == 402
    assert blocked.json()["error"]["code"] == "plan_limit"

    # Upgrade to Team plan via checkout
    up_plan = client.post(
        "/api/v1/billing/checkout",
        headers=_auth("token-a-admin", org_a),
        json={"plan": "team"},
    )
    assert up_plan.status_code == 200
    assert up_plan.json()["plan"] == "team"

    # Upload scan & create public posture share
    nmap_bytes = (FIXTURES / "sample_nmap.xml").read_bytes()
    client.post(
        "/api/v1/scans/upload",
        headers=_auth("token-a-admin", org_a),
        data={"project_id": proj_a},
        files={"file": ("nmap.xml", nmap_bytes, "application/xml")},
    )

    share_res = client.post(
        "/api/v1/posture/shares",
        headers=_auth("token-a-admin", org_a),
        json={"project_id": proj_a, "title": "Q4 Board Posture"},
    )
    assert share_res.status_code == 201
    share_body = share_res.json()
    public_path = share_body["public_path"]
    share_id = share_body["share"]["id"]

    # Public endpoint works without auth & leaks zero internal IPs
    pub = client.get(public_path)
    assert pub.status_code == 200
    pub_text = json.dumps(pub.json())
    assert "10.0.0.5" not in pub_text
    assert pub.json()["posture"]["title"] == "Q4 Board Posture"

    # Org B cannot revoke Org A's posture share
    assert (
        client.delete(
            f"/api/v1/posture/shares/{share_id}", headers=_auth("token-b-admin", org_b)
        ).status_code
        == 404
    )

    # Org A revokes share -> public link immediately returns 404
    assert (
        client.delete(
            f"/api/v1/posture/shares/{share_id}", headers=_auth("token-a-admin", org_a)
        ).status_code
        == 200
    )
    assert client.get(public_path).status_code == 404

    # Retention sweep purges records older than retention_days
    old_ts = (datetime.now(timezone.utc) - timedelta(days=45)).isoformat()
    db.tables["reports"].append(
        {
            "id": str(uuid.uuid4()),
            "org_id": org_a,
            "project_id": proj_a,
            "report_type": "executive",
            "title": "Expired Report",
            "format": "markdown",
            "summary": "old",
            "content": "old",
            "metadata": {},
            "created_by": USER_A_ADMIN,
            "created_at": old_ts,
        }
    )
    sweep = client.post(
        f"/api/v1/orgs/{org_a}/retention/sweep",
        headers=_auth("token-a-admin", org_a),
    )
    assert sweep.status_code == 200
    assert sweep.json()["reports_purged"] == 1

    # Stripe webhook signature verification + cancellation downgrade to free
    bad_wh = client.post(
        "/api/v1/billing/webhook",
        content=b'{"type":"customer.subscription.deleted"}',
        headers={"Stripe-Signature": "t=123,v1=deadbeef"},
    )
    assert bad_wh.status_code == 400

    wh_payload = json.dumps(
        {
            "type": "customer.subscription.deleted",
            "data": {"object": {"metadata": {"org_id": org_a}}},
        }
    ).encode("utf-8")
    ts = str(int(time.time()))
    sig = hmac.new(
        b"whsec_test_secret",
        f"{ts}.".encode() + wh_payload,
        hashlib.sha256,
    ).hexdigest()
    good_wh = client.post(
        "/api/v1/billing/webhook",
        content=wh_payload,
        headers={"Stripe-Signature": f"t={ts},v1={sig}"},
    )
    assert good_wh.status_code == 200
    sub_after = client.get(
        "/api/v1/billing/subscription", headers=_auth("token-a-admin", org_a)
    ).json()
    assert sub_after["plan"] == "free"
