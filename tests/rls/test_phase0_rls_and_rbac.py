from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from fastapi.testclient import TestClient
from reconmind.api import create_app
from reconmind.auth import InvalidAccessToken, VerifiedUser
from reconmind.supabase_data_client import SupabaseDataAPIError

USER_A_ADMIN = "11111111-1111-4111-8111-111111111111"
USER_A_ANALYST = "22222222-2222-4222-8222-222222222222"
USER_A_VIEWER = "33333333-3333-4333-8333-333333333333"
USER_B_ADMIN = "44444444-4444-4444-8444-444444444444"

TOKENS: dict[str, tuple[str, str]] = {
    "token-a-admin": (USER_A_ADMIN, "admin@orga.test"),
    "token-a-analyst": (USER_A_ANALYST, "analyst@orga.test"),
    "token-a-viewer": (USER_A_VIEWER, "viewer@orga.test"),
    "token-b-admin": (USER_B_ADMIN, "admin@orgb.test"),
}


class FakeJWTVerifier:
    def verify_access_token(self, token: str) -> VerifiedUser:
        if token not in TOKENS:
            raise InvalidAccessToken("Invalid token")
        user_id, email = TOKENS[token]
        return VerifiedUser(
            user_id=user_id,
            claims={"sub": user_id, "email": email},
            user={"id": user_id, "email": email},
        )


class FakeRLSDatabase:
    """In-memory PostgreSQL + Supabase RLS simulator enforcing Phase 0 policies."""

    def __init__(self) -> None:
        self.tables: dict[str, list[dict[str, Any]]] = {
            "organizations": [],
            "memberships": [],
            "projects": [],
            "subscriptions": [],
            "usage_counters": [],
            "audit_log": [],
        }
        self._audit_seq = 0

    def _caller_id(self, access_token: str) -> str:
        if access_token not in TOKENS:
            raise SupabaseDataAPIError(401, "PGRST301")
        return TOKENS[access_token][0]

    def _is_member(self, user_id: str, org_id: str) -> bool:
        return any(
            row["org_id"] == org_id and row["user_id"] == user_id
            for row in self.tables["memberships"]
        )

    def _has_role(self, user_id: str, org_id: str, roles: set[str]) -> bool:
        return any(
            row["org_id"] == org_id and row["user_id"] == user_id and row["role"] in roles
            for row in self.tables["memberships"]
        )

    def _can_select(self, table: str, user_id: str, row: dict[str, Any]) -> bool:
        if table == "organizations":
            return self._is_member(user_id, row["id"]) or row.get("created_by") == user_id
        if table == "audit_log":
            return self._has_role(user_id, row["org_id"], {"admin"})
        return self._is_member(user_id, row["org_id"])

    def _can_write(self, table: str, user_id: str, row: dict[str, Any]) -> bool:
        if table == "organizations":
            return self._has_role(user_id, row["id"], {"admin"})
        if table == "memberships":
            return self._has_role(user_id, row["org_id"], {"admin"})
        if table in {"projects", "usage_counters"}:
            return self._has_role(user_id, row["org_id"], {"admin", "analyst"})
        if table == "subscriptions":
            return self._has_role(user_id, row["org_id"], {"admin"})
        if table == "audit_log":
            return self._is_member(user_id, row["org_id"]) and row.get("actor_id") == user_id
        return False

    def _matches_params(self, row: dict[str, Any], params: dict[str, str] | None) -> bool:
        if not params:
            return True
        for key, expr in params.items():
            if key in {"select", "order", "limit", "offset"}:
                continue
            if expr.startswith("eq."):
                expected = expr[3:]
                if str(row.get(key)) != expected:
                    return False
        return True

    def rpc(
        self,
        function_name: str,
        *,
        access_token: str,
        body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        user_id = self._caller_id(access_token)
        assert function_name == "create_organization_with_admin"
        payload = body or {}
        now = datetime.now(timezone.utc).isoformat()
        org_id = str(uuid.uuid4())
        org = {
            "id": org_id,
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
            "created_by": user_id,
            "created_at": now,
            "updated_at": now,
        }
        self.tables["organizations"].append(org)
        self.tables["memberships"].append(
            {
                "org_id": org_id,
                "user_id": user_id,
                "role": "admin",
                "invited_email": None,
                "created_at": now,
                "updated_at": now,
            }
        )
        period = datetime.now(timezone.utc).strftime("%Y-%m")
        self.tables["subscriptions"].append(
            {
                "org_id": org_id,
                "plan": "free",
                "status": "active",
                "updated_at": now,
            }
        )
        self.tables["usage_counters"].append(
            {
                "org_id": org_id,
                "period": period,
                "scans_used": 0,
                "ai_calls_used": 0,
                "updated_at": now,
            }
        )
        self._audit_seq += 1
        self.tables["audit_log"].append(
            {
                "id": self._audit_seq,
                "org_id": org_id,
                "actor_id": user_id,
                "action": "org.created",
                "target": f"org:{org_id}",
                "ip": payload.get("actor_ip"),
                "at": now,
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
        user_id = self._caller_id(access_token)
        rows = self.tables[table]

        if method == "GET":
            visible = [
                dict(r)
                for r in rows
                if self._can_select(table, user_id, r) and self._matches_params(r, params)
            ]
            offset = int(params["offset"]) if params and "offset" in params else 0
            limit = int(params["limit"]) if params and "limit" in params else len(visible)
            return visible[offset : offset + limit]

        if method == "POST":
            assert body is not None
            new_row = dict(body)
            now = datetime.now(timezone.utc).isoformat()
            if table in {"organizations", "projects"} and "id" not in new_row:
                new_row["id"] = str(uuid.uuid4())
            if table == "audit_log":
                self._audit_seq += 1
                new_row["id"] = self._audit_seq
                new_row["at"] = now
            else:
                new_row.setdefault("created_at", now)
                new_row.setdefault("updated_at", now)

            if not self._can_write(table, user_id, new_row):
                raise SupabaseDataAPIError(403, "42501")

            if table == "projects":
                for existing in rows:
                    if (
                        existing["org_id"] == new_row["org_id"]
                        and existing["name"] == new_row["name"]
                    ):
                        raise SupabaseDataAPIError(409, "23505")

            rows.append(new_row)
            return [dict(new_row)]

        if method == "PATCH":
            assert body is not None
            updated: list[dict[str, Any]] = []
            for row in rows:
                if self._matches_params(row, params):
                    if not self._can_write(table, user_id, row):
                        raise SupabaseDataAPIError(403, "42501")
                    row.update(body)
                    updated.append(dict(row))
            return updated

        if method == "DELETE":
            if table == "audit_log":
                raise SupabaseDataAPIError(403, "42501")
            kept: list[dict[str, Any]] = []
            deleted: list[dict[str, Any]] = []
            for row in rows:
                if self._matches_params(row, params):
                    if not self._can_write(table, user_id, row):
                        raise SupabaseDataAPIError(403, "42501")
                    deleted.append(dict(row))
                else:
                    kept.append(row)
            self.tables[table] = kept
            return deleted

        raise ValueError(f"Unsupported method {method}")


@dataclass
class FakeCloudRuntime:
    jwt_verifier: FakeJWTVerifier
    data_client: FakeRLSDatabase


def _build_test_client() -> tuple[TestClient, FakeRLSDatabase]:
    app = create_app(mode="cloud")
    db = FakeRLSDatabase()
    app.state.cloud_runtime = FakeCloudRuntime(
        jwt_verifier=FakeJWTVerifier(),
        data_client=db,
    )
    return TestClient(app), db


def _auth(token: str, org_id: str | None = None) -> dict[str, str]:
    headers = {"Authorization": f"Bearer {token}"}
    if org_id is not None:
        headers["X-Org-Id"] = org_id
    return headers


def test_cross_org_rls_isolation_across_all_phase0_tables() -> None:
    client, db = _build_test_client()

    # Admin A creates Org A and a project
    res_a = client.post("/api/v1/orgs", headers=_auth("token-a-admin"), json={"name": "Alpha Sec"})
    assert res_a.status_code == 201
    org_a_id = res_a.json()["organization"]["id"]

    proj_a = client.post(
        "/api/v1/projects",
        headers=_auth("token-a-admin", org_a_id),
        json={"name": "Prod Perimeter", "description": "External targets"},
    )
    assert proj_a.status_code == 201

    # Admin B creates Org B
    res_b = client.post("/api/v1/orgs", headers=_auth("token-b-admin"), json={"name": "Bravo Corp"})
    assert res_b.status_code == 201
    org_b_id = res_b.json()["organization"]["id"]

    # User in Org B cannot read or mutate ANY row of Org A via API
    assert (
        client.get(f"/api/v1/orgs/{org_a_id}", headers=_auth("token-b-admin", org_a_id)).status_code
        == 403
    )
    assert (
        client.get("/api/v1/projects", headers=_auth("token-b-admin", org_a_id)).status_code == 403
    )
    assert (
        client.post(
            "/api/v1/projects",
            headers=_auth("token-b-admin", org_a_id),
            json={"name": "Injected Project"},
        ).status_code
        == 403
    )
    assert (
        client.patch(
            f"/api/v1/orgs/{org_a_id}/settings",
            headers=_auth("token-b-admin", org_a_id),
            json={"ai_mode": "off"},
        ).status_code
        == 403
    )
    assert (
        client.get("/api/v1/audit-log", headers=_auth("token-b-admin", org_a_id)).status_code
        == 403
    )

    # Direct RLS check on every single Phase 0 table: User B sees zero Org A rows
    for table in (
        "organizations",
        "memberships",
        "projects",
        "subscriptions",
        "usage_counters",
        "audit_log",
    ):
        visible = db.org_request("GET", table, access_token="token-b-admin")
        for row in visible:
            row_org = row.get("id") if table == "organizations" else row.get("org_id")
            assert row_org == org_b_id
            assert row_org != org_a_id


def test_rbac_viewer_analyst_admin_and_plan_limits() -> None:
    client, db = _build_test_client()

    # Create Org A on Free plan
    res_a = client.post(
        "/api/v1/orgs",
        headers=_auth("token-a-admin"),
        json={"name": "Acme Security"},
    )
    assert res_a.status_code == 201
    org_a_id = res_a.json()["organization"]["id"]

    # Free plan blocks adding a 2nd member with HTTP 402 plan_limit
    blocked_invite = client.post(
        f"/api/v1/orgs/{org_a_id}/members",
        headers=_auth("token-a-admin", org_a_id),
        json={"user_id": USER_A_VIEWER, "role": "viewer"},
    )
    assert blocked_invite.status_code == 402
    assert blocked_invite.json()["error"]["code"] == "plan_limit"

    # Free plan blocks white-label branding with HTTP 402 plan_limit
    blocked_branding = client.patch(
        f"/api/v1/orgs/{org_a_id}/settings",
        headers=_auth("token-a-admin", org_a_id),
        json={"branding": {"company_name": "Acme Custom"}},
    )
    assert blocked_branding.status_code == 402
    assert blocked_branding.json()["error"]["code"] == "plan_limit"

    # Upgrade org to Team plan in DB to test multi-member RBAC
    db.tables["organizations"][0]["plan"] = "team"

    assert (
        client.post(
            f"/api/v1/orgs/{org_a_id}/members",
            headers=_auth("token-a-admin", org_a_id),
            json={"user_id": USER_A_ANALYST, "role": "analyst"},
        ).status_code
        == 201
    )
    assert (
        client.post(
            f"/api/v1/orgs/{org_a_id}/members",
            headers=_auth("token-a-admin", org_a_id),
            json={"user_id": USER_A_VIEWER, "role": "viewer"},
        ).status_code
        == 201
    )

    # Viewer can read projects, but CANNOT create projects or change settings
    assert (
        client.get("/api/v1/projects", headers=_auth("token-a-viewer", org_a_id)).status_code == 200
    )
    assert (
        client.post(
            "/api/v1/projects",
            headers=_auth("token-a-viewer", org_a_id),
            json={"name": "Viewer Attempt"},
        ).status_code
        == 403
    )
    assert (
        client.patch(
            f"/api/v1/orgs/{org_a_id}/settings",
            headers=_auth("token-a-viewer", org_a_id),
            json={"ai_mode": "off"},
        ).status_code
        == 403
    )

    # Analyst can create projects, but CANNOT access admin routes
    created_proj = client.post(
        "/api/v1/projects",
        headers=_auth("token-a-analyst", org_a_id),
        json={"name": "Q4 Pentest"},
    )
    assert created_proj.status_code == 201
    assert (
        client.get(
            f"/api/v1/orgs/{org_a_id}",
            headers=_auth("token-a-analyst", org_a_id),
        ).status_code
        == 403
    )
    assert (
        client.get("/api/v1/audit-log", headers=_auth("token-a-analyst", org_a_id)).status_code
        == 403
    )

    # Admin can update settings, inspect audit trail, and purge org data with typed confirmation
    updated_settings = client.patch(
        f"/api/v1/orgs/{org_a_id}/settings",
        headers=_auth("token-a-admin", org_a_id),
        json={"ai_mode": "redacted", "retention_days": 90, "branding": {"accent": "#00f0ff"}},
    )
    assert updated_settings.status_code == 200
    assert updated_settings.json()["organization"]["retention_days"] == 90

    # Typed confirmation mismatch is rejected
    bad_purge = client.request(
        "DELETE",
        f"/api/v1/orgs/{org_a_id}/data",
        headers=_auth("token-a-admin", org_a_id),
        json={"confirm_org_name": "Wrong Name"},
    )
    assert bad_purge.status_code == 400

    good_purge = client.request(
        "DELETE",
        f"/api/v1/orgs/{org_a_id}/data",
        headers=_auth("token-a-admin", org_a_id),
        json={"confirm_org_name": "Acme Security"},
    )
    assert good_purge.status_code == 200
    assert db.tables["projects"] == []

    # Verify audit trail recorded every mutating action
    audit_res = client.get("/api/v1/audit-log", headers=_auth("token-a-admin", org_a_id))
    assert audit_res.status_code == 200
    actions = {entry["action"] for entry in audit_res.json()["audit_log"]}
    assert {
        "org.created",
        "member.added",
        "project.created",
        "org.settings_updated",
        "org.data_deleted",
    }.issubset(actions)
