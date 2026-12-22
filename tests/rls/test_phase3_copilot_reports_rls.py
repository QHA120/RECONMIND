from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
from reconmind.api import create_app
from reconmind.auth import InvalidAccessToken, VerifiedUser
from reconmind.supabase_data_client import SupabaseDataAPIError

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES = REPO_ROOT / "tests/fixtures"
MIGRATION_P3 = REPO_ROOT / "supabase/migrations/202612100004_phase3_ai_copilot_and_reports.sql"
ROLLBACK_P3 = (
    REPO_ROOT
    / "supabase/migrations/rollbacks/202612100004_phase3_ai_copilot_and_reports_down.sql"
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


class Phase3FakeRLSDatabase:
    def __init__(self) -> None:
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
        }
        self._seq = 0

    def _caller_id(self, access_token: str) -> str:
        if access_token not in TOKENS:
            raise SupabaseDataAPIError(401, "PGRST301")
        return TOKENS[access_token][0]

    def _is_member(self, user_id: str, org_id: str) -> bool:
        return any(
            r["org_id"] == org_id and r["user_id"] == user_id
            for r in self.tables["memberships"]
        )

    def _has_role(self, user_id: str, org_id: str, roles: set[str]) -> bool:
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
            return any(
                r["user_id"] == user_id and r["role"] in {"admin", "analyst"}
                for r in self.tables["memberships"]
            )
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
        return True

    def rpc(
        self,
        function_name: str,
        *,
        access_token: str,
        body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        uid = self._caller_id(access_token)
        assert function_name == "create_organization_with_admin"
        payload = body or {}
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


@dataclass
class FakeCloudRuntime:
    jwt_verifier: FakeJWTVerifier
    data_client: Phase3FakeRLSDatabase


def _build_client() -> tuple[TestClient, Phase3FakeRLSDatabase]:
    app = create_app(mode="cloud")
    db = Phase3FakeRLSDatabase()
    app.state.cloud_runtime = FakeCloudRuntime(
        jwt_verifier=FakeJWTVerifier(),
        data_client=db,
    )
    return TestClient(app), db


def _auth(token: str, org_id: str | None = None) -> dict[str, str]:
    headers = {"Authorization": f"Bearer {token}"}
    if org_id:
        headers["X-Org-Id"] = org_id
    return headers


def test_phase3_migration_forced_rls_and_rollback() -> None:
    sql = MIGRATION_P3.read_text(encoding="utf-8")
    rollback = ROLLBACK_P3.read_text(encoding="utf-8")
    for tbl in ("ai_threads", "ai_messages", "reports"):
        assert f"ALTER TABLE public.{tbl} ENABLE ROW LEVEL SECURITY;" in sql
        assert f"ALTER TABLE public.{tbl} FORCE ROW LEVEL SECURITY;" in sql
        assert f"DROP TABLE IF EXISTS public.{tbl} CASCADE;" in rollback


def test_copilot_rls_isolation_ai_mode_policy_quota_and_reports(monkeypatch) -> None:
    monkeypatch.setenv("RECONMIND_ENRICHMENT_ENABLED", "false")
    client, _ = _build_client()

    org_a = client.post(
        "/api/v1/orgs", headers=_auth("token-a-admin"), json={"name": "Acme Corp"}
    ).json()["organization"]["id"]
    proj_a = client.post(
        "/api/v1/projects", headers=_auth("token-a-admin", org_a), json={"name": "Core API"}
    ).json()["project"]["id"]
    org_b = client.post(
        "/api/v1/orgs", headers=_auth("token-b-admin"), json={"name": "Other Org"}
    ).json()["organization"]["id"]

    nmap_bytes = (FIXTURES / "sample_nmap.xml").read_bytes()
    up = client.post(
        "/api/v1/scans/upload",
        headers=_auth("token-a-admin", org_a),
        data={"project_id": proj_a},
        files={"file": ("nmap.xml", nmap_bytes, "application/xml")},
    )
    assert up.status_code == 201

    # Copilot chat in redacted mode
    chat_res = client.post(
        "/api/v1/ai/chat",
        headers=_auth("token-a-admin", org_a),
        json={"project_id": proj_a, "message": "What should we patch first?"},
    )
    assert chat_res.status_code == 200
    body = chat_res.json()
    assert body["ai_mode"] == "redacted"
    assert body["ai_calls_used"] == 1
    assert "10.0.0.5" not in body["user_message"]["redacted_prompt"]
    assert "HOST-001" in body["user_message"]["redacted_prompt"]
    assert len(body["assistant_message"]["citations"]) >= 1

    # Cross-org RLS isolation: Org B cannot read Org A's thread or reports
    tid = body["thread"]["id"]
    assert (
        client.get(f"/api/v1/ai/threads/{tid}", headers=_auth("token-b-admin", org_b)).status_code
        == 404
    )

    # Generate Executive & Technical reports + download
    rep_res = client.post(
        "/api/v1/reports/generate",
        headers=_auth("token-a-admin", org_a),
        json={"project_id": proj_a, "report_type": "executive", "format": "html"},
    )
    assert rep_res.status_code == 201
    rep_id = rep_res.json()["report"]["id"]
    assert (
        client.get(f"/api/v1/reports/{rep_id}", headers=_auth("token-b-admin", org_b)).status_code
        == 404
    )
    dl = client.get(f"/api/v1/reports/{rep_id}/download", headers=_auth("token-a-admin", org_a))
    assert dl.status_code == 200
    assert "text/html" in dl.headers["content-type"]

    # Free plan limit: 10 AI calls/month -> 11th returns HTTP 402 plan_limit
    for _ in range(9):
        ok = client.post(
            "/api/v1/ai/chat",
            headers=_auth("token-a-admin", org_a),
            json={"thread_id": tid, "message": "Next action?"},
        )
        assert ok.status_code == 200

    over_quota = client.post(
        "/api/v1/ai/chat",
        headers=_auth("token-a-admin", org_a),
        json={"thread_id": tid, "message": "One more call"},
    )
    assert over_quota.status_code == 402
    assert over_quota.json()["error"]["code"] == "plan_limit"

    # Setting ai_mode = disabled blocks copilot with HTTP 403 ai_disabled
    patch_res = client.patch(
        f"/api/v1/orgs/{org_a}/settings",
        headers=_auth("token-a-admin", org_a),
        json={"ai_mode": "off"},
    )
    assert patch_res.status_code == 200
    disabled_res = client.post(
        "/api/v1/ai/chat",
        headers=_auth("token-a-admin", org_a),
        json={"message": "Should be blocked"},
    )
    assert disabled_res.status_code == 403
    assert disabled_res.json()["error"]["code"] == "ai_disabled"
