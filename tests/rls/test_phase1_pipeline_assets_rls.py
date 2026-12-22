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

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
REPO_ROOT = Path(__file__).resolve().parents[2]
MIGRATION_P1 = REPO_ROOT / "supabase/migrations/202612100002_phase1_scans_assets_findings.sql"
ROLLBACK_P1 = (
    REPO_ROOT / "supabase/migrations/rollbacks/202612100002_phase1_scans_assets_findings_down.sql"
)

USER_A_ADMIN = "11111111-1111-4111-8111-111111111111"
USER_A_VIEWER = "33333333-3333-4333-8333-333333333333"
USER_B_ADMIN = "44444444-4444-4444-8444-444444444444"

TOKENS: dict[str, tuple[str, str]] = {
    "token-a-admin": (USER_A_ADMIN, "admin@orga.test"),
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


class Phase1FakeRLSDatabase:
    """In-memory PostgreSQL + Supabase RLS simulator for Phase 0 + Phase 1 tables."""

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
        }
        self._seq = 0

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
            if expr.startswith("eq."):
                if str(row.get(key)) != expr[3:]:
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
            "plan": "pro",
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
            if table in {"audit_log", "finding_events"}:
                self._seq += 1
                new_row["id"] = self._seq
                new_row["at"] = now
            elif "id" not in new_row:
                new_row["id"] = str(uuid.uuid4())
                new_row.setdefault("created_at", now)
                new_row.setdefault("updated_at", now)

            if not self._can_write(table, user_id, new_row):
                raise SupabaseDataAPIError(403, "42501")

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
    data_client: Phase1FakeRLSDatabase


def _build_client() -> tuple[TestClient, Phase1FakeRLSDatabase]:
    app = create_app(mode="cloud")
    db = Phase1FakeRLSDatabase()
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


def test_phase1_migration_forced_rls_and_rollback() -> None:
    sql = MIGRATION_P1.read_text(encoding="utf-8")
    rollback = ROLLBACK_P1.read_text(encoding="utf-8")
    for table in ("scans", "import_jobs", "assets", "findings", "finding_events"):
        assert f"ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY;" in sql
        assert f"ALTER TABLE public.{table} FORCE ROW LEVEL SECURITY;" in sql
        assert f"DROP TABLE IF EXISTS public.{table} CASCADE;" in rollback


def test_idempotent_import_asset_merge_rescore_timeline_and_rls() -> None:
    client, db = _build_client()

    # Org A setup
    res_org_a = client.post("/api/v1/orgs", headers=_auth("token-a-admin"), json={"name": "Org A"})
    org_a = res_org_a.json()["organization"]["id"]
    res_proj_a = client.post(
        "/api/v1/projects", headers=_auth("token-a-admin", org_a), json={"name": "Core Net"}
    )
    proj_a = res_proj_a.json()["project"]["id"]

    # Org B setup
    res_org_b = client.post("/api/v1/orgs", headers=_auth("token-b-admin"), json={"name": "Org B"})
    org_b = res_org_b.json()["organization"]["id"]

    nmap_bytes = (FIXTURES / "sample_nmap.xml").read_bytes()

    # Upload 1 (note: extension is .txt to verify content-based format detection)
    up1 = client.post(
        "/api/v1/scans/upload",
        headers=_auth("token-a-admin", org_a),
        data={"project_id": proj_a},
        files={"file": ("scan_output.txt", nmap_bytes, "text/plain")},
    )
    assert up1.status_code == 201
    assert up1.json()["duplicate"] is False
    scan_id_1 = up1.json()["scan_id"]
    assert len(db.tables["findings"]) == 2
    assert len(db.tables["assets"]) == 1

    # Upload 2 (identical file) -> idempotent, returns existing scan with 0 duplicate findings
    up2 = client.post(
        "/api/v1/scans/upload",
        headers=_auth("token-a-admin", org_a),
        data={"project_id": proj_a},
        files={"file": ("duplicate_upload.xml", nmap_bytes, "application/xml")},
    )
    assert up2.status_code == 200
    assert up2.json()["duplicate"] is True
    assert up2.json()["scan_id"] == scan_id_1
    assert len(db.tables["findings"]) == 2

    # Upload 3 (retest scan with port 5432 closed) -> merges asset & records port_closed
    retest_bytes = (FIXTURES / "sample_nmap_retest.xml").read_bytes()
    up3 = client.post(
        "/api/v1/scans/upload",
        headers=_auth("token-a-admin", org_a),
        data={"project_id": proj_a},
        files={"file": ("retest.xml", retest_bytes, "application/xml")},
    )
    assert up3.status_code == 201
    assert len(db.tables["assets"]) == 1

    asset_id = db.tables["assets"][0]["id"]
    timeline_res = client.get(
        f"/api/v1/assets/{asset_id}/timeline", headers=_auth("token-a-admin", org_a)
    )
    assert timeline_res.status_code == 200
    events = timeline_res.json()["timeline"]
    closed_events = [e for e in events if e["type"] == "port_closed"]
    assert len(closed_events) == 1
    assert "5432/tcp" in closed_events[0]["note"]

    # Changing asset criticality from 3 -> 5 re-scores its findings immediately
    before_scores = {f["id"]: f["priority_score"] for f in db.tables["findings"]}
    patch_asset = client.patch(
        f"/api/v1/assets/{asset_id}",
        headers=_auth("token-a-admin", org_a),
        json={"criticality": 5, "exposure": "internet"},
    )
    assert patch_asset.status_code == 200
    assert patch_asset.json()["rescored_findings"] == 2
    for f in db.tables["findings"]:
        assert f["priority_score"] > before_scores[f["id"]]

    # Setting accepted_risk requires a mandatory note
    target_finding_id = db.tables["findings"][0]["id"]
    no_note = client.patch(
        f"/api/v1/findings/{target_finding_id}",
        headers=_auth("token-a-admin", org_a),
        json={"status": "accepted_risk"},
    )
    assert no_note.status_code == 400
    assert no_note.json()["error"]["code"] == "note_required"

    with_note = client.patch(
        f"/api/v1/findings/{target_finding_id}",
        headers=_auth("token-a-admin", org_a),
        json={"status": "accepted_risk", "note": "Compensating firewall control in place"},
    )
    assert with_note.status_code == 200

    # Cross-org RLS isolation: Org B user cannot see Org A scans, assets, findings, jobs, or events
    assert client.get("/api/v1/scans", headers=_auth("token-b-admin", org_b)).json()["scans"] == []
    res_assets_b = client.get("/api/v1/assets", headers=_auth("token-b-admin", org_b))
    assert res_assets_b.json()["assets"] == []
    res_findings_b = client.get("/api/v1/findings", headers=_auth("token-b-admin", org_b))
    assert res_findings_b.json()["findings"] == []
    res_asset_b = client.get(f"/api/v1/assets/{asset_id}", headers=_auth("token-b-admin", org_b))
    assert res_asset_b.status_code == 404
