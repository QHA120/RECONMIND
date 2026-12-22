from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
from reconmind.api import create_app
from reconmind.auth import InvalidAccessToken, VerifiedUser
from reconmind.enrichment.feeds import CveEnrichmentRecord, ThreatIntelFeedClient
from reconmind.supabase_data_client import SupabaseDataAPIError

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES = REPO_ROOT / "tests/fixtures"
MIGRATION_P2 = (
    REPO_ROOT / "supabase/migrations/202612100003_phase2_enrichment_cache_and_scores.sql"
)
ROLLBACK_P2 = (
    REPO_ROOT
    / "supabase/migrations/rollbacks/202612100003_phase2_enrichment_cache_and_scores_down.sql"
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


class Phase2FakeRLSDatabase:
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
    data_client: Phase2FakeRLSDatabase


def _build_client() -> tuple[TestClient, Phase2FakeRLSDatabase]:
    app = create_app(mode="cloud")
    db = Phase2FakeRLSDatabase()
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


def test_phase2_migration_forced_rls_and_rollback() -> None:
    sql = MIGRATION_P2.read_text(encoding="utf-8")
    rollback = ROLLBACK_P2.read_text(encoding="utf-8")
    assert "ALTER TABLE public.enrichment_cache ENABLE ROW LEVEL SECURITY;" in sql
    assert "ALTER TABLE public.enrichment_cache FORCE ROW LEVEL SECURITY;" in sql
    assert "score_breakdown" in sql
    assert "DROP TABLE IF EXISTS public.enrichment_cache CASCADE;" in rollback


def test_enrichment_cache_attack_matrix_weight_rescore_and_offline_degradation(
    monkeypatch,
) -> None:
    client, db = _build_client()

    org_a = client.post(
        "/api/v1/orgs", headers=_auth("token-a-admin"), json={"name": "Org A"}
    ).json()["organization"]["id"]
    proj_a = client.post(
        "/api/v1/projects", headers=_auth("token-a-admin", org_a), json={"name": "Prod"}
    ).json()["project"]["id"]
    org_b = client.post(
        "/api/v1/orgs", headers=_auth("token-b-admin"), json={"name": "Org B"}
    ).json()["organization"]["id"]

    lookup_calls: list[str] = []

    def fake_lookup(self: ThreatIntelFeedClient, cve_id: str) -> CveEnrichmentRecord:
        lookup_calls.append(cve_id)
        return CveEnrichmentRecord(
            cve_id=cve_id,
            cvss=10.0,
            in_kev=True,
            epss=0.95,
            epss_percentile=0.999,
            cwe_ids=["CWE-78"],
            fetched_at=datetime.now(timezone.utc).isoformat(),
            feed_status="complete",
        )

    monkeypatch.setattr(ThreatIntelFeedClient, "lookup_cve", fake_lookup)

    nuclei_bytes = (FIXTURES / "sample_nuclei.jsonl").read_bytes()
    up = client.post(
        "/api/v1/scans/upload",
        headers=_auth("token-a-admin", org_a),
        data={"project_id": proj_a},
        files={"file": ("nuclei.jsonl", nuclei_bytes, "application/jsonl")},
    )
    assert up.status_code == 201
    assert lookup_calls == ["CVE-2021-44228"]
    assert len(db.tables["enrichment_cache"]) == 1

    findings_res = client.get("/api/v1/findings", headers=_auth("token-a-admin", org_a)).json()
    log4j = next(f for f in findings_res["findings"] if "CVE-2021-44228" in f["cve_ids"])
    assert log4j["in_kev"] is True
    assert log4j["epss"] == 0.95
    assert log4j["score_breakdown"]["kev"] == 30.0
    assert "T1059" in log4j["techniques"]

    matrix_a = client.get("/api/v1/attack/matrix", headers=_auth("token-a-admin", org_a)).json()
    assert matrix_a["total_open_findings"] == 2
    assert len(matrix_a["tactics"]) >= 1

    matrix_b = client.get("/api/v1/attack/matrix", headers=_auth("token-b-admin", org_b)).json()
    assert matrix_b["total_open_findings"] == 0
    assert matrix_b["tactics"] == []

    before_score = log4j["priority_score"]
    patch_org = client.patch(
        f"/api/v1/orgs/{org_a}/settings",
        headers=_auth("token-a-admin", org_a),
        json={
            "score_weights": {
                "kev": 0.50,
                "epss": 0.25,
                "cvss": 0.15,
                "criticality": 0.05,
                "exposure": 0.05,
            }
        },
    )
    assert patch_org.status_code == 200
    assert patch_org.json()["rescored_findings"] == 2
    updated_log4j = next(
        f for f in db.tables["findings"] if "CVE-2021-44228" in f["cve_ids"]
    )
    assert updated_log4j["priority_score"] > before_score

    def offline_lookup(self: ThreatIntelFeedClient, cve_id: str) -> CveEnrichmentRecord:
        return CveEnrichmentRecord(
            cve_id=cve_id,
            fetched_at=datetime.now(timezone.utc).isoformat(),
            feed_status="offline",
        )

    monkeypatch.setattr(ThreatIntelFeedClient, "lookup_cve", offline_lookup)
    trivy_bytes = (FIXTURES / "sample_trivy.json").read_bytes()
    up_offline = client.post(
        "/api/v1/scans/upload",
        headers=_auth("token-a-admin", org_a),
        data={"project_id": proj_a},
        files={"file": ("trivy.json", trivy_bytes, "application/json")},
    )
    assert up_offline.status_code == 201
    assert up_offline.json()["scan"]["enrichment_status"] == "offline"
