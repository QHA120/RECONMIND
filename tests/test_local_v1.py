from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from reconmind.api import create_app
from reconmind.core.errors import DataAPIError
from reconmind.sqlite_data_client import (
    LOCAL_ORG_ID,
    LOCAL_PROJECT_ID,
    SQLiteDataClient,
)
from reconmind.storage import SCHEMA_VERSION, check_database_health


def test_local_v1_bootstraps_workspace_without_auth_or_hsts(tmp_path: Path) -> None:
    db_path = tmp_path / "reconmind.sqlite3"
    app = create_app(database_path=db_path, web_dir=tmp_path, mode="local")

    # Creating the app must stay lazy until the first /api/v1/* request.
    assert not db_path.exists()

    with TestClient(app, base_url="http://127.0.0.1") as client:
        health = client.get("/api/health")
        assert health.status_code == 200
        assert "strict-transport-security" not in {
            k.lower() for k in health.headers
        }

        orgs_resp = client.get("/api/v1/orgs")
        assert orgs_resp.status_code == 200
        orgs = orgs_resp.json()["organizations"]
        assert len(orgs) == 1
        assert orgs[0]["id"] == LOCAL_ORG_ID
        assert orgs[0]["plan"] == "team"

        # Requests work without X-Org-Id header in local mode.
        proj_resp = client.get("/api/v1/projects")
        assert proj_resp.status_code == 200
        projects = proj_resp.json()["projects"]
        assert len(projects) == 1
        assert projects[0]["id"] == LOCAL_PROJECT_ID

        sub_resp = client.get("/api/v1/billing/subscription")
        assert sub_resp.status_code == 404

        # Existing storage.py schema version remains untouched alongside v1_ tables.
        assert check_database_health(db_path)["schema_version"] == SCHEMA_VERSION


def test_local_v1_upload_dedupe_projects_orgs_and_no_public_shares(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "reconmind.sqlite3"
    fixture = Path(__file__).parent / "fixtures" / "sample_nmap.xml"
    app = create_app(database_path=db_path, web_dir=tmp_path, mode="local")

    with TestClient(app, base_url="http://127.0.0.1") as client:
        # Legacy local endpoint continues to work cleanly.
        assert client.get("/api/scans").status_code == 200

        # Duplicate project name returns 409 project_exists.
        dup_proj = client.post("/api/v1/projects", json={"name": "Default Project"})
        assert dup_proj.status_code == 409
        assert dup_proj.json()["error"]["code"] == "project_exists"

        # Upload sanitized Nmap XML into default local project.
        with fixture.open("rb") as fh:
            upload = client.post(
                "/api/v1/scans/upload",
                data={"project_id": LOCAL_PROJECT_ID},
                files={"file": ("sample_nmap.xml", fh, "application/xml")},
            )
        assert upload.status_code == 201
        payload = upload.json()
        assert payload["duplicate"] is False
        scan_id = payload["scan_id"]

        # Re-uploading identical bytes is idempotent.
        with fixture.open("rb") as fh:
            upload_again = client.post(
                "/api/v1/scans/upload",
                data={"project_id": LOCAL_PROJECT_ID},
                files={"file": ("sample_nmap.xml", fh, "application/xml")},
            )
        assert upload_again.status_code == 200
        assert upload_again.json()["duplicate"] is True
        assert upload_again.json()["scan_id"] == scan_id

        scans_resp = client.get("/api/v1/scans")
        assert scans_resp.status_code == 200
        assert scan_id in scans_resp.text

        assert client.get("/api/v1/assets").status_code == 200
        assert client.get("/api/v1/findings").status_code == 200
        assert client.get("/api/v1/reports").status_code == 200
        assert client.get("/api/v1/ai/threads").status_code == 200

        # Creating a second local workspace uses team plan with no SaaS limits.
        new_org = client.post("/api/v1/orgs", json={"name": "Lab Workspace"})
        assert new_org.status_code in {200, 201}
        assert new_org.json()["organization"]["plan"] == "team"

        # Local posture snapshot CRUD works without returning a public share path,
        # and unauthenticated public URLs stay 404 even for a persisted token.
        snap = client.post(
            "/api/v1/posture/shares",
            json={"title": "Local Q4 Snapshot", "expires_in_days": 14},
        )
        assert snap.status_code == 201
        snap_body = snap.json()
        assert "public_path" not in snap_body
        share = snap_body["share"]
        assert share["title"] == "Local Q4 Snapshot"

        listed = client.get("/api/v1/posture/shares")
        assert listed.status_code == 200
        assert any(row["id"] == share["id"] for row in listed.json()["shares"])

        pub_bogus = client.get("/api/v1/public/posture/" + "a" * 32)
        assert pub_bogus.status_code == 404
        pub_real = client.get(f"/api/v1/public/posture/{share['share_token']}")
        assert pub_real.status_code == 404

        revoked = client.delete(f"/api/v1/posture/shares/{share['id']}")
        assert revoked.status_code == 200
        assert revoked.json()["revoked"] is True

        # Local retention sweep route returns expected purge counts.
        sweep = client.post(f"/api/v1/orgs/{LOCAL_ORG_ID}/retention/sweep")
        assert sweep.status_code == 200
        sweep_body = sweep.json()
        assert sweep_body["org_id"] == LOCAL_ORG_ID
        assert sweep_body["scans_purged"] == 0
        assert sweep_body["threads_purged"] == 0
        assert sweep_body["reports_purged"] == 0


def test_sqlite_data_client_filters_types_and_validation(tmp_path: Path) -> None:
    client = SQLiteDataClient(tmp_path / "unit.sqlite3")
    org_id = client.ensure_default_org_id()

    proj = client.org_request(
        "POST",
        "projects",
        access_token="local",
        body={"org_id": org_id, "name": "Alpha", "created_by": LOCAL_ORG_ID},
    )[0]
    fetched = client.org_request(
        "GET",
        "projects",
        access_token="local",
        params={"select": "id,name", "id": f"in.({proj['id']})"},
    )
    assert fetched == [{"id": proj["id"], "name": "Alpha"}]

    client.org_request(
        "POST",
        "enrichment_cache",
        access_token="local",
        body={
            "cve_id": "CVE-2024-9999",
            "cvss": 9.8,
            "in_kev": True,
            "cwe_ids": ["CWE-89"],
            "references_json": ["https://example.com"],
        },
    )
    cache = client.org_request(
        "GET",
        "enrichment_cache",
        access_token="local",
        params={"cve_id": "eq.CVE-2024-9999", "in_kev": "eq.true"},
    )
    assert len(cache) == 1
    assert cache[0]["in_kev"] is True
    assert cache[0]["cwe_ids"] == ["CWE-89"]

    updated = client.org_request(
        "PATCH",
        "enrichment_cache",
        access_token="local",
        params={"cve_id": "eq.CVE-2024-9999"},
        body={"in_kev": False},
    )
    assert updated[0]["in_kev"] is False

    deleted = client.org_request(
        "DELETE",
        "enrichment_cache",
        access_token="local",
        params={"cve_id": "eq.CVE-2024-9999"},
    )
    assert len(deleted) == 1
    assert client.org_request("GET", "enrichment_cache", access_token="local") == []

    # Validation checks reject unknown tables, columns, and operators.
    with pytest.raises(ValueError):
        client.org_request("GET", "not_a_table", access_token="local")
    with pytest.raises(DataAPIError):
        client.org_request(
            "GET",
            "projects",
            access_token="local",
            params={"bad_col": "eq.1"},
        )
    with pytest.raises(DataAPIError):
        client.org_request(
            "GET",
            "projects",
            access_token="local",
            params={"name": "regex.foo"},
        )
