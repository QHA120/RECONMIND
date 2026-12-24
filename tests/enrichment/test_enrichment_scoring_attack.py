from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from reconmind.enrichment.attack_map import describe_technique_ids, map_finding_to_attack
from reconmind.enrichment.feeds import CveEnrichmentRecord, is_cache_entry_fresh
from reconmind.enrichment.service import enrich_scan_findings
from reconmind.scoring.priority import compute_priority_breakdown, compute_priority_score


def test_composite_priority_score_formula_and_breakdown() -> None:
    breakdown = compute_priority_breakdown(
        in_kev=True,
        epss=0.95,
        cvss=9.8,
        severity="critical",
        criticality=5,
        exposure="internet",
    )
    assert breakdown["score"] == 98.35
    assert breakdown["kev"] == 30.0
    assert breakdown["epss"] == 23.75
    assert breakdown["cvss"] == 19.6
    assert breakdown["criticality"] == 15.0
    assert breakdown["exposure"] == 10.0
    assert (
        compute_priority_score(
            in_kev=True,
            epss=0.95,
            cvss=9.8,
            severity="critical",
            criticality=5,
            exposure="internet",
        )
        == 98.35
    )


def test_priority_score_uses_severity_standin_when_cvss_missing() -> None:
    breakdown = compute_priority_breakdown(
        in_kev=False,
        epss=0.0,
        cvss=None,
        severity="high",
        criticality=3,
        exposure="internal",
    )
    assert breakdown["score"] == 26.0
    assert breakdown["inputs"]["cvss_source"] == "severity_standin"


def test_attack_mapping_covers_categories_and_cwes() -> None:
    db_matches = map_finding_to_attack(category="exposed_database", service="postgresql", port=5432)
    assert any(m.technique_id == "T1190" for m in db_matches)

    ssh_matches = map_finding_to_attack(category="exposed_admin_service", service="ssh", port=22)
    ids = {m.technique_id for m in ssh_matches}
    assert {"T1133", "T1078", "T1021"}.issubset(ids)

    sqli_matches = map_finding_to_attack(category="injection", cwe_ids=["CWE-89"])
    described = describe_technique_ids([m.technique_id for m in sqli_matches], category="injection")
    assert described[0]["technique_id"] == "T1190"
    assert described[0]["tactic"] == "Initial Access"


def test_enrichment_cache_24h_ttl_check() -> None:
    now = datetime(2026, 12, 10, 18, 0, tzinfo=timezone.utc)
    fresh_ts = (now - timedelta(hours=23)).isoformat()
    stale_ts = (now - timedelta(hours=25)).isoformat()
    assert is_cache_entry_fresh(fresh_ts, now=now) is True
    assert is_cache_entry_fresh(stale_ts, now=now) is False


class _FakeDataClient:
    def __init__(
        self,
        *,
        findings: list[dict[str, Any]],
        observations: list[dict[str, Any]],
        assets: list[dict[str, Any]],
        scans: list[dict[str, Any]],
    ) -> None:
        self.findings = {str(f["id"]): dict(f) for f in findings}
        self.observations = list(observations)
        self.assets = list(assets)
        self.scans = {str(s["id"]): dict(s) for s in scans}
        self.enrichment_cache: dict[str, dict[str, Any]] = {}
        self.calls: list[tuple[str, str, dict[str, Any]]] = []

    def org_request(
        self,
        method: str,
        table: str,
        *,
        access_token: str,
        params: dict[str, Any] | None = None,
        body: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        _ = access_token
        q = dict(params or {})
        self.calls.append((method, table, q))

        if method == "GET" and table == "organizations":
            return [{"score_weights": None}]
        if method == "GET" and table == "assets":
            return list(self.assets)
        if method == "GET" and table == "enrichment_cache":
            cve = str(q.get("cve_id", "")).removeprefix("eq.")
            return [self.enrichment_cache[cve]] if cve in self.enrichment_cache else []
        if method == "POST" and table == "enrichment_cache" and body is not None:
            self.enrichment_cache[str(body["cve_id"])] = dict(body)
            return [dict(body)]
        if method == "PATCH" and table == "enrichment_cache" and body is not None:
            cve = str(q.get("cve_id", "")).removeprefix("eq.")
            self.enrichment_cache[cve] = dict(body)
            return [dict(body)]
        if method == "GET" and table == "finding_observations":
            org_id = str(q.get("org_id", "")).removeprefix("eq.")
            scan_id = str(q.get("scan_id", "")).removeprefix("eq.")
            return [
                {"finding_id": row["finding_id"]}
                for row in self.observations
                if row["org_id"] == org_id and row["scan_id"] == scan_id
            ]
        if method == "GET" and table == "findings":
            org_id = str(q.get("org_id", "")).removeprefix("eq.")
            if "last_scan_id" in q:
                scan_id = str(q["last_scan_id"]).removeprefix("eq.")
                return [
                    dict(row)
                    for row in self.findings.values()
                    if row["org_id"] == org_id and row.get("last_scan_id") == scan_id
                ]
            if "id" in q and str(q["id"]).startswith("in.("):
                ids = set(str(q["id"])[4:-1].split(","))
                return [
                    dict(row)
                    for fid, row in self.findings.items()
                    if row["org_id"] == org_id and fid in ids
                ]
            return []
        if method == "PATCH" and table == "findings" and body is not None:
            fid = str(q.get("id", "")).removeprefix("eq.")
            self.findings[fid].update(body)
            return [dict(self.findings[fid])]
        if method == "PATCH" and table == "scans" and body is not None:
            sid = str(q.get("id", "")).removeprefix("eq.")
            self.scans[sid].update(body)
            return [dict(self.scans[sid])]
        raise AssertionError(f"Unexpected request: {method} {table} {q}")


class _FakeFeedClient:
    def __init__(self, records: dict[str, CveEnrichmentRecord]) -> None:
        self.records = records
        self.lookups: list[str] = []

    def lookup_cve(self, cve_id: str) -> CveEnrichmentRecord:
        self.lookups.append(cve_id)
        return self.records[cve_id]


def test_enrich_scan_findings_catches_historical_merged_cve() -> None:
    now_iso = datetime.now(timezone.utc).isoformat()
    client = _FakeDataClient(
        findings=[
            {
                "id": "finding-merged",
                "org_id": "org-1",
                "asset_id": "asset-1",
                "last_scan_id": "scan-newer",
                "cve_ids": ["CVE-2024-9999"],
                "cwe_ids": [],
                "category": "web_vulnerability",
                "service": "https",
                "port": 443,
                "title": "Merged historical finding",
                "severity": "medium",
                "cvss": None,
                "in_kev": False,
                "epss": 0.0,
                "epss_percentile": 0.0,
            }
        ],
        observations=[
            {"org_id": "org-1", "scan_id": "scan-older", "finding_id": "finding-merged"},
            {"org_id": "org-1", "scan_id": "scan-newer", "finding_id": "finding-merged"},
        ],
        assets=[{"id": "asset-1", "criticality": 5, "exposure": "internet"}],
        scans=[{"id": "scan-older", "enrichment_status": "pending"}],
    )
    feeds = _FakeFeedClient(
        {
            "CVE-2024-9999": CveEnrichmentRecord(
                cve_id="CVE-2024-9999",
                cvss=9.8,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                in_kev=True,
                kev_due_date="2025-01-15",
                kev_ransomware_use="Known",
                epss=0.92,
                epss_percentile=0.99,
                description="Critical KEV",
                cwe_ids=["CWE-89"],
                references_json=[],
                fetched_at=now_iso,
                from_cache=False,
                feed_status="complete",
            )
        }
    )

    status, enriched = enrich_scan_findings(
        data_client=client,
        access_token="tok",
        org_id="org-1",
        scan_id="scan-older",
        feed_client=feeds,
    )

    assert status == "complete"
    assert len(enriched) == 1
    assert enriched[0]["id"] == "finding-merged"
    assert enriched[0]["in_kev"] is True
    assert enriched[0]["cvss"] == 9.8
    assert enriched[0]["epss"] == 0.92
    assert "CWE-89" in enriched[0]["cwe_ids"]
    assert client.scans["scan-older"]["enrichment_status"] == "complete"
    assert feeds.lookups == ["CVE-2024-9999"]


def test_enrich_scan_findings_deduplicates_and_chunks_missing_ids() -> None:
    findings = [
        {
            "id": "finding-direct",
            "org_id": "org-1",
            "asset_id": "asset-1",
            "last_scan_id": "scan-older",
            "cve_ids": [],
            "cwe_ids": [],
            "category": "other",
            "service": "",
            "port": None,
            "title": "Direct match",
            "severity": "info",
        }
    ]
    observations = [
        {"org_id": "org-1", "scan_id": "scan-older", "finding_id": "finding-direct"}
    ]
    for i in range(105):
        fid = f"finding-hist-{i:03d}"
        findings.append(
            {
                "id": fid,
                "org_id": "org-1",
                "asset_id": "asset-1",
                "last_scan_id": "scan-newer",
                "cve_ids": [],
                "cwe_ids": [],
                "category": "other",
                "service": "",
                "port": None,
                "title": f"Historical {i}",
                "severity": "low",
            }
        )
        observations.append({"org_id": "org-1", "scan_id": "scan-older", "finding_id": fid})

    client = _FakeDataClient(
        findings=findings,
        observations=observations,
        assets=[{"id": "asset-1", "criticality": 3, "exposure": "internal"}],
        scans=[{"id": "scan-older", "enrichment_status": "pending"}],
    )

    status, enriched = enrich_scan_findings(
        data_client=client,
        access_token="tok",
        org_id="org-1",
        scan_id="scan-older",
        feed_client=_FakeFeedClient({}),
    )

    assert status == "complete"
    assert len(enriched) == 106
    in_calls = [q["id"] for m, t, q in client.calls if m == "GET" and t == "findings" and "id" in q]
    assert len(in_calls) == 2
    assert len(in_calls[0][4:-1].split(",")) == 100
    assert len(in_calls[1][4:-1].split(",")) == 5
