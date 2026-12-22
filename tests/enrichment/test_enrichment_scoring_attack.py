from __future__ import annotations

from datetime import datetime, timedelta, timezone

from reconmind.enrichment.attack_map import describe_technique_ids, map_finding_to_attack
from reconmind.enrichment.feeds import is_cache_entry_fresh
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
