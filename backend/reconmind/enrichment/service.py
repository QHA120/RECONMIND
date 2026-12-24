from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from reconmind.enrichment.attack_map import map_finding_to_attack
from reconmind.enrichment.feeds import (
    CveEnrichmentRecord,
    ThreatIntelFeedClient,
    is_cache_entry_fresh,
)
from reconmind.scoring.priority import compute_priority_breakdown


def _get_or_fetch_cve(
    *,
    data_client: Any,
    access_token: str,
    cve_id: str,
    feed_client: ThreatIntelFeedClient,
    force_refresh: bool = False,
) -> CveEnrichmentRecord:
    norm_cve = cve_id.strip().upper()
    cached_rows = data_client.org_request(
        "GET",
        "enrichment_cache",
        access_token=access_token,
        params={"select": "*", "cve_id": f"eq.{norm_cve}", "limit": "1"},
    )
    cached = cached_rows[0] if cached_rows else None

    if cached and not force_refresh and is_cache_entry_fresh(cached.get("fetched_at")):
        return CveEnrichmentRecord(
            cve_id=norm_cve,
            cvss=float(cached["cvss"]) if cached.get("cvss") is not None else None,
            cvss_vector=cached.get("cvss_vector"),
            in_kev=bool(cached.get("in_kev", False)),
            kev_due_date=cached.get("kev_due_date"),
            kev_ransomware_use=cached.get("kev_ransomware_use"),
            epss=float(cached.get("epss") or 0.0),
            epss_percentile=float(cached.get("epss_percentile") or 0.0),
            description=cached.get("description"),
            cwe_ids=list(cached.get("cwe_ids") or []),
            references_json=list(cached.get("references_json") or []),
            fetched_at=str(cached.get("fetched_at") or ""),
            from_cache=True,
            feed_status="complete",
        )

    fetched = feed_client.lookup_cve(norm_cve)
    if fetched.feed_status == "offline" and cached is not None:
        return CveEnrichmentRecord(
            cve_id=norm_cve,
            cvss=float(cached["cvss"]) if cached.get("cvss") is not None else None,
            cvss_vector=cached.get("cvss_vector"),
            in_kev=bool(cached.get("in_kev", False)),
            kev_due_date=cached.get("kev_due_date"),
            kev_ransomware_use=cached.get("kev_ransomware_use"),
            epss=float(cached.get("epss") or 0.0),
            epss_percentile=float(cached.get("epss_percentile") or 0.0),
            description=cached.get("description"),
            cwe_ids=list(cached.get("cwe_ids") or []),
            references_json=list(cached.get("references_json") or []),
            fetched_at=str(cached.get("fetched_at") or ""),
            from_cache=True,
            feed_status="offline",
        )

    if fetched.feed_status != "offline":
        cache_body = {
            "cve_id": norm_cve,
            "cvss": fetched.cvss,
            "cvss_vector": fetched.cvss_vector,
            "in_kev": fetched.in_kev,
            "kev_due_date": fetched.kev_due_date,
            "kev_ransomware_use": fetched.kev_ransomware_use,
            "epss": fetched.epss,
            "epss_percentile": fetched.epss_percentile,
            "description": fetched.description,
            "cwe_ids": fetched.cwe_ids,
            "references_json": fetched.references_json,
            "fetched_at": fetched.fetched_at,
        }
        if cached:
            data_client.org_request(
                "PATCH",
                "enrichment_cache",
                access_token=access_token,
                params={"cve_id": f"eq.{norm_cve}"},
                body=cache_body,
            )
        else:
            data_client.org_request(
                "POST",
                "enrichment_cache",
                access_token=access_token,
                body=cache_body,
            )

    return fetched


def enrich_finding_record(
    *,
    data_client: Any,
    access_token: str,
    finding: dict[str, Any],
    asset: dict[str, Any] | None,
    score_weights: dict[str, float] | None,
    feed_client: ThreatIntelFeedClient | None = None,
    force_refresh: bool = False,
) -> dict[str, Any]:
    """Enrich a single finding with CVE threat intel, ATT&CK techniques, and score breakdown."""
    client = feed_client or ThreatIntelFeedClient()
    cve_ids = [str(c).strip().upper() for c in (finding.get("cve_ids") or []) if str(c).strip()]

    in_kev = bool(finding.get("in_kev", False))
    max_epss = float(finding.get("epss") or 0.0)
    max_epss_pct = float(finding.get("epss_percentile") or 0.0)
    best_cvss: float | None = (
        float(finding["cvss"]) if finding.get("cvss") is not None else None
    )
    merged_cwes: list[str] = list(finding.get("cwe_ids") or [])

    statuses: list[str] = []
    for cve_id in cve_ids:
        rec = _get_or_fetch_cve(
            data_client=data_client,
            access_token=access_token,
            cve_id=cve_id,
            feed_client=client,
            force_refresh=force_refresh,
        )
        statuses.append(rec.feed_status)
        if rec.in_kev:
            in_kev = True
        if rec.epss > max_epss:
            max_epss = rec.epss
            max_epss_pct = rec.epss_percentile
        if rec.cvss is not None and (best_cvss is None or rec.cvss > best_cvss):
            best_cvss = rec.cvss
        for cwe in rec.cwe_ids:
            if cwe not in merged_cwes:
                merged_cwes.append(cwe)

    if not cve_ids:
        enrichment_status = "complete"
    elif all(s == "offline" for s in statuses):
        enrichment_status = "offline"
    elif any(s in {"partial", "offline"} for s in statuses):
        enrichment_status = "partial"
    else:
        enrichment_status = "complete"

    techniques_matches = map_finding_to_attack(
        category=str(finding.get("category") or "other"),
        service=str(finding.get("service") or ""),
        port=finding.get("port"),
        cwe_ids=merged_cwes,
        title=str(finding.get("title") or ""),
    )
    technique_ids = [m.technique_id for m in techniques_matches]

    criticality = int(asset.get("criticality", 3)) if asset else 3
    exposure = str(asset.get("exposure", "unknown")) if asset else "unknown"

    breakdown = compute_priority_breakdown(
        in_kev=in_kev,
        epss=max_epss,
        cvss=best_cvss,
        severity=str(finding.get("severity") or "info"),
        criticality=criticality,
        exposure=exposure,
        weights=score_weights,
    )

    now_iso = datetime.now(timezone.utc).isoformat()
    patch_body = {
        "cvss": best_cvss,
        "in_kev": in_kev,
        "epss": round(max_epss, 5),
        "epss_percentile": round(max_epss_pct, 5),
        "cwe_ids": merged_cwes,
        "techniques": technique_ids,
        "priority_score": breakdown["score"],
        "score_breakdown": breakdown,
        "enrichment_status": enrichment_status,
        "enriched_at": now_iso,
        "updated_at": now_iso,
    }

    updated = data_client.org_request(
        "PATCH",
        "findings",
        access_token=access_token,
        params={"id": f"eq.{finding['id']}"},
        body=patch_body,
    )
    return updated[0] if updated else {**finding, **patch_body}


def enrich_scan_findings(
    *,
    data_client: Any,
    access_token: str,
    org_id: str,
    scan_id: str,
    feed_client: ThreatIntelFeedClient | None = None,
    force_refresh: bool = False,
) -> tuple[str, list[dict[str, Any]]]:
    """Enrich all findings touched by a scan and update scan.enrichment_status."""
    client = feed_client or ThreatIntelFeedClient()
    org_rows = data_client.org_request(
        "GET",
        "organizations",
        access_token=access_token,
        params={"select": "score_weights", "id": f"eq.{org_id}", "limit": "1"},
    )
    score_weights = org_rows[0].get("score_weights") if org_rows else None

    last_scan_findings = data_client.org_request(
        "GET",
        "findings",
        access_token=access_token,
        params={
            "select": "*",
            "org_id": f"eq.{org_id}",
            "last_scan_id": f"eq.{scan_id}",
        },
    )
    findings_by_id: dict[str, dict[str, Any]] = {}
    for row in last_scan_findings:
        fid = row.get("id")
        if fid is not None:
            findings_by_id[str(fid)] = row

    obs_rows = data_client.org_request(
        "GET",
        "finding_observations",
        access_token=access_token,
        params={
            "select": "finding_id",
            "org_id": f"eq.{org_id}",
            "scan_id": f"eq.{scan_id}",
        },
    )
    observed_ids = sorted(
        {str(row["finding_id"]) for row in obs_rows if row.get("finding_id") is not None}
    )
    missing_ids = [fid for fid in observed_ids if fid not in findings_by_id]
    chunk_size = 100
    for start in range(0, len(missing_ids), chunk_size):
        chunk = missing_ids[start : start + chunk_size]
        extra_findings = data_client.org_request(
            "GET",
            "findings",
            access_token=access_token,
            params={
                "select": "*",
                "org_id": f"eq.{org_id}",
                "id": f"in.({','.join(chunk)})",
            },
        )
        for row in extra_findings:
            fid = row.get("id")
            if fid is not None:
                findings_by_id[str(fid)] = row

    findings = list(findings_by_id.values())
    assets = data_client.org_request(
        "GET",
        "assets",
        access_token=access_token,
        params={"select": "id,criticality,exposure", "org_id": f"eq.{org_id}"},
    )
    asset_map = {str(a["id"]): a for a in assets}

    enriched_rows: list[dict[str, Any]] = []
    for f in findings:
        enriched = enrich_finding_record(
            data_client=data_client,
            access_token=access_token,
            finding=f,
            asset=asset_map.get(str(f.get("asset_id"))),
            score_weights=score_weights,
            feed_client=client,
            force_refresh=force_refresh,
        )
        enriched_rows.append(enriched)

    if not enriched_rows:
        overall_status = "complete"
    elif all(r.get("enrichment_status") == "offline" for r in enriched_rows):
        overall_status = "offline"
    elif any(r.get("enrichment_status") in {"partial", "offline"} for r in enriched_rows):
        overall_status = "partial"
    else:
        overall_status = "complete"

    data_client.org_request(
        "PATCH",
        "scans",
        access_token=access_token,
        params={"id": f"eq.{scan_id}", "org_id": f"eq.{org_id}"},
        body={"enrichment_status": overall_status},
    )
    return overall_status, enriched_rows
