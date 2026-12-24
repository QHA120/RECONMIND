from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from fastapi import status

from reconmind.core.errors import APIv1Error, DataAPIError, DataAPIUnavailable, plan_limit_error
from reconmind.core.org_context import PLAN_LIMITS, OrgContext
from reconmind.enrichment.service import enrich_scan_findings
from reconmind.importers.burp import import_burp_root
from reconmind.importers.detect import detect_and_parse_raw
from reconmind.importers.json_artifacts import import_json_artifact
from reconmind.importers.nessus import import_nessus_root
from reconmind.importers.nmap_xml import import_nmap_xml_root
from reconmind.importers.normalize import (
    NormalizedAssetRef,
    ParsedScanArtifact,
    ScanCoverage,
    compute_canonical_fingerprint,
    compute_observation_hash,
    normalize_cve_set,
    parse_scan_timestamp,
)
from reconmind.importers.nuclei import import_nuclei_items
from reconmind.importers.openvas import import_openvas_root
from reconmind.importers.trivy import import_trivy_json
from reconmind.scoring.priority import compute_priority_score


@dataclass(frozen=True)
class ImportPipelineResult:
    scan: dict[str, Any]
    job: dict[str, Any]
    duplicate: bool


def parse_scan_bytes(raw_bytes: bytes) -> ParsedScanArtifact:
    """Detect format by content and normalize into ParsedScanArtifact."""
    detected = detect_and_parse_raw(raw_bytes)

    if detected.source_tool == "nmap":
        if detected.xml_root is None:
            raise ValueError("Parsed Nmap XML payload is missing.")
        return import_nmap_xml_root(detected.xml_root)
    if detected.source_tool == "nessus":
        if detected.xml_root is None:
            raise ValueError("Parsed Nessus XML payload is missing.")
        return import_nessus_root(detected.xml_root)
    if detected.source_tool == "openvas":
        if detected.xml_root is None:
            raise ValueError("Parsed OpenVAS XML payload is missing.")
        return import_openvas_root(detected.xml_root)
    if detected.source_tool == "burp":
        if detected.xml_root is None:
            raise ValueError("Parsed Burp XML payload is missing.")
        return import_burp_root(detected.xml_root)
    if detected.source_tool == "nuclei":
        if detected.jsonl_items is None:
            raise ValueError("Parsed Nuclei JSONL payload is missing.")
        return import_nuclei_items(detected.jsonl_items)
    if detected.source_tool == "trivy":
        if not isinstance(detected.json_data, dict):
            raise ValueError("Parsed Trivy JSON payload must be an object.")
        return import_trivy_json(detected.json_data)
    if detected.source_tool in {"nmap_json", "reconmind_json"}:
        if not isinstance(detected.json_data, dict):
            raise ValueError("Parsed JSON scan payload must be an object.")
        return import_json_artifact(detected.json_data, source_tool=detected.source_tool)

    raise ValueError(f"Unhandled source_tool: {detected.source_tool}")


def _current_period() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m")


def _match_existing_asset(
    ref: NormalizedAssetRef,
    by_ip: dict[str, dict[str, Any]],
    by_hostname: dict[str, dict[str, Any]],
) -> dict[str, Any] | None:
    if ref.ip and ref.ip.strip():
        found = by_ip.get(ref.ip.strip().lower())
        if found is not None:
            return found
    if ref.hostname and ref.hostname.strip():
        found = by_hostname.get(ref.hostname.strip().lower())
        if found is not None:
            return found
    return None


def _index_asset(
    asset: dict[str, Any],
    by_ip: dict[str, dict[str, Any]],
    by_hostname: dict[str, dict[str, Any]],
) -> None:
    ip = asset.get("ip")
    if isinstance(ip, str) and ip.strip():
        by_ip[ip.strip().lower()] = asset
    hostname = asset.get("hostname")
    if isinstance(hostname, str) and hostname.strip():
        by_hostname[hostname.strip().lower()] = asset


def run_import_pipeline(
    *,
    data_client: Any,
    ctx: OrgContext,
    project_id: str,
    original_filename: str,
    raw_bytes: bytes,
) -> ImportPipelineResult:
    """Execute idempotent scan import, asset merge, scoring, and drift diffing under RLS."""
    access_token = ctx.caller.access_token
    org_id = ctx.org_id
    user_id = ctx.caller.user_id

    # 1. Validate & normalize input before touching database state
    parsed = parse_scan_bytes(raw_bytes)
    file_hash = hashlib.sha256(raw_bytes).hexdigest()

    # 2. Check idempotency by (org_id, project_id, file_hash)
    try:
        existing_scans = data_client.org_request(
            "GET",
            "scans",
            access_token=access_token,
            params={
                "select": "*",
                "org_id": f"eq.{org_id}",
                "project_id": f"eq.{project_id}",
                "file_hash": f"eq.{file_hash}",
                "limit": "1",
            },
        )
    except DataAPIError as exc:
        raise APIv1Error(
            status.HTTP_403_FORBIDDEN,
            "forbidden",
            "Could not query project scans.",
        ) from exc
    except DataAPIUnavailable as exc:
        raise APIv1Error(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "database_unavailable",
            "Scan database is temporarily unavailable.",
        ) from exc

    if existing_scans:
        existing_scan = existing_scans[0]
        existing_jobs = data_client.org_request(
            "GET",
            "import_jobs",
            access_token=access_token,
            params={
                "select": "*",
                "org_id": f"eq.{org_id}",
                "scan_id": f"eq.{existing_scan['id']}",
                "order": "created_at.desc",
                "limit": "1",
            },
        )
        job_row = (
            existing_jobs[0]
            if existing_jobs
            else {
                "id": existing_scan["id"],
                "org_id": org_id,
                "project_id": project_id,
                "scan_id": existing_scan["id"],
                "status": "completed",
                "progress": 100,
                "stage": "completed",
                "duplicate": True,
            }
        )
        return ImportPipelineResult(scan=existing_scan, job=job_row, duplicate=True)

    # 3. Enforce monthly scan quota before creating a new scan
    period = _current_period()
    usage_rows = data_client.org_request(
        "GET",
        "usage_counters",
        access_token=access_token,
        params={
            "select": "period,scans_used,ai_calls_used",
            "org_id": f"eq.{org_id}",
            "period": f"eq.{period}",
            "limit": "1",
        },
    )
    scans_used = int(usage_rows[0]["scans_used"]) if usage_rows else 0
    scans_limit = int(PLAN_LIMITS[ctx.plan]["scans_per_month"])
    if scans_used >= scans_limit:
        raise plan_limit_error(
            "scans_per_month",
            f"The {ctx.plan} plan allows {scans_limit} scan(s) per month.",
        )

    # Fetch org score weights
    org_rows = data_client.org_request(
        "GET",
        "organizations",
        access_token=access_token,
        params={"select": "score_weights", "id": f"eq.{org_id}", "limit": "1"},
    )
    score_weights = org_rows[0].get("score_weights") if org_rows else None

    now_iso = datetime.now(timezone.utc).isoformat()

    scan_tool = (parsed.source_tool or "unknown").strip().lower()
    scan_observed_at = parse_scan_timestamp(parsed.scanned_at) or now_iso
    scan_coverage = (
        parsed.coverage
        if parsed.coverage is not None
        else ScanCoverage(scope="unknown", complete=False)
    )

    # 4. Create scan + import job rows
    created_scans = data_client.org_request(
        "POST",
        "scans",
        access_token=access_token,
        body={
            "org_id": org_id,
            "project_id": project_id,
            "source_tool": parsed.source_tool,
            "original_filename": original_filename[:260],
            "file_hash": file_hash,
            "scanned_at": scan_observed_at,
            "status": "processing",
            "finding_count": 0,
            "asset_count": 0,
            "coverage": scan_coverage.to_dict(),
            "created_by": user_id,
        },
    )
    scan_row = created_scans[0]
    scan_id = str(scan_row["id"])

    created_jobs = data_client.org_request(
        "POST",
        "import_jobs",
        access_token=access_token,
        body={
            "org_id": org_id,
            "project_id": project_id,
            "scan_id": scan_id,
            "status": "running",
            "progress": 15,
            "stage": "merging_assets",
            "total_items": len(parsed.findings),
            "processed_items": 0,
            "duplicate": False,
            "created_by": user_id,
        },
    )
    job_row = created_jobs[0]
    job_id = str(job_row["id"])

    # 5. Load org assets and merge hosts by IP then hostname
    existing_assets = data_client.org_request(
        "GET",
        "assets",
        access_token=access_token,
        params={"select": "*", "org_id": f"eq.{org_id}"},
    )
    assets_by_ip: dict[str, dict[str, Any]] = {}
    assets_by_hostname: dict[str, dict[str, Any]] = {}
    for asset in existing_assets:
        _index_asset(asset, assets_by_ip, assets_by_hostname)

    asset_id_by_identity: dict[str, str] = {}
    asset_record_by_id: dict[str, dict[str, Any]] = {
        str(a["id"]): a for a in existing_assets
    }
    scanned_asset_ids: set[str] = set()
    events_to_insert: list[dict[str, Any]] = []

    all_host_records = list(parsed.hosts)
    known_identities = {h.asset.identity() for h in all_host_records}
    for finding in parsed.findings:
        ident = finding.asset.identity()
        if ident and ident not in known_identities:
            known_identities.add(ident)
            all_host_records.append(
                # Host referenced only by finding without host block
                type(parsed.hosts[0])(asset=finding.asset, ports=[])
                if parsed.hosts
                else _synthetic_host_record(finding.asset)
            )

    for host_rec in all_host_records:
        ident = host_rec.asset.identity()
        if not ident:
            continue

        new_services = [p.to_dict() for p in host_rec.ports if p.state == "open"]
        new_port_keys = {
            (int(p["port"]), str(p.get("protocol") or "tcp"))
            for p in new_services
            if p.get("port") is not None
        }

        matched = _match_existing_asset(host_rec.asset, assets_by_ip, assets_by_hostname)
        if matched is None:
            inserted_assets = data_client.org_request(
                "POST",
                "assets",
                access_token=access_token,
                body={
                    "org_id": org_id,
                    "ip": host_rec.asset.ip,
                    "hostname": (
                        host_rec.asset.hostname.lower()
                        if host_rec.asset.hostname
                        else None
                    ),
                    "os": host_rec.asset.os,
                    "criticality": 3,
                    "exposure": "unknown",
                    "tags": [],
                    "services": new_services,
                    "first_seen": now_iso,
                    "last_seen": now_iso,
                },
            )
            asset_obj = inserted_assets[0]
            aid = str(asset_obj["id"])
            _index_asset(asset_obj, assets_by_ip, assets_by_hostname)
            asset_record_by_id[aid] = asset_obj
            asset_id_by_identity[ident] = aid
            scanned_asset_ids.add(aid)

            events_to_insert.append(
                {
                    "org_id": org_id,
                    "project_id": project_id,
                    "asset_id": aid,
                    "finding_id": None,
                    "type": "asset_first_seen",
                    "scan_id": scan_id,
                    "actor_id": user_id,
                    "note": f"Discovered via {parsed.source_tool}",
                }
            )
            for port_num, proto in sorted(new_port_keys):
                events_to_insert.append(
                    {
                        "org_id": org_id,
                        "project_id": project_id,
                        "asset_id": aid,
                        "finding_id": None,
                        "type": "port_opened",
                        "scan_id": scan_id,
                        "actor_id": user_id,
                        "note": f"Port {port_num}/{proto} opened",
                    }
                )
        else:
            aid = str(matched["id"])
            asset_id_by_identity[ident] = aid
            scanned_asset_ids.add(aid)

            raw_services = matched.get("services")
            old_services = raw_services if isinstance(raw_services, list) else []
            old_port_keys = {
                (int(p["port"]), str(p.get("protocol") or "tcp"))
                for p in old_services
                if isinstance(p, dict) and p.get("port") is not None
            }

            if new_services:
                for port_num, proto in sorted(new_port_keys - old_port_keys):
                    events_to_insert.append(
                        {
                            "org_id": org_id,
                            "project_id": project_id,
                            "asset_id": aid,
                            "finding_id": None,
                            "type": "port_opened",
                            "scan_id": scan_id,
                            "actor_id": user_id,
                            "note": f"Port {port_num}/{proto} opened",
                        }
                    )
                for port_num, proto in sorted(old_port_keys - new_port_keys):
                    events_to_insert.append(
                        {
                            "org_id": org_id,
                            "project_id": project_id,
                            "asset_id": aid,
                            "finding_id": None,
                            "type": "port_closed",
                            "scan_id": scan_id,
                            "actor_id": user_id,
                            "note": f"Port {port_num}/{proto} closed",
                        }
                    )

            merged_patch: dict[str, Any] = {
                "last_seen": now_iso,
                "updated_at": now_iso,
            }
            if not matched.get("ip") and host_rec.asset.ip:
                merged_patch["ip"] = host_rec.asset.ip
            if not matched.get("hostname") and host_rec.asset.hostname:
                merged_patch["hostname"] = host_rec.asset.hostname.lower()
            if host_rec.asset.os:
                merged_patch["os"] = host_rec.asset.os
            if new_services:
                merged_patch["services"] = new_services

            updated_assets = data_client.org_request(
                "PATCH",
                "assets",
                access_token=access_token,
                params={"id": f"eq.{aid}"},
                body=merged_patch,
            )
            updated_obj = updated_assets[0] if updated_assets else {**matched, **merged_patch}
            _index_asset(updated_obj, assets_by_ip, assets_by_hostname)
            asset_record_by_id[aid] = updated_obj

    # 6. Load existing findings, observations, and per-scanner state for conservative matching
    existing_findings = data_client.org_request(
        "GET",
        "findings",
        access_token=access_token,
        params={
            "select": "*",
            "org_id": f"eq.{org_id}",
            "project_id": f"eq.{project_id}",
        },
    )
    existing_observations = data_client.org_request(
        "GET",
        "finding_observations",
        access_token=access_token,
        params={
            "select": "*",
            "org_id": f"eq.{org_id}",
            "project_id": f"eq.{project_id}",
        },
    )
    existing_source_states = data_client.org_request(
        "GET",
        "finding_source_state",
        access_token=access_token,
        params={
            "select": "*",
            "org_id": f"eq.{org_id}",
            "project_id": f"eq.{project_id}",
        },
    )

    obs_by_fid: dict[str, list[dict[str, Any]]] = {}
    for obs in existing_observations:
        obs_by_fid.setdefault(str(obs["finding_id"]), []).append(obs)

    entries_by_id: dict[str, dict[str, Any]] = {}
    entries_by_bucket: dict[tuple[str, str, int | None], list[dict[str, Any]]] = {}
    used_fingerprints: set[str] = set()
    for f_row in existing_findings:
        fid = str(f_row["id"])
        used_fingerprints.add(str(f_row.get("fingerprint") or ""))
        entry = _build_finding_index_entry(f_row, obs_by_fid.get(fid, []))
        entries_by_id[fid] = entry
        entries_by_bucket.setdefault(entry["bucket"], []).append(entry)

    state_by_fid_tool: dict[tuple[str, str], dict[str, Any]] = {}
    states_by_fid: dict[str, list[dict[str, Any]]] = {}
    for st in existing_source_states:
        fid = str(st["finding_id"])
        tool_key = str(st.get("source_tool") or "unknown").strip().lower()
        state_by_fid_tool[(fid, tool_key)] = st
        states_by_fid.setdefault(fid, []).append(st)

    scan_ts_dt = _parse_ts_dt(scan_observed_at)
    seen_scan_obs_hashes: set[str] = set()
    seen_finding_ids: set[str] = set()
    seen_meta_by_fid: dict[str, dict[str, Any]] = {}
    touched_finding_ids: set[str] = set()
    processed_obs_count = 0

    for finding in parsed.findings:
        ident = finding.asset.identity()
        aid = asset_id_by_identity.get(ident)
        if not aid:
            continue

        obs_tool = (finding.source_tool or scan_tool or "unknown").strip().lower()
        proto, port_val = _norm_port_key(finding.protocol, finding.port)
        rule_id = (finding.rule_id or "").strip()
        loc = _norm_text(finding.location)
        cve_set = _norm_id_set(finding.cve_ids)
        cwe_set = _norm_id_set(finding.cwe_ids)
        norm_title = _norm_text(finding.title)
        obs_hash = compute_observation_hash(
            source_tool=obs_tool,
            asset_id=aid,
            protocol=proto,
            port=port_val,
            rule_id=rule_id,
            location=loc,
            cve_ids=sorted(cve_set),
            title=finding.title,
            evidence=finding.evidence,
        )
        if obs_hash in seen_scan_obs_hashes:
            continue
        seen_scan_obs_hashes.add(obs_hash)
        processed_obs_count += 1

        bucket_key = (aid, proto, port_val)
        bucket = entries_by_bucket.setdefault(bucket_key, [])
        matched_entry, match_reason, dup_ids = _match_incoming_finding(
            bucket=bucket,
            tool=obs_tool,
            rule_id=rule_id,
            loc=loc,
            norm_title=norm_title,
            cve_set=cve_set,
            cwe_set=cwe_set,
        )
        asset_obj = asset_record_by_id[aid]

        if matched_entry is None:
            fp = compute_canonical_fingerprint(
                org_id=org_id,
                asset_id=aid,
                source_tool=obs_tool,
                protocol=proto,
                port=port_val,
                rule_id=rule_id,
                location=loc,
                title=finding.title,
                cve_ids=sorted(cve_set),
            )
            if fp in used_fingerprints:
                fp = compute_canonical_fingerprint(
                    org_id=org_id,
                    asset_id=aid,
                    source_tool=obs_tool,
                    protocol=proto,
                    port=port_val,
                    rule_id=rule_id,
                    location=loc,
                    title=finding.title,
                    cve_ids=sorted(cve_set),
                    disambiguator=obs_hash[:16],
                )
            used_fingerprints.add(fp)

            score = compute_priority_score(
                in_kev=False,
                epss=0.0,
                cvss=finding.cvss,
                severity=finding.severity,
                criticality=int(asset_obj.get("criticality", 3)),
                exposure=str(asset_obj.get("exposure", "unknown")),
                weights=score_weights,
            )
            clean_dup_ids = _dedupe_ids(dup_ids)
            inserted_findings = data_client.org_request(
                "POST",
                "findings",
                access_token=access_token,
                body={
                    "org_id": org_id,
                    "project_id": project_id,
                    "asset_id": aid,
                    "fingerprint": fp,
                    "title": finding.title[:500],
                    "port": port_val,
                    "protocol": proto,
                    "service": finding.service,
                    "product": finding.product,
                    "version": finding.version,
                    "cve_ids": sorted(cve_set),
                    "cwe_ids": sorted(cwe_set),
                    "cvss": finding.cvss,
                    "severity": finding.severity,
                    "evidence": finding.evidence,
                    "status": "open",
                    "status_source": "auto",
                    "status_updated_at": now_iso,
                    "first_scan_id": scan_id,
                    "last_scan_id": scan_id,
                    "priority_score": score,
                    "in_kev": False,
                    "epss": 0.0,
                    "epss_percentile": 0.0,
                    "techniques": [],
                    "category": finding.category,
                    "source_tool": obs_tool,
                    "source_tools": [obs_tool],
                    "observation_count": 1,
                    "match_reason": match_reason,
                    "possible_duplicate_ids": clean_dup_ids,
                },
            )
            f_row = inserted_findings[0]
            fid = str(f_row["id"])
            matched_entry = _build_finding_index_entry(f_row, [])
            entries_by_id[fid] = matched_entry
            bucket.append(matched_entry)
            is_new_finding = True

            for cand_id in clean_dup_ids:
                cand_entry = entries_by_id.get(cand_id)
                if cand_entry is None or cand_id == fid:
                    continue
                cand_dups = _append_unique_id(
                    list(cand_entry["finding"].get("possible_duplicate_ids") or []),
                    fid,
                )
                if cand_dups != list(cand_entry["finding"].get("possible_duplicate_ids") or []):
                    cand_entry["finding"]["possible_duplicate_ids"] = cand_dups
                    data_client.org_request(
                        "PATCH",
                        "findings",
                        access_token=access_token,
                        params={"id": f"eq.{cand_id}"},
                        body={"possible_duplicate_ids": cand_dups, "updated_at": now_iso},
                    )
        else:
            fid = str(matched_entry["finding"]["id"])
            is_new_finding = False

        created_obs_rows = data_client.org_request(
            "POST",
            "finding_observations",
            access_token=access_token,
            body={
                "org_id": org_id,
                "project_id": project_id,
                "finding_id": fid,
                "scan_id": scan_id,
                "asset_id": aid,
                "source_tool": obs_tool,
                "rule_id": rule_id,
                "location": loc,
                "title": finding.title[:500],
                "port": port_val,
                "protocol": proto,
                "service": finding.service,
                "product": finding.product,
                "version": finding.version,
                "cve_ids": sorted(cve_set),
                "cwe_ids": sorted(cwe_set),
                "cvss": finding.cvss,
                "severity": finding.severity,
                "evidence": finding.evidence,
                "match_reason": match_reason,
                "observed_at": scan_observed_at,
                "obs_hash": obs_hash,
            },
        )
        obs_row = created_obs_rows[0]
        _record_obs_in_entry(matched_entry, obs_row)

        seen_finding_ids.add(fid)
        touched_finding_ids.add(fid)
        meta = seen_meta_by_fid.setdefault(
            fid,
            {
                "is_new": is_new_finding,
                "tools": set(),
                "match_reason": match_reason,
            },
        )
        meta["tools"].add(obs_tool)

    # Update per-scanner state for findings seen in this scan
    for fid in seen_finding_ids:
        entry = entries_by_id[fid]
        f_row = entry["finding"]
        aid = str(f_row["asset_id"])
        meta = seen_meta_by_fid[fid]
        is_new_finding = bool(meta["is_new"])
        match_reason = str(meta["match_reason"])

        for tool_key in sorted(meta["tools"]):
            st_key = (fid, tool_key)
            st_row = state_by_fid_tool.get(st_key)
            if st_row is None:
                inserted_st = data_client.org_request(
                    "POST",
                    "finding_source_state",
                    access_token=access_token,
                    body={
                        "org_id": org_id,
                        "project_id": project_id,
                        "finding_id": fid,
                        "source_tool": tool_key,
                        "state": "open",
                        "last_seen_scan_id": scan_id,
                        "last_seen_at": scan_observed_at,
                        "last_checked_scan_id": scan_id,
                        "last_checked_at": scan_observed_at,
                        "updated_at": now_iso,
                    },
                )
                created_st = inserted_st[0]
                state_by_fid_tool[st_key] = created_st
                states_by_fid.setdefault(fid, []).append(created_st)
                meta["saw_current"] = True
                events_to_insert.append(
                    {
                        "org_id": org_id,
                        "project_id": project_id,
                        "asset_id": aid,
                        "finding_id": fid,
                        "type": "new" if is_new_finding else "persisting",
                        "scan_id": scan_id,
                        "actor_id": user_id,
                        "note": f"Observed by {tool_key} ({match_reason})",
                    }
                )
            else:
                prev_checked_dt = _parse_ts_dt(st_row.get("last_checked_at"))
                is_older = (
                    prev_checked_dt is not None
                    and scan_ts_dt is not None
                    and scan_ts_dt < prev_checked_dt
                )
                if is_older:
                    events_to_insert.append(
                        {
                            "org_id": org_id,
                            "project_id": project_id,
                            "asset_id": aid,
                            "finding_id": fid,
                            "type": "historical_observation",
                            "scan_id": scan_id,
                            "actor_id": user_id,
                            "note": (
                                f"Older {tool_key} observation imported; latest status preserved"
                            ),
                        }
                    )
                else:
                    prev_src_state = str(st_row.get("state") or "open")
                    meta["saw_current"] = True
                    st_patch = {
                        "state": "open",
                        "last_seen_scan_id": scan_id,
                        "last_seen_at": scan_observed_at,
                        "last_checked_scan_id": scan_id,
                        "last_checked_at": scan_observed_at,
                        "updated_at": now_iso,
                    }
                    updated_st = data_client.org_request(
                        "PATCH",
                        "finding_source_state",
                        access_token=access_token,
                        params={"id": f"eq.{st_row['id']}"},
                        body=st_patch,
                    )
                    new_st = updated_st[0] if updated_st else {**st_row, **st_patch}
                    st_row.update(new_st)
                    if prev_src_state in {"fixed", "not_seen"}:
                        event_type = "regressed"
                        note = f"Re-observed by {tool_key} after being {prev_src_state}"
                    else:
                        event_type = "persisting"
                        note = f"Observed by {tool_key} ({match_reason})"
                    events_to_insert.append(
                        {
                            "org_id": org_id,
                            "project_id": project_id,
                            "asset_id": aid,
                            "finding_id": fid,
                            "type": event_type,
                            "scan_id": scan_id,
                            "actor_id": user_id,
                            "note": note,
                        }
                    )

    # 7. Coverage-aware, same-scanner auto-resolution (never cross-scanner or out-of-order)
    for (fid, tool_key), st_row in list(state_by_fid_tool.items()):
        if tool_key != scan_tool:
            continue
        if fid in seen_finding_ids:
            continue
        if str(st_row.get("state") or "open") != "open":
            continue

        prev_checked_dt = _parse_ts_dt(st_row.get("last_checked_at"))
        if prev_checked_dt is not None and scan_ts_dt is not None and scan_ts_dt < prev_checked_dt:
            continue

        entry = entries_by_id.get(fid)
        if entry is None:
            continue
        f_row = entry["finding"]
        aid = str(f_row["asset_id"])
        host_keys = _asset_host_keys(asset_record_by_id.get(aid))
        tool_obs = [
            o
            for o in entry["obs"]
            if str(o.get("source_tool") or "unknown").strip().lower() == scan_tool
        ]
        if not tool_obs:
            continue
        is_covered = all(
            scan_coverage.covers_finding(
                host_keys=host_keys,
                protocol=str(o.get("protocol") or "tcp"),
                port=o.get("port"),
                location=str(o.get("location") or ""),
            )
            for o in tool_obs
        )
        if not is_covered:
            continue

        st_patch = {
            "state": "fixed",
            "last_checked_scan_id": scan_id,
            "last_checked_at": scan_observed_at,
            "updated_at": now_iso,
        }
        updated_st = data_client.org_request(
            "PATCH",
            "finding_source_state",
            access_token=access_token,
            params={"id": f"eq.{st_row['id']}"},
            body=st_patch,
        )
        new_st = updated_st[0] if updated_st else {**st_row, **st_patch}
        st_row.update(new_st)
        touched_finding_ids.add(fid)
        events_to_insert.append(
            {
                "org_id": org_id,
                "project_id": project_id,
                "asset_id": aid,
                "finding_id": fid,
                "type": "fixed",
                "scan_id": scan_id,
                "actor_id": user_id,
                "note": f"Not reported in covering {scan_tool} scan",
            }
        )

    # Recompute deterministic rollup summary onto canonical v1_findings rows
    for fid in touched_finding_ids:
        entry = entries_by_id[fid]
        f_row = entry["finding"]
        aid = str(f_row["asset_id"])
        asset_obj = asset_record_by_id.get(aid) or {}
        all_obs_sorted = sorted(entry["obs"], key=_obs_sort_key, reverse=True)
        if not all_obs_sorted:
            continue
        newest_obs = all_obs_sorted[0]
        source_tools = sorted(
            {
                str(o.get("source_tool") or "unknown").strip().lower()
                for o in all_obs_sorted
            }
        )
        merged_cves = sorted(
            {
                str(c).strip().upper()
                for o in all_obs_sorted
                for c in (o.get("cve_ids") or [])
                if str(c).strip()
            }
        )
        merged_cwes = sorted(
            {
                str(c).strip().upper()
                for c in list(f_row.get("cwe_ids") or [])
                + [c for o in all_obs_sorted for c in (o.get("cwe_ids") or [])]
                if str(c).strip()
            }
        )
        cvss_vals = [float(o["cvss"]) for o in all_obs_sorted if o.get("cvss") is not None]
        if f_row.get("enriched_at") and f_row.get("cvss") is not None:
            cvss_vals.append(float(f_row["cvss"]))
        best_cvss = max(cvss_vals) if cvss_vals else None
        best_severity = max(
            (str(o.get("severity") or "info").lower() for o in all_obs_sorted),
            key=lambda s: _SEVERITY_RANK.get(s, 0),
            default="info",
        )
        score = compute_priority_score(
            in_kev=bool(f_row.get("in_kev", False)),
            epss=float(f_row.get("epss") or 0.0),
            cvss=best_cvss,
            severity=best_severity,
            criticality=int(asset_obj.get("criticality", 3)),
            exposure=str(asset_obj.get("exposure", "unknown")),
            weights=score_weights,
        )

        prev_status = str(f_row.get("status") or "open")
        status_source = str(f_row.get("status_source") or "auto")
        status_updated_dt = _parse_ts_dt(f_row.get("status_updated_at"))
        meta = seen_meta_by_fid.get(fid) or {}
        saw_current = bool(meta.get("saw_current", False))

        next_status = prev_status
        next_status_source = status_source
        next_status_updated_at = f_row.get("status_updated_at")

        if prev_status in {"accepted_risk", "false_positive"}:
            pass
        elif prev_status == "fixed" and status_source == "manual":
            if (
                saw_current
                and status_updated_dt is not None
                and scan_ts_dt is not None
                and scan_ts_dt > status_updated_dt
            ):
                next_status = "open"
                next_status_source = "auto"
                next_status_updated_at = now_iso
        else:
            fid_states = states_by_fid.get(fid, [])
            if any(str(s.get("state") or "open") == "open" for s in fid_states):
                rollup_status = "open"
            elif fid_states:
                rollup_status = "fixed"
            else:
                rollup_status = prev_status
            if rollup_status != prev_status:
                next_status = rollup_status
                next_status_source = "auto"
                next_status_updated_at = now_iso

        rollup_patch: dict[str, Any] = {
            "source_tools": source_tools,
            "observation_count": len(all_obs_sorted),
            "cve_ids": merged_cves,
            "cwe_ids": merged_cwes,
            "cvss": best_cvss,
            "severity": best_severity,
            "evidence": str(newest_obs.get("evidence") or ""),
            "last_scan_id": str(newest_obs.get("scan_id") or f_row.get("last_scan_id")),
            "priority_score": score,
            "status": next_status,
            "status_source": next_status_source,
            "status_updated_at": next_status_updated_at,
            "updated_at": now_iso,
        }
        updated_rows = data_client.org_request(
            "PATCH",
            "findings",
            access_token=access_token,
            params={"id": f"eq.{fid}"},
            body=rollup_patch,
        )
        if updated_rows:
            entry["finding"].update(updated_rows[0])
        else:
            entry["finding"].update(rollup_patch)

    for event in events_to_insert:
        data_client.org_request(
            "POST",
            "finding_events",
            access_token=access_token,
            body=event,
        )

    # 7b. Run CVE threat-intel enrichment, ATT&CK mapping, and composite score breakdown
    enrichment_status, _ = enrich_scan_findings(
        data_client=data_client,
        access_token=access_token,
        org_id=org_id,
        scan_id=scan_id,
    )

    # 8. Finalize scan, job, and usage counter
    finding_total = processed_obs_count
    asset_total = len(scanned_asset_ids)

    updated_scans = data_client.org_request(
        "PATCH",
        "scans",
        access_token=access_token,
        params={"id": f"eq.{scan_id}"},
        body={
            "status": "completed",
            "finding_count": finding_total,
            "asset_count": asset_total,
            "enrichment_status": enrichment_status,
        },
    )
    final_scan = updated_scans[0] if updated_scans else {
        **scan_row,
        "status": "completed",
        "finding_count": finding_total,
        "asset_count": asset_total,
    }

    updated_jobs = data_client.org_request(
        "PATCH",
        "import_jobs",
        access_token=access_token,
        params={"id": f"eq.{job_id}"},
        body={
            "status": "completed",
            "progress": 100,
            "stage": "completed",
            "processed_items": finding_total,
            "updated_at": now_iso,
        },
    )
    final_job = updated_jobs[0] if updated_jobs else {
        **job_row,
        "status": "completed",
        "progress": 100,
        "stage": "completed",
        "processed_items": finding_total,
    }

    if usage_rows:
        data_client.org_request(
            "PATCH",
            "usage_counters",
            access_token=access_token,
            params={"org_id": f"eq.{org_id}", "period": f"eq.{period}"},
            body={"scans_used": scans_used + 1, "updated_at": now_iso},
        )
    else:
        data_client.org_request(
            "POST",
            "usage_counters",
            access_token=access_token,
            body={
                "org_id": org_id,
                "period": period,
                "scans_used": 1,
                "ai_calls_used": 0,
            },
        )

    return ImportPipelineResult(scan=final_scan, job=final_job, duplicate=False)



_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _parse_ts_dt(raw: Any) -> datetime | None:
    if not raw:
        return None
    normalized = parse_scan_timestamp(str(raw))
    if not normalized:
        return None
    try:
        return datetime.fromisoformat(normalized)
    except ValueError:
        return None


def _obs_sort_key(obs: dict[str, Any]) -> tuple[float, float, str]:
    obs_dt = _parse_ts_dt(obs.get("observed_at"))
    created_dt = _parse_ts_dt(obs.get("created_at"))
    return (
        obs_dt.timestamp() if obs_dt else 0.0,
        created_dt.timestamp() if created_dt else 0.0,
        str(obs.get("id") or ""),
    )


def _norm_port_key(protocol: Any, port: Any) -> tuple[str, int | None]:
    proto = str(protocol or "tcp").strip().lower()
    if port is None or isinstance(port, bool):
        return proto, None
    return proto, int(port)


def _norm_text(raw: Any) -> str:
    return " ".join(str(raw or "").strip().lower().split())


def _norm_id_set(values: Any) -> frozenset[str]:
    if not isinstance(values, (list, tuple, set, frozenset)):
        return frozenset()
    return frozenset(normalize_cve_set([str(v) for v in values]))


def _dedupe_ids(ids: list[str], limit: int = 25) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for raw in ids:
        item = str(raw).strip()
        if item and item not in seen:
            seen.add(item)
            out.append(item)
            if len(out) >= limit:
                break
    return out


def _append_unique_id(existing: list[str], new_id: str, limit: int = 25) -> list[str]:
    return _dedupe_ids([str(x) for x in existing] + [new_id], limit=limit)


def _asset_host_keys(asset_obj: dict[str, Any] | None) -> set[str]:
    keys: set[str] = set()
    if not asset_obj:
        return keys
    for field_name in ("ip", "hostname"):
        val = asset_obj.get(field_name)
        if isinstance(val, str) and val.strip():
            keys.add(val.strip().lower())
    return keys


def _build_finding_index_entry(
    finding_row: dict[str, Any],
    obs_rows: list[dict[str, Any]],
) -> dict[str, Any]:
    proto, port_val = _norm_port_key(finding_row.get("protocol"), finding_row.get("port"))
    entry: dict[str, Any] = {
        "finding": dict(finding_row),
        "bucket": (str(finding_row["asset_id"]), proto, port_val),
        "obs": [],
        "tool_rule_loc": set(),
        "tool_loc_title_cves": set(),
        "obs_cve_sets": set(),
        "all_cves": set(_norm_id_set(finding_row.get("cve_ids"))),
        "all_cwes": set(_norm_id_set(finding_row.get("cwe_ids"))),
        "locations": set(),
        "titles": set(),
    }
    if finding_row.get("title"):
        entry["titles"].add(_norm_text(finding_row.get("title")))
    for obs in obs_rows:
        _record_obs_in_entry(entry, obs)
    if not entry["locations"]:
        entry["locations"].add("")
    if not entry["obs_cve_sets"] and entry["all_cves"]:
        entry["obs_cve_sets"].add(frozenset(entry["all_cves"]))
    return entry


def _record_obs_in_entry(entry: dict[str, Any], obs: dict[str, Any]) -> None:
    entry["obs"].append(obs)
    obs_tool = str(obs.get("source_tool") or "unknown").strip().lower()
    obs_rule = str(obs.get("rule_id") or "").strip()
    obs_loc = _norm_text(obs.get("location"))
    obs_title = _norm_text(obs.get("title"))
    obs_cves = _norm_id_set(obs.get("cve_ids"))
    obs_cwes = _norm_id_set(obs.get("cwe_ids"))
    if obs_rule:
        entry["tool_rule_loc"].add((obs_tool, obs_rule, obs_loc))
    else:
        entry["tool_loc_title_cves"].add((obs_tool, obs_loc, obs_title, obs_cves))
    if obs_cves:
        entry["obs_cve_sets"].add(obs_cves)
        entry["all_cves"].update(obs_cves)
    if obs_cwes:
        entry["all_cwes"].update(obs_cwes)
    entry["locations"].add(obs_loc)
    if obs_title:
        entry["titles"].add(obs_title)


def _loc_compatible(cand_locs: set[str], inc_loc: str) -> bool:
    if not inc_loc:
        return cand_locs <= {""}
    return inc_loc in cand_locs


def _match_incoming_finding(
    *,
    bucket: list[dict[str, Any]],
    tool: str,
    rule_id: str,
    loc: str,
    norm_title: str,
    cve_set: frozenset[str],
    cwe_set: frozenset[str],
) -> tuple[dict[str, Any] | None, str, list[str]]:
    # Tier 1a: Exact same scanner + rule_id + location
    if rule_id:
        t1 = [e for e in bucket if (tool, rule_id, loc) in e["tool_rule_loc"]]
        if len(t1) == 1:
            return t1[0], "exact_same_scanner", []
        if len(t1) > 1:
            return None, "ambiguous_new", [str(e["finding"]["id"]) for e in t1]

        # Safe bridge for legacy backfilled rows whose rule_id was unknown before upgrade
        t1_bf = [
            e
            for e in bucket
            if any(
                str(o.get("match_reason") or "") == "backfill"
                and not str(o.get("rule_id") or "").strip()
                and str(o.get("source_tool") or "").strip().lower() == tool
                and _norm_text(o.get("location")) == loc
                and _norm_text(o.get("title")) == norm_title
                and _norm_id_set(o.get("cve_ids")) == cve_set
                for o in e["obs"]
            )
        ]
        if len(t1_bf) == 1:
            return t1_bf[0], "exact_same_scanner_backfill", []
    else:
        # Tier 1b: Rule-less same-scanner exact match
        t1b = [e for e in bucket if (tool, loc, norm_title, cve_set) in e["tool_loc_title_cves"]]
        if len(t1b) == 1:
            return t1b[0], "exact_same_scanner", []
        if len(t1b) > 1:
            return None, "ambiguous_new", [str(e["finding"]["id"]) for e in t1b]

    # Tier 2: High-confidence exact CVE / exact CVE-set match with compatible location
    if cve_set:
        t2 = [
            e
            for e in bucket
            if _loc_compatible(e["locations"], loc) and cve_set in e["obs_cve_sets"]
        ]
        if len(t2) == 1:
            reason = "exact_cve_service" if len(cve_set) == 1 else "exact_cve_set_service"
            return t2[0], reason, []
        if len(t2) > 1:
            return None, "ambiguous_new", [str(e["finding"]["id"]) for e in t2]

    # Tier 3: Never auto-merge uncertain matches; flag as possible duplicates
    dup_ids: list[str] = []
    for e in bucket:
        cve_overlap = bool(cve_set and (cve_set & e["all_cves"]))
        cwe_same_loc = bool(cwe_set and loc in e["locations"] and (cwe_set & e["all_cwes"]))
        title_same_loc = bool(norm_title and loc in e["locations"] and norm_title in e["titles"])
        if cve_overlap or cwe_same_loc or title_same_loc:
            dup_ids.append(str(e["finding"]["id"]))
    return None, "new", _dedupe_ids(dup_ids)

def _synthetic_host_record(asset: NormalizedAssetRef):
    from reconmind.importers.normalize import NormalizedHostRecord

    return NormalizedHostRecord(asset=asset, ports=[])
