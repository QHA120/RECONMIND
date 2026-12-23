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
    NormalizedFinding,
    ParsedScanArtifact,
    compute_finding_fingerprint,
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
            "scanned_at": parsed.scanned_at or now_iso,
            "status": "processing",
            "finding_count": 0,
            "asset_count": 0,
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

    # 6. Dedupe findings by deterministic fingerprint & diff against existing project findings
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
    findings_by_fp: dict[str, dict[str, Any]] = {
        str(f["fingerprint"]): f for f in existing_findings
    }

    deduped_incoming: dict[str, tuple[NormalizedFinding, str]] = {}
    for finding in parsed.findings:
        ident = finding.asset.identity()
        aid = asset_id_by_identity.get(ident)
        if not aid:
            continue
        fp = compute_finding_fingerprint(
            org_id=org_id,
            asset=finding.asset,
            protocol=finding.protocol,
            port=finding.port,
            title=finding.title,
            cve_ids=finding.cve_ids,
        )
        deduped_incoming.setdefault(fp, (finding, aid))

    seen_fps: set[str] = set()
    for fp, (finding, aid) in deduped_incoming.items():
        seen_fps.add(fp)
        asset_obj = asset_record_by_id[aid]
        score = compute_priority_score(
            in_kev=False,
            epss=0.0,
            cvss=finding.cvss,
            severity=finding.severity,
            criticality=int(asset_obj.get("criticality", 3)),
            exposure=str(asset_obj.get("exposure", "unknown")),
            weights=score_weights,
        )

        prev = findings_by_fp.get(fp)
        if prev is None:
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
                    "port": finding.port,
                    "protocol": finding.protocol,
                    "service": finding.service,
                    "product": finding.product,
                    "version": finding.version,
                    "cve_ids": finding.cve_ids,
                    "cvss": finding.cvss,
                    "severity": finding.severity,
                    "evidence": finding.evidence,
                    "status": "open",
                    "first_scan_id": scan_id,
                    "last_scan_id": scan_id,
                    "priority_score": score,
                    "in_kev": False,
                    "epss": 0.0,
                    "epss_percentile": 0.0,
                    "techniques": [],
                    "category": finding.category,
                    "source_tool": finding.source_tool,
                },
            )
            fid = str(inserted_findings[0]["id"])
            events_to_insert.append(
                {
                    "org_id": org_id,
                    "project_id": project_id,
                    "asset_id": aid,
                    "finding_id": fid,
                    "type": "new",
                    "scan_id": scan_id,
                    "actor_id": user_id,
                    "note": None,
                }
            )
        else:
            fid = str(prev["id"])
            prev_status = str(prev.get("status", "open"))
            if prev_status in {"fixed", "not_seen"}:
                next_status = "open"
                event_type = "regressed"
            elif prev_status in {"accepted_risk", "false_positive"}:
                next_status = prev_status
                event_type = "persisting"
            else:
                next_status = "open"
                event_type = "persisting"

            data_client.org_request(
                "PATCH",
                "findings",
                access_token=access_token,
                params={"id": f"eq.{fid}"},
                body={
                    "status": next_status,
                    "last_scan_id": scan_id,
                    "priority_score": score,
                    "evidence": finding.evidence,
                    "updated_at": now_iso,
                },
            )
            events_to_insert.append(
                {
                    "org_id": org_id,
                    "project_id": project_id,
                    "asset_id": aid,
                    "finding_id": fid,
                    "type": event_type,
                    "scan_id": scan_id,
                    "actor_id": user_id,
                    "note": None,
                }
            )

    # 7. Previous open findings not seen -> fixed (if asset scanned) else not_seen
    for fp, prev in findings_by_fp.items():
        if fp in seen_fps:
            continue
        if str(prev.get("status")) != "open":
            continue
        fid = str(prev["id"])
        aid = str(prev["asset_id"])
        if aid in scanned_asset_ids:
            next_status = "fixed"
            event_type = "fixed"
        else:
            next_status = "not_seen"
            event_type = "not_seen"

        data_client.org_request(
            "PATCH",
            "findings",
            access_token=access_token,
            params={"id": f"eq.{fid}"},
            body={"status": next_status, "updated_at": now_iso},
        )
        events_to_insert.append(
            {
                "org_id": org_id,
                "project_id": project_id,
                "asset_id": aid,
                "finding_id": fid,
                "type": event_type,
                "scan_id": scan_id,
                "actor_id": user_id,
                "note": None,
            }
        )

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
    finding_total = len(deduped_incoming)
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


def _synthetic_host_record(asset: NormalizedAssetRef):
    from reconmind.importers.normalize import NormalizedHostRecord

    return NormalizedHostRecord(asset=asset, ports=[])
