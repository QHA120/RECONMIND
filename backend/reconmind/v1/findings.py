from __future__ import annotations

import base64
from datetime import datetime, timezone
from typing import Any, Literal

from fastapi import APIRouter, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field

from reconmind.core.audit import record_audit_event
from reconmind.core.auth import get_runtime, require_authenticated_caller
from reconmind.core.errors import APIv1Error, DataAPIError, DataAPIUnavailable
from reconmind.core.org_context import parse_uuid_str, require_org_context
from reconmind.enrichment.attack_map import describe_technique_ids
from reconmind.enrichment.service import enrich_finding_record
from reconmind.importers.normalize import normalize_severity

router = APIRouter(tags=["findings"])

FINDING_STATUSES = ("open", "fixed", "accepted_risk", "false_positive", "not_seen")

_FINDING_SELECT = (
    "id,org_id,project_id,asset_id,fingerprint,title,port,protocol,"
    "service,product,version,cve_ids,cwe_ids,cvss,severity,status,status_note,"
    "priority_score,score_breakdown,in_kev,epss,epss_percentile,"
    "techniques,category,source_tool,source_tools,observation_count,"
    "match_reason,possible_duplicate_ids,status_source,status_updated_at,"
    "enrichment_status,enriched_at,first_scan_id,last_scan_id,created_at,updated_at"
)


class PatchFindingRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["open", "fixed", "accepted_risk", "false_positive"]
    note: str | None = Field(default=None, max_length=1000)


class BulkFindingsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding_ids: list[str] = Field(..., min_length=1, max_length=200)
    status: Literal["open", "fixed", "accepted_risk", "false_positive"]
    note: str | None = Field(default=None, max_length=1000)


def _encode_cursor(offset: int) -> str:
    return base64.urlsafe_b64encode(str(offset).encode("ascii")).decode("ascii")


def _decode_cursor(cursor: str | None) -> int:
    if not cursor:
        return 0
    try:
        offset = int(base64.urlsafe_b64decode(cursor.encode("ascii")).decode("ascii"))
    except Exception as exc:
        raise APIv1Error(
            status.HTTP_400_BAD_REQUEST,
            "invalid_cursor",
            "Pagination cursor is invalid.",
        ) from exc
    if offset < 0:
        raise APIv1Error(
            status.HTTP_400_BAD_REQUEST,
            "invalid_cursor",
            "Pagination cursor is invalid.",
        )
    return offset


def _validate_status_note(target_status: str, note: str | None) -> str | None:
    cleaned = note.strip() if isinstance(note, str) else ""
    if target_status in {"accepted_risk", "false_positive"} and not cleaned:
        raise APIv1Error(
            status.HTTP_400_BAD_REQUEST,
            "note_required",
            f"A mandatory note is required when setting status to '{target_status}'.",
        )
    return cleaned or None


_SEVERITY_RANK: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def _derive_effective_severity(row: dict[str, Any]) -> tuple[str, str]:
    raw_sev = row.get("severity")
    scanner_sev = normalize_severity(raw_sev if isinstance(raw_sev, str) else None)
    raw_cvss = row.get("cvss")
    cvss_val: float | None = None
    if raw_cvss is not None:
        try:
            cvss_val = float(raw_cvss)
        except (TypeError, ValueError):
            cvss_val = None
    if cvss_val is not None:
        cvss_sev = normalize_severity(None, cvss=cvss_val)
        if _SEVERITY_RANK.get(cvss_sev, 0) > _SEVERITY_RANK.get(scanner_sev, 0):
            return cvss_sev, "cvss"
    return scanner_sev, "scanner"


def _decorate_finding(row: dict[str, Any], asset_obj: dict[str, Any] | None) -> dict[str, Any]:
    techniques = describe_technique_ids(
        list(row.get("techniques") or []),
        category=str(row.get("category") or "other"),
        service=str(row.get("service") or ""),
        port=row.get("port"),
        cwe_ids=list(row.get("cwe_ids") or []),
        title=str(row.get("title") or ""),
    )
    effective_severity, severity_source = _derive_effective_severity(row)
    return {
        **row,
        "effective_severity": effective_severity,
        "severity_source": severity_source,
        "attack_techniques": techniques,
        "asset": {
            "id": asset_obj.get("id") if asset_obj else row.get("asset_id"),
            "ip": asset_obj.get("ip") if asset_obj else None,
            "hostname": asset_obj.get("hostname") if asset_obj else None,
            "criticality": asset_obj.get("criticality") if asset_obj else None,
            "exposure": asset_obj.get("exposure") if asset_obj else None,
        },
    }


@router.get("/findings")
def list_findings(
    request: Request,
    project_id: str | None = Query(default=None),
    severity: Literal["critical", "high", "medium", "low", "info"] | None = Query(default=None),
    finding_status: Literal[
        "open", "fixed", "accepted_risk", "false_positive", "not_seen"
    ] | None = Query(default=None, alias="status"),
    asset: str | None = Query(default=None),
    tag: str | None = Query(default=None),
    port: int | None = Query(default=None, ge=1, le=65535),
    service: str | None = Query(default=None),
    kev: bool | None = Query(default=None),
    category: str | None = Query(default=None),
    technique: str | None = Query(default=None),
    min_score: float | None = Query(default=None, ge=0, le=100),
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = Query(default=None),
) -> dict[str, Any]:
    caller = require_authenticated_caller(request)
    ctx = require_org_context(request, caller, min_role="viewer")
    offset = _decode_cursor(cursor)
    runtime = get_runtime(request)

    params: dict[str, str] = {
        "select": _FINDING_SELECT,
        "org_id": f"eq.{ctx.org_id}",
        "order": "priority_score.desc,id.desc",
    }
    if project_id:
        params["project_id"] = f"eq.{parse_uuid_str(project_id, field_name='project_id')}"
    if severity:
        params["severity"] = f"eq.{severity}"
    if finding_status:
        params["status"] = f"eq.{finding_status}"
    if port is not None:
        params["port"] = f"eq.{port}"
    if category:
        params["category"] = f"eq.{category.strip()}"

    try:
        rows = runtime.data_client.org_request(
            "GET",
            "findings",
            access_token=caller.access_token,
            params=params,
        )
        assets = runtime.data_client.org_request(
            "GET",
            "assets",
            access_token=caller.access_token,
            params={
                "select": "id,ip,hostname,tags,criticality,exposure",
                "org_id": f"eq.{ctx.org_id}",
            },
        )
    except DataAPIError as exc:
        raise APIv1Error(
            status.HTTP_403_FORBIDDEN,
            "forbidden",
            "Could not list findings.",
        ) from exc
    except DataAPIUnavailable as exc:
        raise APIv1Error(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "database_unavailable",
            "Findings service is temporarily unavailable.",
        ) from exc

    asset_map = {str(a["id"]): a for a in assets}
    filtered: list[dict[str, Any]] = []
    for row in rows:
        asset_obj = asset_map.get(str(row.get("asset_id")))
        if service and service.strip().lower() not in str(row.get("service") or "").lower():
            continue
        if kev is not None and bool(row.get("in_kev", False)) is not kev:
            continue
        if min_score is not None and float(row.get("priority_score") or 0.0) < min_score:
            continue
        if technique:
            tech_q = technique.strip().upper()
            if tech_q not in [str(t).upper() for t in (row.get("techniques") or [])]:
                continue
        if asset:
            q = asset.strip().lower()
            if asset_obj is None:
                continue
            if (
                q != str(asset_obj.get("id", "")).lower()
                and q not in str(asset_obj.get("ip") or "").lower()
                and q not in str(asset_obj.get("hostname") or "").lower()
            ):
                continue
        if tag:
            t_q = tag.strip().lower()
            if asset_obj is None or not any(
                str(t).lower() == t_q for t in (asset_obj.get("tags") or [])
            ):
                continue
        filtered.append(_decorate_finding(row, asset_obj))

    page = filtered[offset : offset + limit]
    next_cursor = _encode_cursor(offset + limit) if len(filtered) > offset + limit else None
    return {
        "findings": page,
        "next_cursor": next_cursor,
    }


@router.get("/findings/{finding_id}")
def get_finding(request: Request, finding_id: str) -> dict[str, Any]:
    caller = require_authenticated_caller(request)
    ctx = require_org_context(request, caller, min_role="viewer")
    fid = parse_uuid_str(finding_id, field_name="finding_id")
    runtime = get_runtime(request)

    try:
        rows = runtime.data_client.org_request(
            "GET",
            "findings",
            access_token=caller.access_token,
            params={
                "select": "*",
                "id": f"eq.{fid}",
                "org_id": f"eq.{ctx.org_id}",
                "limit": "1",
            },
        )
        if not rows:
            raise APIv1Error(status.HTTP_404_NOT_FOUND, "not_found", "Finding was not found.")

        finding = rows[0]
        assets = runtime.data_client.org_request(
            "GET",
            "assets",
            access_token=caller.access_token,
            params={
                "select": "id,ip,hostname,criticality,exposure",
                "id": f"eq.{finding['asset_id']}",
                "limit": "1",
            },
        )
        events = runtime.data_client.org_request(
            "GET",
            "finding_events",
            access_token=caller.access_token,
            params={
                "select": "id,type,scan_id,actor_id,note,at",
                "org_id": f"eq.{ctx.org_id}",
                "finding_id": f"eq.{fid}",
                "order": "at.asc,id.asc",
            },
        )
        observations = runtime.data_client.org_request(
            "GET",
            "finding_observations",
            access_token=caller.access_token,
            params={
                "select": (
                    "id,finding_id,scan_id,asset_id,source_tool,rule_id,location,"
                    "title,port,protocol,service,product,version,cve_ids,cwe_ids,"
                    "cvss,severity,evidence,match_reason,observed_at,created_at"
                ),
                "org_id": f"eq.{ctx.org_id}",
                "finding_id": f"eq.{fid}",
                "order": "observed_at.desc,created_at.desc",
            },
        )
        source_states = runtime.data_client.org_request(
            "GET",
            "finding_source_state",
            access_token=caller.access_token,
            params={
                "select": (
                    "id,finding_id,source_tool,state,last_seen_scan_id,"
                    "last_seen_at,last_checked_scan_id,last_checked_at,updated_at"
                ),
                "org_id": f"eq.{ctx.org_id}",
                "finding_id": f"eq.{fid}",
                "order": "source_tool.asc",
            },
        )
    except APIv1Error:
        raise
    except DataAPIError as exc:
        raise APIv1Error(
            status.HTTP_403_FORBIDDEN,
            "forbidden",
            "Could not retrieve finding.",
        ) from exc
    except DataAPIUnavailable as exc:
        raise APIv1Error(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "database_unavailable",
            "Findings service is temporarily unavailable.",
        ) from exc

    decorated = _decorate_finding(finding, assets[0] if assets else None)
    return {
        "finding": decorated,
        "events": events,
        "observations": observations,
        "source_states": source_states,
    }


@router.post("/findings/{finding_id}/enrich")
def enrich_single_finding_v1(request: Request, finding_id: str) -> dict[str, Any]:
    caller = require_authenticated_caller(request)
    ctx = require_org_context(request, caller, min_role="analyst")
    fid = parse_uuid_str(finding_id, field_name="finding_id")
    runtime = get_runtime(request)

    rows = runtime.data_client.org_request(
        "GET",
        "findings",
        access_token=caller.access_token,
        params={"select": "*", "id": f"eq.{fid}", "org_id": f"eq.{ctx.org_id}", "limit": "1"},
    )
    if not rows:
        raise APIv1Error(status.HTTP_404_NOT_FOUND, "not_found", "Finding was not found.")

    finding = rows[0]
    assets = runtime.data_client.org_request(
        "GET",
        "assets",
        access_token=caller.access_token,
        params={
            "select": "id,ip,hostname,criticality,exposure",
            "id": f"eq.{finding['asset_id']}",
            "limit": "1",
        },
    )
    org_rows = runtime.data_client.org_request(
        "GET",
        "organizations",
        access_token=caller.access_token,
        params={"select": "score_weights", "id": f"eq.{ctx.org_id}", "limit": "1"},
    )
    weights = org_rows[0].get("score_weights") if org_rows else None
    asset_obj = assets[0] if assets else None

    enriched = enrich_finding_record(
        data_client=runtime.data_client,
        access_token=caller.access_token,
        finding=finding,
        asset=asset_obj,
        score_weights=weights,
        force_refresh=True,
    )
    record_audit_event(
        request,
        caller=caller,
        org_id=ctx.org_id,
        action="finding.enriched",
        target=f"finding:{fid}",
    )
    return {"finding": _decorate_finding(enriched, asset_obj)}


@router.patch("/findings/{finding_id}")
def update_finding_status(
    request: Request,
    finding_id: str,
    payload: PatchFindingRequest,
) -> dict[str, Any]:
    caller = require_authenticated_caller(request)
    ctx = require_org_context(request, caller, min_role="analyst")
    fid = parse_uuid_str(finding_id, field_name="finding_id")
    cleaned_note = _validate_status_note(payload.status, payload.note)
    runtime = get_runtime(request)
    now_iso = datetime.now(timezone.utc).isoformat()

    try:
        updated = runtime.data_client.org_request(
            "PATCH",
            "findings",
            access_token=caller.access_token,
            params={"id": f"eq.{fid}", "org_id": f"eq.{ctx.org_id}"},
            body={
                "status": payload.status,
                "status_note": cleaned_note,
                "status_source": "manual",
                "status_updated_at": now_iso,
                "updated_at": now_iso,
            },
        )
    except DataAPIError as exc:
        raise APIv1Error(
            status.HTTP_403_FORBIDDEN,
            "forbidden",
            "Could not update finding status.",
        ) from exc
    except DataAPIUnavailable as exc:
        raise APIv1Error(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "database_unavailable",
            "Findings service is temporarily unavailable.",
        ) from exc

    if not updated:
        raise APIv1Error(status.HTTP_404_NOT_FOUND, "not_found", "Finding was not found.")

    finding_obj = updated[0]
    runtime.data_client.org_request(
        "POST",
        "finding_events",
        access_token=caller.access_token,
        body={
            "org_id": ctx.org_id,
            "project_id": finding_obj.get("project_id"),
            "asset_id": finding_obj.get("asset_id"),
            "finding_id": fid,
            "type": "status_changed",
            "scan_id": finding_obj.get("last_scan_id"),
            "actor_id": caller.user_id,
            "note": cleaned_note or f"Status set to {payload.status}",
        },
    )

    record_audit_event(
        request,
        caller=caller,
        org_id=ctx.org_id,
        action="finding.status_changed",
        target=f"finding:{fid}:status={payload.status}",
    )

    return {"finding": finding_obj}


@router.post("/findings/bulk")
def bulk_update_findings(
    request: Request,
    payload: BulkFindingsRequest,
) -> dict[str, Any]:
    caller = require_authenticated_caller(request)
    ctx = require_org_context(request, caller, min_role="analyst")
    cleaned_note = _validate_status_note(payload.status, payload.note)
    normalized_ids = [
        parse_uuid_str(raw_id, field_name="finding_ids") for raw_id in payload.finding_ids
    ]
    runtime = get_runtime(request)
    now_iso = datetime.now(timezone.utc).isoformat()

    updated_count = 0
    for fid in normalized_ids:
        updated = runtime.data_client.org_request(
            "PATCH",
            "findings",
            access_token=caller.access_token,
            params={"id": f"eq.{fid}", "org_id": f"eq.{ctx.org_id}"},
            body={
                "status": payload.status,
                "status_note": cleaned_note,
                "status_source": "manual",
                "status_updated_at": now_iso,
                "updated_at": now_iso,
            },
        )
        if updated:
            updated_count += 1
            fobj = updated[0]
            runtime.data_client.org_request(
                "POST",
                "finding_events",
                access_token=caller.access_token,
                body={
                    "org_id": ctx.org_id,
                    "project_id": fobj.get("project_id"),
                    "asset_id": fobj.get("asset_id"),
                    "finding_id": fid,
                    "type": "status_changed",
                    "scan_id": fobj.get("last_scan_id"),
                    "actor_id": caller.user_id,
                    "note": cleaned_note or f"Bulk status set to {payload.status}",
                },
            )

    record_audit_event(
        request,
        caller=caller,
        org_id=ctx.org_id,
        action="finding.bulk_status_changed",
        target=f"findings:count={updated_count}:status={payload.status}",
    )

    return {"updated": updated_count}


@router.get("/attack/matrix")
def get_attack_matrix(
    request: Request,
    project_id: str | None = Query(default=None),
) -> dict[str, Any]:
    caller = require_authenticated_caller(request)
    ctx = require_org_context(request, caller, min_role="viewer")
    runtime = get_runtime(request)

    params: dict[str, str] = {
        "select": "id,title,category,service,port,cwe_ids,techniques,priority_score,status",
        "org_id": f"eq.{ctx.org_id}",
        "status": "eq.open",
    }
    if project_id:
        params["project_id"] = f"eq.{parse_uuid_str(project_id, field_name='project_id')}"

    rows = runtime.data_client.org_request(
        "GET",
        "findings",
        access_token=caller.access_token,
        params=params,
    )

    by_tactic: dict[str, dict[str, dict[str, Any]]] = {}
    for row in rows:
        tech_objs = describe_technique_ids(
            list(row.get("techniques") or []),
            category=str(row.get("category") or "other"),
            service=str(row.get("service") or ""),
            port=row.get("port"),
            cwe_ids=list(row.get("cwe_ids") or []),
            title=str(row.get("title") or ""),
        )
        score = float(row.get("priority_score") or 0.0)
        for t in tech_objs:
            tactic = t["tactic"]
            tid = t["technique_id"]
            tactic_bucket = by_tactic.setdefault(tactic, {})
            entry = tactic_bucket.setdefault(
                tid,
                {
                    "technique_id": tid,
                    "technique_name": t["technique_name"],
                    "tactic": tactic,
                    "finding_count": 0,
                    "max_priority_score": 0.0,
                },
            )
            entry["finding_count"] += 1
            if score > entry["max_priority_score"]:
                entry["max_priority_score"] = round(score, 2)

    tactics_list = [
        {
            "tactic": tactic,
            "techniques": sorted(
                tech_map.values(),
                key=lambda x: (-x["finding_count"], -x["max_priority_score"], x["technique_id"]),
            ),
        }
        for tactic, tech_map in sorted(by_tactic.items())
    ]
    return {"tactics": tactics_list, "total_open_findings": len(rows)}
