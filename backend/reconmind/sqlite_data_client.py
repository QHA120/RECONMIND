from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from reconmind.core.errors import DataAPIError, DataAPIUnavailable

LOCAL_USER_ID = "00000000-0000-4000-8000-000000000001"
LOCAL_ORG_ID = "00000000-0000-4000-8000-000000000002"
LOCAL_PROJECT_ID = "00000000-0000-4000-8000-000000000003"
LOCAL_USER_EMAIL = "local@reconmind.local"

_DEFAULT_SCORE_WEIGHTS: dict[str, float] = {
    "kev": 0.30,
    "epss": 0.25,
    "cvss": 0.20,
    "criticality": 0.15,
    "exposure": 0.10,
}

_ALLOWED_METHODS = frozenset({"GET", "POST", "PATCH", "DELETE"})

_TABLE_MAP: dict[str, str] = {
    "organizations": "v1_organizations",
    "memberships": "v1_memberships",
    "projects": "v1_projects",
    "subscriptions": "v1_subscriptions",
    "usage_counters": "v1_usage_counters",
    "audit_log": "v1_audit_log",
    "scans": "v1_scans",
    "import_jobs": "v1_import_jobs",
    "assets": "v1_assets",
    "findings": "v1_findings",
    "finding_observations": "v1_finding_observations",
    "finding_source_state": "v1_finding_source_state",
    "finding_events": "v1_finding_events",
    "enrichment_cache": "v1_enrichment_cache",
    "ai_threads": "v1_ai_threads",
    "ai_messages": "v1_ai_messages",
    "reports": "v1_reports",
    "posture_shares": "v1_posture_shares",
}

_TABLE_COLUMNS: dict[str, frozenset[str]] = {
    "organizations": frozenset({
        "id", "name", "plan", "retention_days", "ai_mode",
        "branding", "score_weights", "created_by", "created_at", "updated_at",
    }),
    "memberships": frozenset({
        "org_id", "user_id", "role", "invited_email", "created_at", "updated_at",
    }),
    "projects": frozenset({
        "id", "org_id", "name", "description", "created_by", "created_at", "updated_at",
    }),
    "subscriptions": frozenset({
        "org_id", "plan",
        "status", "current_period_start", "current_period_end", "updated_at",
    }),
    "usage_counters": frozenset({
        "org_id", "period", "scans_used", "ai_calls_used", "updated_at",
    }),
    "audit_log": frozenset({
        "id", "org_id", "actor_id", "action", "target", "ip", "at",
    }),
    "scans": frozenset({
        "id", "org_id", "project_id", "source_tool", "original_filename",
        "file_hash", "scanned_at", "storage_path", "status", "finding_count",
        "asset_count", "enrichment_status", "coverage", "created_by", "created_at",
    }),
    "import_jobs": frozenset({
        "id", "org_id", "project_id", "scan_id", "status", "progress",
        "stage", "total_items", "processed_items", "duplicate",
        "error_code", "error_message", "created_by", "created_at", "updated_at",
    }),
    "assets": frozenset({
        "id", "org_id", "ip", "hostname", "os", "owner", "criticality",
        "exposure", "tags", "services", "first_seen", "last_seen",
        "created_at", "updated_at",
    }),
    "findings": frozenset({
        "id", "org_id", "project_id", "asset_id", "fingerprint", "title",
        "port", "protocol", "service", "product", "version", "cve_ids",
        "cvss", "severity", "evidence", "status", "status_note",
        "status_source", "status_updated_at",
        "first_scan_id", "last_scan_id", "priority_score", "in_kev",
        "epss", "epss_percentile", "techniques", "category", "source_tool",
        "source_tools", "observation_count", "match_reason", "possible_duplicate_ids",
        "score_breakdown", "enrichment_status", "enriched_at", "cwe_ids",
        "created_at", "updated_at",
    }),
    "finding_observations": frozenset({
        "id", "org_id", "project_id", "finding_id", "scan_id", "asset_id",
        "source_tool", "rule_id", "location", "title", "port", "protocol",
        "service", "product", "version", "cve_ids", "cwe_ids", "cvss",
        "severity", "evidence", "match_reason", "observed_at", "obs_hash",
        "created_at",
    }),
    "finding_source_state": frozenset({
        "id", "org_id", "project_id", "finding_id", "source_tool", "state",
        "last_seen_scan_id", "last_seen_at", "last_checked_scan_id",
        "last_checked_at", "updated_at",
    }),
    "finding_events": frozenset({
        "id", "org_id", "project_id", "asset_id", "finding_id",
        "type", "scan_id", "actor_id", "note", "at",
    }),
    "enrichment_cache": frozenset({
        "cve_id", "cvss", "cvss_vector", "in_kev", "kev_due_date",
        "kev_ransomware_use", "epss", "epss_percentile", "description",
        "cwe_ids", "references_json", "fetched_at",
    }),
    "ai_threads": frozenset({
        "id", "org_id", "project_id", "title", "ai_mode",
        "created_by", "created_at", "updated_at",
    }),
    "ai_messages": frozenset({
        "id", "org_id", "thread_id", "role", "content", "redacted_prompt",
        "citations", "model_provider", "created_by", "created_at",
    }),
    "reports": frozenset({
        "id", "org_id", "project_id", "report_type", "title", "format",
        "summary", "content", "metadata", "created_by", "created_at",
    }),
    "posture_shares": frozenset({
        "id", "org_id", "project_id", "share_token", "title",
        "snapshot", "expires_at", "revoked_at", "created_by", "created_at",
    }),
}

_UUID_ID_TABLES = frozenset({
    "organizations", "projects", "scans", "import_jobs", "assets",
    "findings", "finding_observations", "finding_source_state",
    "ai_threads", "ai_messages", "reports", "posture_shares",
})

_BOOL_COLUMNS: dict[str, frozenset[str]] = {
    "import_jobs": frozenset({"duplicate"}),
    "findings": frozenset({"in_kev"}),
    "enrichment_cache": frozenset({"in_kev"}),
}

_JSON_COLUMNS: dict[str, frozenset[str]] = {
    "organizations": frozenset({"branding", "score_weights"}),
    "scans": frozenset({"coverage"}),
    "assets": frozenset({"tags", "services"}),
    "findings": frozenset({
        "cve_ids", "techniques", "score_breakdown", "cwe_ids",
        "source_tools", "possible_duplicate_ids",
    }),
    "finding_observations": frozenset({"cve_ids", "cwe_ids"}),
    "enrichment_cache": frozenset({"cwe_ids", "references_json"}),
    "ai_messages": frozenset({"citations"}),
    "reports": frozenset({"metadata"}),
    "posture_shares": frozenset({"snapshot"}),
}

_INT_COLUMNS: dict[str, frozenset[str]] = {
    "organizations": frozenset({"retention_days"}),
    "usage_counters": frozenset({"scans_used", "ai_calls_used"}),
    "audit_log": frozenset({"id"}),
    "scans": frozenset({"finding_count", "asset_count"}),
    "import_jobs": frozenset({"progress", "total_items", "processed_items"}),
    "assets": frozenset({"criticality"}),
    "findings": frozenset({"port", "observation_count"}),
    "finding_observations": frozenset({"port"}),
    "finding_events": frozenset({"id"}),
}

_FLOAT_COLUMNS: dict[str, frozenset[str]] = {
    "findings": frozenset({"cvss", "priority_score", "epss", "epss_percentile"}),
    "finding_observations": frozenset({"cvss"}),
    "enrichment_cache": frozenset({"cvss", "epss", "epss_percentile"}),
}

_NOW_COLUMNS: dict[str, tuple[str, ...]] = {
    "organizations": ("created_at", "updated_at"),
    "memberships": ("created_at", "updated_at"),
    "projects": ("created_at", "updated_at"),
    "subscriptions": ("updated_at",),
    "usage_counters": ("updated_at",),
    "audit_log": ("at",),
    "scans": ("created_at",),
    "import_jobs": ("created_at", "updated_at"),
    "assets": ("first_seen", "last_seen", "created_at", "updated_at"),
    "findings": ("created_at", "updated_at"),
    "finding_observations": ("created_at",),
    "finding_source_state": ("updated_at",),
    "finding_events": ("at",),
    "enrichment_cache": ("fetched_at",),
    "ai_threads": ("created_at", "updated_at"),
    "ai_messages": ("created_at",),
    "reports": ("created_at",),
    "posture_shares": ("created_at",),
}

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS v1_organizations (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    plan TEXT NOT NULL DEFAULT 'team',
    retention_days INTEGER NOT NULL DEFAULT 365,
    ai_mode TEXT NOT NULL DEFAULT 'redacted',
    branding TEXT NOT NULL DEFAULT '{}',
    score_weights TEXT NOT NULL DEFAULT '{}',
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS v1_memberships (
    org_id TEXT NOT NULL REFERENCES v1_organizations(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL,
    role TEXT NOT NULL,
    invited_email TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (org_id, user_id)
);

CREATE TABLE IF NOT EXISTS v1_projects (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES v1_organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (org_id, name)
);

CREATE TABLE IF NOT EXISTS v1_subscriptions (
    org_id TEXT PRIMARY KEY REFERENCES v1_organizations(id) ON DELETE CASCADE,
    plan TEXT NOT NULL DEFAULT 'team',
    status TEXT NOT NULL DEFAULT 'active',
    current_period_start TEXT NOT NULL,
    current_period_end TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS v1_usage_counters (
    org_id TEXT NOT NULL REFERENCES v1_organizations(id) ON DELETE CASCADE,
    period TEXT NOT NULL,
    scans_used INTEGER NOT NULL DEFAULT 0,
    ai_calls_used INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (org_id, period)
);

CREATE TABLE IF NOT EXISTS v1_audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id TEXT NOT NULL REFERENCES v1_organizations(id) ON DELETE CASCADE,
    actor_id TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    ip TEXT,
    at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS v1_scans (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES v1_organizations(id) ON DELETE CASCADE,
    project_id TEXT NOT NULL REFERENCES v1_projects(id) ON DELETE CASCADE,
    source_tool TEXT NOT NULL,
    original_filename TEXT NOT NULL DEFAULT '',
    file_hash TEXT NOT NULL,
    scanned_at TEXT,
    storage_path TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'completed',
    finding_count INTEGER NOT NULL DEFAULT 0,
    asset_count INTEGER NOT NULL DEFAULT 0,
    enrichment_status TEXT NOT NULL DEFAULT 'pending',
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (org_id, project_id, file_hash)
);

CREATE TABLE IF NOT EXISTS v1_import_jobs (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES v1_organizations(id) ON DELETE CASCADE,
    project_id TEXT NOT NULL REFERENCES v1_projects(id) ON DELETE CASCADE,
    scan_id TEXT REFERENCES v1_scans(id) ON DELETE CASCADE,
    status TEXT NOT NULL DEFAULT 'completed',
    progress INTEGER NOT NULL DEFAULT 100,
    stage TEXT NOT NULL DEFAULT 'completed',
    total_items INTEGER NOT NULL DEFAULT 0,
    processed_items INTEGER NOT NULL DEFAULT 0,
    duplicate INTEGER NOT NULL DEFAULT 0,
    error_code TEXT,
    error_message TEXT,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS v1_assets (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES v1_organizations(id) ON DELETE CASCADE,
    ip TEXT,
    hostname TEXT,
    os TEXT,
    owner TEXT,
    criticality INTEGER NOT NULL DEFAULT 3,
    exposure TEXT NOT NULL DEFAULT 'unknown',
    tags TEXT NOT NULL DEFAULT '[]',
    services TEXT NOT NULL DEFAULT '[]',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS v1_findings (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES v1_organizations(id) ON DELETE CASCADE,
    project_id TEXT NOT NULL REFERENCES v1_projects(id) ON DELETE CASCADE,
    asset_id TEXT NOT NULL REFERENCES v1_assets(id) ON DELETE CASCADE,
    fingerprint TEXT NOT NULL,
    title TEXT NOT NULL,
    port INTEGER,
    protocol TEXT NOT NULL DEFAULT 'tcp',
    service TEXT NOT NULL DEFAULT '',
    product TEXT NOT NULL DEFAULT '',
    version TEXT NOT NULL DEFAULT '',
    cve_ids TEXT NOT NULL DEFAULT '[]',
    cvss REAL,
    severity TEXT NOT NULL DEFAULT 'info',
    evidence TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'open',
    status_note TEXT,
    first_scan_id TEXT NOT NULL REFERENCES v1_scans(id) ON DELETE CASCADE,
    last_scan_id TEXT NOT NULL REFERENCES v1_scans(id) ON DELETE CASCADE,
    priority_score REAL NOT NULL DEFAULT 0,
    in_kev INTEGER NOT NULL DEFAULT 0,
    epss REAL NOT NULL DEFAULT 0,
    epss_percentile REAL NOT NULL DEFAULT 0,
    techniques TEXT NOT NULL DEFAULT '[]',
    category TEXT NOT NULL DEFAULT 'other',
    source_tool TEXT NOT NULL DEFAULT 'unknown',
    score_breakdown TEXT NOT NULL DEFAULT '{}',
    enrichment_status TEXT NOT NULL DEFAULT 'pending',
    enriched_at TEXT,
    cwe_ids TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (org_id, project_id, fingerprint)
);

CREATE TABLE IF NOT EXISTS v1_finding_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id TEXT NOT NULL REFERENCES v1_organizations(id) ON DELETE CASCADE,
    project_id TEXT REFERENCES v1_projects(id) ON DELETE CASCADE,
    asset_id TEXT REFERENCES v1_assets(id) ON DELETE CASCADE,
    finding_id TEXT REFERENCES v1_findings(id) ON DELETE CASCADE,
    type TEXT NOT NULL,
    scan_id TEXT REFERENCES v1_scans(id) ON DELETE SET NULL,
    actor_id TEXT,
    note TEXT,
    at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS v1_enrichment_cache (
    cve_id TEXT PRIMARY KEY,
    cvss REAL,
    cvss_vector TEXT,
    in_kev INTEGER NOT NULL DEFAULT 0,
    kev_due_date TEXT,
    kev_ransomware_use TEXT,
    epss REAL,
    epss_percentile REAL,
    description TEXT,
    cwe_ids TEXT NOT NULL DEFAULT '[]',
    references_json TEXT NOT NULL DEFAULT '[]',
    fetched_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS v1_ai_threads (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES v1_organizations(id) ON DELETE CASCADE,
    project_id TEXT REFERENCES v1_projects(id) ON DELETE SET NULL,
    title TEXT NOT NULL,
    ai_mode TEXT NOT NULL DEFAULT 'redacted',
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS v1_ai_messages (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES v1_organizations(id) ON DELETE CASCADE,
    thread_id TEXT NOT NULL REFERENCES v1_ai_threads(id) ON DELETE CASCADE,
    role TEXT NOT NULL,
    content TEXT NOT NULL,
    redacted_prompt TEXT,
    citations TEXT NOT NULL DEFAULT '[]',
    model_provider TEXT,
    created_by TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS v1_reports (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES v1_organizations(id) ON DELETE CASCADE,
    project_id TEXT REFERENCES v1_projects(id) ON DELETE SET NULL,
    report_type TEXT NOT NULL,
    title TEXT NOT NULL,
    format TEXT NOT NULL DEFAULT 'markdown',
    summary TEXT NOT NULL,
    content TEXT NOT NULL,
    metadata TEXT NOT NULL DEFAULT '{}',
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS v1_posture_shares (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES v1_organizations(id) ON DELETE CASCADE,
    project_id TEXT REFERENCES v1_projects(id) ON DELETE SET NULL,
    share_token TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    snapshot TEXT NOT NULL DEFAULT '{}',
    expires_at TEXT,
    revoked_at TEXT,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_v1_findings_org_score
    ON v1_findings (org_id, priority_score DESC);
CREATE INDEX IF NOT EXISTS idx_v1_ai_threads_org_updated
    ON v1_ai_threads (org_id, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_v1_ai_messages_thread_created
    ON v1_ai_messages (thread_id, created_at ASC);
CREATE INDEX IF NOT EXISTS idx_v1_reports_org_created
    ON v1_reports (org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_v1_posture_shares_org_created
    ON v1_posture_shares (org_id, created_at DESC);

CREATE TABLE IF NOT EXISTS v1_finding_observations (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES v1_organizations(id) ON DELETE CASCADE,
    project_id TEXT NOT NULL REFERENCES v1_projects(id) ON DELETE CASCADE,
    finding_id TEXT NOT NULL REFERENCES v1_findings(id) ON DELETE CASCADE,
    scan_id TEXT NOT NULL REFERENCES v1_scans(id) ON DELETE CASCADE,
    asset_id TEXT NOT NULL REFERENCES v1_assets(id) ON DELETE CASCADE,
    source_tool TEXT NOT NULL DEFAULT 'unknown',
    rule_id TEXT NOT NULL DEFAULT '',
    location TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL DEFAULT '',
    port INTEGER,
    protocol TEXT NOT NULL DEFAULT 'tcp',
    service TEXT NOT NULL DEFAULT '',
    product TEXT NOT NULL DEFAULT '',
    version TEXT NOT NULL DEFAULT '',
    cve_ids TEXT NOT NULL DEFAULT '[]',
    cwe_ids TEXT NOT NULL DEFAULT '[]',
    cvss REAL,
    severity TEXT NOT NULL DEFAULT 'info',
    evidence TEXT NOT NULL DEFAULT '',
    match_reason TEXT NOT NULL DEFAULT 'new',
    observed_at TEXT NOT NULL,
    obs_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (org_id, scan_id, obs_hash)
);

CREATE INDEX IF NOT EXISTS idx_v1_obs_finding_observed
    ON v1_finding_observations (finding_id, observed_at DESC);
CREATE INDEX IF NOT EXISTS idx_v1_obs_project_tool_asset
    ON v1_finding_observations (org_id, project_id, source_tool, asset_id);
CREATE INDEX IF NOT EXISTS idx_v1_obs_scan
    ON v1_finding_observations (scan_id);

CREATE TABLE IF NOT EXISTS v1_finding_source_state (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES v1_organizations(id) ON DELETE CASCADE,
    project_id TEXT NOT NULL REFERENCES v1_projects(id) ON DELETE CASCADE,
    finding_id TEXT NOT NULL REFERENCES v1_findings(id) ON DELETE CASCADE,
    source_tool TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'open',
    last_seen_scan_id TEXT REFERENCES v1_scans(id) ON DELETE SET NULL,
    last_seen_at TEXT,
    last_checked_scan_id TEXT REFERENCES v1_scans(id) ON DELETE SET NULL,
    last_checked_at TEXT,
    updated_at TEXT NOT NULL,
    UNIQUE (finding_id, source_tool)
);

CREATE INDEX IF NOT EXISTS idx_v1_source_state_project_tool
    ON v1_finding_source_state (org_id, project_id, source_tool);
"""

_OP_SQL = {
    "eq": "=",
    "neq": "!=",
    "lt": "<",
    "lte": "<=",
    "gt": ">",
    "gte": ">=",
}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _month_bounds() -> tuple[str, str]:
    now = datetime.now(timezone.utc)
    start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    next_month = (start + timedelta(days=32)).replace(day=1)
    return start.isoformat(), next_month.isoformat()


def _encode_value(table: str, col: str, value: Any) -> Any:
    if value is None:
        return None
    if col in _BOOL_COLUMNS.get(table, ()):
        return 1 if bool(value) else 0
    if col in _JSON_COLUMNS.get(table, ()):
        if isinstance(value, str):
            return value
        return json.dumps(value)
    return value


def _decode_row(table: str, row: sqlite3.Row) -> dict[str, Any]:
    bool_cols = _BOOL_COLUMNS.get(table, ())
    json_cols = _JSON_COLUMNS.get(table, ())
    out: dict[str, Any] = {}
    for key in row.keys():
        val = row[key]
        if key in bool_cols and val is not None:
            val = bool(val)
        elif key in json_cols and isinstance(val, str):
            val = json.loads(val)
        out[key] = val
    return out


def _coerce_filter_value(table: str, col: str, raw: str) -> Any:
    if col in _BOOL_COLUMNS.get(table, ()):
        low = raw.lower()
        if low in {"true", "1", "t"}:
            return 1
        if low in {"false", "0", "f"}:
            return 0
        raise DataAPIError(400, "invalid_filter")
    if col in _INT_COLUMNS.get(table, ()):
        try:
            return int(raw)
        except ValueError as exc:
            raise DataAPIError(400, "invalid_filter") from exc
    if col in _FLOAT_COLUMNS.get(table, ()):
        try:
            return float(raw)
        except ValueError as exc:
            raise DataAPIError(400, "invalid_filter") from exc
    return raw


def _parse_select(table: str, raw_select: str | None) -> list[str]:
    allowed = _TABLE_COLUMNS[table]
    if not raw_select or raw_select.strip() == "*":
        return ["*"]
    cols: list[str] = []
    for part in raw_select.split(","):
        col = part.strip()
        if col not in allowed:
            raise DataAPIError(400, "invalid_select")
        cols.append(col)
    return cols or ["*"]


def _parse_order(table: str, raw_order: str | None) -> str:
    if not raw_order or not raw_order.strip():
        return ""
    allowed = _TABLE_COLUMNS[table]
    clauses: list[str] = []
    for part in raw_order.split(","):
        bits = [b.strip() for b in part.strip().split(".") if b.strip()]
        if not bits or bits[0] not in allowed:
            raise DataAPIError(400, "invalid_order")
        direction = "ASC"
        if len(bits) >= 2:
            d = bits[1].lower()
            if d not in {"asc", "desc"}:
                raise DataAPIError(400, "invalid_order")
            direction = d.upper()
        clauses.append(f"{bits[0]} {direction}")
    return f" ORDER BY {', '.join(clauses)}" if clauses else ""


def _parse_nonneg_int(raw: str, code: str) -> int:
    try:
        value = int(raw)
    except ValueError as exc:
        raise DataAPIError(400, code) from exc
    if value < 0:
        raise DataAPIError(400, code)
    return value


def _build_where(
    table: str,
    params: Mapping[str, str],
) -> tuple[str, list[Any]]:
    allowed = _TABLE_COLUMNS[table]
    clauses: list[str] = []
    values: list[Any] = []
    for key, expr in params.items():
        if key in {"select", "order", "limit", "offset"}:
            continue
        if key not in allowed:
            raise DataAPIError(400, "invalid_filter")
        if not isinstance(expr, str) or "." not in expr:
            raise DataAPIError(400, "invalid_filter")
        op, operand = expr.split(".", 1)
        if op in _OP_SQL:
            clauses.append(f"{key} {_OP_SQL[op]} ?")
            values.append(_coerce_filter_value(table, key, operand))
        elif op == "is":
            low = operand.lower()
            if low == "null":
                clauses.append(f"{key} IS NULL")
            elif low == "true":
                clauses.append(f"{key} = 1")
            elif low == "false":
                clauses.append(f"{key} = 0")
            else:
                raise DataAPIError(400, "invalid_filter")
        elif op == "in":
            if not (operand.startswith("(") and operand.endswith(")")):
                raise DataAPIError(400, "invalid_filter")
            inner = operand[1:-1].strip()
            if not inner:
                clauses.append("1 = 0")
                continue
            items = [
                _coerce_filter_value(table, key, item.strip().strip('"'))
                for item in inner.split(",")
            ]
            placeholders = ", ".join("?" for _ in items)
            clauses.append(f"{key} IN ({placeholders})")
            values.extend(items)
        else:
            raise DataAPIError(400, "invalid_filter")
    where_sql = f" WHERE {' AND '.join(clauses)}" if clauses else ""
    return where_sql, values


def _handle_integrity_error(exc: sqlite3.IntegrityError) -> DataAPIError:
    msg = str(exc).lower()
    if "unique" in msg or "primary key" in msg:
        return DataAPIError(409, "23505")
    return DataAPIError(400, "integrity_error")


class SQLiteDataClient:
    """Local SQLite implementation of the /api/v1 org_request/rpc interface."""

    anon_key: str = ""

    def __init__(self, database_path: Path | str) -> None:
        self.database_path = Path(database_path)
        self._init_lock = threading.Lock()
        self._initialized = False

    def close(self) -> None:
        return None

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        try:
            if self.database_path.exists() and not self.database_path.is_file():
                raise DataAPIUnavailable(
                    f"Database path is not a file: {self.database_path}"
                )
            self.database_path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(self.database_path, timeout=30.0)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA busy_timeout = 5000")
            conn.execute("PRAGMA foreign_keys = ON")
        except (OSError, sqlite3.Error) as exc:
            raise DataAPIUnavailable(
                "Local SQLite database could not be opened."
            ) from exc
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _seed_defaults(self, conn: sqlite3.Connection) -> None:
        now = _now_iso()
        period_start, period_end = _month_bounds()
        conn.execute(
            "INSERT OR IGNORE INTO v1_organizations "
            "(id, name, plan, retention_days, ai_mode, branding, score_weights, "
            "created_by, created_at, updated_at) "
            "VALUES (?, ?, 'team', 365, 'redacted', '{}', ?, ?, ?, ?)",
            (
                LOCAL_ORG_ID,
                "Local Workspace",
                json.dumps(_DEFAULT_SCORE_WEIGHTS),
                LOCAL_USER_ID,
                now,
                now,
            ),
        )
        conn.execute(
            "INSERT OR IGNORE INTO v1_memberships "
            "(org_id, user_id, role, invited_email, created_at, updated_at) "
            "VALUES (?, ?, 'admin', ?, ?, ?)",
            (LOCAL_ORG_ID, LOCAL_USER_ID, LOCAL_USER_EMAIL, now, now),
        )
        conn.execute(
            "INSERT OR IGNORE INTO v1_projects "
            "(id, org_id, name, description, created_by, created_at, updated_at) "
            "VALUES (?, ?, 'Default Project', 'Local open-source workspace', ?, ?, ?)",
            (LOCAL_PROJECT_ID, LOCAL_ORG_ID, LOCAL_USER_ID, now, now),
        )
        conn.execute(
            "INSERT OR IGNORE INTO v1_subscriptions "
            "(org_id, plan, status, current_period_start, current_period_end, updated_at) "
            "VALUES (?, 'team', 'active', ?, ?, ?)",
            (LOCAL_ORG_ID, period_start, period_end, now),
        )

    def _migrate_schema(self, conn: sqlite3.Connection) -> None:
        """Idempotently add upgraded columns and backfill legacy findings."""
        def _cols(table: str) -> set[str]:
            return {str(r["name"]) for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}

        scan_cols = _cols("v1_scans")
        if "coverage" not in scan_cols:
            conn.execute("ALTER TABLE v1_scans ADD COLUMN coverage TEXT NOT NULL DEFAULT '{}'")

        finding_cols = _cols("v1_findings")
        finding_additions = [
            ("status_source", "TEXT NOT NULL DEFAULT 'auto'"),
            ("status_updated_at", "TEXT"),
            ("source_tools", "TEXT NOT NULL DEFAULT '[]'"),
            ("observation_count", "INTEGER NOT NULL DEFAULT 0"),
            ("match_reason", "TEXT NOT NULL DEFAULT ''"),
            ("possible_duplicate_ids", "TEXT NOT NULL DEFAULT '[]'"),
        ]
        for col_name, col_def in finding_additions:
            if col_name not in finding_cols:
                conn.execute(f"ALTER TABLE v1_findings ADD COLUMN {col_name} {col_def}")

        # Backfill legacy findings that predate v1_finding_observations.
        legacy_rows = conn.execute(
            """
            SELECT f.*,
                   COALESCE(
                       s.scanned_at, s.created_at, f.updated_at, f.created_at
                   ) AS eff_observed_at
            FROM v1_findings f
            LEFT JOIN v1_scans s ON s.id = f.last_scan_id
            WHERE NOT EXISTS (
                SELECT 1 FROM v1_finding_observations o WHERE o.finding_id = f.id
            )
            """
        ).fetchall()

        now = _now_iso()
        for row in legacy_rows:
            fid = str(row["id"])
            scan_id = str(row["last_scan_id"])
            tool = str(row["source_tool"] or "unknown")
            observed_at = str(row["eff_observed_at"] or now)
            obs_hash = hashlib.sha256(f"backfill|{fid}|{scan_id}|{tool}".encode()).hexdigest()
            conn.execute(
                """
                INSERT OR IGNORE INTO v1_finding_observations (
                    id, org_id, project_id, finding_id, scan_id, asset_id,
                    source_tool, rule_id, location, title, port, protocol,
                    service, product, version, cve_ids, cwe_ids, cvss,
                    severity, evidence, match_reason, observed_at, obs_hash, created_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, '', '', ?, ?, ?,
                    ?, ?, ?, ?, ?, ?, ?, ?, 'backfill', ?, ?, ?
                )
                """,
                (
                    str(uuid4()),
                    row["org_id"],
                    row["project_id"],
                    fid,
                    scan_id,
                    row["asset_id"],
                    tool,
                    row["title"],
                    row["port"],
                    row["protocol"],
                    row["service"],
                    row["product"],
                    row["version"],
                    row["cve_ids"],
                    row["cwe_ids"],
                    row["cvss"],
                    row["severity"],
                    row["evidence"],
                    observed_at,
                    obs_hash,
                    now,
                ),
            )
            src_state = "fixed" if str(row["status"]) == "fixed" else "open"
            conn.execute(
                """
                INSERT OR IGNORE INTO v1_finding_source_state (
                    id, org_id, project_id, finding_id, source_tool, state,
                    last_seen_scan_id, last_seen_at, last_checked_scan_id,
                    last_checked_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(uuid4()),
                    row["org_id"],
                    row["project_id"],
                    fid,
                    tool,
                    src_state,
                    scan_id,
                    observed_at,
                    scan_id,
                    observed_at,
                    now,
                ),
            )
            conn.execute(
                """
                UPDATE v1_findings
                SET source_tools = ?,
                    observation_count = 1,
                    match_reason = CASE
                        WHEN COALESCE(match_reason, '') = '' THEN 'backfill'
                        ELSE match_reason
                    END
                WHERE id = ? AND observation_count = 0
                """,
                (json.dumps([tool]), fid),
            )

        # Align already-migrated findings whose backfill observation is recorded.
        conn.execute(
            """
            UPDATE v1_findings
            SET match_reason = 'backfill'
            WHERE COALESCE(match_reason, '') = ''
              AND EXISTS (
                  SELECT 1 FROM v1_finding_observations o
                  WHERE o.finding_id = v1_findings.id
                    AND o.match_reason = 'backfill'
              )
            """
        )

    def _ensure_schema(self) -> None:
        if self._initialized and self.database_path.is_file():
            return
        with self._init_lock:
            if self._initialized and self.database_path.is_file():
                return
            with self._connect() as conn:
                conn.executescript(_SCHEMA_SQL)
                self._migrate_schema(conn)
                existing = conn.execute(
                    "SELECT 1 FROM v1_organizations LIMIT 1"
                ).fetchone()
                if existing is None:
                    self._seed_defaults(conn)
            self._initialized = True

    def ensure_default_org_id(self) -> str:
        self._ensure_schema()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id FROM v1_organizations ORDER BY created_at ASC LIMIT 1"
            ).fetchone()
            if row is not None:
                return str(row["id"])
            self._seed_defaults(conn)
            return LOCAL_ORG_ID

    def _prepare_insert(
        self,
        table: str,
        body: Mapping[str, Any],
    ) -> dict[str, Any]:
        allowed = _TABLE_COLUMNS[table]
        record: dict[str, Any] = {}
        for key, value in body.items():
            if key not in allowed:
                raise DataAPIError(400, "invalid_column")
            record[key] = _encode_value(table, key, value)

        if table in _UUID_ID_TABLES and "id" not in record:
            record["id"] = str(uuid4())

        now = _now_iso()
        for ts_col in _NOW_COLUMNS.get(table, ()):
            if ts_col not in record:
                record[ts_col] = now

        if table == "organizations":
            record.setdefault("plan", "team")
            record.setdefault("score_weights", json.dumps(_DEFAULT_SCORE_WEIGHTS))
            record.setdefault("created_by", LOCAL_USER_ID)
        elif table == "subscriptions":
            period_start, period_end = _month_bounds()
            record.setdefault("plan", "team")
            record.setdefault("current_period_start", period_start)
            record.setdefault("current_period_end", period_end)

        return record

    def org_request(
        self,
        method: str,
        table: str,
        *,
        access_token: str,
        params: Mapping[str, str] | None = None,
        body: Mapping[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Execute a validated local SQLite query matching org_request semantics."""
        _ = access_token
        method = method.upper()
        if method not in _ALLOWED_METHODS:
            raise ValueError("Unsupported SQLite organization API method.")
        if table not in _TABLE_MAP:
            raise ValueError("SQLite organization table is not allow-listed.")
        if method in {"GET", "DELETE"} and body is not None:
            raise ValueError(f"{method} requests cannot contain a body.")
        if method in {"POST", "PATCH"} and (not isinstance(body, Mapping) or not body):
            raise ValueError(f"{method} requests require a non-empty JSON object.")

        self._ensure_schema()
        real_table = _TABLE_MAP[table]
        query_params = dict(params or {})
        select_cols = _parse_select(table, query_params.get("select"))
        select_sql = ", ".join(select_cols)

        try:
            with self._connect() as conn:
                if method == "GET":
                    where_sql, values = _build_where(table, query_params)
                    order_sql = _parse_order(table, query_params.get("order"))
                    limit_sql = ""
                    raw_limit = query_params.get("limit")
                    raw_offset = query_params.get("offset")
                    if raw_limit is not None:
                        limit_sql += " LIMIT ?"
                        values.append(_parse_nonneg_int(raw_limit, "invalid_limit"))
                    elif raw_offset is not None:
                        limit_sql += " LIMIT -1"
                    if raw_offset is not None:
                        limit_sql += " OFFSET ?"
                        values.append(_parse_nonneg_int(raw_offset, "invalid_offset"))
                    sql = f"SELECT {select_sql} FROM {real_table}{where_sql}{order_sql}{limit_sql}"
                    rows = conn.execute(sql, values).fetchall()
                    return [_decode_row(table, row) for row in rows]

                if method == "POST":
                    if body is None:
                        raise ValueError("POST requests require a non-empty JSON object.")
                    record = self._prepare_insert(table, body)
                    cols = list(record.keys())
                    placeholders = ", ".join("?" for _ in cols)
                    sql = f"INSERT INTO {real_table} ({', '.join(cols)}) VALUES ({placeholders})"
                    cursor = conn.execute(sql, [record[c] for c in cols])
                    row = conn.execute(
                        f"SELECT {select_sql} FROM {real_table} WHERE rowid = ?",
                        (cursor.lastrowid,),
                    ).fetchone()
                    return [_decode_row(table, row)] if row is not None else []

                where_sql, values = _build_where(table, query_params)
                matched = conn.execute(
                    f"SELECT rowid FROM {real_table}{where_sql}",
                    values,
                ).fetchall()
                rowids = [r["rowid"] for r in matched]
                if not rowids:
                    return []
                rid_placeholders = ", ".join("?" for _ in rowids)

                if method == "PATCH":
                    if body is None:
                        raise ValueError("PATCH requests require a non-empty JSON object.")
                    allowed = _TABLE_COLUMNS[table]
                    updates: dict[str, Any] = {}
                    for key, value in body.items():
                        if key not in allowed:
                            raise DataAPIError(400, "invalid_column")
                        updates[key] = _encode_value(table, key, value)
                    set_sql = ", ".join(f"{col} = ?" for col in updates)
                    conn.execute(
                        f"UPDATE {real_table} SET {set_sql} WHERE rowid IN ({rid_placeholders})",
                        [*updates.values(), *rowids],
                    )
                    rows = conn.execute(
                        f"SELECT {select_sql} FROM {real_table} "
                        f"WHERE rowid IN ({rid_placeholders})",
                        rowids,
                    ).fetchall()
                    return [_decode_row(table, row) for row in rows]

                # DELETE returns the removed rows (matching Prefer: return=representation).
                rows = conn.execute(
                    f"SELECT {select_sql} FROM {real_table} WHERE rowid IN ({rid_placeholders})",
                    rowids,
                ).fetchall()
                decoded = [_decode_row(table, row) for row in rows]
                conn.execute(
                    f"DELETE FROM {real_table} WHERE rowid IN ({rid_placeholders})",
                    rowids,
                )
                return decoded
        except DataAPIError:
            raise
        except sqlite3.IntegrityError as exc:
            raise _handle_integrity_error(exc) from exc
        except sqlite3.Error as exc:
            raise DataAPIUnavailable(
                "Local SQLite query failed."
            ) from exc

    def rpc(
        self,
        function_name: str,
        *,
        access_token: str,
        body: Mapping[str, Any] | None = None,
    ) -> Any:
        """Handle the minimal RPCs locally without exposing public share links."""
        _ = access_token
        payload = dict(body or {})

        if function_name == "get_public_posture_share":
            # Public unauthenticated share links are intentionally disabled in local OSS mode.
            return None

        if function_name != "create_organization_with_admin":
            raise ValueError("SQLite RPC function is not allow-listed.")

        org_name = str(payload.get("org_name", "")).strip()
        if not org_name or len(org_name) > 120:
            raise DataAPIError(400, "invalid_org_name")
        actor_ip = payload.get("actor_ip")

        self._ensure_schema()
        now = _now_iso()
        period_start, period_end = _month_bounds()
        org_id = str(uuid4())
        try:
            with self._connect() as conn:
                conn.execute(
                    "INSERT INTO v1_organizations "
                    "(id, name, plan, retention_days, ai_mode, branding, score_weights, "
                    "created_by, created_at, updated_at) "
                    "VALUES (?, ?, 'team', 365, 'redacted', '{}', ?, ?, ?, ?)",
                    (
                        org_id,
                        org_name,
                        json.dumps(_DEFAULT_SCORE_WEIGHTS),
                        LOCAL_USER_ID,
                        now,
                        now,
                    ),
                )
                conn.execute(
                    "INSERT INTO v1_memberships "
                    "(org_id, user_id, role, invited_email, created_at, updated_at) "
                    "VALUES (?, ?, 'admin', ?, ?, ?)",
                    (org_id, LOCAL_USER_ID, LOCAL_USER_EMAIL, now, now),
                )
                conn.execute(
                    "INSERT INTO v1_subscriptions "
                    "(org_id, plan, status, current_period_start, current_period_end, "
                    "updated_at) VALUES (?, 'team', 'active', ?, ?, ?)",
                    (org_id, period_start, period_end, now),
                )
                conn.execute(
                    "INSERT INTO v1_audit_log (org_id, actor_id, action, target, ip, at) "
                    "VALUES (?, ?, 'org.created', ?, ?, ?)",
                    (org_id, LOCAL_USER_ID, f"org:{org_id}", actor_ip, now),
                )
                row = conn.execute(
                    "SELECT * FROM v1_organizations WHERE id = ?",
                    (org_id,),
                ).fetchone()
                return [_decode_row("organizations", row)] if row is not None else []
        except sqlite3.IntegrityError as exc:
            raise _handle_integrity_error(exc) from exc
        except sqlite3.Error as exc:
            raise DataAPIUnavailable(
                "Local SQLite RPC failed."
            ) from exc


@dataclass
class LocalRuntime:
    """Lazy SQLite-backed runtime for local-first open-source /api/v1/* endpoints."""

    database_path: Path
    data_client: SQLiteDataClient = field(init=False)

    def __post_init__(self) -> None:
        self.data_client = SQLiteDataClient(self.database_path)

    def close(self) -> None:
        return None
