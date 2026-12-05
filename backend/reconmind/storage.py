from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

from reconmind.summarize import SummaryError
from reconmind.surface_analysis import read_imported_scan_json


class StorageError(SummaryError):
    """Raised when the local scan store cannot be read or updated."""


@dataclass(frozen=True)
class StoredScan:
    id: int
    artifact_sha256: str
    source_type: str | None
    scanner: str | None
    imported_at: str | None
    host_count: int
    stored_at: str
    created: bool = False
    original_filename: str | None = None
    service_count: int = 0


DEFAULT_DATABASE_PATH = Path("data/reconmind.sqlite3")
SCHEMA_VERSION = 3


def _count_services(payload: dict) -> int:
    hosts = payload.get("hosts")
    if not isinstance(hosts, list):
        return 0
    total = 0
    for host in hosts:
        if not isinstance(host, dict):
            continue
        ports = host.get("ports")
        if isinstance(ports, list):
            total += sum(
                1 for port in ports if isinstance(port, dict) and port.get("state") == "open"
            )
            continue
        open_services = host.get("open_services")
        if isinstance(open_services, list):
            total += len(open_services)
            continue
        open_ports = host.get("open_ports")
        if isinstance(open_ports, list):
            total += len(open_ports)
    return total


def _extract_artifact_metadata(payload: dict) -> tuple[str | None, str | None, str | None]:
    scan = payload.get("scan")
    scan = scan if isinstance(scan, dict) else {}
    source = payload.get("source")
    source = source if isinstance(source, dict) else {}
    scan_metadata = payload.get("scan_metadata")
    scan_metadata = scan_metadata if isinstance(scan_metadata, dict) else {}

    raw_source_type = source.get("type") or scan_metadata.get("source_type")
    if not raw_source_type and scan_metadata:
        raw_source_type = "reconmind_summary"
    source_type = (
        raw_source_type.strip()
        if isinstance(raw_source_type, str) and raw_source_type.strip()
        else None
    )

    raw_scanner = scan.get("scanner") or scan_metadata.get("scanner")
    scanner = (
        raw_scanner.strip() if isinstance(raw_scanner, str) and raw_scanner.strip() else None
    )

    raw_imported_at = source.get("imported_at") or scan_metadata.get("imported_at")
    imported_at = (
        raw_imported_at.strip()
        if isinstance(raw_imported_at, str) and raw_imported_at.strip()
        else None
    )

    return source_type, scanner, imported_at


def _migrate_v1_to_v2(connection: sqlite3.Connection) -> None:
    columns = {
        row["name"] for row in connection.execute("PRAGMA table_info(scans)").fetchall()
    }
    with connection:
        if "original_filename" not in columns:
            connection.execute("ALTER TABLE scans ADD COLUMN original_filename TEXT")
        if "service_count" not in columns:
            connection.execute(
                "ALTER TABLE scans ADD COLUMN service_count INTEGER NOT NULL DEFAULT 0"
            )
            rows = connection.execute("SELECT id, payload_json FROM scans").fetchall()
            for row in rows:
                try:
                    payload = json.loads(row["payload_json"])
                except json.JSONDecodeError:
                    payload = {}
                service_count = _count_services(payload) if isinstance(payload, dict) else 0
                connection.execute(
                    "UPDATE scans SET service_count = ? WHERE id = ?",
                    (service_count, row["id"]),
                )
        connection.execute("PRAGMA user_version = 2")


def _create_ai_analysis_schema(connection: sqlite3.Connection) -> None:
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS ai_analyses (
            id INTEGER PRIMARY KEY,
            scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
            artifact_sha256 TEXT NOT NULL CHECK (length(artifact_sha256) = 64),
            analysis_sha256 TEXT NOT NULL CHECK (length(analysis_sha256) = 64),
            provider TEXT NOT NULL,
            requested_model TEXT NOT NULL,
            actual_model TEXT NOT NULL,
            summary TEXT NOT NULL,
            observations_json TEXT NOT NULL,
            recommendations_json TEXT NOT NULL,
            limitations_json TEXT NOT NULL,
            hosts_analyzed INTEGER NOT NULL CHECK (hosts_analyzed >= 0),
            services_observed INTEGER NOT NULL CHECK (services_observed >= 0),
            findings_analyzed INTEGER NOT NULL CHECK (findings_analyzed >= 0),
            created_at TEXT NOT NULL,
            UNIQUE (scan_id, analysis_sha256, provider, requested_model)
        )
        """
    )
    connection.execute(
        """
        CREATE INDEX IF NOT EXISTS ai_analyses_scan_created_idx
        ON ai_analyses(scan_id, created_at DESC)
        """
    )


def _migrate_v2_to_v3(connection: sqlite3.Connection) -> None:
    with connection:
        _create_ai_analysis_schema(connection)
        connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")


def _connect(database_path: Path) -> sqlite3.Connection:
    try:
        if database_path.exists() and not database_path.is_file():
            raise StorageError(f"Database path is not a file: {database_path}")
        database_path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(database_path, timeout=30.0)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout = 5000")
        connection.execute("PRAGMA foreign_keys = ON")
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        if version not in (0, 1, 2, SCHEMA_VERSION):
            connection.close()
            raise StorageError(
                f"Unsupported database schema version {version}; expected {SCHEMA_VERSION}"
            )
        if version == 0:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY,
                    artifact_sha256 TEXT NOT NULL UNIQUE
                        CHECK (length(artifact_sha256) = 64),
                    source_type TEXT,
                    scanner TEXT,
                    imported_at TEXT,
                    host_count INTEGER NOT NULL CHECK (host_count >= 0),
                    stored_at TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    original_filename TEXT,
                    service_count INTEGER NOT NULL DEFAULT 0 CHECK (service_count >= 0)
                );
                CREATE INDEX IF NOT EXISTS scans_imported_at_idx
                    ON scans(imported_at);
                """
            )
            _create_ai_analysis_schema(connection)
            connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        elif version == 1:
            _migrate_v1_to_v2(connection)
            _migrate_v2_to_v3(connection)
        elif version == 2:
            _migrate_v2_to_v3(connection)
        return connection
    except StorageError:
        raise
    except (OSError, sqlite3.Error) as exc:
        raise StorageError(f"Failed to open scan database '{database_path}': {exc}") from exc


def _row_to_scan(row: sqlite3.Row, *, created: bool = False) -> StoredScan:
    row_keys = row.keys()
    return StoredScan(
        id=row["id"],
        artifact_sha256=row["artifact_sha256"],
        source_type=row["source_type"],
        scanner=row["scanner"],
        imported_at=row["imported_at"],
        host_count=row["host_count"],
        stored_at=row["stored_at"],
        created=created,
        original_filename=row["original_filename"] if "original_filename" in row_keys else None,
        service_count=row["service_count"] if "service_count" in row_keys else 0,
    )


def store_scan_payload(
    payload: dict,
    database_path: Path,
    *,
    original_filename: str | None = None,
) -> StoredScan:
    """Store an already-parsed imported or summary scan JSON payload idempotently."""
    if not isinstance(payload, dict) or not isinstance(payload.get("hosts"), list):
        raise StorageError("Imported scan JSON must contain a hosts array")

    try:
        payload_json = json.dumps(
            payload, sort_keys=True, separators=(",", ":"), allow_nan=False
        )
    except (TypeError, ValueError) as exc:
        raise StorageError(f"Imported artifact cannot be normalized as JSON: {exc}") from exc

    artifact_sha256 = hashlib.sha256(payload_json.encode()).hexdigest()
    source_type, scanner, imported_at = _extract_artifact_metadata(payload)
    host_count = sum(1 for host in payload["hosts"] if isinstance(host, dict))
    service_count = _count_services(payload)
    clean_filename = (
        Path(original_filename).name.strip()
        if isinstance(original_filename, str) and original_filename.strip()
        else None
    )

    connection = _connect(database_path)
    try:
        with connection:
            cursor = connection.execute(
                """
                INSERT OR IGNORE INTO scans (
                    artifact_sha256, source_type, scanner, imported_at,
                    host_count, stored_at, payload_json, original_filename, service_count
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    artifact_sha256,
                    source_type,
                    scanner,
                    imported_at,
                    host_count,
                    datetime.now(timezone.utc).isoformat(),
                    payload_json,
                    clean_filename,
                    service_count,
                ),
            )
            created = cursor.rowcount == 1
            row = connection.execute(
                "SELECT * FROM scans WHERE artifact_sha256 = ?",
                (artifact_sha256,),
            ).fetchone()
            if row is None:
                raise StorageError("Stored scan could not be retrieved after insertion")
            return _row_to_scan(row, created=created)
    except sqlite3.Error as exc:
        raise StorageError(f"Failed to store scan in '{database_path}': {exc}") from exc
    finally:
        connection.close()


def store_scan(input_path: Path, database_path: Path) -> StoredScan:
    """Store normalized imported Nmap JSON; identical artifacts are idempotent."""
    payload = read_imported_scan_json(input_path)
    return store_scan_payload(payload, database_path, original_filename=input_path.name)


def list_scans(database_path: Path) -> list[StoredScan]:
    connection = _connect(database_path)
    try:
        rows = connection.execute(
            """
            SELECT id, artifact_sha256, source_type, scanner, imported_at,
                   host_count, stored_at, original_filename, service_count
            FROM scans
            ORDER BY id
            """
        ).fetchall()
        return [_row_to_scan(row) for row in rows]
    except sqlite3.Error as exc:
        raise StorageError(f"Failed to list scans in '{database_path}': {exc}") from exc
    finally:
        connection.close()


def get_scan(scan_id: int, database_path: Path) -> dict:
    if scan_id < 1:
        raise StorageError("Scan ID must be a positive integer")
    connection = _connect(database_path)
    try:
        row = connection.execute(
            "SELECT * FROM scans WHERE id = ?",
            (scan_id,),
        ).fetchone()
        if row is None:
            raise StorageError(f"Scan ID {scan_id} was not found in '{database_path}'")
        scan = asdict(_row_to_scan(row))
        scan["payload"] = json.loads(row["payload_json"])
        return scan
    except sqlite3.Error as exc:
        raise StorageError(f"Failed to read scan from '{database_path}': {exc}") from exc
    finally:
        connection.close()


def check_database_health(database_path: Path) -> dict:
    """Verify database connectivity without returning host filesystem paths."""
    connection = _connect(database_path)
    try:
        row = connection.execute("SELECT COUNT(*) AS scan_count FROM scans").fetchone()
        return {
            "status": "connected",
            "schema_version": SCHEMA_VERSION,
            "scan_count": int(row["scan_count"]) if row is not None else 0,
        }
    except sqlite3.Error as exc:
        raise StorageError(f"Database health check failed: {exc}") from exc
    finally:
        connection.close()


def _row_to_ai_analysis(row: sqlite3.Row) -> dict:
    return {
        "id": row["id"],
        "scan_id": row["scan_id"],
        "artifact_sha256": row["artifact_sha256"],
        "analysis_sha256": row["analysis_sha256"],
        "requested_model": row["requested_model"],
        "created_at": row["created_at"],
        "analysis": {
            "hosts_analyzed": row["hosts_analyzed"],
            "services_observed": row["services_observed"],
            "findings_analyzed": row["findings_analyzed"],
        },
        "ai": {
            "provider": row["provider"],
            "model": row["actual_model"],
            "summary": row["summary"],
            "observations": json.loads(row["observations_json"]),
            "recommendations": json.loads(row["recommendations_json"]),
            "limitations": json.loads(row["limitations_json"]),
        },
    }


def _encode_ai_text_list(values: object, field_name: str) -> str:
    if not isinstance(values, (list, tuple)) or len(values) > 8:
        raise StorageError(f"AI analysis {field_name} must contain at most 8 text items.")

    normalized = []
    for value in values:
        if not isinstance(value, str) or not value.strip() or len(value) > 600:
            raise StorageError(f"AI analysis {field_name} contains invalid text.")
        normalized.append(value)

    return json.dumps(normalized, ensure_ascii=True, allow_nan=False)


def store_ai_analysis(
    *,
    scan_id: int,
    artifact_sha256: str,
    analysis_sha256: str,
    provider: str,
    requested_model: str,
    actual_model: str | None,
    summary: str,
    observations: list[str] | tuple[str, ...],
    recommendations: list[str] | tuple[str, ...],
    limitations: list[str] | tuple[str, ...],
    hosts_analyzed: int,
    services_observed: int,
    findings_analyzed: int,
    database_path: Path,
) -> dict:
    """Persist one AI result; identical analysis requests are stored only once."""

    for name, digest in (
        ("artifact_sha256", artifact_sha256),
        ("analysis_sha256", analysis_sha256),
    ):
        if (
            not isinstance(digest, str)
            or len(digest) != 64
            or any(character not in "0123456789abcdef" for character in digest.lower())
        ):
            raise StorageError(f"AI analysis {name} is invalid.")

    for name, value, maximum in (
        ("provider", provider, 80),
        ("requested_model", requested_model, 200),
        ("actual_model", actual_model or requested_model, 200),
    ):
        if not isinstance(value, str) or not value.strip() or len(value) > maximum:
            raise StorageError(f"AI analysis {name} is invalid.")

    if not isinstance(summary, str) or not summary.strip() or len(summary) > 1500:
        raise StorageError("AI analysis summary is invalid.")

    counts = (hosts_analyzed, services_observed, findings_analyzed)
    if any(
        not isinstance(value, int) or isinstance(value, bool) or value < 0
        for value in counts
    ):
        raise StorageError("AI analysis metrics must be non-negative integers.")

    observations_json = _encode_ai_text_list(observations, "observations")
    recommendations_json = _encode_ai_text_list(recommendations, "recommendations")
    limitations_json = _encode_ai_text_list(limitations, "limitations")

    connection = _connect(database_path)
    try:
        with connection:
            cursor = connection.execute(
                """
                INSERT OR IGNORE INTO ai_analyses (
                    scan_id, artifact_sha256, analysis_sha256, provider,
                    requested_model, actual_model, summary,
                    observations_json, recommendations_json, limitations_json,
                    hosts_analyzed, services_observed, findings_analyzed, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    artifact_sha256,
                    analysis_sha256,
                    provider,
                    requested_model,
                    actual_model or requested_model,
                    summary,
                    observations_json,
                    recommendations_json,
                    limitations_json,
                    hosts_analyzed,
                    services_observed,
                    findings_analyzed,
                    datetime.now(timezone.utc).isoformat(),
                ),
            )

            row = connection.execute(
                """
                SELECT * FROM ai_analyses
                WHERE scan_id = ? AND analysis_sha256 = ?
                  AND provider = ? AND requested_model = ?
                """,
                (scan_id, analysis_sha256, provider, requested_model),
            ).fetchone()

            if row is None:
                raise StorageError("AI analysis could not be retrieved after storage.")

            result = _row_to_ai_analysis(row)
            result["cached"] = cursor.rowcount == 0
            return result

    except sqlite3.Error as exc:
        raise StorageError(f"Failed to store AI analysis: {exc}") from exc
    finally:
        connection.close()


def get_cached_ai_analysis(
    scan_id: int,
    analysis_sha256: str,
    provider: str,
    requested_model: str,
    database_path: Path,
) -> dict | None:
    """Retrieve an existing result for the same scan, analysis and provider settings."""

    connection = _connect(database_path)
    try:
        row = connection.execute(
            """
            SELECT * FROM ai_analyses
            WHERE scan_id = ? AND analysis_sha256 = ?
              AND provider = ? AND requested_model = ?
            """,
            (scan_id, analysis_sha256, provider, requested_model),
        ).fetchone()

        if row is None:
            return None

        result = _row_to_ai_analysis(row)
        result["cached"] = True
        return result

    except sqlite3.Error as exc:
        raise StorageError(f"Failed to retrieve cached AI analysis: {exc}") from exc
    finally:
        connection.close()


def list_ai_analyses(scan_id: int, database_path: Path) -> list[dict]:
    """List persisted AI assessments for one scan, newest first."""

    connection = _connect(database_path)
    try:
        rows = connection.execute(
            """
            SELECT * FROM ai_analyses
            WHERE scan_id = ?
            ORDER BY created_at DESC, id DESC
            """,
            (scan_id,),
        ).fetchall()

        return [_row_to_ai_analysis(row) for row in rows]

    except sqlite3.Error as exc:
        raise StorageError(f"Failed to list AI analyses: {exc}") from exc
    finally:
        connection.close()


def format_stored_scans(scans: list[StoredScan]) -> str:
    return json.dumps([asdict(scan) for scan in scans], indent=2, sort_keys=True)
