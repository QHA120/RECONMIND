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


SCHEMA_VERSION = 1


def _connect(database_path: Path) -> sqlite3.Connection:
    try:
        if database_path.exists() and not database_path.is_file():
            raise StorageError(f"Database path is not a file: {database_path}")
        database_path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(database_path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        if version not in (0, SCHEMA_VERSION):
            connection.close()
            raise StorageError(
                f"Unsupported database schema version {version}; expected {SCHEMA_VERSION}"
            )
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
                payload_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS scans_imported_at_idx
                ON scans(imported_at);
            PRAGMA user_version = 1;
            """
        )
        return connection
    except StorageError:
        raise
    except (OSError, sqlite3.Error) as exc:
        raise StorageError(f"Failed to open scan database '{database_path}': {exc}") from exc


def _row_to_scan(row: sqlite3.Row, *, created: bool = False) -> StoredScan:
    return StoredScan(
        id=row["id"],
        artifact_sha256=row["artifact_sha256"],
        source_type=row["source_type"],
        scanner=row["scanner"],
        imported_at=row["imported_at"],
        host_count=row["host_count"],
        stored_at=row["stored_at"],
        created=created,
    )


def store_scan(input_path: Path, database_path: Path) -> StoredScan:
    """Store normalized imported Nmap JSON; identical artifacts are idempotent."""
    payload = read_imported_scan_json(input_path)
    try:
        payload_json = json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise StorageError(f"Imported artifact cannot be normalized as JSON: {exc}") from exc
    artifact_sha256 = hashlib.sha256(payload_json.encode()).hexdigest()

    scan = payload.get("scan")
    scan = scan if isinstance(scan, dict) else {}
    source = payload.get("source")
    source = source if isinstance(source, dict) else {}
    source_type = source.get("type") if isinstance(source.get("type"), str) else None
    scanner = scan.get("scanner") if isinstance(scan.get("scanner"), str) else None
    imported_at = (
        source.get("imported_at") if isinstance(source.get("imported_at"), str) else None
    )

    connection = _connect(database_path)
    try:
        with connection:
            cursor = connection.execute(
                """
                INSERT OR IGNORE INTO scans (
                    artifact_sha256, source_type, scanner, imported_at,
                    host_count, stored_at, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    artifact_sha256,
                    source_type,
                    scanner,
                    imported_at,
                    len(payload["hosts"]),
                    datetime.now(timezone.utc).isoformat(),
                    payload_json,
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


def list_scans(database_path: Path) -> list[StoredScan]:
    connection = _connect(database_path)
    try:
        rows = connection.execute(
            """
            SELECT id, artifact_sha256, source_type, scanner, imported_at, host_count, stored_at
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


def format_stored_scans(scans: list[StoredScan]) -> str:
    return json.dumps([asdict(scan) for scan in scans], indent=2, sort_keys=True)
