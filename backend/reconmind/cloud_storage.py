from __future__ import annotations

import hashlib
import json
from dataclasses import asdict
from pathlib import Path
from typing import Any

from reconmind.storage import (
    StorageError,
    StoredScan,
    _count_services,
    _extract_artifact_metadata,
)
from reconmind.supabase_data_client import (
    SupabaseDataAPIClient,
    SupabaseDataAPIError,
)

_SCANS_TABLE = "reconmind_scans"
_SCAN_LIST_COLUMNS = (
    "id,artifact_sha256,source_type,scanner,imported_at,"
    "host_count,stored_at,original_filename,service_count"
)
_SCAN_DETAIL_COLUMNS = _SCAN_LIST_COLUMNS + ",payload"
_PAGE_SIZE = 1000


def _required_integer(row: dict[str, Any], field: str) -> int:
    value = row.get(field)
    if isinstance(value, bool) or not isinstance(value, int):
        raise StorageError(
            f"Supabase returned an invalid scan field: {field}."
        )
    return value


def _optional_text(row: dict[str, Any], field: str) -> str | None:
    value = row.get(field)
    if value is not None and not isinstance(value, str):
        raise StorageError(
            f"Supabase returned an invalid scan field: {field}."
        )
    return value


def _row_to_scan(
    row: dict[str, Any],
    *,
    created: bool = False,
) -> StoredScan:
    if not isinstance(row, dict):
        raise StorageError("Supabase returned an invalid scan record.")

    digest = row.get("artifact_sha256")
    if (
        not isinstance(digest, str)
        or len(digest) != 64
        or any(character not in "0123456789abcdef" for character in digest)
    ):
        raise StorageError("Supabase returned an invalid scan digest.")

    stored_at = row.get("stored_at")
    if not isinstance(stored_at, str) or not stored_at:
        raise StorageError("Supabase returned an invalid scan timestamp.")

    host_count = _required_integer(row, "host_count")
    service_count = _required_integer(row, "service_count")
    scan_id = _required_integer(row, "id")

    if scan_id < 1 or host_count < 0 or service_count < 0:
        raise StorageError("Supabase returned invalid scan metrics.")

    return StoredScan(
        id=scan_id,
        artifact_sha256=digest,
        source_type=_optional_text(row, "source_type"),
        scanner=_optional_text(row, "scanner"),
        imported_at=_optional_text(row, "imported_at"),
        host_count=host_count,
        stored_at=stored_at,
        created=created,
        original_filename=_optional_text(row, "original_filename"),
        service_count=service_count,
    )


class CloudScanRepository:
    """User-scoped scan storage through Supabase Data API and PostgreSQL RLS."""

    def __init__(self, data_client: SupabaseDataAPIClient) -> None:
        self._data = data_client

    def store_scan_payload(
        self,
        payload: dict,
        *,
        access_token: str,
        original_filename: str | None = None,
    ) -> StoredScan:
        """Store one scan, deduplicating only within the authenticated user."""

        if not isinstance(payload, dict) or not isinstance(
            payload.get("hosts"), list
        ):
            raise StorageError(
                "Imported scan JSON must contain a hosts array."
            )

        try:
            payload_json = json.dumps(
                payload,
                sort_keys=True,
                separators=(",", ":"),
                allow_nan=False,
            )
        except (TypeError, ValueError) as exc:
            raise StorageError(
                f"Imported artifact cannot be normalized as JSON: {exc}"
            ) from exc

        artifact_sha256 = hashlib.sha256(
            payload_json.encode("utf-8")
        ).hexdigest()

        source_type, scanner, imported_at = _extract_artifact_metadata(payload)
        host_count = sum(
            1 for host in payload["hosts"] if isinstance(host, dict)
        )
        service_count = _count_services(payload)

        clean_filename = (
            Path(original_filename).name.strip()
            if isinstance(original_filename, str)
            and original_filename.strip()
            else None
        )

        body = {
            "artifact_sha256": artifact_sha256,
            "source_type": source_type,
            "scanner": scanner,
            "imported_at": imported_at,
            "host_count": host_count,
            "payload": payload,
            "original_filename": clean_filename,
            "service_count": service_count,
        }

        params = {"select": _SCAN_LIST_COLUMNS}

        try:
            rows = self._data.request(
                "POST",
                _SCANS_TABLE,
                access_token=access_token,
                params=params,
                body=body,
            )
        except SupabaseDataAPIError as exc:
            # A duplicate digest is scoped to the JWT owner by the
            # database UNIQUE(user_id, artifact_sha256) constraint.
            if exc.status_code != 409 or exc.code != "23505":
                raise

            existing = self._data.request(
                "GET",
                _SCANS_TABLE,
                access_token=access_token,
                params={
                    "select": _SCAN_LIST_COLUMNS,
                    "artifact_sha256": f"eq.{artifact_sha256}",
                    "limit": "1",
                },
            )

            if len(existing) != 1:
                raise

            return _row_to_scan(existing[0], created=False)

        if len(rows) != 1:
            raise StorageError(
                "Supabase did not return the inserted scan record."
            )

        return _row_to_scan(rows[0], created=True)

    def list_scans(
        self,
        *,
        access_token: str,
    ) -> list[StoredScan]:
        """List scans visible to the authenticated user, oldest first."""

        scans: list[StoredScan] = []
        offset = 0

        while True:
            page = self._data.request(
                "GET",
                _SCANS_TABLE,
                access_token=access_token,
                params={
                    "select": _SCAN_LIST_COLUMNS,
                    "order": "id.asc",
                    "limit": str(_PAGE_SIZE),
                    "offset": str(offset),
                },
            )

            scans.extend(_row_to_scan(row) for row in page)

            if len(page) < _PAGE_SIZE:
                break

            offset += _PAGE_SIZE

        return scans

    def get_scan(
        self,
        scan_id: int,
        *,
        access_token: str,
    ) -> dict[str, Any]:
        """Retrieve one scan; RLS hides records belonging to other users."""

        if (
            isinstance(scan_id, bool)
            or not isinstance(scan_id, int)
            or scan_id < 1
        ):
            raise StorageError("Scan ID must be a positive integer.")

        rows = self._data.request(
            "GET",
            _SCANS_TABLE,
            access_token=access_token,
            params={
                "select": _SCAN_DETAIL_COLUMNS,
                "id": f"eq.{scan_id}",
                "limit": "1",
            },
        )

        if not rows:
            raise StorageError(f"Scan ID {scan_id} was not found.")

        if len(rows) != 1:
            raise StorageError("Supabase returned an invalid scan result.")

        row = rows[0]
        scan = _row_to_scan(row)

        payload = row.get("payload")
        if (
            not isinstance(payload, dict)
            or not isinstance(payload.get("hosts"), list)
        ):
            raise StorageError("Supabase returned an invalid scan payload.")

        result = asdict(scan)
        result["payload"] = payload
        return result
