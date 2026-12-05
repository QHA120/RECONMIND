from __future__ import annotations

from typing import Any

from reconmind.storage import StorageError
from reconmind.supabase_data_client import (
    SupabaseDataAPIClient,
    SupabaseDataAPIError,
)

_AI_TABLE = "reconmind_ai_analyses"

_AI_COLUMNS = (
    "id,scan_id,artifact_sha256,analysis_sha256,provider,"
    "requested_model,actual_model,summary,observations,"
    "recommendations,limitations,hosts_analyzed,"
    "services_observed,findings_analyzed,created_at"
)


def _validate_digest(value: object, field: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(char not in "0123456789abcdef" for char in value)
    ):
        raise StorageError(f"AI analysis {field} is invalid.")
    return value


def _validate_text(
    value: object,
    field: str,
    maximum: int,
) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value) > maximum
    ):
        raise StorageError(f"AI analysis {field} is invalid.")
    return value


def _validate_count(value: object) -> int:
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or value < 0
    ):
        raise StorageError(
            "AI analysis metrics must be non-negative integers."
        )
    return value


def _validate_text_list(values: object, field: str) -> list[str]:
    if not isinstance(values, (list, tuple)) or len(values) > 8:
        raise StorageError(
            f"AI analysis {field} must contain at most 8 text items."
        )

    normalized = []
    for value in values:
        if (
            not isinstance(value, str)
            or not value.strip()
            or len(value) > 600
        ):
            raise StorageError(
                f"AI analysis {field} contains invalid text."
            )
        normalized.append(value)

    return normalized


def _row_to_analysis(row: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(row, dict):
        raise StorageError("Supabase returned an invalid AI analysis.")

    result: dict[str, Any] = {}

    for field in ("id", "scan_id"):
        value = row.get(field)
        if (
            not isinstance(value, int)
            or isinstance(value, bool)
            or value < 1
        ):
            raise StorageError(
                f"Supabase returned an invalid AI analysis field: {field}."
            )
        result[field] = value

    for field in ("artifact_sha256", "analysis_sha256"):
        result[field] = _validate_digest(row.get(field), field)

    for field, maximum in (
        ("provider", 80),
        ("requested_model", 200),
        ("actual_model", 200),
        ("summary", 1500),
    ):
        result[field] = _validate_text(
            row.get(field),
            field,
            maximum,
        )

    for field in (
        "hosts_analyzed",
        "services_observed",
        "findings_analyzed",
    ):
        value = row.get(field)
        if (
            not isinstance(value, int)
            or isinstance(value, bool)
            or value < 0
        ):
            raise StorageError(
                f"Supabase returned an invalid AI analysis field: {field}."
            )
        result[field] = value

    created_at = row.get("created_at")
    if not isinstance(created_at, str) or not created_at:
        raise StorageError(
            "Supabase returned an invalid AI analysis timestamp."
        )
    result["created_at"] = created_at

    for field in ("observations", "recommendations", "limitations"):
        value = row.get(field)
        if (
            not isinstance(value, list)
            or len(value) > 8
            or any(
                not isinstance(item, str)
                or not item.strip()
                or len(item) > 600
                for item in value
            )
        ):
            raise StorageError(
                f"Supabase returned invalid AI analysis {field}."
            )

    result["analysis"] = {
        "hosts_analyzed": result.pop("hosts_analyzed"),
        "services_observed": result.pop("services_observed"),
        "findings_analyzed": result.pop("findings_analyzed"),
    }

    result["ai"] = {
        "provider": result.pop("provider"),
        "model": result.pop("actual_model"),
        "summary": result.pop("summary"),
        "observations": row["observations"],
        "recommendations": row["recommendations"],
        "limitations": row["limitations"],
    }

    return result


class CloudAIAnalysisRepository:
    """User-scoped AI analysis storage backed by Supabase RLS."""

    def __init__(self, data_client: SupabaseDataAPIClient) -> None:
        self._data = data_client

    def _get_existing(
        self,
        *,
        scan_id: int,
        analysis_sha256: str,
        provider: str,
        requested_model: str,
        access_token: str,
    ) -> dict[str, Any] | None:
        rows = self._data.request(
            "GET",
            _AI_TABLE,
            access_token=access_token,
            params={
                "select": _AI_COLUMNS,
                "scan_id": f"eq.{scan_id}",
                "analysis_sha256": f"eq.{analysis_sha256}",
                "provider": f"eq.{provider}",
                "requested_model": f"eq.{requested_model}",
                "limit": "1",
            },
        )

        if not rows:
            return None

        if len(rows) != 1:
            raise StorageError(
                "Supabase returned an invalid cached AI analysis result."
            )

        result = _row_to_analysis(rows[0])
        result["cached"] = True
        return result

    def store_ai_analysis(
        self,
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
        access_token: str,
    ) -> dict[str, Any]:
        """Persist an AI result; duplicate requests return the cached row."""

        if (
            not isinstance(scan_id, int)
            or isinstance(scan_id, bool)
            or scan_id < 1
        ):
            raise StorageError("AI analysis scan ID is invalid.")

        artifact_sha256 = _validate_digest(
            artifact_sha256,
            "artifact_sha256",
        )
        analysis_sha256 = _validate_digest(
            analysis_sha256,
            "analysis_sha256",
        )

        provider = _validate_text(provider, "provider", 80)
        requested_model = _validate_text(
            requested_model,
            "requested_model",
            200,
        )
        actual_model = _validate_text(
            actual_model or requested_model,
            "actual_model",
            200,
        )
        summary = _validate_text(summary, "summary", 1500)

        observations = _validate_text_list(
            observations,
            "observations",
        )
        recommendations = _validate_text_list(
            recommendations,
            "recommendations",
        )
        limitations = _validate_text_list(
            limitations,
            "limitations",
        )

        hosts_analyzed = _validate_count(hosts_analyzed)
        services_observed = _validate_count(services_observed)
        findings_analyzed = _validate_count(findings_analyzed)

        body = {
            "scan_id": scan_id,
            "artifact_sha256": artifact_sha256,
            "analysis_sha256": analysis_sha256,
            "provider": provider,
            "requested_model": requested_model,
            "actual_model": actual_model,
            "summary": summary,
            "observations": observations,
            "recommendations": recommendations,
            "limitations": limitations,
            "hosts_analyzed": hosts_analyzed,
            "services_observed": services_observed,
            "findings_analyzed": findings_analyzed,
        }

        try:
            rows = self._data.request(
                "POST",
                _AI_TABLE,
                access_token=access_token,
                params={"select": _AI_COLUMNS},
                body=body,
            )
        except SupabaseDataAPIError as exc:
            if exc.status_code != 409 or exc.code != "23505":
                raise

            existing = self._get_existing(
                scan_id=scan_id,
                analysis_sha256=analysis_sha256,
                provider=provider,
                requested_model=requested_model,
                access_token=access_token,
            )
            if existing is None:
                raise
            return existing

        if len(rows) != 1:
            raise StorageError(
                "Supabase did not return the inserted AI analysis."
            )

        result = _row_to_analysis(rows[0])
        result["cached"] = False
        return result

    def get_cached_ai_analysis(
        self,
        scan_id: int,
        analysis_sha256: str,
        provider: str,
        requested_model: str,
        *,
        access_token: str,
    ) -> dict[str, Any] | None:
        """Retrieve an existing result for the same scan and AI settings."""

        if (
            not isinstance(scan_id, int)
            or isinstance(scan_id, bool)
            or scan_id < 1
        ):
            raise StorageError("AI analysis scan ID is invalid.")

        analysis_sha256 = _validate_digest(
            analysis_sha256,
            "analysis_sha256",
        )
        provider = _validate_text(provider, "provider", 80)
        requested_model = _validate_text(
            requested_model,
            "requested_model",
            200,
        )

        return self._get_existing(
            scan_id=scan_id,
            analysis_sha256=analysis_sha256,
            provider=provider,
            requested_model=requested_model,
            access_token=access_token,
        )

    def list_ai_analyses(
        self,
        scan_id: int,
        *,
        access_token: str,
    ) -> list[dict[str, Any]]:
        """List the authenticated user's analysis history, newest first."""

        if (
            not isinstance(scan_id, int)
            or isinstance(scan_id, bool)
            or scan_id < 1
        ):
            raise StorageError("AI analysis scan ID is invalid.")

        rows = self._data.request(
            "GET",
            _AI_TABLE,
            access_token=access_token,
            params={
                "select": _AI_COLUMNS,
                "scan_id": f"eq.{scan_id}",
                "order": "created_at.desc,id.desc",
            },
        )

        return [_row_to_analysis(row) for row in rows]
