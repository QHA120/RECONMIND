from __future__ import annotations

import hashlib
import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from reconmind.summarize import SummaryError


class ReviewError(SummaryError):
    """Raised when a review record or ledger is invalid or cannot be saved."""


_DECISIONS = {"acknowledged", "dismissed", "needs_review"}


def _read_review_ledger(ledger_path: Path) -> dict:
    if not ledger_path.exists():
        return {"version": 1, "reviews": []}
    try:
        ledger = json.loads(ledger_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ReviewError(f"Failed to read review ledger '{ledger_path}': {exc}") from exc
    except UnicodeDecodeError as exc:
        raise ReviewError(f"Review ledger is not valid UTF-8: {ledger_path}") from exc
    except json.JSONDecodeError as exc:
        raise ReviewError(f"Invalid JSON in review ledger '{ledger_path}': {exc}") from exc

    if (
        not isinstance(ledger, dict)
        or type(ledger.get("version")) is not int
        or ledger["version"] != 1
        or not isinstance(ledger.get("reviews"), list)
    ):
        raise ReviewError(f"Unsupported or malformed review ledger: {ledger_path}")
    for review in ledger["reviews"]:
        if (
            not isinstance(review, dict)
            or not isinstance(review.get("analysis_sha256"), str)
            or len(review["analysis_sha256"]) != 64
            or any(character not in "0123456789abcdef" for character in review["analysis_sha256"])
            or not isinstance(review.get("finding_id"), str)
            or not isinstance(review.get("decision"), str)
            or review["decision"] not in _DECISIONS
            or not isinstance(review.get("reviewer"), str)
            or not isinstance(review.get("rationale"), str)
            or not isinstance(review.get("reviewed_at"), str)
        ):
            raise ReviewError(f"Malformed review entry in ledger: {ledger_path}")
    return ledger


def reviews_for_analysis(ledger_path: Path, analysis_sha256: str) -> list[dict]:
    """Return review records bound to the exact analysis report hash."""
    ledger = _read_review_ledger(ledger_path)
    return [
        review
        for review in ledger["reviews"]
        if review["analysis_sha256"] == analysis_sha256
    ]


def record_finding_review(
    analysis_path: Path,
    ledger_path: Path,
    finding_id: str,
    decision: str,
    reviewer: str,
    rationale: str,
) -> dict:
    """Append a human review decision; this never authorizes or runs an action."""
    if decision not in _DECISIONS:
        raise ReviewError(f"Unsupported review decision: {decision}")
    if not reviewer.strip():
        raise ReviewError("Reviewer must not be empty")
    if not rationale.strip():
        raise ReviewError("Review rationale must not be empty")

    try:
        analysis_bytes = analysis_path.read_bytes()
        analysis = json.loads(analysis_bytes)
    except OSError as exc:
        raise ReviewError(f"Failed to read analysis report '{analysis_path}': {exc}") from exc
    except UnicodeDecodeError as exc:
        raise ReviewError(f"Analysis report is not valid UTF-8: {analysis_path}") from exc
    except json.JSONDecodeError as exc:
        raise ReviewError(f"Invalid JSON in analysis report '{analysis_path}': {exc}") from exc

    findings = analysis.get("findings") if isinstance(analysis, dict) else None
    if not isinstance(findings, list) or not any(
        isinstance(finding, dict) and finding.get("id") == finding_id for finding in findings
    ):
        raise ReviewError(f"Finding '{finding_id}' does not exist in the analysis report")

    ledger = _read_review_ledger(ledger_path)

    review = {
        "analysis_sha256": hashlib.sha256(analysis_bytes).hexdigest(),
        "finding_id": finding_id,
        "decision": decision,
        "reviewer": reviewer.strip(),
        "rationale": rationale.strip(),
        "reviewed_at": datetime.now(timezone.utc).isoformat(),
    }
    ledger["reviews"].append(review)

    parent = ledger_path.parent
    temporary_path: Path | None = None
    try:
        parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=parent,
            delete=False,
            prefix=f".{ledger_path.name}.",
            suffix=".tmp",
        ) as temporary:
            json.dump(ledger, temporary, indent=2, sort_keys=True)
            temporary.write("\n")
            temporary_path = Path(temporary.name)
        os.replace(temporary_path, ledger_path)
    except OSError as exc:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)
        raise ReviewError(f"Failed to write review ledger '{ledger_path}': {exc}") from exc

    return review
