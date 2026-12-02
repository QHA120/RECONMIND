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

    ledger = {"version": 1, "reviews": []}
    if ledger_path.exists():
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
            or ledger.get("version") != 1
            or not isinstance(ledger.get("reviews"), list)
        ):
            raise ReviewError(f"Unsupported or malformed review ledger: {ledger_path}")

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
