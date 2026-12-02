from __future__ import annotations

import hashlib
import html
import json
import re
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from reconmind.passive_validation import validate_imported_artifact
from reconmind.review import reviews_for_analysis
from reconmind.summarize import SummaryError
from reconmind.surface_analysis import (
    analyze_surface,
    format_analysis_json,
    read_imported_scan_json,
)
from reconmind.surface_graph import build_surface_graph


class EvidenceReportError(SummaryError):
    """Raised when a provenance report cannot be created."""


def _markdown_text(value: str) -> str:
    escaped = html.escape(value)
    return re.sub(r"([\\`*_{}\[\]()#+.!|>~-])", r"\\\1", escaped)


def build_evidence_report(
    input_path: Path, review_ledger_path: Path | None = None
) -> dict:
    """Build a local evidence bundle from one imported artifact."""
    try:
        artifact_bytes = input_path.read_bytes()
    except OSError as exc:
        raise EvidenceReportError(f"Failed to hash input artifact '{input_path}': {exc}") from exc

    payload = read_imported_scan_json(input_path)
    analysis = analyze_surface(input_path)
    analysis_bytes = (format_analysis_json(analysis) + "\n").encode()
    analysis_sha256 = hashlib.sha256(analysis_bytes).hexdigest()
    graph = build_surface_graph(analysis)
    validation = validate_imported_artifact(input_path)
    try:
        final_artifact_bytes = input_path.read_bytes()
    except OSError as exc:
        raise EvidenceReportError(f"Failed to verify input artifact '{input_path}': {exc}") from exc
    if final_artifact_bytes != artifact_bytes:
        raise EvidenceReportError(
            "Input artifact changed while the evidence report was being built"
        )

    source = payload.get("source")
    source = source if isinstance(source, dict) else {}
    scan = payload.get("scan")
    scan = scan if isinstance(scan, dict) else {}
    reviews = (
        reviews_for_analysis(review_ledger_path, analysis_sha256)
        if review_ledger_path is not None
        else []
    )

    return {
        "report_version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "safety_scope": "passive_imported_artifact_only",
        "artifact": {
            "filename": input_path.name,
            "sha256": hashlib.sha256(artifact_bytes).hexdigest(),
            "source_type": source.get("type"),
            "imported_at": source.get("imported_at"),
            "scanner": scan.get("scanner"),
            "scan_started_at": scan.get("start_human") or scan.get("start"),
            "host_count": len(payload["hosts"]),
        },
        "analysis_sha256": analysis_sha256,
        "analysis": asdict(analysis),
        "graph": asdict(graph),
        "validation": asdict(validation),
        "reviews": reviews,
    }


def format_evidence_report_json(report: dict) -> str:
    return json.dumps(report, indent=2, sort_keys=True)


def format_evidence_report_markdown(report: dict) -> str:
    artifact = report["artifact"]
    analysis = report["analysis"]
    validation = report["validation"]
    graph = report["graph"]
    lines = [
        "# RECONMIND Evidence Report",
        "",
        "> This report describes imported scan data only. It does not confirm vulnerabilities, "
        "reachability, or remediation. No network activity was performed.",
        "",
        "## Provenance",
        "",
        f"- Artifact: {_markdown_text(str(artifact['filename']))}",
        f"- SHA-256: `{artifact['sha256']}`",
        f"- Source type: {_markdown_text(str(artifact.get('source_type') or 'not recorded'))}",
        f"- Scanner: {_markdown_text(str(artifact.get('scanner') or 'not recorded'))}",
        f"- Imported at: {_markdown_text(str(artifact.get('imported_at') or 'not recorded'))}",
        f"- Hosts in artifact: {artifact['host_count']}",
        f"- Analysis SHA-256: `{report['analysis_sha256']}`",
        f"- Generated at: {report['generated_at']}",
        "",
        "## Summary",
        "",
        f"- Hosts analyzed: {analysis['hosts_analyzed']}",
        f"- Open services observed: {analysis['services_observed']}",
        f"- Review observations: {len(analysis['findings'])}",
        f"- Graph: {len(graph['nodes'])} nodes, {len(graph['edges'])} edges",
        f"- Passive validation: **{validation['status'].upper()}**",
        "",
        "## Observations",
    ]

    if analysis["findings"]:
        for finding in analysis["findings"]:
            lines.extend(
                [
                    "",
                    f"### {_markdown_text(finding['title'])}",
                    "",
                    f"- Rule: `{finding['rule_id']}`",
                    f"- Priority: {finding['priority']}",
                    f"- Observation: {_markdown_text(finding['observation'])}",
                    "",
                    "| Host | Port | Protocol | Service | Product | Version |",
                    "| --- | ---: | --- | --- | --- | --- |",
                ]
            )
            for evidence in finding["evidence"]:
                values = [
                    evidence["host"],
                    str(evidence["port"]) if evidence["port"] is not None else "-",
                    evidence["protocol"],
                    evidence["service"],
                    evidence.get("product") or "-",
                    evidence.get("version") or "-",
                ]
                cells = [_markdown_text(value.replace("\n", " ")) for value in values]
                lines.append(f"| {' | '.join(cells)} |")
    else:
        lines.extend(["", "No rule-based observations were produced from this artifact."])

    lines.extend(
        ["", "## Passive validation", "", "| Check | Status | Result |", "| --- | --- | --- |"]
    )
    for check in validation["checks"]:
        message = _markdown_text(check["message"].replace("\n", " "))
        lines.append(f"| `{check['check_id']}` | {check['status']} | {message} |")
    if not validation["checks"]:
        lines.append("| - | pass | No validation issues found. |")

    lines.extend(["", "## Human review records"])
    if report["reviews"]:
        lines.extend(
            [
                "",
                "| Finding | Decision | Reviewer | Reviewed at | Rationale |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for review in report["reviews"]:
            values = [
                review["finding_id"],
                review["decision"],
                review["reviewer"],
                review["reviewed_at"],
                review["rationale"],
            ]
            cells = [_markdown_text(value.replace("\n", " ")) for value in values]
            lines.append(f"| {' | '.join(cells)} |")
    else:
        lines.extend(["", "No review records match this analysis hash."])
    lines.extend(
        [
            "",
            "Review decisions are documentation only. They do not authorize or trigger actions.",
            "",
        ]
    )
    return "\n".join(lines)
