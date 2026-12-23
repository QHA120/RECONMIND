from __future__ import annotations

import html
import json
import re
from datetime import datetime, timezone
from typing import Any


def _compute_posture_grade(findings: list[dict[str, Any]]) -> tuple[str, float]:
    open_findings = [f for f in findings if f.get("status") == "open"]
    if not open_findings:
        return "A", 0.0
    max_score = max(float(f.get("priority_score") or 0.0) for f in open_findings)
    avg_top5 = sum(
        sorted((float(f.get("priority_score") or 0.0) for f in open_findings), reverse=True)[:5]
    ) / min(5, len(open_findings))
    risk_index = round((0.6 * max_score) + (0.4 * avg_top5), 1)
    if risk_index >= 80:
        return "F", risk_index
    if risk_index >= 65:
        return "D", risk_index
    if risk_index >= 45:
        return "C", risk_index
    if risk_index >= 25:
        return "B", risk_index
    return "A", risk_index


def _severity_counts(findings: list[dict[str, Any]]) -> dict[str, int]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        if f.get("status") != "open":
            continue
        sev = str(f.get("severity") or "info").lower()
        if sev in counts:
            counts[sev] += 1
    return counts


_DEFAULT_ACCENT_COLOR = "#0284c7"
_HEX_COLOR_RE = re.compile(r"\A#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})\Z")


def _sanitize_accent_color(raw_color: object) -> str:
    candidate = str(raw_color or "").strip()
    if _HEX_COLOR_RE.match(candidate):
        return candidate
    return _DEFAULT_ACCENT_COLOR


def _markdown_to_printable_html(
    *,
    title: str,
    org_name: str,
    markdown_body: str,
    accent_color: str = "#0284c7",
) -> str:
    safe_accent = _sanitize_accent_color(accent_color)
    escaped_title = html.escape(title)
    escaped_org = html.escape(org_name)
    escaped_body = html.escape(markdown_body)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>{escaped_title}</title>
<style>
  body {{
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    color: #0f172a;
    background: #ffffff;
    margin: 2.2rem auto;
    max-width: 920px;
    line-height: 1.55;
  }}
  header {{
    border-bottom: 3px solid {safe_accent};
    padding-bottom: 0.75rem;
    margin-bottom: 1.5rem;
  }}
  .eyebrow {{
    font-size: 0.78rem;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: {safe_accent};
    font-weight: 700;
  }}
  pre.report-md {{
    white-space: pre-wrap;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 0.88rem;
    background: #f8fafc;
    border: 1px solid #e2e8f0;
    border-radius: 8px;
    padding: 1.25rem;
  }}
  @media print {{
    body {{ margin: 0.5in; }}
  }}
</style>
</head>
<body>
  <header>
    <div class="eyebrow">RECONMIND SECURITY POSTURE REPORT // {escaped_org}</div>
    <h1>{escaped_title}</h1>
  </header>
  <pre class="report-md">{escaped_body}</pre>
</body>
</html>
"""


def generate_security_report(
    *,
    org: dict[str, Any],
    project: dict[str, Any] | None,
    assets: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    report_type: str,
    output_format: str = "markdown",
    use_branding: bool = False,
) -> dict[str, Any]:
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    org_name = str(org.get("name") or "Organization")
    scope_name = f"{org_name} — {project['name']}" if project else f"{org_name} (All Projects)"
    branding = (
        org.get("branding") if (use_branding and isinstance(org.get("branding"), dict)) else {}
    )
    company_header = str(branding.get("company_name") or org_name)
    accent_color = _sanitize_accent_color(branding.get("accent_color"))

    grade, risk_index = _compute_posture_grade(findings)
    sev_counts = _severity_counts(findings)
    open_findings = sorted(
        [f for f in findings if f.get("status") == "open"],
        key=lambda f: (-float(f.get("priority_score") or 0.0), str(f.get("id") or "")),
    )
    kev_findings = [f for f in open_findings if bool(f.get("in_kev", False))]
    asset_map = {str(a["id"]): a for a in assets if a.get("id")}

    summary = (
        f"Posture Grade {grade} (Risk Index {risk_index}/100): "
        f"{len(open_findings)} open finding(s) across {len(assets)} asset(s), "
        f"including {sev_counts['critical']} critical, {sev_counts['high']} high, "
        f"and {len(kev_findings)} CISA KEV actively exploited vulnerability(ies)."
    )

    if report_type == "executive":
        title = f"Executive Security Posture Briefing — {scope_name}"
        top_risk_lines = []
        for idx, f in enumerate(open_findings[:5], start=1):
            a = asset_map.get(str(f.get("asset_id") or ""))
            host = (a.get("hostname") or a.get("ip")) if a else "unknown-host"
            cves = ", ".join(f.get("cve_ids") or []) or "No CVE"
            top_risk_lines.append(
                f"{idx}. **{f.get('title')}** (`{host}`) — "
                f"Priority **{float(f.get('priority_score') or 0.0):.1f}/100**, "
                f"Severity `{str(f.get('severity') or 'info').upper()}`, "
                f"{'CISA KEV ACTIVE EXPLOIT, ' if f.get('in_kev') else ''}{cves}"
            )

        md_lines = [
            f"# {title}",
            f"**Prepared for:** {company_header}  ",
            f"**Generated:** {now_iso}  ",
            f"**Overall Posture Grade:** **{grade}** (Composite Risk Index: `{risk_index} / 100`)",
            "",
            "## 1. Executive Summary",
            summary,
            "",
            "## 2. Open Exposure Breakdown",
            "| Metric | Count |",
            "| --- | ---: |",
            f"| Assets Monitored | {len(assets)} |",
            f"| Open Findings | {len(open_findings)} |",
            f"| Critical Severity | {sev_counts['critical']} |",
            f"| High Severity | {sev_counts['high']} |",
            f"| Medium Severity | {sev_counts['medium']} |",
            f"| Low / Info | {sev_counts['low'] + sev_counts['info']} |",
            f"| CISA KEV Exploited in Wild | {len(kev_findings)} |",
            "",
            "## 3. Top 5 Business-Impact Risks",
            *(top_risk_lines or ["- No open vulnerabilities detected in the selected scope."]),
            "",
            "## 4. Recommended 30-60-90 Day Remediation Roadmap",
            "- **Immediate (0–7 Days):** Patch or isolate all CISA KEV "
            "and Critical (`>= 80`) exposures.",
            "- **Near-Term (8–30 Days):** Remediate High-severity findings "
            "and restrict admin ports.",
            "- **Strategic (31–90 Days):** Automate recurring scans and track remediation MTTR.",
        ]
        markdown_content = "\n".join(md_lines)
    else:
        title = f"Technical Vulnerability & ATT&CK Assessment — {scope_name}"
        asset_rows = [
            "| IP | Hostname | OS | Criticality | Exposure |",
            "| --- | --- | --- | :---: | --- |",
        ]
        for a in assets:
            asset_rows.append(
                f"| `{a.get('ip') or '-'}` | `{a.get('hostname') or '-'}` | "
                f"{a.get('os') or '-'} | {a.get('criticality', 3)}/5 | "
                f"{a.get('exposure') or 'unknown'} |"
            )

        finding_sections: list[str] = []
        for idx, f in enumerate(open_findings, start=1):
            a = asset_map.get(str(f.get("asset_id") or ""))
            host = (
                f"{a.get('hostname')} ({a.get('ip')})"
                if a and a.get("hostname") and a.get("ip")
                else ((a.get("hostname") or a.get("ip")) if a else str(f.get("asset_id") or "-"))
            )
            bd = f.get("score_breakdown") or {}
            cves = ", ".join(f.get("cve_ids") or []) or "None"
            cwes = ", ".join(f.get("cwe_ids") or []) or "None"
            techs = ", ".join(f.get("techniques") or []) or "None"
            finding_sections.extend(
                [
                    f"### {idx}. {f.get('title')} (`{f.get('id')}`)",
                    f"- **Target Asset:** `{host}` | **Service:** `{f.get('port') or '-'}/"
                    f"{f.get('protocol') or 'tcp'} ({f.get('service') or '-'})`",
                    f"- **Priority Score:** **{float(f.get('priority_score') or 0.0):.1f}/100** "
                    f"(KEV +{bd.get('kev', 0)}, EPSS +{bd.get('epss', 0)}, "
                    f"CVSS +{bd.get('cvss', 0)}, "
                    f"Crit +{bd.get('criticality', 0)}, Exp +{bd.get('exposure', 0)})",
                    f"- **Threat Intel:** Severity `{str(f.get('severity') or 'info').upper()}` | "
                    f"CVSS `{f.get('cvss') if f.get('cvss') is not None else 'N/A'}` | "
                    f"EPSS `{float(f.get('epss') or 0.0) * 100:.1f}%` | "
                    f"KEV `{'YES' if f.get('in_kev') else 'No'}`",
                    f"- **Identifiers & ATT&CK:** CVEs: `{cves}` | CWEs: `{cwes}` | "
                    f"Techniques: `{techs}`",
                    "",
                ]
            )

        md_lines = [
            f"# {title}",
            f"**Organization:** {company_header}  ",
            f"**Generated:** {now_iso}  ",
            f"**Posture Grade:** **{grade}** (Risk Index: `{risk_index} / 100`)",
            "",
            "## 1. Asset Inventory",
            *(asset_rows if assets else ["_No assets recorded in scope._"]),
            "",
            f"## 2. Prioritized Open Findings ({len(open_findings)})",
            *(finding_sections if finding_sections else ["_No open findings in scope._"]),
        ]
        markdown_content = "\n".join(md_lines)

    metadata = {
        "posture_grade": grade,
        "risk_index": risk_index,
        "open_findings": len(open_findings),
        "asset_count": len(assets),
        "severity_counts": sev_counts,
        "kev_count": len(kev_findings),
    }

    if output_format == "html":
        final_content = _markdown_to_printable_html(
            title=title,
            org_name=company_header,
            markdown_body=markdown_content,
            accent_color=accent_color,
        )
    elif output_format == "json":
        final_content = json.dumps(
            {
                "title": title,
                "report_type": report_type,
                "organization": company_header,
                "generated_at": now_iso,
                "summary": summary,
                "metadata": metadata,
                "markdown": markdown_content,
            },
            indent=2,
        )
    else:
        final_content = markdown_content

    return {
        "report_type": report_type,
        "title": title,
        "format": output_format,
        "summary": summary,
        "content": final_content,
        "metadata": metadata,
    }
