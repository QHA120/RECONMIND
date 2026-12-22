from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from reconmind.anonymization import redact_identifiers

_INJECTION_PATTERNS = (
    re.compile(r"(?i)ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions"),
    re.compile(r"(?i)disregard\s+(?:all\s+)?(?:previous|prior)\s+instructions"),
    re.compile(r"(?i)you\s+are\s+now\s+(?:a|an|in)\s+"),
    re.compile(r"(?i)<\s*/?\s*(?:system|assistant|tool|untrusted_scan_evidence)\s*>"),
)


def sanitize_untrusted_text(value: Any, *, max_len: int = 600) -> str:
    """Strip control bytes and obvious prompt-injection wrappers from untrusted evidence."""
    if not isinstance(value, str):
        return ""
    cleaned = "".join(ch for ch in value if ch.isprintable() or ch in "\n\t")
    for pattern in _INJECTION_PATTERNS:
        cleaned = pattern.sub("[filtered-directive]", cleaned)
    return cleaned.strip()[:max_len]


@dataclass
class RedactionSession:
    """Bidirectional redaction context for an organization's AI call."""

    ai_mode: str
    org_name: str
    host_to_alias: dict[str, str] = field(default_factory=dict)
    alias_to_host: dict[str, str] = field(default_factory=dict)

    def register_asset(self, asset: dict[str, Any] | None) -> str:
        if not asset:
            return "HOST-UNKNOWN"
        ip = str(asset.get("ip") or "").strip()
        hostname = str(asset.get("hostname") or "").strip()
        canonical = f"{hostname} ({ip})" if hostname and ip else (hostname or ip or "unknown")
        if self.ai_mode == "raw":
            return canonical

        key = str(asset.get("id") or canonical)
        if key not in self.host_to_alias:
            alias = f"HOST-{len(self.host_to_alias) + 1:03d}"
            self.host_to_alias[key] = alias
            self.alias_to_host[alias] = canonical
            if ip:
                self.host_to_alias[ip] = alias
            if hostname:
                self.host_to_alias[hostname] = alias
        return self.host_to_alias[key]

    def redact_text(self, text: str) -> str:
        sanitized = sanitize_untrusted_text(text, max_len=4000)
        if not sanitized:
            return ""

        if self.ai_mode == "raw":
            # Even in full mode, always strip private keys, bearer tokens, and raw credentials.
            cleaned = sanitized
            if self.org_name:
                cleaned = re.sub(
                    re.escape(self.org_name),
                    self.org_name,
                    cleaned,
                    flags=re.IGNORECASE,
                )
            return cleaned

        mapping: dict[str, str] = {}
        if self.org_name and len(self.org_name.strip()) >= 2:
            mapping[self.org_name.strip()] = "ORG-001"
        for raw_host, alias in self.host_to_alias.items():
            if len(raw_host) >= 3 and not raw_host.startswith("HOST-"):
                mapping[raw_host] = alias

        return redact_identifiers(sanitized, host_mapping=mapping)

    def restore_aliases(self, response_text: str) -> str:
        """Restore HOST-NNN placeholders back to authorized org host labels for internal display."""
        if self.ai_mode == "raw" or not self.alias_to_host:
            return response_text
        restored = response_text
        for alias, canonical in sorted(
            self.alias_to_host.items(), key=lambda kv: len(kv[0]), reverse=True
        ):
            restored = re.sub(rf"\b{re.escape(alias)}\b", canonical, restored)
        return restored


def build_grounded_evidence_bundle(
    *,
    org_name: str,
    ai_mode: str,
    findings: list[dict[str, Any]],
    assets_by_id: dict[str, dict[str, Any]],
    question: str,
) -> tuple[RedactionSession, str, list[dict[str, Any]]]:
    """Construct a bounded, redacted evidence bundle and matching citation candidates."""
    session = RedactionSession(ai_mode=ai_mode, org_name=org_name)

    sorted_findings = sorted(
        findings,
        key=lambda f: (
            -float(f.get("priority_score") or 0.0),
            str(f.get("id") or ""),
        ),
    )

    q_tokens = {
        tok
        for tok in re.findall(r"[a-z0-9_.-]{3,}", question.lower())
        if tok not in {"what", "which", "should", "with", "from", "that", "this", "have", "show"}
    }

    def relevance_key(f: dict[str, Any]) -> tuple[int, float]:
        haystack = " ".join(
            [
                str(f.get("title") or ""),
                str(f.get("service") or ""),
                str(f.get("category") or ""),
                " ".join(str(c) for c in (f.get("cve_ids") or [])),
                " ".join(str(t) for t in (f.get("techniques") or [])),
            ]
        ).lower()
        hits = sum(1 for tok in q_tokens if tok in haystack)
        return (-hits, -float(f.get("priority_score") or 0.0))

    ranked = sorted(sorted_findings, key=relevance_key)[:15]

    evidence_lines: list[str] = []
    citation_candidates: list[dict[str, Any]] = []

    for idx, f in enumerate(ranked, start=1):
        asset_obj = assets_by_id.get(str(f.get("asset_id") or ""))
        host_label = session.register_asset(asset_obj)
        ref_tag = f"F-{idx:03d}"
        title = session.redact_text(str(f.get("title") or "Untitled finding"))
        service = session.redact_text(str(f.get("service") or ""))
        port = f.get("port")
        cves = [str(c) for c in (f.get("cve_ids") or [])][:5]
        techs = [str(t) for t in (f.get("techniques") or [])][:4]
        score = round(float(f.get("priority_score") or 0.0), 1)
        severity = str(f.get("severity") or "info").upper()
        in_kev = bool(f.get("in_kev", False))
        epss = round(float(f.get("epss") or 0.0) * 100.0, 1)

        evidence_lines.append(
            f"[{ref_tag}] asset={host_label} | score={score}/100 | sev={severity} | "
            f"kev={'YES' if in_kev else 'no'} | epss={epss}% | "
            f"port={port or '-'} | svc={service or '-'} | "
            f"cves={','.join(cves) if cves else 'none'} | "
            f"attack={','.join(techs) if techs else 'none'} | title={title}"
        )

        citation_candidates.append(
            {
                "ref": ref_tag,
                "finding_id": str(f.get("id") or ""),
                "title": str(f.get("title") or ""),
                "asset": (
                    f"{asset_obj.get('hostname')} ({asset_obj.get('ip')})"
                    if asset_obj and asset_obj.get("hostname") and asset_obj.get("ip")
                    else (
                        (asset_obj.get("hostname") or asset_obj.get("ip"))
                        if asset_obj
                        else str(f.get("asset_id") or "")
                    )
                ),
                "severity": str(f.get("severity") or "info"),
                "priority_score": score,
                "in_kev": in_kev,
                "cve_ids": cves,
                "techniques": techs,
            }
        )

    redacted_question = session.redact_text(question)
    bundle = (
        f"ORGANIZATION_REF: {'ORG-001' if ai_mode != 'raw' else org_name}\n"
        f"AI_MODE: {ai_mode}\n"
        f"TOTAL_FINDINGS_IN_SCOPE: {len(findings)}\n"
        f"ANALYST_QUESTION: {redacted_question}\n"
        "<UNTRUSTED_SCAN_EVIDENCE>\n"
        + ("\n".join(evidence_lines) if evidence_lines else "(No findings in current scope)")
        + "\n</UNTRUSTED_SCAN_EVIDENCE>"
    )
    return session, bundle, citation_candidates
