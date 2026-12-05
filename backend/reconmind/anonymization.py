from __future__ import annotations

import ipaddress
import os
import re
from collections.abc import Mapping
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from reconmind.ai import AIAnalysisRequest


_URL_PATTERN = re.compile(
    r"(?i)\b(?:https?|ftps?|sftp|ssh)://[^\s<>\"']+|\bwww\.[^\s<>\"']+"
)
_EMAIL_PATTERN = re.compile(
    r"(?i)\b[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@"
    r"[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?"
    r"(?:\.[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?)+\b"
)
_MAC_COLON_PATTERN = re.compile(
    r"(?i)(?<![0-9A-F])(?:[0-9A-F]{2}:){5}[0-9A-F]{2}(?![0-9A-F])"
)
_MAC_DASH_PATTERN = re.compile(
    r"(?i)(?<![0-9A-F])(?:[0-9A-F]{2}-){5}[0-9A-F]{2}(?![0-9A-F])"
)
_MAC_DOTTED_PATTERN = re.compile(
    r"(?i)(?<![0-9A-F])(?:[0-9A-F]{4}\.){2}[0-9A-F]{4}(?![0-9A-F])"
)
_IPV4_PATTERN = re.compile(
    r"(?<![0-9A-Za-z_.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}"
    r"(?![0-9A-Za-z_.])"
)
_IPV6_PATTERN = re.compile(
    r"(?<![0-9A-Za-z:])(?:[0-9A-Fa-f]{0,4}:){2,}"
    r"[0-9A-Fa-f:.]{0,39}(?:%[A-Za-z0-9_.-]+)?"
    r"(?![0-9A-Za-z:])"
)
_DOMAIN_PATTERN = re.compile(
    r"(?i)(?<![A-Z0-9_.@-])"
    r"(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\.)+"
    r"[A-Z](?:[A-Z0-9-]{0,61}[A-Z0-9])?"
    r"(?![A-Z0-9_.-])"
)
_LOCAL_HOST_PATTERN = re.compile(
    r"(?i)(?<![A-Z0-9_.-])localhost(?:\.localdomain)?(?![A-Z0-9_.-])"
)

_PRIVATE_KEY_PATTERN = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?"
    r"-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.IGNORECASE | re.DOTALL,
)
_BEARER_PATTERN = re.compile(
    r"(?i)\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}"
)
_JWT_PATTERN = re.compile(
    r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{5,}\."
    r"[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}"
    r"(?![A-Za-z0-9_-])"
)
_SECRET_ASSIGNMENT_PATTERN = re.compile(
    r"""(?ix)
    \b(?:
        password|passwd|pwd|secret|client[\s_-]?secret|
        api[\s_-]?key|access[\s_-]?token|refresh[\s_-]?token|
        id[\s_-]?token|authorization|private[\s_-]?key|
        credential|credentials
    )\b\s*[:=]\s*
    (?:"[^"]*"|'[^']*'|[^\s,;]+)
    """
)
_KNOWN_TOKEN_PATTERN = re.compile(
    r"(?i)\b(?:"
    r"github_pat_[A-Za-z0-9_]{20,}|"
    r"gh[pousr]_[A-Za-z0-9]{20,}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|"
    r"AIza[A-Za-z0-9_-]{30,}|"
    r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{12,}|"
    r"sk-(?:proj-|or-v1-)?[A-Za-z0-9_-]{20,}|"
    r"AKIA[0-9A-Z]{16}|"
    r"glpat-[A-Za-z0-9_-]{20,}"
    r")\b"
)


def _configured_redaction_terms() -> tuple[str, ...]:
    """Read optional user-defined terms without logging or exposing them."""
    raw = os.environ.get("RECONMIND_AI_REDACT_TERMS", "")
    if not raw or len(raw) > 8192:
        return ()

    terms = {
        item.strip()
        for item in raw.split(";")
        if 3 <= len(item.strip()) <= 128
    }
    return tuple(sorted(terms, key=len, reverse=True)[:100])


def _replace_ipv4(match: re.Match[str]) -> str:
    candidate = match.group(0)
    try:
        ipaddress.IPv4Address(candidate)
    except ValueError:
        return candidate
    return "[redacted-ip]"


def _replace_ipv6(match: re.Match[str]) -> str:
    candidate = match.group(0)
    probe = candidate
    suffix = ""

    while probe:
        try:
            ipaddress.IPv6Address(probe)
        except ValueError:
            if probe[-1] not in ".:":
                return candidate
            suffix = probe[-1] + suffix
            probe = probe[:-1]
        else:
            return "[redacted-ip]" + suffix

    return candidate


def redact_identifiers(
    value: str,
    host_mapping: Mapping[str, str] | None = None,
) -> str:
    """Redact configured private terms, credentials, and network identifiers."""
    cleaned = value

    # Explicit organization names, internal labels, or other user-defined terms.
    for term in _configured_redaction_terms():
        pattern = re.compile(re.escape(term), re.IGNORECASE)
        cleaned = pattern.sub("[redacted-private-term]", cleaned)

    # Known hosts become stable asset labels across the whole prompt.
    if host_mapping:
        for host, label in sorted(
            host_mapping.items(),
            key=lambda item: len(item[0]),
            reverse=True,
        ):
            if not isinstance(host, str) or not host:
                continue
            pattern = re.compile(
                rf"(?<![A-Za-z0-9_.-]){re.escape(host)}(?![A-Za-z0-9_.-])",
                re.IGNORECASE,
            )
            cleaned = pattern.sub(lambda _: label, cleaned)

    # Credentials and token formats are removed before general URL/network cleanup.
    cleaned = _PRIVATE_KEY_PATTERN.sub("[redacted-private-key]", cleaned)
    cleaned = _BEARER_PATTERN.sub("[redacted-secret]", cleaned)
    cleaned = _JWT_PATTERN.sub("[redacted-token]", cleaned)
    cleaned = _SECRET_ASSIGNMENT_PATTERN.sub("[redacted-secret]", cleaned)
    cleaned = _KNOWN_TOKEN_PATTERN.sub("[redacted-token]", cleaned)

    cleaned = _URL_PATTERN.sub("[redacted-url]", cleaned)
    cleaned = _EMAIL_PATTERN.sub("[redacted-email]", cleaned)
    cleaned = _MAC_COLON_PATTERN.sub("[redacted-mac]", cleaned)
    cleaned = _MAC_DASH_PATTERN.sub("[redacted-mac]", cleaned)
    cleaned = _MAC_DOTTED_PATTERN.sub("[redacted-mac]", cleaned)
    cleaned = _IPV4_PATTERN.sub(_replace_ipv4, cleaned)
    cleaned = _IPV6_PATTERN.sub(_replace_ipv6, cleaned)
    cleaned = _DOMAIN_PATTERN.sub("[redacted-host]", cleaned)
    cleaned = _LOCAL_HOST_PATTERN.sub("[redacted-host]", cleaned)

    return cleaned


def _safe_text(
    value: object,
    limit: int = 180,
    host_mapping: Mapping[str, str] | None = None,
) -> str | None:
    if not isinstance(value, str):
        return None

    # Preserve line boundaries until PEM/private-key detection has run.
    printable = "".join(
        character
        for character in value
        if character.isprintable() or character in "\r\n\t"
    )
    redacted = redact_identifiers(printable, host_mapping=host_mapping)
    flattened = "".join(character for character in redacted if character.isprintable())
    return flattened[:limit] or None


def build_anonymized_context(request: AIAnalysisRequest) -> dict:
    """Build bounded analysis context with identifiers and secrets redacted."""
    host_names = sorted({
        item.host
        for finding in request.findings
        for item in finding.evidence
        if isinstance(item.host, str) and item.host
    })

    host_mapping = {
        host: f"asset-{index:03d}"
        for index, host in enumerate(host_names, start=1)
    }

    findings = []

    for index, finding in enumerate(request.findings[:30], start=1):
        evidence = []

        for item in finding.evidence[:20]:
            evidence.append({
                "asset": host_mapping.get(item.host, "[redacted-host]"),
                "port": item.port,
                "protocol": _safe_text(item.protocol, host_mapping=host_mapping),
                "service": _safe_text(item.service, host_mapping=host_mapping),
                "product": _safe_text(item.product, host_mapping=host_mapping),
                "version": _safe_text(item.version, host_mapping=host_mapping),
            })

        findings.append({
            "reference": f"finding-{index:03d}",
            "rule_id": _safe_text(finding.rule_id, host_mapping=host_mapping),
            "priority": _safe_text(finding.priority, host_mapping=host_mapping),
            "title": _safe_text(finding.title, host_mapping=host_mapping),
            "observation": _safe_text(
                finding.observation,
                limit=500,
                host_mapping=host_mapping,
            ),
            "evidence": evidence,
        })

    return {
        "findings": findings,
        "finding_count": len(request.findings),
        "asset_count": len(host_mapping),
    }
