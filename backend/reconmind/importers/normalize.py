from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any

VALID_CATEGORIES = frozenset({
    "exposed_admin_service",
    "exposed_database",
    "outdated_software",
    "weak_tls",
    "default_credentials",
    "unnecessary_service",
    "missing_encryption",
    "injection",
    "misconfiguration",
    "info_disclosure",
    "other",
})

VALID_SEVERITIES = frozenset({"critical", "high", "medium", "low", "info"})

MAX_EVIDENCE_CHARS = 4096

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)

_ADMIN_PORTS = frozenset({22, 23, 3389, 5900, 5985, 5986, 8443, 9090, 10000})
_ADMIN_KEYWORDS = (
    "ssh",
    "rdp",
    "ms-wbt-server",
    "winrm",
    "vnc",
    "telnet",
    "webmin",
    "admin",
    "management",
    "cockpit",
    "portainer",
    "jenkins",
)

_DB_PORTS = frozenset({1433, 1521, 3306, 5432, 6379, 9200, 9300, 11211, 27017})
_DB_KEYWORDS = (
    "postgres",
    "mysql",
    "mariadb",
    "mssql",
    "ms-sql",
    "oracle",
    "mongodb",
    "redis",
    "memcached",
    "elasticsearch",
    "cassandra",
    "database",
)

_UNNECESSARY_PORTS = frozenset({21, 69, 111, 135, 137, 139, 445, 512, 513, 514, 2049})
_UNNECESSARY_KEYWORDS = (
    "ftp",
    "tftp",
    "netbios",
    "smb",
    "microsoft-ds",
    "rpcbind",
    "nfs",
    "finger",
    "rlogin",
    "rexec",
)

_INJECTION_KEYWORDS = (
    "sql injection",
    "sqli",
    "xss",
    "cross-site scripting",
    "rce",
    "command injection",
    "ssrf",
    "xxe",
    "ssti",
    "path traversal",
    "deserialization",
)
_DEFAULT_CREDS_KEYWORDS = (
    "default credential",
    "default password",
    "anonymous login",
    "empty password",
    "unauthenticated",
)
_WEAK_TLS_KEYWORDS = (
    "tls",
    "ssl",
    "cipher",
    "certificate",
    "hsts",
    "poodle",
    "heartbleed",
    "sweet32",
    "logjam",
)
_MISSING_ENC_KEYWORDS = (
    "cleartext",
    "unencrypted",
    "plaintext",
    "http without",
    "missing encryption",
)
_MISCONFIG_KEYWORDS = (
    "misconfig",
    "directory listing",
    "cors",
    "csp",
    "header missing",
    "clickjacking",
    "open redirect",
)
_INFO_DISC_KEYWORDS = (
    "disclosure",
    "exposed",
    "swagger",
    "phpinfo",
    ".git",
    ".env",
    "banner",
    "version leak",
)
_OUTDATED_KEYWORDS = (
    "outdated",
    "end of life",
    "eol",
    "deprecated",
    "vulnerable version",
    "upgrade",
)


@dataclass(frozen=True)
class NormalizedAssetRef:
    ip: str | None = None
    hostname: str | None = None
    os: str | None = None

    def identity(self) -> str:
        if self.ip and self.ip.strip():
            return self.ip.strip().lower()
        if self.hostname and self.hostname.strip():
            return self.hostname.strip().lower()
        return ""

    def to_dict(self) -> dict[str, str | None]:
        return {
            "ip": self.ip.strip() if isinstance(self.ip, str) and self.ip.strip() else None,
            "hostname": (
                self.hostname.strip().lower()
                if isinstance(self.hostname, str) and self.hostname.strip()
                else None
            ),
            "os": self.os.strip() if isinstance(self.os, str) and self.os.strip() else None,
        }


@dataclass(frozen=True)
class NormalizedPortObservation:
    port: int
    protocol: str = "tcp"
    service: str = ""
    product: str = ""
    version: str = ""
    state: str = "open"

    def to_dict(self) -> dict[str, Any]:
        return {
            "port": self.port,
            "protocol": self.protocol or "tcp",
            "service": self.service,
            "product": self.product,
            "version": self.version,
            "state": self.state,
        }


@dataclass(frozen=True)
class NormalizedHostRecord:
    asset: NormalizedAssetRef
    ports: list[NormalizedPortObservation] = field(default_factory=list)


@dataclass(frozen=True)
class NormalizedFinding:
    asset: NormalizedAssetRef
    port: int | None
    protocol: str
    service: str
    product: str
    version: str
    title: str
    cve_ids: list[str]
    cvss: float | None
    severity: str
    evidence: str
    category: str
    source_tool: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "asset": self.asset.to_dict(),
            "port": self.port,
            "protocol": self.protocol,
            "service": self.service,
            "product": self.product,
            "version": self.version,
            "title": self.title,
            "cve_ids": list(self.cve_ids),
            "cvss": self.cvss,
            "severity": self.severity,
            "evidence": self.evidence[:MAX_EVIDENCE_CHARS],
            "category": self.category,
            "source_tool": self.source_tool,
        }


@dataclass(frozen=True)
class ParsedScanArtifact:
    source_tool: str
    scanned_at: str | None
    hosts: list[NormalizedHostRecord]
    findings: list[NormalizedFinding]


def extract_cves(*texts: str | None) -> list[str]:
    seen: set[str] = set()
    ordered: list[str] = []
    for text in texts:
        if not text:
            continue
        for match in _CVE_RE.findall(str(text)):
            upper = match.upper()
            if upper not in seen:
                seen.add(upper)
                ordered.append(upper)
    return ordered


def normalize_severity(raw: str | None, cvss: float | None = None) -> str:
    if isinstance(raw, str):
        val = raw.strip().lower()
        if val in VALID_SEVERITIES:
            return val
        if val in {"4", "crit", "urgent"}:
            return "critical"
        if val in {"3", "important"}:
            return "high"
        if val in {"2", "moderate", "med", "warning"}:
            return "medium"
        if val in {"1", "minor"}:
            return "low"
        if val in {"0", "informational", "none", "log"}:
            return "info"

    if cvss is not None:
        if cvss >= 9.0:
            return "critical"
        if cvss >= 7.0:
            return "high"
        if cvss >= 4.0:
            return "medium"
        if cvss > 0.0:
            return "low"
    return "info"


def classify_category(
    *,
    title: str = "",
    service: str = "",
    port: int | None = None,
    cve_ids: list[str] | None = None,
    raw_category: str | None = None,
) -> str:
    if raw_category and raw_category in VALID_CATEGORIES:
        return raw_category

    combined = f"{title} {service}".lower()

    if any(k in combined for k in _INJECTION_KEYWORDS):
        return "injection"
    if any(k in combined for k in _DEFAULT_CREDS_KEYWORDS):
        return "default_credentials"
    if any(k in combined for k in _WEAK_TLS_KEYWORDS):
        return "weak_tls"
    if any(k in combined for k in _MISSING_ENC_KEYWORDS):
        return "missing_encryption"
    if port in _DB_PORTS or any(k in combined for k in _DB_KEYWORDS):
        return "exposed_database"
    if port in _ADMIN_PORTS or any(k in combined for k in _ADMIN_KEYWORDS):
        return "exposed_admin_service"
    if port in _UNNECESSARY_PORTS or any(k in combined for k in _UNNECESSARY_KEYWORDS):
        return "unnecessary_service"
    if any(k in combined for k in _MISCONFIG_KEYWORDS):
        return "misconfiguration"
    if any(k in combined for k in _INFO_DISC_KEYWORDS):
        return "info_disclosure"
    if cve_ids or any(k in combined for k in _OUTDATED_KEYWORDS):
        return "outdated_software"
    return "other"


def truncate_evidence(text: str | None) -> str:
    if not text:
        return ""
    cleaned = str(text).strip()
    if len(cleaned) <= MAX_EVIDENCE_CHARS:
        return cleaned
    return cleaned[:MAX_EVIDENCE_CHARS]


def compute_finding_fingerprint(
    *,
    org_id: str,
    asset: NormalizedAssetRef,
    protocol: str,
    port: int | None,
    title: str,
    cve_ids: list[str],
) -> str:
    """Compute sha256(org_id | asset identity | protocol | port | title or primary CVE)."""
    asset_id = asset.identity() or "unknown-asset"
    proto = (protocol or "tcp").strip().lower()
    port_part = str(port) if port is not None else "0"
    primary_key = cve_ids[0].strip().upper() if cve_ids else title.strip().lower()
    material = f"{org_id.strip().lower()}|{asset_id}|{proto}|{port_part}|{primary_key}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def parse_cvss(raw: Any) -> float | None:
    if raw is None or isinstance(raw, bool):
        return None
    try:
        val = float(str(raw).strip())
    except (ValueError, TypeError):
        return None
    if 0.0 <= val <= 10.0:
        return round(val, 1)
    return None
