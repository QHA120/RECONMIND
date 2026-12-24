from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import urlsplit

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
_CWE_RE = re.compile(r"\bCWE-0*(\d{1,6})\b", re.IGNORECASE)
_PORT_SPEC_RE = re.compile(r"^(\d{1,5})(?:-(\d{1,5}))?$")
_MAX_PORT_SPEC_TOKENS = 512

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
    rule_id: str = ""
    location: str = ""
    cwe_ids: list[str] = field(default_factory=list)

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
            "cwe_ids": list(self.cwe_ids),
            "cvss": self.cvss,
            "severity": self.severity,
            "evidence": self.evidence[:MAX_EVIDENCE_CHARS],
            "category": self.category,
            "source_tool": self.source_tool,
            "rule_id": self.rule_id,
            "location": self.location,
        }


@dataclass(frozen=True)
class ScanCoverage:
    """Conservative description of which hosts/ports/targets a scan actually checked."""

    scope: str = "unknown"  # port_list | host_list | target_manifest | matches_only | unknown
    host_identities: list[str] = field(default_factory=list)
    ports_by_host: dict[str, list[str]] = field(default_factory=dict)
    port_specs_by_proto: dict[str, list[str]] = field(default_factory=dict)
    targets: list[str] = field(default_factory=list)
    full_host_scan: bool = False
    complete: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "scope": self.scope,
            "host_identities": sorted(
                {h.strip().lower() for h in self.host_identities if h and h.strip()}
            ),
            "ports_by_host": {
                k.strip().lower(): sorted({p.strip().lower() for p in v if p and p.strip()})
                for k, v in self.ports_by_host.items()
                if k and k.strip()
            },
            "port_specs_by_proto": {
                k.strip().lower(): list(v)
                for k, v in self.port_specs_by_proto.items()
                if k and k.strip() and v
            },
            "targets": sorted({t.strip().lower() for t in self.targets if t and t.strip()}),
            "full_host_scan": bool(self.full_host_scan),
            "complete": bool(self.complete),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> ScanCoverage:
        if not isinstance(data, dict):
            return cls()
        return cls(
            scope=str(data.get("scope") or "unknown"),
            host_identities=[str(h) for h in (data.get("host_identities") or [])],
            ports_by_host={
                str(k): [str(p) for p in (v or [])]
                for k, v in (data.get("ports_by_host") or {}).items()
                if isinstance(v, list)
            },
            port_specs_by_proto={
                str(k): [str(s) for s in (v or [])]
                for k, v in (data.get("port_specs_by_proto") or {}).items()
                if isinstance(v, list)
            },
            targets=[str(t) for t in (data.get("targets") or [])],
            full_host_scan=bool(data.get("full_host_scan", False)),
            complete=bool(data.get("complete", True)),
        )

    def covers_finding(
        self,
        *,
        host_keys: set[str],
        protocol: str,
        port: int | None,
        location: str = "",
    ) -> bool:
        if not self.complete:
            return False
        norm_hosts = {h.strip().lower() for h in self.host_identities if h and h.strip()}
        matched_hosts = {k.strip().lower() for k in host_keys if k and k.strip()} & norm_hosts
        if not matched_hosts:
            return False
        if self.scope == "host_list":
            return bool(self.full_host_scan)
        if self.scope == "target_manifest":
            target = location.split("|", 1)[0].strip().lower()
            if not target:
                return False
            norm_targets = {t.strip().lower() for t in self.targets if t and t.strip()}
            return target in norm_targets
        if self.scope == "port_list":
            if port is None:
                return False
            proto = (protocol or "tcp").strip().lower()
            specs = self.port_specs_by_proto.get(proto)
            if specs and port_in_specs(port, specs):
                return True
            needle = f"{proto}/{port}"
            for hk in matched_hosts:
                listed = {p.strip().lower() for p in self.ports_by_host.get(hk, [])}
                if needle in listed:
                    return True
            return False
        return False


@dataclass(frozen=True)
class ParsedScanArtifact:
    source_tool: str
    scanned_at: str | None
    hosts: list[NormalizedHostRecord]
    findings: list[NormalizedFinding]
    coverage: ScanCoverage | None = None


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


def extract_cwes(*texts: str | None) -> list[str]:
    seen: set[str] = set()
    ordered: list[str] = []
    for text in texts:
        if not text:
            continue
        for num in _CWE_RE.findall(str(text)):
            norm = f"CWE-{int(num)}"
            if norm not in seen:
                seen.add(norm)
                ordered.append(norm)
    return ordered


def normalize_location(raw: str | None) -> str:
    """Normalize a URL path or endpoint qualifier; root "/" becomes ""."""
    if not raw:
        return ""
    cleaned = str(raw).strip()
    if not cleaned:
        return ""
    if "://" in cleaned:
        cleaned = urlsplit(cleaned).path
    else:
        cleaned = cleaned.split("#", 1)[0].split("?", 1)[0]
    cleaned = re.sub(r"/{2,}", "/", cleaned.strip())
    if cleaned == "/" or not cleaned:
        return ""
    if cleaned.startswith("/") and len(cleaned) > 1:
        cleaned = cleaned.rstrip("/")
    return cleaned


def parse_port_spec_tokens(spec: str | None) -> tuple[list[str], bool]:
    """Parse compact Nmap port-range tokens without expanding huge ranges."""
    if not spec:
        return [], True
    tokens: list[str] = []
    truncated = False
    for raw_tok in str(spec).split(","):
        tok = raw_tok.strip()
        if not tok:
            continue
        m = _PORT_SPEC_RE.match(tok)
        if not m:
            continue
        start = int(m.group(1))
        end = int(m.group(2)) if m.group(2) is not None else start
        if not (1 <= start <= 65535 and 1 <= end <= 65535 and start <= end):
            continue
        if len(tokens) >= _MAX_PORT_SPEC_TOKENS:
            truncated = True
            break
        tokens.append(f"{start}-{end}" if end != start else str(start))
    return tokens, (not truncated)


def port_in_specs(port: int, specs: list[str]) -> bool:
    for tok in specs:
        if "-" in tok:
            start_s, end_s = tok.split("-", 1)
            try:
                if int(start_s) <= port <= int(end_s):
                    return True
            except ValueError:
                continue
        else:
            try:
                if int(tok) == port:
                    return True
            except ValueError:
                continue
    return False


def parse_scan_timestamp(raw: str | None) -> str | None:
    """Best-effort stdlib timestamp normalization to UTC ISO-8601."""
    if not raw:
        return None
    cleaned = " ".join(str(raw).strip().split())
    if not cleaned:
        return None
    if cleaned.isdigit() and 9 <= len(cleaned) <= 11:
        try:
            return datetime.fromtimestamp(int(cleaned), tz=timezone.utc).isoformat()
        except (ValueError, OSError):
            return None
    try:
        iso_candidate = cleaned[:-1] + "+00:00" if cleaned.endswith("Z") else cleaned
        dt = datetime.fromisoformat(iso_candidate)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()
    except ValueError:
        pass
    for fmt in ("%a %b %d %H:%M:%S %Y", "%Y-%m-%d %H:%M:%S"):
        try:
            dt = datetime.strptime(cleaned, fmt).replace(tzinfo=timezone.utc)
            return dt.isoformat()
        except ValueError:
            continue
    try:
        dt = parsedate_to_datetime(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()
    except (TypeError, ValueError):
        return None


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


def normalize_cve_set(cve_ids: list[str] | tuple[str, ...]) -> tuple[str, ...]:
    return tuple(sorted({c.strip().upper() for c in cve_ids if c and c.strip()}))


def compute_observation_hash(
    *,
    source_tool: str,
    asset_id: str,
    protocol: str,
    port: int | None,
    rule_id: str,
    location: str,
    cve_ids: list[str],
    title: str,
    evidence: str,
) -> str:
    """Idempotency hash per observation; distinguishes port=None from port=0."""
    proto = (protocol or "tcp").strip().lower()
    port_part = str(port) if port is not None else "none"
    cves_part = ",".join(normalize_cve_set(cve_ids))
    material = "|".join([
        source_tool.strip().lower(),
        asset_id.strip(),
        proto,
        port_part,
        rule_id.strip(),
        location.strip(),
        cves_part,
        title.strip(),
        evidence.strip(),
    ])
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def compute_canonical_fingerprint(
    *,
    org_id: str,
    asset_id: str,
    source_tool: str,
    protocol: str,
    port: int | None,
    rule_id: str,
    location: str,
    title: str,
    cve_ids: list[str],
    disambiguator: str = "",
) -> str:
    """Stable canonical key for a newly created v1_findings row."""
    proto = (protocol or "tcp").strip().lower()
    port_part = str(port) if port is not None else "none"
    cves = normalize_cve_set(cve_ids)
    key_part = rule_id.strip() or (
        ",".join(cves) if cves else title.strip().lower()
    )
    material = "|".join([
        org_id.strip().lower(),
        asset_id.strip(),
        source_tool.strip().lower(),
        proto,
        port_part,
        location.strip(),
        key_part,
        disambiguator.strip(),
    ])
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
