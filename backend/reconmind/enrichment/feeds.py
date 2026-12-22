from __future__ import annotations

import json
import os
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

CACHE_TTL_HOURS = 24
CISA_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
FIRST_EPSS_URL = "https://api.first.org/data/v1/epss"
NVD_CVE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
ALLOWED_FEED_HOSTS = frozenset(
    {"www.cisa.gov", "api.first.org", "services.nvd.nist.gov"}
)
MAX_KEV_RESPONSE_BYTES = 16 * 1024 * 1024
MAX_FEED_RESPONSE_BYTES = 1 * 1024 * 1024
_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


@dataclass(frozen=True)
class CveEnrichmentRecord:
    cve_id: str
    cvss: float | None = None
    cvss_vector: str | None = None
    in_kev: bool = False
    kev_due_date: str | None = None
    kev_ransomware_use: str | None = None
    epss: float = 0.0
    epss_percentile: float = 0.0
    description: str | None = None
    cwe_ids: list[str] = field(default_factory=list)
    references_json: list[dict[str, Any]] = field(default_factory=list)
    fetched_at: str = ""
    from_cache: bool = False
    feed_status: str = "complete"  # complete | partial | offline


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            "Redirects are not permitted for threat feeds.",
            headers,
            fp,
        )


def _validate_feed_url(url: str) -> None:
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme.lower() != "https":
        raise ValueError("Threat feed URL must use HTTPS.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Threat feed URL must not contain userinfo.")
    if host not in ALLOWED_FEED_HOSTS:
        raise ValueError("Threat feed host is not allowlisted.")
    if parsed.port not in (None, 443):
        raise ValueError("Threat feed URL must use port 443.")


def _is_safe_http_url(raw_url: str) -> bool:
    parsed = urllib.parse.urlparse(raw_url)
    return parsed.scheme.lower() in {"http", "https"} and bool(parsed.netloc)


def _http_get_json(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout: float = 4.0,
    max_bytes: int = MAX_FEED_RESPONSE_BYTES,
) -> dict[str, Any]:
    _validate_feed_url(url)
    req_headers = {"User-Agent": "RECONMIND-Enrichment/2.0", "Accept": "application/json"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers, method="GET")
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ssl.create_default_context()),
        _NoRedirectHandler(),
    )
    with opener.open(req, timeout=timeout) as resp:
        status_code = getattr(resp, "status", 200)
        if status_code != 200:
            raise ValueError(f"Unexpected HTTP status {status_code} from threat feed")
        resp_headers = getattr(resp, "headers", None)
        content_length = resp_headers.get("Content-Length") if resp_headers else None
        if content_length is not None:
            declared = int(content_length)
            if declared < 0 or declared > max_bytes:
                raise ValueError("Threat feed response exceeded maximum allowed size.")
        raw_bytes = resp.read(max_bytes + 1)
    if len(raw_bytes) > max_bytes:
        raise ValueError("Threat feed response exceeded maximum allowed size.")
    raw = raw_bytes.decode("utf-8", errors="replace")
    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        raise ValueError("Expected JSON object from threat feed")
    return parsed


class ThreatIntelFeedClient:
    """Fetches NVD CVSS, CISA KEV, and FIRST EPSS with graceful offline degradation."""

    def __init__(
        self,
        *,
        enabled: bool | None = None,
        timeout: float = 4.0,
        nvd_api_key: str | None = None,
    ) -> None:
        if enabled is None:
            env_flag = os.environ.get("RECONMIND_ENRICHMENT_ENABLED", "false").strip().lower()
            enabled = env_flag not in {"0", "false", "no", "off"}
        self.enabled = enabled
        self.timeout = timeout
        self.nvd_api_key = (
            nvd_api_key
            if nvd_api_key is not None
            else os.environ.get("NVD_API_KEY", "").strip() or None
        )
        self._kev_index: dict[str, dict[str, Any]] | None = None
        self._kev_failed: bool = False

    def _load_kev_index(self) -> tuple[dict[str, dict[str, Any]], bool]:
        if self._kev_index is not None:
            return self._kev_index, not self._kev_failed
        if not self.enabled:
            self._kev_index = {}
            self._kev_failed = True
            return self._kev_index, False

        try:
            payload = _http_get_json(
                CISA_KEV_URL,
                timeout=self.timeout,
                max_bytes=MAX_KEV_RESPONSE_BYTES,
            )
            vulns = payload.get("vulnerabilities")
            index: dict[str, dict[str, Any]] = {}
            if isinstance(vulns, list):
                for item in vulns:
                    if isinstance(item, dict) and item.get("cveID"):
                        index[str(item["cveID"]).strip().upper()] = item
            self._kev_index = index
            self._kev_failed = False
            return index, True
        except Exception:
            self._kev_index = {}
            self._kev_failed = True
            return self._kev_index, False

    def _fetch_epss(self, cve_id: str) -> tuple[float, float, bool]:
        if not self.enabled:
            return 0.0, 0.0, False
        norm_cve = cve_id.strip().upper()
        if not _CVE_ID_RE.match(norm_cve):
            return 0.0, 0.0, False
        query = urllib.parse.urlencode({"cve": norm_cve})
        try:
            payload = _http_get_json(
                f"{FIRST_EPSS_URL}?{query}",
                timeout=self.timeout,
                max_bytes=MAX_FEED_RESPONSE_BYTES,
            )
            data = payload.get("data")
            if isinstance(data, list) and data and isinstance(data[0], dict):
                epss_val = max(0.0, min(1.0, float(data[0].get("epss") or 0.0)))
                pct_val = max(0.0, min(1.0, float(data[0].get("percentile") or 0.0)))
                return round(epss_val, 5), round(pct_val, 5), True
            return 0.0, 0.0, True
        except Exception:
            return 0.0, 0.0, False

    def _fetch_nvd(
        self, cve_id: str
    ) -> tuple[float | None, str | None, str | None, list[str], list[dict[str, Any]], bool]:
        if not self.enabled:
            return None, None, None, [], [], False
        norm_cve = cve_id.strip().upper()
        if not _CVE_ID_RE.match(norm_cve):
            return None, None, None, [], [], False
        query = urllib.parse.urlencode({"cveId": norm_cve})
        headers = {"apiKey": self.nvd_api_key} if self.nvd_api_key else None
        try:
            payload = _http_get_json(
                f"{NVD_CVE_URL}?{query}",
                headers=headers,
                timeout=self.timeout,
                max_bytes=MAX_FEED_RESPONSE_BYTES,
            )
            vulns = payload.get("vulnerabilities")
            if not isinstance(vulns, list) or not vulns:
                return None, None, None, [], [], True
            cve_obj = vulns[0].get("cve") if isinstance(vulns[0], dict) else None
            if not isinstance(cve_obj, dict):
                return None, None, None, [], [], True

            cvss_score: float | None = None
            cvss_vector: str | None = None
            metrics = cve_obj.get("metrics") if isinstance(cve_obj.get("metrics"), dict) else {}
            for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                metric_list = metrics.get(key)
                if isinstance(metric_list, list) and metric_list:
                    cvss_data = (
                        metric_list[0].get("cvssData")
                        if isinstance(metric_list[0], dict)
                        else None
                    )
                    if isinstance(cvss_data, dict) and cvss_data.get("baseScore") is not None:
                        cvss_score = round(float(cvss_data["baseScore"]), 1)
                        cvss_vector = str(cvss_data.get("vectorString") or "") or None
                        break

            desc_text: str | None = None
            for d in cve_obj.get("descriptions") or []:
                if isinstance(d, dict) and d.get("lang") == "en" and d.get("value"):
                    desc_text = str(d["value"]).strip()
                    break

            cwes: list[str] = []
            for weakness in cve_obj.get("weaknesses") or []:
                if not isinstance(weakness, dict):
                    continue
                for wd in weakness.get("description") or []:
                    if isinstance(wd, dict) and wd.get("value"):
                        val = str(wd["value"]).strip().upper()
                        if val.startswith("CWE-") and val not in cwes:
                            cwes.append(val)

            refs: list[dict[str, Any]] = []
            for ref in (cve_obj.get("references") or [])[:10]:
                if isinstance(ref, dict) and ref.get("url"):
                    ref_url = str(ref["url"]).strip()
                    if _is_safe_http_url(ref_url):
                        refs.append({"url": ref_url, "source": str(ref.get("source") or "")})

            return cvss_score, cvss_vector, desc_text, cwes, refs, True
        except Exception:
            return None, None, None, [], [], False

    def lookup_cve(self, cve_id: str) -> CveEnrichmentRecord:
        norm_cve = cve_id.strip().upper()
        now_iso = datetime.now(timezone.utc).isoformat()
        if not _CVE_ID_RE.match(norm_cve):
            return CveEnrichmentRecord(
                cve_id=norm_cve[:64],
                fetched_at=now_iso,
                from_cache=False,
                feed_status="offline",
            )

        kev_index, kev_ok = self._load_kev_index()
        kev_entry = kev_index.get(norm_cve)
        in_kev = kev_entry is not None
        kev_due = str(kev_entry.get("dueDate")) if kev_entry and kev_entry.get("dueDate") else None
        kev_ransom = (
            str(kev_entry.get("knownRansomwareCampaignUse"))
            if kev_entry and kev_entry.get("knownRansomwareCampaignUse")
            else None
        )

        epss_val, epss_pct, epss_ok = self._fetch_epss(norm_cve)
        cvss_val, cvss_vec, desc, cwes, refs, nvd_ok = self._fetch_nvd(norm_cve)

        ok_count = sum(1 for flag in (kev_ok, epss_ok, nvd_ok) if flag)
        if ok_count == 3:
            status = "complete"
        elif ok_count == 0:
            status = "offline"
        else:
            status = "partial"

        return CveEnrichmentRecord(
            cve_id=norm_cve,
            cvss=cvss_val,
            cvss_vector=cvss_vec,
            in_kev=in_kev,
            kev_due_date=kev_due,
            kev_ransomware_use=kev_ransom,
            epss=epss_val,
            epss_percentile=epss_pct,
            description=desc,
            cwe_ids=cwes,
            references_json=refs,
            fetched_at=now_iso,
            from_cache=False,
            feed_status=status,
        )


def is_cache_entry_fresh(fetched_at_raw: str | None, *, now: datetime | None = None) -> bool:
    if not fetched_at_raw:
        return False
    ref_now = now or datetime.now(timezone.utc)
    try:
        cleaned = str(fetched_at_raw).replace("Z", "+00:00")
        parsed = datetime.fromisoformat(cleaned)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
    except ValueError:
        return False
    return (ref_now - parsed) < timedelta(hours=CACHE_TTL_HOURS)
