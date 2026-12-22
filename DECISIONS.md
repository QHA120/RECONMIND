# RECONMIND Architectural Decisions & Security Posture

RECONMIND is a local-first, single-user attack surface analysis tool backed by FastAPI and SQLite (`RECONMIND_MODE=local`). Legacy cloud/SaaS components (Supabase Auth, PostgreSQL/RLS migrations, Stripe billing, and unauthenticated public posture share URLs) have been removed.

## 1. Local Workspace & Storage Architecture

- `backend/reconmind/sqlite_data_client.py` backs all `/api/v1/*` routes using a local SQLite database at `RECONMIND_DB_PATH` (default `./data/reconmind.sqlite3`).
- On first request, RECONMIND seeds a default `Local Workspace`, `Default Project`, and local identity (`local@reconmind.local`). `plan = "team"` is retained internally as the default workspace record value for API shape compatibility, with no quotas, billing tiers, or `/settings/billing` upgrades.
- Standardized `/api/v1` errors return `{"error": {"code": "<machine_code>", "message": "<human_message>"}}` via `backend/reconmind/core/errors.py`.

## 2. Hardening Controls (Stages 1–4A)

- **Container & Host Exposure (Stage 1):** Loopback-only binding (`127.0.0.1:8765`), read-only root filesystem, `noexec` `/tmp` tmpfs, `cap_drop: [ALL]`, `no-new-privileges`, resource limits, non-writable `/app`, suppressed `Server` header, stdlib `HEALTHCHECK`, hardened `.dockerignore`, and restricted host `./data` permissions (`700`/`600`).
- **Localhost Boundary Defense (Stage 2):** Loopback-only `Host` allowlist (DNS-rebinding mitigation), global same-origin validation (`Sec-Fetch-Site`, `Origin`, `Referer`) across mutating legacy and `/api/v1/*` routes plus cross-site `/api/` reads, `CORP`/`COOP` headers, and bounded rate limiting that does not trust `X-Forwarded-For`.
- **Browser Supply-Chain & CSP Lockdown (Stage 3):** Removed third-party CDN scripts and external Google Fonts from `web/index.html`, enforced aligned `<meta>` and HTTP CSP headers (`'self'` / `'none'` directives), and verified zero external browser requests in Chromium.
- **Outbound Egress Hardening (Stage 4A):** Enforced opt-in defaults for all server-side outbound callers (`RECONMIND_ENRICHMENT_ENABLED=false`, `RECONMIND_COPILOT_PROVIDER=local`, `RECONMIND_AI_EXTERNAL_ANALYSIS=false`), pinned `OPENROUTER_BASE_URL` to `[https://openrouter.ai/api/v1](https://openrouter.ai/api/v1)`, dropped hardcoded `HTTP-Referer`, disabled redirects, enforced streamed response-size caps (`16 MB` KEV, `1 MB` single-CVE/AI responses), validated CVE ID format (`^CVE-\d{4}-\d{4,}$`), filtered NVD reference URLs to `http`/`https`, and sanitized copilot fallback logging to exception type only.

## 3. Universal Importers, Enrichment & Priority Scoring

- `backend/reconmind/importers/` detects formats from content rather than file extensions (Nmap XML/JSON, Nessus `.nessus`, OpenVAS/GVM XML, Burp XML, Nuclei JSONL, Trivy JSON, RECONMIND summary JSON), enforces a 50 MB upload cap, rejects compressed archives and binary payloads, and parses XML with `defusedxml` (`forbid_dtd=True`, `forbid_entities=True`, `forbid_external=True`).
- Duplicate uploads are deduplicated in SQLite via SHA-256 `file_hash`; hosts merge by `ip` then `hostname`, emitting `port_opened`/`port_closed` events and preserving analyst dispositions (`accepted_risk`, `false_positive`).
- `backend/reconmind/enrichment/feeds.py` caches CISA KEV, FIRST EPSS, and NVD CVSS/CWE metadata locally for 24 hours (`CACHE_TTL_HOURS = 24`) when explicitly enabled, degrading gracefully to `offline` or `partial` status when disabled or unreachable.
- `compute_priority_breakdown()` computes explainable `0..100` risk scores from configurable weights (`kev`, `epss`, `cvss`, `criticality`, `exposure`).

## 4. Redaction Pipeline, Grounded Copilot, Reports & Retention

- `ai_mode = "off"` blocks `/api/v1/ai/*` endpoints (`HTTP 403 ai_disabled`); `ai_mode = "redacted"` replaces organization names, IPs, and hostnames with aliases (`ORG-001`, `HOST-001`) before any opt-in external call and wraps untrusted scan fields in `<UNTRUSTED_SCAN_EVIDENCE>`.
- Copilot responses default to the offline `DeterministicGroundedAdapter` citing `[F-NNN]` evidence rows unless `RECONMIND_AI_EXTERNAL_ANALYSIS=true`, `RECONMIND_COPILOT_PROVIDER` is explicitly enabled, and `OPENROUTER_API_KEY` is configured.
- `POST /api/v1/reports/generate` and `GET /api/v1/reports/{id}/download` render local Executive Briefings and Technical Dossiers (Markdown, printable HTML, JSON).
- `POST /api/v1/orgs/{org_id}/retention/sweep` enforces local `retention_days` cleanup and records an `org.retention_sweep` audit entry. Unauthenticated public posture share URLs remain disabled.
