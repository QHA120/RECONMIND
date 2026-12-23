# Security Policy

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities, exploit details, or sensitive scan data.

Report vulnerabilities privately via GitHub Security Advisories:
https://github.com/QHA120/RECONMIND/security/advisories/new

Please include:
- Affected component or endpoint
- Steps to reproduce or a minimal proof of concept
- Impact assessment and any suggested remediation

## Authorized Use

RECONMIND is built to parse, enrich, and visualize security scan artifacts from systems you own or have explicit written authorization to assess.

## Trust Model & Deployment Boundary

- RECONMIND runs locally as a single-user FastAPI + SQLite application (`RECONMIND_MODE=local`). There is no built-in user authentication, cloud account, or multi-tenant isolation.
- Bind exclusively to loopback (`127.0.0.1:8765`). Do **not** expose the server directly on a LAN, `0.0.0.0`, or the public internet without an external authenticating TLS reverse proxy.
- The backend enforces a loopback-only `Host` allowlist (DNS-rebinding defense), same-origin checks (`Sec-Fetch-Site`, `Origin`, `Referer`) on mutating routes and cross-site `/api/` reads, `CORP`/`COOP` headers, suppressed `Server` headers, and bounded rate limiting that ignores `X-Forwarded-For`.
- The browser UI serves strictly local assets with aligned `<meta>` and HTTP Content Security Policy (`'self'` / `'none'` directives) and zero third-party CDN scripts or external fonts.
- Docker Compose runs with a read-only root filesystem, `noexec` `/tmp` tmpfs, `cap_drop: [ALL]`, `no-new-privileges`, resource limits, and non-writable `/app`. Host `./data` permissions should be locked down (`700` directory / `600` database file).

## Data, Enrichment & External AI Handling

- All imported scan data and reports are stored locally in SQLite (`RECONMIND_DB_PATH`, default `./data/reconmind.sqlite3`).
- External AI analysis is opt-in and **disabled by default** (`RECONMIND_AI_EXTERNAL_ANALYSIS=false`, `RECONMIND_COPILOT_PROVIDER=local`). Both `RECONMIND_AI_EXTERNAL_ANALYSIS=true` and an explicit provider/API key are required before prompts leave your machine; prompts pass through redaction (`RECONMIND_AI_REDACT_TERMS` optional).
- External CVE threat-intel enrichment (CISA KEV, FIRST EPSS, NVD) is opt-in and **disabled by default** (`RECONMIND_ENRICHMENT_ENABLED=false`). When enabled, requests are restricted to HTTPS on allowlisted hosts (`www.cisa.gov`, `api.first.org`, `services.nvd.nist.gov`, port `443`), block redirects, enforce response-size caps (`16 MB` KEV catalog / `1 MB` single-CVE lookups), validate CVE ID format, and filter stored reference URLs to `http`/`https`.
- OpenRouter requests pin the base URL to `https://openrouter.ai/api/v1`, disable redirects, enforce a `1 MB` response cap, drop hardcoded `HTTP-Referer` headers, and log only exception class names on copilot fallback.
- Never commit `.env` files, API keys, certificates, or real scan exports to version control.

## Supported Versions

| Version | Supported |
|---|---|
| `0.1.x` | Yes |
| `< 0.1.0` | No |
