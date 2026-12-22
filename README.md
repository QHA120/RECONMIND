# RECONMIND

**Open-source, local-first attack surface intelligence & authorized pentest copilot.**

RECONMIND parses, enriches, prioritizes, and visualizes security scan artifacts locally on SQLite—no cloud account, Supabase backend, or subscription required.

Licensed under the [MIT License](LICENSE). See [SECURITY.md](SECURITY.md) for vulnerability reporting and data handling.

> **Authorized Use Only:** Use RECONMIND solely on systems you own or have explicit written authorization to assess. It imports and analyzes scan artifacts; it does **not** perform active network scanning or exploitation.

## Quick Start

### Python

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
cp .env.example .env
uvicorn reconmind.api:create_app --factory --host 127.0.0.1 --port 8765
```

Open `http://127.0.0.1:8765`. A default local workspace and project are auto-seeded in SQLite (`data/reconmind.sqlite3`) on first API request.

### Docker

```bash
cp .env.example .env
docker compose up -d --build
```

The container binds to loopback `127.0.0.1:8765` (`/api/health`) and persists SQLite data in `./data:/app/data` (see [DEPLOYMENT.md](DEPLOYMENT.md) for Linux `./data` permissions).

## What's Included

- **Local CLI & Legacy Viewer (`/api/scans`):** Safe Nmap XML ingestion, deterministic surface analysis, observation graph, passive artifact checks, human review ledger, and evidence reports.
- **Local Workspace API (`/api/v1/*` on SQLite):**
  - **Workspaces & Projects:** `GET/POST /api/v1/orgs`, `PATCH /api/v1/orgs/{id}/settings`, `GET/POST /api/v1/projects`, `DELETE /api/v1/orgs/{id}/data`
  - **Multi-Scanner Ingestion:** `POST /api/v1/scans/upload` (Nmap XML/JSON, Nessus `.nessus`, OpenVAS XML, Burp XML, Nuclei JSONL, Trivy JSON, RECONMIND JSON up to 50 MB with SHA-256 idempotency and job tracking via `GET /api/v1/jobs/{id}`)
  - **Assets & Findings:** `GET/PATCH /api/v1/assets`, `GET /api/v1/assets/{id}/timeline`, `GET/PATCH /api/v1/findings` with deterministic `0-100` priority scoring
  - **Threat Enrichment & ATT&CK Mapping:** `POST /api/v1/findings/{id}/enrich`, `POST /api/v1/scans/{id}/enrich`, `GET /api/v1/attack/matrix` (CISA KEV, FIRST EPSS, NVD CVSS, MITRE ATT&CK Enterprise)
  - **Grounded AI Copilot & Reports:** `POST /api/v1/ai/chat`, `GET /api/v1/ai/threads`, `POST /api/v1/reports/generate`, `GET /api/v1/reports/{id}/download` (bidirectional redaction + finding citations)
  - **Local Retention & Posture Snapshots:** `POST /api/v1/orgs/{org_id}/retention/sweep` and local posture snapshot records (unauthenticated public share URLs are disabled)

## CLI Example

```bash
python -m reconmind import-nmap --input tests/fixtures/sanitized_nmap.xml --output data/processed/sanitized_nmap.json
```

## External Integrations (Opt-In)

All browser assets are served locally with strict CSP (no CDN scripts or external fonts), and **all outbound server calls are disabled by default**:

- **External AI Analysis (`RECONMIND_AI_EXTERNAL_ANALYSIS=false`):** Set `RECONMIND_AI_EXTERNAL_ANALYSIS=true` and your key (`OPENROUTER_API_KEY` or `GEMINI_API_KEY`) in `.env`. For the copilot chat endpoint, also set `RECONMIND_COPILOT_PROVIDER=openrouter` (defaults to `local`). For Gemini, install `pip install -e ".[gemini]"`. Optionally list private names/domains separated by `;` in `RECONMIND_AI_REDACT_TERMS` for redaction before external dispatch.
- **Threat-Intel CVE Feeds (`RECONMIND_ENRICHMENT_ENABLED=false`):** Set `RECONMIND_ENRICHMENT_ENABLED=true` in `.env` (and optionally `NVD_API_KEY`) to enable HTTPS-only lookups against CISA KEV, FIRST EPSS, and NVD.

Never commit `.env`, API keys, certificates, or real scan artifacts.

## Testing & Linting

`tests/conftest.py` strips AI environment variables so the suite stays deterministic and offline even if you have a local `.env` file.

```bash
python -m pytest -q
python -m ruff check .
```
