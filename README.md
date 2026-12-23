# RECONMIND

[![Tests](https://github.com/QHA120/RECONMIND/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/QHA120/RECONMIND/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-%3E%3D3.10-3776AB.svg)](pyproject.toml)

**Open-source, local-first attack surface intelligence & authorized pentest copilot.**

RECONMIND parses, enriches, prioritizes, and visualizes security scan artifacts locally on SQLite—no cloud account, external database, or subscription required.

> **Authorized Use Only:** Use RECONMIND solely on systems you own or have explicit written authorization to assess. It imports and analyzes scan artifacts; it does **not** perform active network scanning or exploitation.

## Quick Start

### Python

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
cp .env.example .env
uvicorn reconmind.api:create_app --factory --host 127.0.0.1 --port 8765 --no-server-header
```

You can also start the server via the CLI: `python -m reconmind serve --host 127.0.0.1 --port 8765 --database data/reconmind.sqlite3`.

Open `http://127.0.0.1:8765`. A default local workspace and project are auto-seeded in SQLite (`data/reconmind.sqlite3`) on the first API request. To explore the UI immediately without real scans, upload any synthetic fixture from `tests/fixtures/` (`sample_nmap.xml`, `sample_nessus.nessus`, `sample_openvas.xml`, `sample_burp.xml`, `sample_nuclei.jsonl`, `sample_trivy.json`, `sample_nmap.json`, or `sample_reconmind_summary.json`).

### Docker Compose

```bash
cp .env.example .env
mkdir -p data && chmod 700 data
docker compose up -d --build
```

The container binds to loopback `127.0.0.1:8765` (`/api/health`) with a read-only root filesystem, dropped capabilities, and persistent SQLite data in `./data:/app/data`. See [DEPLOYMENT.md](DEPLOYMENT.md) for Linux `./data` ownership notes and `PORT` configuration.

## Architecture & Data Flow

All browser assets are served locally under a strict Content Security Policy (zero CDN scripts or external fonts), and every outbound server call is disabled by default.

```mermaid
flowchart LR
    Browser["Browser UI (Local Assets, Strict CSP)"] <-->|Loopback HTTP 127.0.0.1:8765| API["FastAPI Backend"]
    API <--> DB[("SQLite (data/reconmind.sqlite3)")]
    Scans["Scan Artifacts (Nmap, Nessus, OpenVAS, Burp, Nuclei, Trivy)"] -->|Upload up to 50 MB / CLI| API
    API -.->|"Opt-in: RECONMIND_ENRICHMENT_ENABLED=true"| Feeds["CISA KEV / FIRST EPSS / NVD (HTTPS)"]
    API -.->|"Opt-in: RECONMIND_AI_EXTERNAL_ANALYSIS=true + Redaction"| AI["OpenRouter / Gemini (HTTPS)"]
```

## What's Included

- **Local CLI & Legacy Viewer (`/api/scans`):** Safe Nmap XML ingestion, deterministic surface analysis, observation graph, passive artifact checks, human review ledger, and evidence reports.
- **Local Workspace API (`/api/v1/*` on SQLite):**
  - **Workspaces & Projects:** `GET/POST /api/v1/orgs`, `PATCH /api/v1/orgs/{id}/settings`, `GET/POST /api/v1/projects`, `DELETE /api/v1/orgs/{id}/data`
  - **Multi-Scanner Ingestion:** `POST /api/v1/scans/upload` (Nmap XML/JSON, Nessus `.nessus`, OpenVAS XML, Burp XML, Nuclei JSONL, Trivy JSON, RECONMIND JSON up to 50 MB with SHA-256 idempotency and job tracking via `GET /api/v1/jobs/{id}`)
  - **Assets & Findings:** `GET/PATCH /api/v1/assets`, `GET /api/v1/assets/{id}/timeline`, `GET/PATCH /api/v1/findings` with deterministic `0-100` priority scoring
  - **Threat Enrichment & ATT&CK Mapping:** `POST /api/v1/findings/{id}/enrich`, `POST /api/v1/scans/{id}/enrich`, `GET /api/v1/attack/matrix` (CISA KEV, FIRST EPSS, NVD CVSS, MITRE ATT&CK Enterprise)
  - **Grounded AI Copilot & Reports:** `POST /api/v1/ai/chat`, `GET /api/v1/ai/threads`, `POST /api/v1/reports/generate`, `GET /api/v1/reports/{id}/download` (bidirectional redaction + finding citations)
  - **Local Retention & Posture Snapshots:** `POST /api/v1/orgs/{org_id}/retention/sweep` and local posture snapshot records (unauthenticated public share URLs are disabled)

## CLI Commands

Run `python -m reconmind --help` (or `<subcommand> --help`) for full options:

| Command | Purpose |
|---|---|
| `import-nmap` | Import Nmap XML and write structured JSON |
| `summarize` | Summarize imported Nmap JSON service observations |
| `analyze` | Analyze imported Nmap observations without network activity |
| `graph` | Build a read-only graph from imported Nmap observations |
| `validate` | Validate imported artifact data without contacting hosts |
| `review` | Record a human decision about a finding; no action is authorized |
| `report` | Create an evidence-rich report from a local imported artifact |
| `store` | Store and retrieve imported scan artifacts in a local SQLite database |
| `serve` | Start the local RECONMIND dashboard and read/history API server |

```bash
python -m reconmind import-nmap --input tests/fixtures/sanitized_nmap.xml --output data/processed/sanitized_nmap.json
python -m reconmind serve --host 127.0.0.1 --port 8765 --database data/reconmind.sqlite3
```

## Opt-In External Integrations

All outbound server calls are **disabled by default**:

- **External AI Analysis (`RECONMIND_AI_EXTERNAL_ANALYSIS=false`):** Set `RECONMIND_AI_EXTERNAL_ANALYSIS=true` and your key (`OPENROUTER_API_KEY` or `GEMINI_API_KEY`) in `.env`. For the copilot chat endpoint, also set `RECONMIND_COPILOT_PROVIDER=openrouter` (defaults to `local`). To use Gemini locally, install `pip install -e ".[gemini]"` (note: the default `Dockerfile` includes `.[gemini]`). Optionally list private names/domains separated by `;` in `RECONMIND_AI_REDACT_TERMS` for redaction before dispatch; `RECONMIND_AI_MODEL` acts as a generic fallback model override when a provider-specific model variable is unset.
- **Threat-Intel CVE Feeds (`RECONMIND_ENRICHMENT_ENABLED=false`):** Set `RECONMIND_ENRICHMENT_ENABLED=true` in `.env` (and optionally `NVD_API_KEY`) to enable HTTPS-only lookups against CISA KEV, FIRST EPSS, and NVD.

Never commit `.env`, API keys, certificates, or real scan artifacts.

## Testing & Linting

`tests/conftest.py` strips AI environment variables so the test suite stays deterministic and offline even if you have a local `.env` file.

```bash
# Python unit/integration tests and lint
python -m pytest -q
python -m ruff check .

# Browser E2E tests (Playwright / Chromium)
npm ci
npx playwright install chromium
npm run test:e2e
```

## Documentation

| Document | Contents |
|---|---|
| [DEPLOYMENT.md](DEPLOYMENT.md) | Local Python & Docker Compose setup, Linux permissions, optional Gemini |
| [SECURITY.md](SECURITY.md) | Vulnerability reporting, trust model, network & egress controls |
| [DECISIONS.md](DECISIONS.md) | Architectural choices, local-only design, and hardening stages |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Dev workflow, test checklist, and PR guidelines |
| [CHANGELOG.md](CHANGELOG.md) | Release history and unreleased changes |
| [docs/lab-setup.md](docs/lab-setup.md) | Optional isolated VirtualBox lab setup guide |
| [LICENSE](LICENSE) | MIT License |
