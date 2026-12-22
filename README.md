# RECONMIND

AI-Assisted Attack Surface Intelligence & Authorized Pentest Copilot.

RECONMIND is a defensive security research project designed to analyze structured reconnaissance data from explicitly authorized systems in an isolated VirtualBox lab. It is not an autonomous exploitation platform.

## Current status

Phase 0 environment audit and initial Phase 1 lab validation are complete.
Phase 2 provides CLI Nmap XML ingestion; Phase 3 adds deterministic analysis, an observation graph, passive artifact checks, human review records, local storage, and evidence reports.
The local dashboard displays imported JSON in the browser without uploading the artifact.

Validated:

- Intel Mac host running macOS 14.8.9
- VirtualBox 7.2.16
- Kali Linux scanner with Nmap 7.99
- Isolated VirtualBox network `192.168.56.0/24`
- Kali at `192.168.56.101`
- Metasploitable 2 at `192.168.56.102`
- Nmap XML output generated for the authorized Metasploitable target

Not included in this branch:

- AI provider adapters or external calls
- Active validation (the tool does not run scans or network probes)

## CLI and read-only analysis

### Safety and authorization warning

Use this tool only on systems where you have explicit authorization. The MVP imports observed scan artifacts and does **not** run autonomous scanning. Service observations are not equivalent to confirmed vulnerabilities.

### Setup

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

Run tests and lint:

```bash
python -m pytest -q
python -m ruff check .
```

### Import command

```bash
python -m reconmind import-nmap --input data/raw/metasploitable.xml --output data/processed/metasploitable.json
```

For the sanitized test fixture:

```bash
python -m reconmind import-nmap --input tests/fixtures/sanitized_nmap.xml --output data/processed/sanitized_nmap.json
```

### Summarize imported JSON

Text output remains the default:

```bash
python -m reconmind summarize --input data/processed/metasploitable.json
```

Filter by host address, open port, or service name. Filters can be combined; different filter types are combined with AND logic. Repeat a filter to match any of its values:

```bash
python -m reconmind summarize \
  --input data/processed/metasploitable.json \
  --host 192.168.56.102 \
  --port 80 \
  --service http
```

Generate a structured Markdown report:

```bash
python -m reconmind summarize \
  --input data/processed/metasploitable.json \
  --format markdown \
  --output reports/metasploitable.md
```

Generate machine-readable JSON:

```bash
python -m reconmind summarize \
  --input data/processed/metasploitable.json \
  --format json \
  --output reports/metasploitable.json
```

Without `--output`, the selected report is written to standard output. Output files create missing parent directories automatically. Logs are kept separate from report content, so JSON and Markdown reports can be redirected or saved safely.

This summary is deterministic observed Nmap service data and is not a confirmed vulnerability assessment.

### Local FastAPI server & dashboard (RECONMIND 2.1)

Launch both the RECONMIND 2.0 web dashboard and the same-origin FastAPI history API on `http://127.0.0.1:8765/`:

```bash
python -m reconmind serve
```

(Equivalently: `uvicorn reconmind.api:app --host 127.0.0.1 --port 8765`.)

- **Architecture**: FastAPI serves the static dashboard (`web/`) and `/api/` endpoints from the same origin (`127.0.0.1:8765`), backed by the existing Python analysis/storage engine and SQLite database.
- **Database location**: `data/reconmind.sqlite3` (shared with `python -m reconmind store`, overrideable via `--database` on the CLI).
- **Available API endpoints**:
  - `GET /api/health` — Returns application name, version, API status, and SQLite database connectivity/schema status.
  - `GET /api/scans` — Lists stored scan summaries (`id`, `original_filename`, `imported_at`, `stored_at`, `scanner`, `source_type`, `host_count`, `service_count`, `artifact_sha256`).
  - `POST /api/scans` — Validates and idempotently stores an imported Nmap JSON or RECONMIND summary JSON payload (`{ "filename": "...", "artifact": { ... } }`).
  - `GET /api/scans/{scan_id}` — Retrieves stored scan metadata and its exact saved JSON `payload` (returns `404` for unknown IDs).
- **Local-only security model**:
  - Binds exclusively to `127.0.0.1` by default (not exposed to LAN or public Internet); wildcard CORS is disabled and cross-origin write requests are rejected (`403`).
  - Browser CSP enforces `default-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'`.
  - Enforces a 10 MB request body limit (`413`), strict JSON/structure validation (`400`/`422`), filename path-traversal rejection, and zero static access to SQLite files.
  - Browser-only JSON preview continues working offline (`python -m http.server 8000 --bind 127.0.0.1 --directory web`), while clicking **Save to Local History** transmits the artifact only to the local RECONMIND server running on your machine.

### Testing & linting

```bash
python -m pytest -q
python -m ruff check .
node --check web/dashboard.js
```

### Deterministic surface analysis

Review rule-based observations from imported JSON without contacting any target:

```bash
python -m reconmind analyze \
  --input data/processed/metasploitable.json \
  --format markdown \
  --output reports/surface-analysis.md
```

Use `--format json` for machine-readable findings. Rules currently call out observed FTP/Telnet, remote administration, and HTTP service labels. Every finding includes the host, port, protocol, and service evidence that triggered the rule. These are review prompts based only on imported service labels—not vulnerability findings or claims that a service is reachable or misconfigured. No network activity is performed.

Build a machine-readable relationship graph from the same imported artifact:

```bash
python -m reconmind graph \
  --input data/processed/metasploitable.json \
  --output reports/surface-graph.json
```

The graph links host nodes to observed address and service-endpoint nodes. Its stable identifiers and edges describe evidence in the artifact; they do not represent attack paths or verified reachability.

### Passive artifact validation

Check imported data structure and completeness without contacting the scanned hosts:

```bash
python -m reconmind validate \
  --input data/processed/metasploitable.json \
  --format markdown
```

Validation reports distinguish errors, warnings, and passing checks. The command exits nonzero when an invalid open-port record is found. Reports describe the local artifact only; they do not confirm that an observed service is reachable or safe.

### Human review records

Generate a JSON analysis report, then record a human decision for one of its finding IDs:

```bash
python -m reconmind analyze \
  --input data/processed/metasploitable.json \
  --format json \
  --output reports/surface-analysis.json

python -m reconmind review \
  --analysis reports/surface-analysis.json \
  --ledger reports/reviews.json \
  --finding FINDING_ID \
  --decision acknowledged \
  --reviewer analyst \
  --rationale "Reviewed within the authorized lab scope."
```

Review records are append-only and linked to the exact analysis file by SHA-256. Decisions are documentation only: they do not trigger, authorize, or configure network actions.

### Local scan storage

Imported artifacts can be kept in a local SQLite database. The default database path is `data/reconmind.sqlite3`; override it with `--database`:

```bash
python -m reconmind store add \
  --input data/processed/metasploitable.json \
  --database data/reconmind.sqlite3
python -m reconmind store list --database data/reconmind.sqlite3
python -m reconmind store show --id 1 --database data/reconmind.sqlite3
```

Storage is local and idempotent for identical normalized JSON. It creates no network connections and does not trigger analysis.

### Evidence reports

Combine artifact provenance, deterministic observations, graph data, passive validation, and any human reviews linked to the exact analysis:

```bash
python -m reconmind report \
  --input data/processed/metasploitable.json \
  --reviews reports/reviews.json \
  --format markdown \
  --output reports/evidence.md
```

Use `--format json` for machine-readable output. The report includes the imported artifact SHA-256 and analysis SHA-256; it excludes absolute local paths and fails if the input artifact changes while the report is being generated.

### Provider-neutral AI interface

`reconmind.ai` defines typed request/response contracts and an explicit provider-injection boundary. Building a request makes no provider call, and the project includes no provider adapter, network request, or credential handling. Any future adapter must be supplied explicitly by the caller.

### Imported JSON content

The imported scan JSON preserves observed data and includes:

- Scan metadata (`scanner`, `args`, timing, runstats)
- Hosts, addresses, hostnames, and MAC addresses (including vendor when available)
- Ports and protocols
- Service names/products/versions when present
- Import timestamp and source/evidence metadata when available

Analysis JSON adds deterministic findings and their supporting service observations. Review-ledger JSON stores decisions separately from the imported evidence.

## Safety boundary

Use RECONMIND only against localhost, the private VirtualBox lab, or systems for which explicit authorization exists. Do not scan the public Internet or networks that you do not own or have permission to test.

## Roadmap

1. Environment and lab validation
2. CLI MVP and safe Nmap XML ingestion
3. Deterministic attack-surface analysis (read-only rules available)
4. Attack-surface graph (observed relationships available)
5. Web dashboard (local read-only viewer available)
6. Provider-neutral AI analysis abstraction (available; no adapters or external calls)
7. Human review records (decision ledger available)
8. Passive artifact validation (available; no active probes)
9. Evidence and reporting (available)
10. Security hardening and portfolio demonstration (CLI workflow and automated checks available)


## Multi-Tenant & Multi-Scanner Workspace (API v1)

In addition to the local CLI and single-user viewer, RECONMIND provides org-scoped `/api/v1` endpoints backed by PostgreSQL Row-Level Security (RLS):

- **Organizations & Projects:** `POST/GET /api/v1/orgs`, `PATCH /api/v1/orgs/{id}/settings`, `GET/POST /api/v1/projects`, `DELETE /api/v1/orgs/{id}/data`
- **Universal Scan Ingestion:** `POST /api/v1/scans/upload` (supports Nmap XML/JSON, Nessus `.nessus`, OpenVAS XML, Burp Suite XML, Nuclei JSONL, Trivy JSON, and RECONMIND JSON up to 50 MB with SHA-256 idempotency and job tracking via `GET /api/v1/jobs/{id}`)
- **Asset Inventory & Drift Timeline:** `GET/PATCH /api/v1/assets`, `POST /api/v1/assets/bulk`, `GET /api/v1/assets/{id}/timeline`
- **Prioritized Findings Triage:** `GET/PATCH /api/v1/findings`, `POST /api/v1/findings/bulk` with deterministic `0–100` priority scoring
- **Threat Enrichment & ATT&CK Coverage:** `POST /api/v1/findings/{id}/enrich`, `POST /api/v1/scans/{id}/enrich`, `GET /api/v1/attack/matrix` (CISA KEV, FIRST EPSS, NVD CVSS, MITRE ATT&CK Enterprise mapping, and explainable `score_breakdown`)
- **Grounded AI Copilot & Reporting:** `POST /api/v1/ai/chat`, `GET /api/v1/ai/threads`, `POST /api/v1/reports/generate`, `GET /api/v1/reports/{id}/download` (bidirectional redaction, finding citations, and Executive/Technical reports)
- **Billing, Shared Posture Pages & Retention:** `GET /api/v1/billing/subscription`, `POST /api/v1/billing/checkout`, `POST /api/v1/posture/shares`, `GET /api/v1/public/posture/{share_token}`, `POST /api/v1/orgs/{org_id}/retention/sweep`
