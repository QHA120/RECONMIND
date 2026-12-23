# Running RECONMIND

RECONMIND runs locally as a single FastAPI + SQLite application with no cloud account, PostgreSQL server, or billing setup required.

> **Network Boundary:** RECONMIND has no built-in user login. Keep it bound to `127.0.0.1:8765` and never expose it directly on a shared LAN or the public internet without an authenticating TLS reverse proxy.

## Local Python

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
cp .env.example .env
uvicorn reconmind.api:create_app --factory --host 127.0.0.1 --port 8765 --no-server-header
```

Open `http://127.0.0.1:8765`. Data is stored in `RECONMIND_DB_PATH` (default `./data/reconmind.sqlite3`).

## Docker Compose

1. `cp .env.example .env`
2. Restrict host data directory permissions: `mkdir -p data && chmod 700 data`.
   - On Linux hosts, Docker bind mounts do not automatically remap ownership like Docker Desktop on macOS: ensure `./data` is owned by the container's non-root user UID/GID (check with `docker compose exec reconmind id`) before running with `700`.
3. Optional outbound integrations (all **disabled by default**):
   - External AI analysis (OpenRouter): set `OPENROUTER_API_KEY`, `RECONMIND_AI_EXTERNAL_ANALYSIS=true`, and (for the copilot chat endpoint) `RECONMIND_COPILOT_PROVIDER=openrouter` in `.env`.
   - Threat-intel CVE enrichment (CISA KEV, FIRST EPSS, NVD): set `RECONMIND_ENRICHMENT_ENABLED=true` (and optionally `NVD_API_KEY`) in `.env`.
4. Run: `docker compose up -d --build`
5. Health check: `http://127.0.0.1:8765/api/health`. SQLite data persists at `./data:/app/data` (override the host port with `PORT=` in `.env`).

## Optional Gemini Provider

Install with `pip install -e ".[gemini]"` and set `GEMINI_API_KEY`, `RECONMIND_AI_PROVIDER=gemini`, and `RECONMIND_AI_EXTERNAL_ANALYSIS=true`.
