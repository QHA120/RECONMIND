# Running RECONMIND

RECONMIND runs locally as a single FastAPI + SQLite application with no cloud account, PostgreSQL server, or billing setup required.

## Local Python

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
cp .env.example .env
uvicorn reconmind.api:create_app --factory --host 127.0.0.1 --port 8765
```

Open `http://127.0.0.1:8765`. Data is stored in `RECONMIND_DB_PATH` (default `./data/reconmind.sqlite3`).

## Docker Compose

1. `cp .env.example .env`
2. Optional: to enable external AI analysis, set `OPENROUTER_API_KEY` and `RECONMIND_AI_EXTERNAL_ANALYSIS=true` in `.env` (disabled by default).
3. Run: `docker compose up -d --build`
4. Health check: `http://127.0.0.1:8765/api/health`. SQLite data persists at `./data:/app/data`.

## Optional Gemini Provider

Install with `pip install -e ".[gemini]"` and set `GEMINI_API_KEY`, `RECONMIND_AI_PROVIDER=gemini`, and `RECONMIND_AI_EXTERNAL_ANALYSIS=true`.
