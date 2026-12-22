# RECONMIND Deployment

## Docker
1. `cp .env.example .env` and set `OPENROUTER_API_KEY` + `RECONMIND_AI_EXTERNAL_ANALYSIS=true`.
2. `docker compose up -d --build`

## Cloud (Supabase + Render/Fly.io)
1. Run `supabase/migrations/*.sql`.
2. Set `RECONMIND_MODE=cloud`, Supabase/DB vars, `RECONMIND_SESSION_ENCRYPTION_KEYS`, `RECONMIND_AI_EXTERNAL_ANALYSIS=true`, `OPENROUTER_API_KEY`.
3. Deploy `Dockerfile` on port `8765` (`/api/health`).
