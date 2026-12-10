# RECONMIND Architectural Decisions & Spec Mapping

## Phase 0 — Foundation (Orgs, Memberships, Projects, RLS)

1. **Module Layout Mapping (`backend/reconmind/`)**
   - The specification's target tree (`app/api/v1/`, `app/core/`, `app/db/migrations/`) maps onto the existing package structure without breaking the `reconmind` console entrypoint or `backend/reconmind/api.py` (`DEFAULT_WEB_DIR` resolution):
     - `backend/reconmind/core/` — config, auth, org context, role checks, plan limits, rate limiting, and audit logging.
     - `backend/reconmind/v1/` — FastAPI `APIRouter` mounted at `/api/v1` (`orgs.py`, `projects.py`).
     - `supabase/migrations/` — numbered PostgreSQL migrations with RLS (`202612100001_phase0_orgs_memberships_projects.sql`) and matching rollback SQL under `supabase/migrations/rollbacks/`.

2. **Authentication & Session Compatibility**
   - `/api/v1` endpoints accept `Authorization: Bearer <Supabase JWT>` verified via `SupabaseJWTVerifier` (JWKS / Supabase Auth) as specified, and also support active server-side cloud sessions (`__Host-reconmind_session`) for same-origin browser console requests.
   - All user-scoped PostgREST queries pass the caller's JWT (`Authorization: Bearer <access_token>`) so PostgreSQL Row-Level Security (`RLS`) enforces tenant isolation at the database layer in addition to API role checks. `SUPABASE_SERVICE_KEY` is never used on user requests.

3. **Schema & Legacy Table Coexistence**
   - Legacy single-user tables (`public.reconmind_scans`, `public.reconmind_ai_analyses`) remain untouched in Phase 0 so existing cloud routes and all 361 baseline tests remain green. Phase 1 introduces org-scoped `scans`, `assets`, `findings`, and `finding_events`.
   - `public.organizations` includes `score_weights` JSONB alongside `plan`, `retention_days`, `ai_mode`, and `branding` so `PATCH /api/v1/orgs/{id}/settings` supports full org configuration immediately.
   - Security-definer membership helpers (`reconmind_private.is_org_member`, `reconmind_private.has_org_role`, `reconmind_private.create_organization_with_admin`) run with `SET search_path = pg_catalog, public` to avoid recursive RLS evaluation on `public.memberships`.

4. **Standardized Error Envelope**
   - All `/api/v1` errors return `{"error": {"code": "<machine_code>", "message": "<human_message>"}}`, including HTTP `402` (`plan_limit`) when plan quotas or feature gates are reached.
