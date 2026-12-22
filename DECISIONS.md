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


## Phase 1 — Universal Importers, Shared Pipeline & Asset Inventory

1. **Content-Based Format Detection & Parser Hardening (`backend/reconmind/importers/detect.py`)**
   - Formats are detected strictly from byte/XML/JSON structure rather than file extensions, supporting Nmap XML, Nessus `.nessus`, OpenVAS/GVM XML, Burp Suite XML, Nuclei JSONL, Trivy JSON, Nmap JSON, and RECONMIND summary JSON.
   - Uploads are capped at 50 MB (`HTTP 413`), compressed archives (`zip`, `gzip`, `7z`, `rar`, `tar`, `xz`) and binary payloads are rejected before parsing, and all XML inputs are parsed via `defusedxml` with `forbid_dtd=True`, `forbid_entities=True`, `forbid_external=True`, and element/depth bounds.

2. **Idempotency, Asset Merging & Drift Lifecycle (`backend/reconmind/importers/pipeline.py`)**
   - `public.scans` enforces `UNIQUE (org_id, project_id, file_hash)` (`sha256` of raw upload bytes); re-uploading an identical artifact returns `HTTP 200` with `duplicate: true` and does not create duplicate findings or consume additional monthly scan quota.
   - Hosts merge into `public.assets` by `ip` first and `hostname` second; port additions/removals emit `port_opened` and `port_closed` rows in `public.finding_events`.
   - Findings deduplicate by deterministic `sha256(org_id | asset_identity | protocol | port | title_or_primary_cve)` and transition across `new`, `persisting`, `fixed`, `regressed`, and `not_seen` without overwriting `accepted_risk` or `false_positive` dispositions.


## Phase 2 — Vulnerability Enrichment, ATT&CK Mapping & Composite Risk Score

1. **Threat-Intel Enrichment & 24-Hour Cache (`backend/reconmind/enrichment/`)**
   - `public.enrichment_cache` stores CISA KEV, FIRST EPSS, and NVD CVSS/CWE metadata keyed by `cve_id` with a 24-hour TTL (`CACHE_TTL_HOURS = 24`) and forced RLS.
   - If upstream threat feeds are unreachable or disabled (`RECONMIND_ENRICHMENT_ENABLED=false`), ingestion degrades gracefully (`enrichment_status = "offline"` or `"partial"`) without failing scan uploads or losing scanner-reported CVSS/severity values.

2. **Explainable Priority Breakdown & MITRE ATT&CK Enterprise Mapping**
   - `compute_priority_breakdown()` computes `0..100` scores from org-configurable weights (`kev`, `epss`, `cvss`, `criticality`, `exposure`) and persists the exact sub-score breakdown in `findings.score_breakdown`.
   - Updating `score_weights` via `PATCH /api/v1/orgs/{id}/settings` or changing asset criticality/exposure via `PATCH /api/v1/assets/{id}` recalculates affected findings immediately.


## Phase 3 — AI Redaction Pipeline, Grounded Copilot & Reporting

1. **Bidirectional Redaction & Prompt-Injection Defense (`backend/reconmind/copilot/`)**
   - `ai_mode = "off"` blocks all `/api/v1/ai/*` endpoints (`HTTP 403 ai_disabled`).
   - `ai_mode = "redacted"` replaces organization names, IPs, and hostnames with `ORG-001` and `HOST-001` aliases before external model dispatch and restores host labels only for the authorized caller.
   - Untrusted scanner fields are stripped of injection directives and wrapped inside `<UNTRUSTED_SCAN_EVIDENCE>`.

2. **Grounded Citations & Monthly Plan Quotas**
   - Every copilot turn validates citations against active org/project findings (`[F-001]`, ...) and enforces `usage_counters.ai_calls_used` against plan quotas (`10/mo` Free, `300/mo` Pro, unlimited Team).
   - `POST /api/v1/reports/generate` and `GET /api/v1/reports/{id}/download` render Executive Briefings and Technical Dossiers in Markdown, printable HTML, or JSON with forced RLS.


## Phase 4 — Billing, Shared Posture Pages & Retention Governance

1. **Plan Entitlements & Stripe Webhook Verification (`backend/reconmind/v1/billing.py`)**
   - `GET /api/v1/billing/subscription` and `POST /api/v1/billing/checkout` manage organization tier limits (`free`, `pro`, `team`) and live monthly usage counters.
   - `POST /api/v1/billing/webhook` verifies `Stripe-Signature` HMAC-SHA256 digests within a 5-minute replay window and downgrades canceled subscriptions to `free`.

2. **Public Executive Posture Shares & Retention Sweep (`backend/reconmind/v1/posture.py`)**
   - `POST /api/v1/posture/shares` is gated to the `team` plan (`HTTP 402 plan_limit` on lower tiers) and publishes a sanitized aggregate posture snapshot via `SECURITY DEFINER` RPC `get_public_posture_share(p_token)` without exposing internal host IPs or raw finding records.
   - `POST /api/v1/orgs/{org_id}/retention/sweep` enforces `retention_days` across scans, AI threads, and reports and logs an append-only `org.retention_sweep` audit event.
