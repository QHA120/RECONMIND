-- Reversible rollback for Phase 2 migration.

BEGIN;

ALTER TABLE public.scans
    DROP COLUMN IF EXISTS enrichment_status;

ALTER TABLE public.findings
    DROP COLUMN IF EXISTS cwe_ids,
    DROP COLUMN IF EXISTS enriched_at,
    DROP COLUMN IF EXISTS enrichment_status,
    DROP COLUMN IF EXISTS score_breakdown;

DROP TABLE IF EXISTS public.enrichment_cache CASCADE;

COMMIT;
