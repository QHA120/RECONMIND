-- Reversible rollback for Phase 1 migration.

BEGIN;

DROP TABLE IF EXISTS public.finding_events CASCADE;
DROP TABLE IF EXISTS public.findings CASCADE;
DROP TABLE IF EXISTS public.assets CASCADE;
DROP TABLE IF EXISTS public.import_jobs CASCADE;
DROP TABLE IF EXISTS public.scans CASCADE;

COMMIT;
