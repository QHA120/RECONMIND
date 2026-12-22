-- Rollback for 202612100004_phase3_ai_copilot_and_reports.sql
BEGIN;

DROP TABLE IF EXISTS public.ai_messages CASCADE;
DROP TABLE IF EXISTS public.ai_threads CASCADE;
DROP TABLE IF EXISTS public.reports CASCADE;

COMMIT;
