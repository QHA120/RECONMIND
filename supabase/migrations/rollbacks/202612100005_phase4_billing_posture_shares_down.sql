-- Rollback for 202612100005_phase4_billing_posture_shares.sql
BEGIN;

DROP FUNCTION IF EXISTS public.get_public_posture_share(TEXT);
DROP TABLE IF EXISTS public.posture_shares CASCADE;

COMMIT;
