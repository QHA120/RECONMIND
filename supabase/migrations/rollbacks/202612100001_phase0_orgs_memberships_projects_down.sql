-- Reversible rollback for Phase 0 migration.

BEGIN;

DROP TABLE IF EXISTS public.audit_log CASCADE;
DROP TABLE IF EXISTS public.usage_counters CASCADE;
DROP TABLE IF EXISTS public.subscriptions CASCADE;
DROP TABLE IF EXISTS public.projects CASCADE;
DROP TABLE IF EXISTS public.memberships CASCADE;
DROP TABLE IF EXISTS public.organizations CASCADE;

DROP FUNCTION IF EXISTS reconmind_private.create_organization_with_admin(TEXT, TEXT);
DROP FUNCTION IF EXISTS reconmind_private.has_org_role(UUID, TEXT[]);
DROP FUNCTION IF EXISTS reconmind_private.is_org_member(UUID);

COMMIT;
