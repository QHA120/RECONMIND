-- Phase 0: Multi-tenant organizations, memberships, projects, subscriptions,
-- usage counters, and append-only audit trail with forced RLS.

BEGIN;

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- =========================================================
-- ORGANIZATIONS
-- =========================================================

CREATE TABLE public.organizations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL
        CHECK (length(btrim(name)) BETWEEN 1 AND 120),
    plan TEXT NOT NULL DEFAULT 'free'
        CHECK (plan IN ('free', 'pro', 'team')),
    retention_days INTEGER NOT NULL DEFAULT 30
        CHECK (retention_days BETWEEN 1 AND 3650),
    ai_mode TEXT NOT NULL DEFAULT 'redacted'
        CHECK (ai_mode IN ('off', 'redacted', 'raw')),
    branding JSONB NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(branding) = 'object'),
    score_weights JSONB NOT NULL DEFAULT '{"kev": 0.30, "epss": 0.25, "cvss": 0.20, "criticality": 0.15, "exposure": 0.10}'::jsonb
        CHECK (jsonb_typeof(score_weights) = 'object'),
    created_by UUID NOT NULL DEFAULT auth.uid()
        REFERENCES auth.users (id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- =========================================================
-- MEMBERSHIPS
-- =========================================================

CREATE TABLE public.memberships (
    org_id UUID NOT NULL
        REFERENCES public.organizations (id) ON DELETE CASCADE,
    user_id UUID NOT NULL
        REFERENCES auth.users (id) ON DELETE CASCADE,
    role TEXT NOT NULL
        CHECK (role IN ('admin', 'analyst', 'viewer')),
    invited_email TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, user_id)
);

CREATE INDEX memberships_user_id_idx
    ON public.memberships (user_id, org_id);

-- =========================================================
-- PROJECTS
-- =========================================================

CREATE TABLE public.projects (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL
        REFERENCES public.organizations (id) ON DELETE CASCADE,
    name TEXT NOT NULL
        CHECK (length(btrim(name)) BETWEEN 1 AND 120),
    description TEXT NOT NULL DEFAULT ''
        CHECK (length(description) <= 2000),
    created_by UUID NOT NULL DEFAULT auth.uid()
        REFERENCES auth.users (id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT projects_org_name_unique UNIQUE (org_id, name)
);

CREATE INDEX projects_org_created_idx
    ON public.projects (org_id, created_at DESC, id DESC);

-- =========================================================
-- SUBSCRIPTIONS & USAGE COUNTERS
-- =========================================================

CREATE TABLE public.subscriptions (
    org_id UUID PRIMARY KEY
        REFERENCES public.organizations (id) ON DELETE CASCADE,
    plan TEXT NOT NULL DEFAULT 'free'
        CHECK (plan IN ('free', 'pro', 'team')),
    stripe_customer_id TEXT,
    stripe_subscription_id TEXT,
    status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'trialing', 'past_due', 'canceled')),
    current_period_start TIMESTAMPTZ NOT NULL DEFAULT date_trunc('month', now()),
    current_period_end TIMESTAMPTZ NOT NULL DEFAULT (date_trunc('month', now()) + INTERVAL '1 month'),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE public.usage_counters (
    org_id UUID NOT NULL
        REFERENCES public.organizations (id) ON DELETE CASCADE,
    period TEXT NOT NULL
        CHECK (period ~ '^[0-9]{4}-[0-9]{2}$'),
    scans_used INTEGER NOT NULL DEFAULT 0
        CHECK (scans_used >= 0),
    ai_calls_used INTEGER NOT NULL DEFAULT 0
        CHECK (ai_calls_used >= 0),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, period)
);

-- =========================================================
-- AUDIT LOG (APPEND-ONLY)
-- =========================================================

CREATE TABLE public.audit_log (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    org_id UUID NOT NULL
        REFERENCES public.organizations (id) ON DELETE CASCADE,
    actor_id UUID NOT NULL DEFAULT auth.uid()
        REFERENCES auth.users (id),
    action TEXT NOT NULL
        CHECK (length(btrim(action)) BETWEEN 1 AND 120),
    target TEXT NOT NULL
        CHECK (length(btrim(target)) BETWEEN 1 AND 240),
    ip TEXT,
    at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX audit_log_org_at_idx
    ON public.audit_log (org_id, at DESC, id DESC);

-- =========================================================
-- PRIVATE RLS HELPER FUNCTIONS (NON-RECURSIVE)
-- =========================================================

CREATE SCHEMA IF NOT EXISTS reconmind_private;

REVOKE ALL ON SCHEMA reconmind_private
    FROM PUBLIC, anon, authenticated, service_role;
GRANT USAGE ON SCHEMA reconmind_private TO authenticated;

CREATE OR REPLACE FUNCTION reconmind_private.is_org_member(target_org_id UUID)
RETURNS BOOLEAN
LANGUAGE SQL
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $function$
    SELECT EXISTS (
        SELECT 1
        FROM public.memberships AS m
        WHERE m.org_id = target_org_id
          AND m.user_id = (SELECT auth.uid())
    );
$function$;

CREATE OR REPLACE FUNCTION reconmind_private.has_org_role(
    target_org_id UUID,
    allowed_roles TEXT[]
)
RETURNS BOOLEAN
LANGUAGE SQL
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $function$
    SELECT EXISTS (
        SELECT 1
        FROM public.memberships AS m
        WHERE m.org_id = target_org_id
          AND m.user_id = (SELECT auth.uid())
          AND m.role = ANY(allowed_roles)
    );
$function$;

CREATE OR REPLACE FUNCTION reconmind_private.create_organization_with_admin(
    org_name TEXT,
    actor_ip TEXT DEFAULT NULL
)
RETURNS public.organizations
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $function$
DECLARE
    caller_id UUID := (SELECT auth.uid());
    created_org public.organizations;
    current_period TEXT := to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM');
BEGIN
    IF caller_id IS NULL THEN
        RAISE EXCEPTION 'Authentication required' USING ERRCODE = '42501';
    END IF;

    INSERT INTO public.organizations (name, created_by)
    VALUES (btrim(org_name), caller_id)
    RETURNING * INTO created_org;

    INSERT INTO public.memberships (org_id, user_id, role)
    VALUES (created_org.id, caller_id, 'admin');

    INSERT INTO public.subscriptions (org_id, plan)
    VALUES (created_org.id, 'free');

    INSERT INTO public.usage_counters (org_id, period, scans_used, ai_calls_used)
    VALUES (created_org.id, current_period, 0, 0);

    INSERT INTO public.audit_log (org_id, actor_id, action, target, ip)
    VALUES (
        created_org.id,
        caller_id,
        'org.created',
        'org:' || created_org.id::text,
        actor_ip
    );

    RETURN created_org;
END;
$function$;

REVOKE ALL ON FUNCTION reconmind_private.is_org_member(UUID)
    FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION reconmind_private.has_org_role(UUID, TEXT[])
    FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION reconmind_private.create_organization_with_admin(TEXT, TEXT)
    FROM PUBLIC, anon, authenticated, service_role;

GRANT EXECUTE ON FUNCTION reconmind_private.is_org_member(UUID) TO authenticated;
GRANT EXECUTE ON FUNCTION reconmind_private.has_org_role(UUID, TEXT[]) TO authenticated;
GRANT EXECUTE ON FUNCTION reconmind_private.create_organization_with_admin(TEXT, TEXT)
    TO authenticated;

-- =========================================================
-- ENABLE & FORCE ROW LEVEL SECURITY ON EVERY TABLE
-- =========================================================

ALTER TABLE public.organizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.organizations FORCE ROW LEVEL SECURITY;

ALTER TABLE public.memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.memberships FORCE ROW LEVEL SECURITY;

ALTER TABLE public.projects ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.projects FORCE ROW LEVEL SECURITY;

ALTER TABLE public.subscriptions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.subscriptions FORCE ROW LEVEL SECURITY;

ALTER TABLE public.usage_counters ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.usage_counters FORCE ROW LEVEL SECURITY;

ALTER TABLE public.audit_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.audit_log FORCE ROW LEVEL SECURITY;

-- Organizations policies
CREATE POLICY organizations_select_member
    ON public.organizations
    FOR SELECT
    TO authenticated
    USING (
        reconmind_private.is_org_member(id)
        OR created_by = (SELECT auth.uid())
    );

CREATE POLICY organizations_insert_authenticated
    ON public.organizations
    FOR INSERT
    TO authenticated
    WITH CHECK (created_by = (SELECT auth.uid()));

CREATE POLICY organizations_update_admin
    ON public.organizations
    FOR UPDATE
    TO authenticated
    USING (reconmind_private.has_org_role(id, ARRAY['admin']))
    WITH CHECK (reconmind_private.has_org_role(id, ARRAY['admin']));

CREATE POLICY organizations_delete_admin
    ON public.organizations
    FOR DELETE
    TO authenticated
    USING (reconmind_private.has_org_role(id, ARRAY['admin']));

-- Memberships policies
CREATE POLICY memberships_select_member
    ON public.memberships
    FOR SELECT
    TO authenticated
    USING (reconmind_private.is_org_member(org_id));

CREATE POLICY memberships_insert_admin
    ON public.memberships
    FOR INSERT
    TO authenticated
    WITH CHECK (reconmind_private.has_org_role(org_id, ARRAY['admin']));

CREATE POLICY memberships_update_admin
    ON public.memberships
    FOR UPDATE
    TO authenticated
    USING (reconmind_private.has_org_role(org_id, ARRAY['admin']))
    WITH CHECK (reconmind_private.has_org_role(org_id, ARRAY['admin']));

CREATE POLICY memberships_delete_admin
    ON public.memberships
    FOR DELETE
    TO authenticated
    USING (reconmind_private.has_org_role(org_id, ARRAY['admin']));

-- Projects policies
CREATE POLICY projects_select_member
    ON public.projects
    FOR SELECT
    TO authenticated
    USING (reconmind_private.is_org_member(org_id));

CREATE POLICY projects_insert_writer
    ON public.projects
    FOR INSERT
    TO authenticated
    WITH CHECK (reconmind_private.has_org_role(org_id, ARRAY['admin', 'analyst']));

CREATE POLICY projects_update_writer
    ON public.projects
    FOR UPDATE
    TO authenticated
    USING (reconmind_private.has_org_role(org_id, ARRAY['admin', 'analyst']))
    WITH CHECK (reconmind_private.has_org_role(org_id, ARRAY['admin', 'analyst']));

CREATE POLICY projects_delete_writer
    ON public.projects
    FOR DELETE
    TO authenticated
    USING (reconmind_private.has_org_role(org_id, ARRAY['admin', 'analyst']));

-- Subscriptions policies
CREATE POLICY subscriptions_select_member
    ON public.subscriptions
    FOR SELECT
    TO authenticated
    USING (reconmind_private.is_org_member(org_id));

CREATE POLICY subscriptions_insert_admin
    ON public.subscriptions
    FOR INSERT
    TO authenticated
    WITH CHECK (reconmind_private.has_org_role(org_id, ARRAY['admin']));

CREATE POLICY subscriptions_update_admin
    ON public.subscriptions
    FOR UPDATE
    TO authenticated
    USING (reconmind_private.has_org_role(org_id, ARRAY['admin']))
    WITH CHECK (reconmind_private.has_org_role(org_id, ARRAY['admin']));

-- Usage counters policies
CREATE POLICY usage_counters_select_member
    ON public.usage_counters
    FOR SELECT
    TO authenticated
    USING (reconmind_private.is_org_member(org_id));

CREATE POLICY usage_counters_insert_writer
    ON public.usage_counters
    FOR INSERT
    TO authenticated
    WITH CHECK (reconmind_private.has_org_role(org_id, ARRAY['admin', 'analyst']));

CREATE POLICY usage_counters_update_writer
    ON public.usage_counters
    FOR UPDATE
    TO authenticated
    USING (reconmind_private.has_org_role(org_id, ARRAY['admin', 'analyst']))
    WITH CHECK (reconmind_private.has_org_role(org_id, ARRAY['admin', 'analyst']));

-- Audit log policies (append-only for org members, readable by admins)
CREATE POLICY audit_log_select_admin
    ON public.audit_log
    FOR SELECT
    TO authenticated
    USING (reconmind_private.has_org_role(org_id, ARRAY['admin']));

CREATE POLICY audit_log_insert_member
    ON public.audit_log
    FOR INSERT
    TO authenticated
    WITH CHECK (
        reconmind_private.is_org_member(org_id)
        AND actor_id = (SELECT auth.uid())
    );

-- =========================================================
-- EXPLICIT PRIVILEGES
-- =========================================================

REVOKE ALL ON TABLE
    public.organizations,
    public.memberships,
    public.projects,
    public.subscriptions,
    public.usage_counters,
    public.audit_log
FROM PUBLIC, anon, authenticated, service_role;

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
    public.organizations,
    public.memberships,
    public.projects
TO authenticated;

GRANT SELECT, INSERT, UPDATE ON TABLE
    public.subscriptions,
    public.usage_counters
TO authenticated;

GRANT SELECT, INSERT ON TABLE
    public.audit_log
TO authenticated;

REVOKE ALL ON SEQUENCE public.audit_log_id_seq
    FROM PUBLIC, anon, authenticated, service_role;
GRANT USAGE ON SEQUENCE public.audit_log_id_seq TO authenticated;

COMMIT;
