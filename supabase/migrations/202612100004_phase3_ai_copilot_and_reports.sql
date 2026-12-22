-- =============================================================================
-- RECONMIND Phase 3 Migration: AI Copilot Threads/Messages & Security Reports
-- =============================================================================

BEGIN;

-- 1. AI Copilot Threads
CREATE TABLE public.ai_threads (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL
        REFERENCES public.organizations (id) ON DELETE CASCADE,
    project_id UUID
        REFERENCES public.projects (id) ON DELETE SET NULL,
    title TEXT NOT NULL
        CHECK (length(btrim(title)) BETWEEN 1 AND 200),
    ai_mode TEXT NOT NULL DEFAULT 'redacted'
        CHECK (ai_mode IN ('off', 'redacted', 'raw')),
    created_by UUID NOT NULL
        REFERENCES auth.users (id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_ai_threads_org_updated
    ON public.ai_threads (org_id, updated_at DESC);

-- 2. AI Copilot Messages (grounded with finding citations)
CREATE TABLE public.ai_messages (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL
        REFERENCES public.organizations (id) ON DELETE CASCADE,
    thread_id UUID NOT NULL
        REFERENCES public.ai_threads (id) ON DELETE CASCADE,
    role TEXT NOT NULL
        CHECK (role IN ('user', 'assistant')),
    content TEXT NOT NULL
        CHECK (length(content) BETWEEN 1 AND 32000),
    redacted_prompt TEXT,
    citations JSONB NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(citations) = 'array'),
    model_provider TEXT,
    created_by UUID
        REFERENCES auth.users (id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_ai_messages_thread_created
    ON public.ai_messages (thread_id, created_at ASC);

-- 3. Executive & Technical Reports
CREATE TABLE public.reports (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL
        REFERENCES public.organizations (id) ON DELETE CASCADE,
    project_id UUID
        REFERENCES public.projects (id) ON DELETE SET NULL,
    report_type TEXT NOT NULL
        CHECK (report_type IN ('executive', 'technical')),
    title TEXT NOT NULL
        CHECK (length(btrim(title)) BETWEEN 1 AND 240),
    format TEXT NOT NULL DEFAULT 'markdown'
        CHECK (format IN ('markdown', 'html', 'json')),
    summary TEXT NOT NULL,
    content TEXT NOT NULL,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(metadata) = 'object'),
    created_by UUID NOT NULL
        REFERENCES auth.users (id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_reports_org_created
    ON public.reports (org_id, created_at DESC);

-- 4. Enable and Force Row-Level Security
ALTER TABLE public.ai_threads ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ai_threads FORCE ROW LEVEL SECURITY;

ALTER TABLE public.ai_messages ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ai_messages FORCE ROW LEVEL SECURITY;

ALTER TABLE public.reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.reports FORCE ROW LEVEL SECURITY;

-- ai_threads policies
CREATE POLICY ai_threads_select_member
    ON public.ai_threads
    FOR SELECT
    TO authenticated
    USING (reconmind_private.is_org_member(org_id));

CREATE POLICY ai_threads_insert_writer
    ON public.ai_threads
    FOR INSERT
    TO authenticated
    WITH CHECK (
        reconmind_private.has_org_role(org_id, ARRAY['admin', 'analyst'])
        AND created_by = (SELECT auth.uid())
    );

CREATE POLICY ai_threads_update_writer
    ON public.ai_threads
    FOR UPDATE
    TO authenticated
    USING (reconmind_private.has_org_role(org_id, ARRAY['admin', 'analyst']))
    WITH CHECK (reconmind_private.has_org_role(org_id, ARRAY['admin', 'analyst']));

CREATE POLICY ai_threads_delete_admin
    ON public.ai_threads
    FOR DELETE
    TO authenticated
    USING (reconmind_private.has_org_role(org_id, ARRAY['admin']));

-- ai_messages policies
CREATE POLICY ai_messages_select_member
    ON public.ai_messages
    FOR SELECT
    TO authenticated
    USING (reconmind_private.is_org_member(org_id));

CREATE POLICY ai_messages_insert_writer
    ON public.ai_messages
    FOR INSERT
    TO authenticated
    WITH CHECK (reconmind_private.has_org_role(org_id, ARRAY['admin', 'analyst']));

CREATE POLICY ai_messages_delete_admin
    ON public.ai_messages
    FOR DELETE
    TO authenticated
    USING (reconmind_private.has_org_role(org_id, ARRAY['admin']));

-- reports policies
CREATE POLICY reports_select_member
    ON public.reports
    FOR SELECT
    TO authenticated
    USING (reconmind_private.is_org_member(org_id));

CREATE POLICY reports_insert_writer
    ON public.reports
    FOR INSERT
    TO authenticated
    WITH CHECK (
        reconmind_private.has_org_role(org_id, ARRAY['admin', 'analyst'])
        AND created_by = (SELECT auth.uid())
    );

CREATE POLICY reports_delete_admin
    ON public.reports
    FOR DELETE
    TO authenticated
    USING (reconmind_private.has_org_role(org_id, ARRAY['admin']));

-- 5. Explicit Table Privileges
REVOKE ALL ON TABLE
    public.ai_threads,
    public.ai_messages,
    public.reports
FROM PUBLIC, anon, authenticated, service_role;

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
    public.ai_threads,
    public.ai_messages,
    public.reports
TO authenticated;

COMMIT;
