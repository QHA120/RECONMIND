-- Phase 1: Org-scoped scans, import_jobs, assets, findings, and finding_events
-- with forced Row-Level Security (RLS).

BEGIN;

-- =========================================================
-- SCANS
-- =========================================================

CREATE TABLE public.scans (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL
        REFERENCES public.organizations (id) ON DELETE CASCADE,
    project_id UUID NOT NULL
        REFERENCES public.projects (id) ON DELETE CASCADE,
    source_tool TEXT NOT NULL
        CHECK (length(btrim(source_tool)) BETWEEN 1 AND 64),
    original_filename TEXT NOT NULL DEFAULT ''
        CHECK (length(original_filename) <= 260),
    file_hash CHAR(64) NOT NULL
        CHECK (file_hash ~ '^[0-9a-f]{64}$'),
    scanned_at TIMESTAMPTZ,
    storage_path TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'completed'
        CHECK (status IN ('queued', 'processing', 'completed', 'failed')),
    finding_count INTEGER NOT NULL DEFAULT 0
        CHECK (finding_count >= 0),
    asset_count INTEGER NOT NULL DEFAULT 0
        CHECK (asset_count >= 0),
    created_by UUID NOT NULL DEFAULT auth.uid()
        REFERENCES auth.users (id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT scans_org_project_hash_unique
        UNIQUE (org_id, project_id, file_hash)
);

CREATE INDEX scans_org_project_created_idx
    ON public.scans (org_id, project_id, created_at DESC, id DESC);

-- =========================================================
-- IMPORT JOBS
-- =========================================================

CREATE TABLE public.import_jobs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL
        REFERENCES public.organizations (id) ON DELETE CASCADE,
    project_id UUID NOT NULL
        REFERENCES public.projects (id) ON DELETE CASCADE,
    scan_id UUID
        REFERENCES public.scans (id) ON DELETE CASCADE,
    status TEXT NOT NULL DEFAULT 'completed'
        CHECK (status IN ('queued', 'running', 'completed', 'failed')),
    progress INTEGER NOT NULL DEFAULT 100
        CHECK (progress BETWEEN 0 AND 100),
    stage TEXT NOT NULL DEFAULT 'completed'
        CHECK (length(btrim(stage)) BETWEEN 1 AND 64),
    total_items INTEGER NOT NULL DEFAULT 0
        CHECK (total_items >= 0),
    processed_items INTEGER NOT NULL DEFAULT 0
        CHECK (processed_items >= 0),
    duplicate BOOLEAN NOT NULL DEFAULT false,
    error_code TEXT,
    error_message TEXT,
    created_by UUID NOT NULL DEFAULT auth.uid()
        REFERENCES auth.users (id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX import_jobs_org_created_idx
    ON public.import_jobs (org_id, created_at DESC, id DESC);

-- =========================================================
-- ASSETS
-- =========================================================

CREATE TABLE public.assets (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL
        REFERENCES public.organizations (id) ON DELETE CASCADE,
    ip TEXT,
    hostname TEXT,
    os TEXT,
    owner TEXT,
    criticality SMALLINT NOT NULL DEFAULT 3
        CHECK (criticality BETWEEN 1 AND 5),
    exposure TEXT NOT NULL DEFAULT 'unknown'
        CHECK (exposure IN ('internet', 'internal', 'unknown')),
    tags TEXT[] NOT NULL DEFAULT '{}'::text[],
    services JSONB NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(services) = 'array'),
    first_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT assets_identity_present_check
        CHECK (
            COALESCE(length(btrim(ip)), 0) > 0
            OR COALESCE(length(btrim(hostname)), 0) > 0
        )
);

CREATE INDEX assets_org_last_seen_idx
    ON public.assets (org_id, last_seen DESC, id DESC);

CREATE INDEX assets_org_ip_idx
    ON public.assets (org_id, ip)
    WHERE ip IS NOT NULL;

CREATE INDEX assets_org_hostname_idx
    ON public.assets (org_id, hostname)
    WHERE hostname IS NOT NULL;

-- =========================================================
-- FINDINGS
-- =========================================================

CREATE TABLE public.findings (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL
        REFERENCES public.organizations (id) ON DELETE CASCADE,
    project_id UUID NOT NULL
        REFERENCES public.projects (id) ON DELETE CASCADE,
    asset_id UUID NOT NULL
        REFERENCES public.assets (id) ON DELETE CASCADE,
    fingerprint CHAR(64) NOT NULL
        CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
    title TEXT NOT NULL
        CHECK (length(btrim(title)) BETWEEN 1 AND 500),
    port INTEGER
        CHECK (port IS NULL OR (port BETWEEN 1 AND 65535)),
    protocol TEXT NOT NULL DEFAULT 'tcp'
        CHECK (length(btrim(protocol)) BETWEEN 1 AND 32),
    service TEXT NOT NULL DEFAULT '',
    product TEXT NOT NULL DEFAULT '',
    version TEXT NOT NULL DEFAULT '',
    cve_ids TEXT[] NOT NULL DEFAULT '{}'::text[],
    cvss NUMERIC(4,1)
        CHECK (cvss IS NULL OR (cvss >= 0 AND cvss <= 10)),
    severity TEXT NOT NULL DEFAULT 'info'
        CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    evidence TEXT NOT NULL DEFAULT ''
        CHECK (length(evidence) <= 4096),
    status TEXT NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'fixed', 'accepted_risk', 'false_positive', 'not_seen')),
    status_note TEXT,
    first_scan_id UUID NOT NULL
        REFERENCES public.scans (id) ON DELETE CASCADE,
    last_scan_id UUID NOT NULL
        REFERENCES public.scans (id) ON DELETE CASCADE,
    priority_score NUMERIC(5,2) NOT NULL DEFAULT 0
        CHECK (priority_score >= 0 AND priority_score <= 100),
    in_kev BOOLEAN NOT NULL DEFAULT false,
    epss NUMERIC(6,5) NOT NULL DEFAULT 0
        CHECK (epss >= 0 AND epss <= 1),
    epss_percentile NUMERIC(6,5) NOT NULL DEFAULT 0
        CHECK (epss_percentile >= 0 AND epss_percentile <= 1),
    techniques TEXT[] NOT NULL DEFAULT '{}'::text[],
    category TEXT NOT NULL DEFAULT 'other'
        CHECK (category IN (
            'exposed_admin_service',
            'exposed_database',
            'outdated_software',
            'weak_tls',
            'default_credentials',
            'unnecessary_service',
            'missing_encryption',
            'injection',
            'misconfiguration',
            'info_disclosure',
            'other'
        )),
    source_tool TEXT NOT NULL DEFAULT 'unknown',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT findings_org_project_fingerprint_unique
        UNIQUE (org_id, project_id, fingerprint)
);

CREATE INDEX findings_org_priority_idx
    ON public.findings (org_id, priority_score DESC, id DESC);

CREATE INDEX findings_org_asset_idx
    ON public.findings (org_id, asset_id, priority_score DESC);

CREATE INDEX findings_org_project_status_idx
    ON public.findings (org_id, project_id, status);

-- =========================================================
-- FINDING & ASSET TIMELINE EVENTS
-- =========================================================

CREATE TABLE public.finding_events (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    org_id UUID NOT NULL
        REFERENCES public.organizations (id) ON DELETE CASCADE,
    project_id UUID
        REFERENCES public.projects (id) ON DELETE CASCADE,
    asset_id UUID
        REFERENCES public.assets (id) ON DELETE CASCADE,
    finding_id UUID
        REFERENCES public.findings (id) ON DELETE CASCADE,
    type TEXT NOT NULL
        CHECK (type IN (
            'new',
            'persisting',
            'fixed',
            'regressed',
            'not_seen',
            'status_changed',
            'port_opened',
            'port_closed',
            'asset_first_seen'
        )),
    scan_id UUID
        REFERENCES public.scans (id) ON DELETE SET NULL,
    actor_id UUID
        REFERENCES auth.users (id),
    note TEXT,
    at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX finding_events_org_asset_at_idx
    ON public.finding_events (org_id, asset_id, at DESC, id DESC);

CREATE INDEX finding_events_org_finding_at_idx
    ON public.finding_events (org_id, finding_id, at DESC, id DESC);

-- =========================================================
-- ENABLE & FORCE ROW LEVEL SECURITY
-- =========================================================

ALTER TABLE public.scans ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.scans FORCE ROW LEVEL SECURITY;

ALTER TABLE public.import_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.import_jobs FORCE ROW LEVEL SECURITY;

ALTER TABLE public.assets ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.assets FORCE ROW LEVEL SECURITY;

ALTER TABLE public.findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.findings FORCE ROW LEVEL SECURITY;

ALTER TABLE public.finding_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.finding_events FORCE ROW LEVEL SECURITY;

-- Scans policies
CREATE POLICY scans_select_member
    ON public.scans FOR SELECT TO authenticated
    USING (reconmind_private.is_org_member(org_id));

CREATE POLICY scans_insert_writer
    ON public.scans FOR INSERT TO authenticated
    WITH CHECK (reconmind_private.has_org_role(org_id, ARRAY['admin', 'analyst']));

CREATE POLICY scans_update_writer
    ON public.scans FOR UPDATE TO authenticated
    USING (reconmind_private.has_org_role(org_id, ARRAY['admin', 'analyst']))
    WITH CHECK (reconmind_private.has_org_role(org_id, ARRAY['admin', 'analyst']));

CREATE POLICY scans_delete_writer
    ON public.scans FOR DELETE TO authenticated
    USING (reconmind_private.has_org_role(org_id, ARRAY['admin', 'analyst']));

-- Import jobs policies
CREATE POLICY import_jobs_select_member
    ON public.import_jobs FOR SELECT TO authenticated
    USING (reconmind_private.is_org_member(org_id));

CREATE POLICY import_jobs_insert_writer
    ON public.import_jobs FOR INSERT TO authenticated
    WITH CHECK (reconmind_private.has_org_role(org_id, ARRAY['admin', 'analyst']));

CREATE POLICY import_jobs_update_writer
    ON public.import_jobs FOR UPDATE TO authenticated
    USING (reconmind_private.has_org_role(org_id, ARRAY['admin', 'analyst']))
    WITH CHECK (reconmind_private.has_org_role(org_id, ARRAY['admin', 'analyst']));

-- Assets policies
CREATE POLICY assets_select_member
    ON public.assets FOR SELECT TO authenticated
    USING (reconmind_private.is_org_member(org_id));

CREATE POLICY assets_insert_writer
    ON public.assets FOR INSERT TO authenticated
    WITH CHECK (reconmind_private.has_org_role(org_id, ARRAY['admin', 'analyst']));

CREATE POLICY assets_update_writer
    ON public.assets FOR UPDATE TO authenticated
    USING (reconmind_private.has_org_role(org_id, ARRAY['admin', 'analyst']))
    WITH CHECK (reconmind_private.has_org_role(org_id, ARRAY['admin', 'analyst']));

CREATE POLICY assets_delete_writer
    ON public.assets FOR DELETE TO authenticated
    USING (reconmind_private.has_org_role(org_id, ARRAY['admin', 'analyst']));

-- Findings policies
CREATE POLICY findings_select_member
    ON public.findings FOR SELECT TO authenticated
    USING (reconmind_private.is_org_member(org_id));

CREATE POLICY findings_insert_writer
    ON public.findings FOR INSERT TO authenticated
    WITH CHECK (reconmind_private.has_org_role(org_id, ARRAY['admin', 'analyst']));

CREATE POLICY findings_update_writer
    ON public.findings FOR UPDATE TO authenticated
    USING (reconmind_private.has_org_role(org_id, ARRAY['admin', 'analyst']))
    WITH CHECK (reconmind_private.has_org_role(org_id, ARRAY['admin', 'analyst']));

CREATE POLICY findings_delete_writer
    ON public.findings FOR DELETE TO authenticated
    USING (reconmind_private.has_org_role(org_id, ARRAY['admin', 'analyst']));

-- Finding events policies
CREATE POLICY finding_events_select_member
    ON public.finding_events FOR SELECT TO authenticated
    USING (reconmind_private.is_org_member(org_id));

CREATE POLICY finding_events_insert_writer
    ON public.finding_events FOR INSERT TO authenticated
    WITH CHECK (reconmind_private.has_org_role(org_id, ARRAY['admin', 'analyst']));

-- =========================================================
-- EXPLICIT PRIVILEGES
-- =========================================================

REVOKE ALL ON TABLE
    public.scans,
    public.import_jobs,
    public.assets,
    public.findings,
    public.finding_events
FROM PUBLIC, anon, authenticated, service_role;

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
    public.scans,
    public.assets,
    public.findings
TO authenticated;

GRANT SELECT, INSERT, UPDATE ON TABLE
    public.import_jobs
TO authenticated;

GRANT SELECT, INSERT ON TABLE
    public.finding_events
TO authenticated;

REVOKE ALL ON SEQUENCE public.finding_events_id_seq
    FROM PUBLIC, anon, authenticated, service_role;
GRANT USAGE ON SEQUENCE public.finding_events_id_seq TO authenticated;

COMMIT;
