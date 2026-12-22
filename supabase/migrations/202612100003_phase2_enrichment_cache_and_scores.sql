-- Phase 2: Threat-intel enrichment cache, explainable priority score breakdowns,
-- CWE metadata, and enrichment status tracking with forced Row-Level Security.

BEGIN;

-- =========================================================
-- ENRICHMENT CACHE (24h TTL shared catalog)
-- =========================================================

CREATE TABLE public.enrichment_cache (
    cve_id TEXT PRIMARY KEY
        CHECK (cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,7}$'),
    cvss NUMERIC(4,1)
        CHECK (cvss IS NULL OR (cvss >= 0 AND cvss <= 10)),
    cvss_vector TEXT,
    in_kev BOOLEAN NOT NULL DEFAULT false,
    kev_due_date DATE,
    kev_ransomware_use TEXT,
    epss NUMERIC(6,5)
        CHECK (epss IS NULL OR (epss >= 0 AND epss <= 1)),
    epss_percentile NUMERIC(6,5)
        CHECK (epss_percentile IS NULL OR (epss_percentile >= 0 AND epss_percentile <= 1)),
    description TEXT,
    cwe_ids TEXT[] NOT NULL DEFAULT '{}'::text[],
    references_json JSONB NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(references_json) = 'array'),
    fetched_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX enrichment_cache_fetched_at_idx
    ON public.enrichment_cache (fetched_at DESC);

ALTER TABLE public.enrichment_cache ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.enrichment_cache FORCE ROW LEVEL SECURITY;

CREATE POLICY enrichment_cache_select_authenticated
    ON public.enrichment_cache FOR SELECT TO authenticated
    USING (true);

CREATE POLICY enrichment_cache_insert_writer
    ON public.enrichment_cache FOR INSERT TO authenticated
    WITH CHECK (
        EXISTS (
            SELECT 1
            FROM public.memberships m
            WHERE m.user_id = auth.uid()
              AND m.role IN ('admin', 'analyst')
        )
    );

CREATE POLICY enrichment_cache_update_writer
    ON public.enrichment_cache FOR UPDATE TO authenticated
    USING (
        EXISTS (
            SELECT 1
            FROM public.memberships m
            WHERE m.user_id = auth.uid()
              AND m.role IN ('admin', 'analyst')
        )
    )
    WITH CHECK (
        EXISTS (
            SELECT 1
            FROM public.memberships m
            WHERE m.user_id = auth.uid()
              AND m.role IN ('admin', 'analyst')
        )
    );

REVOKE ALL ON TABLE public.enrichment_cache
    FROM PUBLIC, anon, authenticated, service_role;
GRANT SELECT, INSERT, UPDATE ON TABLE public.enrichment_cache TO authenticated;

-- =========================================================
-- FINDINGS & SCANS ENRICHMENT / SCORE BREAKDOWN COLUMNS
-- =========================================================

ALTER TABLE public.findings
    ADD COLUMN IF NOT EXISTS score_breakdown JSONB NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(score_breakdown) = 'object'),
    ADD COLUMN IF NOT EXISTS enrichment_status TEXT NOT NULL DEFAULT 'pending'
        CHECK (enrichment_status IN ('pending', 'complete', 'partial', 'offline')),
    ADD COLUMN IF NOT EXISTS enriched_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS cwe_ids TEXT[] NOT NULL DEFAULT '{}'::text[];

ALTER TABLE public.scans
    ADD COLUMN IF NOT EXISTS enrichment_status TEXT NOT NULL DEFAULT 'pending'
        CHECK (enrichment_status IN ('pending', 'complete', 'partial', 'offline'));

COMMIT;
