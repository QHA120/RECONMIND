
BEGIN;

-- Private helper schema. Keep this schema out of Supabase API exposure.
CREATE SCHEMA reconmind_private;

REVOKE ALL ON SCHEMA reconmind_private
    FROM PUBLIC, anon, authenticated, service_role;

GRANT USAGE ON SCHEMA reconmind_private TO authenticated;

-- Preserve the local storage rules:
-- at most 8 text entries, each non-empty and at most 600 characters.
CREATE FUNCTION reconmind_private.is_valid_ai_text_array(candidate JSONB)
RETURNS BOOLEAN
LANGUAGE SQL
IMMUTABLE
PARALLEL SAFE
SET search_path = pg_catalog
AS $function$
    SELECT CASE
        WHEN candidate IS NULL THEN false
        WHEN pg_catalog.jsonb_typeof(candidate) IS DISTINCT FROM 'array'
            THEN false
        WHEN pg_catalog.jsonb_array_length(candidate) > 8
            THEN false
        ELSE NOT EXISTS (
            SELECT 1
            FROM pg_catalog.jsonb_array_elements(candidate) AS item(value)
            WHERE
                pg_catalog.jsonb_typeof(item.value)
                    IS DISTINCT FROM 'string'
                OR pg_catalog.length(item.value #>> '{}') > 600
                OR pg_catalog.length(
                    pg_catalog.regexp_replace(
                        item.value #>> '{}',
                        '^[[:space:]]+|[[:space:]]+$',
                        '',
                        'g'
                    )
                ) = 0
        )
    END;
$function$;

REVOKE ALL ON FUNCTION
    reconmind_private.is_valid_ai_text_array(JSONB)
FROM PUBLIC, anon, authenticated, service_role;

GRANT EXECUTE ON FUNCTION
    reconmind_private.is_valid_ai_text_array(JSONB)
TO authenticated;

-- =========================================================
-- RECONMIND CLOUD SCANS
-- =========================================================

CREATE TABLE public.reconmind_scans (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    user_id UUID NOT NULL DEFAULT auth.uid()
        REFERENCES auth.users (id) ON DELETE CASCADE,

    artifact_sha256 TEXT NOT NULL
        CHECK (artifact_sha256 ~ '^[0-9a-f]{64}$'),

    source_type TEXT,
    scanner TEXT,
    imported_at TEXT,

    host_count INTEGER NOT NULL
        CHECK (host_count >= 0),

    stored_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    payload JSONB NOT NULL,

    original_filename TEXT,

    service_count INTEGER NOT NULL DEFAULT 0
        CHECK (service_count >= 0),

    CONSTRAINT reconmind_scans_payload_check
        CHECK (
            CASE
                WHEN jsonb_typeof(payload) = 'object'
                THEN COALESCE(
                    jsonb_typeof(payload -> 'hosts') = 'array',
                    false
                )
                ELSE false
            END
        ),

    CONSTRAINT reconmind_scans_host_count_matches_payload
        CHECK (
            CASE
                WHEN jsonb_typeof(payload) = 'object'
                 AND jsonb_typeof(payload -> 'hosts') = 'array'
                THEN host_count = jsonb_array_length(payload -> 'hosts')
                ELSE false
            END
        ),

    CONSTRAINT reconmind_scans_user_artifact_unique
        UNIQUE (user_id, artifact_sha256),

    CONSTRAINT reconmind_scans_owner_artifact_key
        UNIQUE (user_id, id, artifact_sha256)
);

CREATE INDEX reconmind_scans_user_stored_idx
    ON public.reconmind_scans
    (user_id, stored_at DESC, id DESC);


-- =========================================================
-- RECONMIND CLOUD AI ANALYSES
-- =========================================================

CREATE TABLE public.reconmind_ai_analyses (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    user_id UUID NOT NULL DEFAULT auth.uid()
        REFERENCES auth.users (id) ON DELETE CASCADE,

    scan_id BIGINT NOT NULL,

    artifact_sha256 TEXT NOT NULL
        CHECK (artifact_sha256 ~ '^[0-9a-f]{64}$'),

    analysis_sha256 TEXT NOT NULL
        CHECK (analysis_sha256 ~ '^[0-9a-f]{64}$'),

    provider TEXT NOT NULL
        CHECK (length(btrim(provider)) BETWEEN 1 AND 80),

    requested_model TEXT NOT NULL
        CHECK (length(btrim(requested_model)) BETWEEN 1 AND 200),

    actual_model TEXT NOT NULL
        CHECK (length(btrim(actual_model)) BETWEEN 1 AND 200),

    summary TEXT NOT NULL
        CHECK (length(btrim(summary)) BETWEEN 1 AND 1500),

    observations JSONB NOT NULL DEFAULT '[]'::jsonb,

    recommendations JSONB NOT NULL DEFAULT '[]'::jsonb,

    limitations JSONB NOT NULL DEFAULT '[]'::jsonb,

    hosts_analyzed INTEGER NOT NULL
        CHECK (hosts_analyzed >= 0),

    services_observed INTEGER NOT NULL
        CHECK (services_observed >= 0),

    findings_analyzed INTEGER NOT NULL
        CHECK (findings_analyzed >= 0),

    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT reconmind_ai_observations_array_check
        CHECK (
            reconmind_private.is_valid_ai_text_array(observations)
        ),

    CONSTRAINT reconmind_ai_recommendations_array_check
        CHECK (
            reconmind_private.is_valid_ai_text_array(recommendations)
        ),

    CONSTRAINT reconmind_ai_limitations_array_check
        CHECK (
            reconmind_private.is_valid_ai_text_array(limitations)
        ),

    CONSTRAINT reconmind_ai_analysis_unique
        UNIQUE (
            user_id,
            scan_id,
            analysis_sha256,
            provider,
            requested_model
        ),

    CONSTRAINT reconmind_ai_scan_owner_fk
        FOREIGN KEY (user_id, scan_id, artifact_sha256)
        REFERENCES public.reconmind_scans
            (user_id, id, artifact_sha256)
        ON DELETE CASCADE
);

CREATE INDEX reconmind_ai_analyses_user_scan_created_idx
    ON public.reconmind_ai_analyses
    (user_id, scan_id, created_at DESC, id DESC);


-- =========================================================
-- ROW LEVEL SECURITY
-- =========================================================

ALTER TABLE public.reconmind_scans
    ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.reconmind_scans
    FORCE ROW LEVEL SECURITY;

ALTER TABLE public.reconmind_ai_analyses
    ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.reconmind_ai_analyses
    FORCE ROW LEVEL SECURITY;


-- Only authenticated users can read their own scans.

CREATE POLICY reconmind_scans_select_own
    ON public.reconmind_scans
    FOR SELECT
    TO authenticated
    USING ((SELECT auth.uid()) = user_id);


-- New scans must belong to the authenticated user.

CREATE POLICY reconmind_scans_insert_own
    ON public.reconmind_scans
    FOR INSERT
    TO authenticated
    WITH CHECK ((SELECT auth.uid()) = user_id);


-- Only authenticated users can read their own AI analyses.

CREATE POLICY reconmind_ai_analyses_select_own
    ON public.reconmind_ai_analyses
    FOR SELECT
    TO authenticated
    USING ((SELECT auth.uid()) = user_id);


-- New analyses must belong to the authenticated user.

CREATE POLICY reconmind_ai_analyses_insert_own
    ON public.reconmind_ai_analyses
    FOR INSERT
    TO authenticated
    WITH CHECK ((SELECT auth.uid()) = user_id);


-- =========================================================
-- EXPLICIT PRIVILEGES
-- =========================================================

GRANT USAGE ON SCHEMA public TO authenticated;

REVOKE ALL ON TABLE
    public.reconmind_scans,
    public.reconmind_ai_analyses
FROM PUBLIC, anon, authenticated, service_role;

GRANT SELECT, INSERT ON TABLE
    public.reconmind_scans,
    public.reconmind_ai_analyses
TO authenticated;

-- Identity sequences are needed for generated row IDs.

REVOKE ALL ON SEQUENCE
    public.reconmind_scans_id_seq,
    public.reconmind_ai_analyses_id_seq
FROM PUBLIC, anon, authenticated, service_role;

GRANT USAGE ON SEQUENCE
    public.reconmind_scans_id_seq,
    public.reconmind_ai_analyses_id_seq
TO authenticated;


-- =========================================================
-- DOCUMENTATION
-- =========================================================

COMMENT ON TABLE public.reconmind_scans IS
    'User-owned RECONMIND cloud scan artifacts.';

COMMENT ON TABLE public.reconmind_ai_analyses IS
    'User-owned RECONMIND cloud AI analysis history.';

COMMENT ON COLUMN public.reconmind_scans.user_id IS
    'Owner derived by default from the authenticated Supabase JWT.';

COMMENT ON COLUMN public.reconmind_ai_analyses.user_id IS
    'Owner derived by default from the authenticated Supabase JWT.';

COMMIT;
