-- =============================================================================
-- RECONMIND Phase 4 Migration: Shared Executive Posture Pages & Public RPC
-- =============================================================================

BEGIN;

CREATE TABLE public.posture_shares (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL
        REFERENCES public.organizations (id) ON DELETE CASCADE,
    project_id UUID
        REFERENCES public.projects (id) ON DELETE SET NULL,
    share_token TEXT NOT NULL UNIQUE
        CHECK (length(share_token) BETWEEN 24 AND 128),
    title TEXT NOT NULL
        CHECK (length(btrim(title)) BETWEEN 1 AND 200),
    snapshot JSONB NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(snapshot) = 'object'),
    expires_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    created_by UUID NOT NULL
        REFERENCES auth.users (id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_posture_shares_org_created
    ON public.posture_shares (org_id, created_at DESC);

ALTER TABLE public.posture_shares ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.posture_shares FORCE ROW LEVEL SECURITY;

CREATE POLICY posture_shares_select_member
    ON public.posture_shares
    FOR SELECT
    TO authenticated
    USING (reconmind_private.is_org_member(org_id));

CREATE POLICY posture_shares_insert_writer
    ON public.posture_shares
    FOR INSERT
    TO authenticated
    WITH CHECK (
        reconmind_private.has_org_role(org_id, ARRAY['admin', 'analyst'])
        AND created_by = (SELECT auth.uid())
    );

CREATE POLICY posture_shares_update_writer
    ON public.posture_shares
    FOR UPDATE
    TO authenticated
    USING (reconmind_private.has_org_role(org_id, ARRAY['admin', 'analyst']))
    WITH CHECK (reconmind_private.has_org_role(org_id, ARRAY['admin', 'analyst']));

CREATE POLICY posture_shares_delete_writer
    ON public.posture_shares
    FOR DELETE
    TO authenticated
    USING (reconmind_private.has_org_role(org_id, ARRAY['admin', 'analyst']));

-- Public read-only posture resolver (returns sanitized aggregate snapshot only)
CREATE OR REPLACE FUNCTION public.get_public_posture_share(p_token TEXT)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $function$
DECLARE
    rec public.posture_shares;
BEGIN
    IF p_token IS NULL OR length(btrim(p_token)) < 24 THEN
        RETURN NULL;
    END IF;

    SELECT *
    INTO rec
    FROM public.posture_shares
    WHERE share_token = btrim(p_token)
      AND revoked_at IS NULL
      AND (expires_at IS NULL OR expires_at > now())
    LIMIT 1;

    IF NOT FOUND THEN
        RETURN NULL;
    END IF;

    RETURN jsonb_build_object(
        'title', rec.title,
        'snapshot', rec.snapshot,
        'expires_at', rec.expires_at,
        'created_at', rec.created_at
    );
END;
$function$;

REVOKE ALL ON FUNCTION public.get_public_posture_share(TEXT)
    FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.get_public_posture_share(TEXT)
    TO anon, authenticated;

REVOKE ALL ON TABLE public.posture_shares
    FROM PUBLIC, anon, authenticated, service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.posture_shares
    TO authenticated;

COMMIT;
