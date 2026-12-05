-- RECONMIND server-side Supabase session store.
-- Apply once in Supabase SQL Editor as the project database owner.
-- Backend database access will be configured separately.

CREATE TABLE public.reconmind_sessions (
    session_id_hash CHAR(64) PRIMARY KEY
        CHECK (session_id_hash ~ '^[0-9a-f]{64}$'),
    user_id UUID NOT NULL
        REFERENCES auth.users (id) ON DELETE CASCADE,
    access_token_ciphertext BYTEA NOT NULL
        CHECK (octet_length(access_token_ciphertext) >= 28),
    refresh_token_ciphertext BYTEA NOT NULL
        CHECK (octet_length(refresh_token_ciphertext) >= 28),
    csrf_token_hash CHAR(64) NOT NULL
        CHECK (csrf_token_hash ~ '^[0-9a-f]{64}$'),
    token_expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    idle_expires_at TIMESTAMPTZ NOT NULL,
    absolute_expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    refresh_generation BIGINT NOT NULL DEFAULT 0
        CHECK (refresh_generation >= 0),
    encryption_key_version SMALLINT NOT NULL DEFAULT 1
        CHECK (encryption_key_version > 0),
    CONSTRAINT reconmind_sessions_expiry_order_check
        CHECK (created_at < absolute_expires_at),
    CONSTRAINT reconmind_sessions_idle_expiry_check
        CHECK (idle_expires_at <= absolute_expires_at)
);

CREATE INDEX reconmind_sessions_user_active_idx
    ON public.reconmind_sessions (user_id, created_at DESC)
    WHERE revoked_at IS NULL;

CREATE INDEX reconmind_sessions_idle_expiry_idx
    ON public.reconmind_sessions (idle_expires_at)
    WHERE revoked_at IS NULL;

CREATE INDEX reconmind_sessions_absolute_expiry_idx
    ON public.reconmind_sessions (absolute_expires_at)
    WHERE revoked_at IS NULL;

ALTER TABLE public.reconmind_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.reconmind_sessions FORCE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.reconmind_sessions FROM PUBLIC;
REVOKE ALL ON TABLE public.reconmind_sessions FROM anon;
REVOKE ALL ON TABLE public.reconmind_sessions FROM authenticated;
REVOKE ALL ON TABLE public.reconmind_sessions FROM service_role;

-- Dedicated non-login role for the trusted RECONMIND backend only.
-- The application login will be added to this role separately.

DO $role$
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_roles WHERE rolname = 'reconmind_backend'
    ) THEN
        RAISE EXCEPTION
            'Role reconmind_backend already exists. Inspect it before continuing.';
    END IF;

    EXECUTE 'CREATE ROLE reconmind_backend NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS';
END
$role$;

GRANT USAGE ON SCHEMA public TO reconmind_backend;

GRANT SELECT, INSERT, UPDATE, DELETE
    ON TABLE public.reconmind_sessions
    TO reconmind_backend;

-- Only the dedicated backend role can access session rows.
CREATE POLICY reconmind_backend_sessions_all
    ON public.reconmind_sessions
    FOR ALL
    TO reconmind_backend
    USING (true)
    WITH CHECK (true);

COMMENT ON TABLE public.reconmind_sessions IS
    'RECONMIND server-side sessions; browser session IDs are stored only as SHA-256 hashes.';

COMMENT ON COLUMN public.reconmind_sessions.access_token_ciphertext IS
    'AES-256-GCM ciphertext with a prepended nonce and authenticated session context.';

COMMENT ON COLUMN public.reconmind_sessions.refresh_token_ciphertext IS
    'AES-256-GCM ciphertext with a prepended nonce and authenticated session context.';
