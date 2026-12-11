-- ==============================================================================
-- Migration: 008_universal_mailbox_connector.sql
-- Execution Order: Sequential after 007_gmail_mailbox_ingestion.sql.
--                  Must be applied BEFORE 009_personal_trust_graph.sql
--                  (provides public.mailbox_registry).
-- Description: Common mailbox_registry (bridging gmail_connections &
--              mailbox_connections), provider-independent mailbox connections,
--              OAuth transactions, ingestion consents, resumable jobs, and
--              universal metadata storage with strict composite provider FKs.
-- ==============================================================================

-- 1. Universal Mailbox Connections (Google / Microsoft / IMAP)
CREATE TABLE IF NOT EXISTS public.mailbox_connections (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES public.user_profiles(user_id) ON DELETE CASCADE,
    provider VARCHAR(32) NOT NULL,
    protocol VARCHAR(32) NOT NULL,
    auth_method VARCHAR(32) NOT NULL,
    account_scope VARCHAR(32) NOT NULL DEFAULT 'personal',
    email_address VARCHAR(255) NOT NULL,
    display_label VARCHAR(255),
    org_authorized BOOLEAN NOT NULL DEFAULT FALSE,
    tenant_id VARCHAR(128),
    encrypted_credentials TEXT NOT NULL,
    server_config_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    granted_scopes TEXT[] NOT NULL DEFAULT '{}',
    status VARCHAR(32) NOT NULL DEFAULT 'connected',
    reauth_required BOOLEAN NOT NULL DEFAULT FALSE,
    reauth_reason VARCHAR(128),
    last_verified_at TIMESTAMPTZ,
    last_error_code VARCHAR(64),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_mb_provider CHECK (provider IN ('google', 'microsoft', 'imap')),
    CONSTRAINT chk_mb_protocol_auth CHECK (
        (provider = 'google' AND protocol = 'gmail_api' AND auth_method = 'oauth2_pkce')
        OR (provider = 'microsoft' AND protocol = 'ms_graph' AND auth_method = 'oauth2_pkce')
        OR (provider = 'imap' AND protocol = 'imap' AND auth_method IN ('app_password', 'oauth2_pkce'))
    ),
    CONSTRAINT chk_mb_scope CHECK (account_scope IN ('personal', 'corporate', 'educational', 'self_hosted')),
    CONSTRAINT chk_mb_status CHECK (status IN ('connected', 'reauth_required', 'revoked', 'error')),
    CONSTRAINT uq_mb_conn_user_email_prov UNIQUE (user_id, email_address, provider),
    CONSTRAINT uq_mb_conn_id_user UNIQUE (id, user_id),
    CONSTRAINT uq_mb_conn_id_user_prov UNIQUE (id, user_id, provider)
);

CREATE INDEX IF NOT EXISTS idx_mb_conn_user_id ON public.mailbox_connections(user_id);

-- 2. Common Mailbox Ownership Registry (Database-Enforced Bridge for gmail_connections & mailbox_connections)
CREATE TABLE IF NOT EXISTS public.mailbox_registry (
    connection_id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES public.user_profiles(user_id) ON DELETE CASCADE,
    provider VARCHAR(32) NOT NULL,
    source_table VARCHAR(32) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_mb_reg_provider CHECK (provider IN ('google', 'microsoft', 'imap')),
    CONSTRAINT chk_mb_reg_source CHECK (source_table IN ('gmail_connections', 'mailbox_connections')),
    CONSTRAINT uq_mb_reg_user_conn UNIQUE (connection_id, user_id),
    CONSTRAINT uq_mb_reg_composite UNIQUE (connection_id, user_id, provider)
);

CREATE INDEX IF NOT EXISTS idx_mb_reg_user_id ON public.mailbox_registry(user_id);

-- Backfill existing gmail_connections rows into mailbox_registry without modifying Gmail tables/data
INSERT INTO public.mailbox_registry (connection_id, user_id, provider, source_table, created_at)
SELECT id, user_id, 'google', 'gmail_connections', created_at
FROM public.gmail_connections
ON CONFLICT (connection_id) DO NOTHING;

-- Synchronisation triggers so gmail_connections and mailbox_connections automatically maintain mailbox_registry
CREATE OR REPLACE FUNCTION public.fn_sync_gmail_to_mailbox_registry()
RETURNS TRIGGER AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        INSERT INTO public.mailbox_registry (connection_id, user_id, provider, source_table)
        VALUES (NEW.id, NEW.user_id, 'google', 'gmail_connections')
        ON CONFLICT (connection_id) DO UPDATE SET
            user_id = EXCLUDED.user_id,
            provider = 'google',
            source_table = 'gmail_connections';
        RETURN NEW;
    ELSIF TG_OP = 'DELETE' THEN
        DELETE FROM public.mailbox_registry WHERE connection_id = OLD.id;
        RETURN OLD;
    END IF;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_sync_gmail_to_mailbox_registry ON public.gmail_connections;
CREATE TRIGGER trg_sync_gmail_to_mailbox_registry
    AFTER INSERT OR DELETE ON public.gmail_connections
    FOR EACH ROW EXECUTE FUNCTION public.fn_sync_gmail_to_mailbox_registry();

CREATE OR REPLACE FUNCTION public.fn_sync_universal_to_mailbox_registry()
RETURNS TRIGGER AS $$
BEGIN
    IF TG_OP = 'INSERT' OR TG_OP = 'UPDATE' THEN
        INSERT INTO public.mailbox_registry (connection_id, user_id, provider, source_table)
        VALUES (NEW.id, NEW.user_id, NEW.provider, 'mailbox_connections')
        ON CONFLICT (connection_id) DO UPDATE SET
            user_id = EXCLUDED.user_id,
            provider = EXCLUDED.provider,
            source_table = 'mailbox_connections';
        RETURN NEW;
    ELSIF TG_OP = 'DELETE' THEN
        DELETE FROM public.mailbox_registry WHERE connection_id = OLD.id;
        RETURN OLD;
    END IF;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_sync_universal_to_mailbox_registry ON public.mailbox_connections;
CREATE TRIGGER trg_sync_universal_to_mailbox_registry
    AFTER INSERT OR UPDATE OF user_id, provider OR DELETE ON public.mailbox_connections
    FOR EACH ROW EXECUTE FUNCTION public.fn_sync_universal_to_mailbox_registry();

-- 3. Universal OAuth PKCE/State Transactions
CREATE TABLE IF NOT EXISTS public.mailbox_oauth_transactions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    state_hash VARCHAR(128) UNIQUE NOT NULL,
    user_id UUID NOT NULL REFERENCES public.user_profiles(user_id) ON DELETE CASCADE,
    session_id VARCHAR(128) NOT NULL,
    provider VARCHAR(32) NOT NULL,
    expected_email VARCHAR(255),
    tenant_id VARCHAR(128),
    code_verifier_encrypted TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    requested_scope VARCHAR(512) NOT NULL,
    action_type VARCHAR(32) NOT NULL DEFAULT 'connect',
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_mb_oauth_provider CHECK (provider IN ('google', 'microsoft', 'imap'))
);

CREATE INDEX IF NOT EXISTS idx_mb_oauth_tx_expires ON public.mailbox_oauth_transactions(expires_at);

-- 4. Per-Mailbox Ingestion Consent (Provider-Consistent Composite FK)
CREATE TABLE IF NOT EXISTS public.mailbox_ingestion_consents (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL,
    connection_id UUID NOT NULL,
    provider VARCHAR(32) NOT NULL,
    consent_version VARCHAR(32) NOT NULL DEFAULT 'v1.0-universal',
    approved_scope VARCHAR(128) NOT NULL,
    retention_days INTEGER NOT NULL DEFAULT 30,
    org_authorized BOOLEAN NOT NULL DEFAULT FALSE,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    granted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    withdrawn_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_mb_retention_days CHECK (retention_days >= 1 AND retention_days <= 30),
    CONSTRAINT uq_mb_consent_user_conn UNIQUE (user_id, connection_id),
    CONSTRAINT uq_mb_consent_composite UNIQUE (id, user_id, connection_id, provider),
    CONSTRAINT fk_mb_consent_conn_user_prov
        FOREIGN KEY (connection_id, user_id, provider)
        REFERENCES public.mailbox_connections(id, user_id, provider)
        ON DELETE CASCADE
);

-- 5. Per-Mailbox Resumable Ingestion Jobs (Provider-Consistent Composite FKs)
CREATE TABLE IF NOT EXISTS public.mailbox_ingestion_jobs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL,
    connection_id UUID NOT NULL,
    consent_id UUID NOT NULL,
    provider VARCHAR(32) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'queued',
    cursor_state_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    processed_count INTEGER NOT NULL DEFAULT 0,
    skipped_count INTEGER NOT NULL DEFAULT 0,
    failed_count INTEGER NOT NULL DEFAULT 0,
    storage_bytes_used BIGINT NOT NULL DEFAULT 0,
    lease_token VARCHAR(128),
    lease_expires_at TIMESTAMPTZ,
    lease_epoch BIGINT NOT NULL DEFAULT 0,
    last_error_code VARCHAR(64),
    last_error_message TEXT,
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    cancelled_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_mb_job_status CHECK (
        status IN ('queued', 'running', 'paused', 'rate_limited', 'reauth_required', 'completed', 'failed', 'cancelled')
    ),
    CONSTRAINT uq_mb_job_composite UNIQUE (id, user_id, connection_id, provider),
    CONSTRAINT fk_mb_job_conn_user_prov
        FOREIGN KEY (connection_id, user_id, provider)
        REFERENCES public.mailbox_connections(id, user_id, provider)
        ON DELETE CASCADE,
    CONSTRAINT fk_mb_job_consent_prov
        FOREIGN KEY (consent_id, user_id, connection_id, provider)
        REFERENCES public.mailbox_ingestion_consents(id, user_id, connection_id, provider)
        ON DELETE CASCADE
);

-- 6. Universal Provider-Independent Metadata Storage (Provider-Consistent Composite FKs)
CREATE TABLE IF NOT EXISTS public.mailbox_message_metadata (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL,
    connection_id UUID NOT NULL,
    job_id UUID NOT NULL,
    provider VARCHAR(32) NOT NULL,
    provider_message_id VARCHAR(255) NOT NULL,
    provider_thread_id VARCHAR(255),
    folder_key VARCHAR(255),
    uidvalidity BIGINT,
    imap_uid BIGINT,
    internal_timestamp TIMESTAMPTZ NOT NULL,
    direction VARCHAR(24) NOT NULL DEFAULT 'unknown',
    is_spam BOOLEAN NOT NULL DEFAULT FALSE,
    is_trash BOOLEAN NOT NULL DEFAULT FALSE,
    is_unread BOOLEAN NOT NULL DEFAULT FALSE,
    spf_result VARCHAR(24) NOT NULL DEFAULT 'unavailable',
    dkim_result VARCHAR(24) NOT NULL DEFAULT 'unavailable',
    dmarc_result VARCHAR(24) NOT NULL DEFAULT 'unavailable',
    auth_trust_status VARCHAR(24) NOT NULL DEFAULT 'unknown',
    recipient_count INTEGER NOT NULL DEFAULT 0,
    sender_key_id VARCHAR(64),
    sender_domain_key_id VARCHAR(64),
    encrypted_metadata TEXT NOT NULL,
    payload_bytes INTEGER NOT NULL DEFAULT 0,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_mb_meta_dir CHECK (direction IN ('inbound', 'outbound', 'self', 'mailing_list', 'unknown')),
    CONSTRAINT chk_mb_meta_trust CHECK (auth_trust_status IN ('header_observed', 'unverified', 'unavailable', 'unknown')),
    CONSTRAINT uq_mb_meta_conn_msg UNIQUE (connection_id, provider_message_id),
    CONSTRAINT fk_mb_meta_conn_user_prov
        FOREIGN KEY (connection_id, user_id, provider)
        REFERENCES public.mailbox_connections(id, user_id, provider)
        ON DELETE CASCADE,
    CONSTRAINT fk_mb_meta_job_prov
        FOREIGN KEY (job_id, user_id, connection_id, provider)
        REFERENCES public.mailbox_ingestion_jobs(id, user_id, connection_id, provider)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_mb_meta_conn_ts ON public.mailbox_message_metadata(user_id, connection_id, internal_timestamp ASC, id ASC);
CREATE INDEX IF NOT EXISTS idx_mb_meta_expires ON public.mailbox_message_metadata(expires_at);

-- 7. Strict RLS + Privilege Revocation
ALTER TABLE public.mailbox_connections ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.mailbox_registry ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.mailbox_oauth_transactions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.mailbox_ingestion_consents ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.mailbox_ingestion_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.mailbox_message_metadata ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.mailbox_connections FROM PUBLIC;
REVOKE ALL ON TABLE public.mailbox_registry FROM PUBLIC;
REVOKE ALL ON TABLE public.mailbox_oauth_transactions FROM PUBLIC;
REVOKE ALL ON TABLE public.mailbox_ingestion_consents FROM PUBLIC;
REVOKE ALL ON TABLE public.mailbox_ingestion_jobs FROM PUBLIC;
REVOKE ALL ON TABLE public.mailbox_message_metadata FROM PUBLIC;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
        REVOKE ALL ON TABLE public.mailbox_connections FROM anon;
        REVOKE ALL ON TABLE public.mailbox_registry FROM anon;
        REVOKE ALL ON TABLE public.mailbox_oauth_transactions FROM anon;
        REVOKE ALL ON TABLE public.mailbox_ingestion_consents FROM anon;
        REVOKE ALL ON TABLE public.mailbox_ingestion_jobs FROM anon;
        REVOKE ALL ON TABLE public.mailbox_message_metadata FROM anon;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
        REVOKE ALL ON TABLE public.mailbox_connections FROM authenticated;
        REVOKE ALL ON TABLE public.mailbox_registry FROM authenticated;
        REVOKE ALL ON TABLE public.mailbox_oauth_transactions FROM authenticated;
        REVOKE ALL ON TABLE public.mailbox_ingestion_consents FROM authenticated;
        REVOKE ALL ON TABLE public.mailbox_ingestion_jobs FROM authenticated;
        REVOKE ALL ON TABLE public.mailbox_message_metadata FROM authenticated;
    END IF;

    DROP POLICY IF EXISTS "Service role full access on mailbox_connections" ON public.mailbox_connections;
    DROP POLICY IF EXISTS "Service role full access on mailbox_registry" ON public.mailbox_registry;
    DROP POLICY IF EXISTS "Service role full access on mailbox_oauth_transactions" ON public.mailbox_oauth_transactions;
    DROP POLICY IF EXISTS "Service role full access on mailbox_ingestion_consents" ON public.mailbox_ingestion_consents;
    DROP POLICY IF EXISTS "Service role full access on mailbox_ingestion_jobs" ON public.mailbox_ingestion_jobs;
    DROP POLICY IF EXISTS "Service role full access on mailbox_message_metadata" ON public.mailbox_message_metadata;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'service_role') THEN
        CREATE POLICY "Service role full access on mailbox_connections"
            ON public.mailbox_connections FOR ALL TO service_role USING (true) WITH CHECK (true);
        CREATE POLICY "Service role full access on mailbox_registry"
            ON public.mailbox_registry FOR ALL TO service_role USING (true) WITH CHECK (true);
        CREATE POLICY "Service role full access on mailbox_oauth_transactions"
            ON public.mailbox_oauth_transactions FOR ALL TO service_role USING (true) WITH CHECK (true);
        CREATE POLICY "Service role full access on mailbox_ingestion_consents"
            ON public.mailbox_ingestion_consents FOR ALL TO service_role USING (true) WITH CHECK (true);
        CREATE POLICY "Service role full access on mailbox_ingestion_jobs"
            ON public.mailbox_ingestion_jobs FOR ALL TO service_role USING (true) WITH CHECK (true);
        CREATE POLICY "Service role full access on mailbox_message_metadata"
            ON public.mailbox_message_metadata FOR ALL TO service_role USING (true) WITH CHECK (true);
    END IF;
END $$;
