-- ==============================================================================
-- Migration: 007_gmail_mailbox_ingestion.sql
-- Description: Resumable, privacy-first Gmail metadata ingestion schema.
--              Enforces database-level tenant & connection ownership via
--              composite foreign keys across gmail_connections ->
--              gmail_ingestion_consents -> gmail_ingestion_jobs ->
--              gmail_ingestion_checkpoints / gmail_message_metadata.
--              Enforces a maximum 30-day pilot retention deadline and RLS.
-- ==============================================================================

-- 0. Add composite uniqueness on gmail_connections(id, user_id) so downstream
--    ingestion tables can enforce connection-to-user ownership in PostgreSQL.
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'uq_gmail_connections_id_user'
          AND conrelid = 'public.gmail_connections'::regclass
    ) THEN
        ALTER TABLE public.gmail_connections
            ADD CONSTRAINT uq_gmail_connections_id_user UNIQUE (id, user_id);
    END IF;
END $$;

-- 1. Explicit Mailbox Analysis Consent (separate from Gmail OAuth connection consent)
CREATE TABLE IF NOT EXISTS public.gmail_ingestion_consents (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES public.user_profiles(user_id) ON DELETE CASCADE,
    connection_id UUID NOT NULL,
    gmail_address VARCHAR(255) NOT NULL,
    consent_version VARCHAR(32) NOT NULL DEFAULT 'v1.0-metadata-only',
    approved_scope VARCHAR(255) NOT NULL DEFAULT 'gmail.readonly:metadata-only',
    pilot_tier VARCHAR(32) NOT NULL DEFAULT 'developer_pilot_100',
    full_mailbox_confirmed BOOLEAN NOT NULL DEFAULT FALSE,
    retention_days INTEGER NOT NULL DEFAULT 30,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    granted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    withdrawn_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_gmail_ingestion_consent_user_conn UNIQUE (user_id, connection_id),
    CONSTRAINT uq_gmail_ingestion_consents_composite UNIQUE (id, user_id, connection_id),
    CONSTRAINT chk_gmail_ingestion_retention_days CHECK (retention_days >= 1 AND retention_days <= 30),
    CONSTRAINT fk_gmail_ing_consents_conn_user
        FOREIGN KEY (connection_id, user_id)
        REFERENCES public.gmail_connections(id, user_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_gmail_ing_consents_user_id ON public.gmail_ingestion_consents(user_id);

-- 2. Resumable Ingestion Jobs with Atomic Leases & Monotonic Fencing Epochs
CREATE TABLE IF NOT EXISTS public.gmail_ingestion_jobs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES public.user_profiles(user_id) ON DELETE CASCADE,
    connection_id UUID NOT NULL,
    consent_id UUID NOT NULL,
    gmail_address VARCHAR(255) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'not_started',
    pilot_limit INTEGER NOT NULL DEFAULT 100,
    full_mailbox_approved BOOLEAN NOT NULL DEFAULT FALSE,
    estimated_mailbox_total INTEGER,
    latest_history_id VARCHAR(64),
    next_page_token_encrypted TEXT,
    discovery_completed BOOLEAN NOT NULL DEFAULT FALSE,
    unique_discovered_count INTEGER NOT NULL DEFAULT 0,
    processed_count INTEGER NOT NULL DEFAULT 0,
    skipped_count INTEGER NOT NULL DEFAULT 0,
    failed_count INTEGER NOT NULL DEFAULT 0,
    storage_bytes_used BIGINT NOT NULL DEFAULT 0,
    retry_after_at TIMESTAMPTZ,
    last_checkpoint_at TIMESTAMPTZ,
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
    CONSTRAINT uq_gmail_ingestion_job_composite UNIQUE (id, user_id, connection_id),
    CONSTRAINT chk_gmail_ingestion_pilot_limit CHECK (pilot_limit >= 1 AND pilot_limit <= 100),
    CONSTRAINT chk_gmail_ingestion_job_status CHECK (
        status IN (
            'not_started',
            'queued',
            'running',
            'paused',
            'rate_limited',
            'reauth_required',
            'interrupted',
            'completed',
            'failed',
            'cancelled'
        )
    ),
    CONSTRAINT fk_gmail_ing_jobs_conn_user
        FOREIGN KEY (connection_id, user_id)
        REFERENCES public.gmail_connections(id, user_id)
        ON DELETE CASCADE,
    CONSTRAINT fk_gmail_ing_jobs_consent_composite
        FOREIGN KEY (consent_id, user_id, connection_id)
        REFERENCES public.gmail_ingestion_consents(id, user_id, connection_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_gmail_ing_jobs_user_conn ON public.gmail_ingestion_jobs(user_id, connection_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_gmail_ing_jobs_status ON public.gmail_ingestion_jobs(status);

-- 3. Discovered Message Checkpoints (Deduplicated per connection_id + gmail_message_id)
CREATE TABLE IF NOT EXISTS public.gmail_ingestion_checkpoints (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    job_id UUID NOT NULL,
    user_id UUID NOT NULL,
    connection_id UUID NOT NULL,
    gmail_message_id VARCHAR(128) NOT NULL,
    gmail_thread_id VARCHAR(128),
    status VARCHAR(32) NOT NULL DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0,
    last_error_code VARCHAR(64),
    discovered_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    processed_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ NOT NULL DEFAULT (NOW() + INTERVAL '30 days'),
    CONSTRAINT uq_gmail_ing_cp_conn_msg UNIQUE (connection_id, gmail_message_id),
    CONSTRAINT chk_gmail_ing_cp_status CHECK (
        status IN ('pending', 'processed', 'skipped', 'failed', 'deleted_upstream')
    ),
    CONSTRAINT fk_gmail_ing_cp_job_composite
        FOREIGN KEY (job_id, user_id, connection_id)
        REFERENCES public.gmail_ingestion_jobs(id, user_id, connection_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_gmail_ing_cp_job_status ON public.gmail_ingestion_checkpoints(job_id, status, discovered_at ASC);
CREATE INDEX IF NOT EXISTS idx_gmail_ing_cp_expires_at ON public.gmail_ingestion_checkpoints(expires_at);

-- 4. Encrypted Metadata-Only Persistence (Subject/Body/Snippets/Attachments NEVER Stored)
CREATE TABLE IF NOT EXISTS public.gmail_message_metadata (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES public.user_profiles(user_id) ON DELETE CASCADE,
    connection_id UUID NOT NULL,
    job_id UUID NOT NULL,
    gmail_message_id VARCHAR(128) NOT NULL,
    gmail_thread_id VARCHAR(128) NOT NULL,
    internal_timestamp TIMESTAMPTZ NOT NULL,
    direction VARCHAR(24) NOT NULL DEFAULT 'unknown',
    is_spam BOOLEAN NOT NULL DEFAULT FALSE,
    is_trash BOOLEAN NOT NULL DEFAULT FALSE,
    is_unread BOOLEAN NOT NULL DEFAULT FALSE,
    spf_result VARCHAR(24) NOT NULL DEFAULT 'unknown',
    dkim_result VARCHAR(24) NOT NULL DEFAULT 'unknown',
    dmarc_result VARCHAR(24) NOT NULL DEFAULT 'unknown',
    auth_trust_status VARCHAR(32) NOT NULL DEFAULT 'unverified',
    recipient_count INTEGER NOT NULL DEFAULT 0,
    sender_key_id VARCHAR(64),
    sender_domain_key_id VARCHAR(64),
    encrypted_metadata TEXT NOT NULL,
    payload_bytes INTEGER NOT NULL DEFAULT 0,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_gmail_msg_meta_conn_msg UNIQUE (connection_id, gmail_message_id),
    CONSTRAINT chk_gmail_msg_meta_direction CHECK (
        direction IN ('inbound', 'outbound', 'self', 'mailing_list', 'unknown')
    ),
    CONSTRAINT chk_gmail_msg_meta_trust CHECK (
        auth_trust_status IN ('header_observed', 'unverified', 'unknown')
    ),
    CONSTRAINT fk_gmail_msg_meta_conn_user
        FOREIGN KEY (connection_id, user_id)
        REFERENCES public.gmail_connections(id, user_id)
        ON DELETE CASCADE,
    CONSTRAINT fk_gmail_msg_meta_job_composite
        FOREIGN KEY (job_id, user_id, connection_id)
        REFERENCES public.gmail_ingestion_jobs(id, user_id, connection_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_gmail_msg_meta_user_ts ON public.gmail_message_metadata(user_id, internal_timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_gmail_msg_meta_expires_at ON public.gmail_message_metadata(expires_at);
CREATE INDEX IF NOT EXISTS idx_gmail_msg_meta_sender_key ON public.gmail_message_metadata(user_id, sender_key_id);

-- ==============================================================================
-- Row-Level Security (RLS) & Privilege Revocation
-- Sensitive Gmail ingestion tables must NEVER be readable via Supabase anon/authenticated.
-- ==============================================================================
ALTER TABLE public.gmail_ingestion_consents ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.gmail_ingestion_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.gmail_ingestion_checkpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.gmail_message_metadata ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.gmail_ingestion_consents FROM PUBLIC;
REVOKE ALL ON TABLE public.gmail_ingestion_jobs FROM PUBLIC;
REVOKE ALL ON TABLE public.gmail_ingestion_checkpoints FROM PUBLIC;
REVOKE ALL ON TABLE public.gmail_message_metadata FROM PUBLIC;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
        REVOKE ALL ON TABLE public.gmail_ingestion_consents FROM anon;
        REVOKE ALL ON TABLE public.gmail_ingestion_jobs FROM anon;
        REVOKE ALL ON TABLE public.gmail_ingestion_checkpoints FROM anon;
        REVOKE ALL ON TABLE public.gmail_message_metadata FROM anon;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
        REVOKE ALL ON TABLE public.gmail_ingestion_consents FROM authenticated;
        REVOKE ALL ON TABLE public.gmail_ingestion_jobs FROM authenticated;
        REVOKE ALL ON TABLE public.gmail_ingestion_checkpoints FROM authenticated;
        REVOKE ALL ON TABLE public.gmail_message_metadata FROM authenticated;
    END IF;

    DROP POLICY IF EXISTS "Service role full access on gmail_ingestion_consents" ON public.gmail_ingestion_consents;
    DROP POLICY IF EXISTS "Service role full access on gmail_ingestion_jobs" ON public.gmail_ingestion_jobs;
    DROP POLICY IF EXISTS "Service role full access on gmail_ingestion_checkpoints" ON public.gmail_ingestion_checkpoints;
    DROP POLICY IF EXISTS "Service role full access on gmail_message_metadata" ON public.gmail_message_metadata;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'service_role') THEN
        CREATE POLICY "Service role full access on gmail_ingestion_consents"
            ON public.gmail_ingestion_consents FOR ALL TO service_role USING (true) WITH CHECK (true);
        CREATE POLICY "Service role full access on gmail_ingestion_jobs"
            ON public.gmail_ingestion_jobs FOR ALL TO service_role USING (true) WITH CHECK (true);
        CREATE POLICY "Service role full access on gmail_ingestion_checkpoints"
            ON public.gmail_ingestion_checkpoints FOR ALL TO service_role USING (true) WITH CHECK (true);
        CREATE POLICY "Service role full access on gmail_message_metadata"
            ON public.gmail_message_metadata FOR ALL TO service_role USING (true) WITH CHECK (true);
    END IF;
END $$;
