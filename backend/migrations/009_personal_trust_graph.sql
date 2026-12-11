-- ==============================================================================
-- Migration: 009_personal_trust_graph.sql
-- Execution Order: Sequential after 008_universal_mailbox_connector.sql
--                  (depends on public.mailbox_registry).
-- Description: Phase 2 Personal Trust Graph tables:
--              ptg_consents, ptg_generations, ptg_jobs, ptg_nodes, ptg_edges,
--              and temporary generation-scoped ptg_seen_markers.
--              Enforces database-level user/mailbox/provider/consent FKs,
--              source-derived retention deadlines, RLS, and privilege revocation.
-- ==============================================================================

-- Defensive dependency guard preventing accidental out-of-order execution
DO $$
BEGIN
    IF to_regclass('public.mailbox_registry') IS NULL THEN
        RAISE EXCEPTION 'Migration 009_personal_trust_graph.sql requires 008_universal_mailbox_connector.sql (public.mailbox_registry must exist first).';
    END IF;
END $$;

-- 1. Graph-Specific Explicit User Consent
CREATE TABLE IF NOT EXISTS public.ptg_consents (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES public.user_profiles(user_id) ON DELETE CASCADE,
    connection_id UUID NOT NULL,
    provider VARCHAR(32) NOT NULL DEFAULT 'google',
    consent_version VARCHAR(32) NOT NULL DEFAULT 'v1.0-ptg',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    granted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    withdrawn_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_ptg_consents_user_conn UNIQUE (user_id, connection_id),
    CONSTRAINT uq_ptg_consents_composite UNIQUE (id, user_id, connection_id, provider),
    CONSTRAINT fk_ptg_consents_mailbox_reg
        FOREIGN KEY (connection_id, user_id, provider)
        REFERENCES public.mailbox_registry(connection_id, user_id, provider)
        ON DELETE CASCADE
);

-- 2. Atomic Graph Generations (consistent source dataset snapshots, bound to consent + mailbox)
CREATE TABLE IF NOT EXISTS public.ptg_generations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES public.user_profiles(user_id) ON DELETE CASCADE,
    connection_id UUID NOT NULL,
    consent_id UUID NOT NULL,
    provider VARCHAR(32) NOT NULL DEFAULT 'google',
    status VARCHAR(24) NOT NULL DEFAULT 'building',
    source_message_count INTEGER NOT NULL DEFAULT 0,
    source_revision_hash VARCHAR(64),
    node_count INTEGER NOT NULL DEFAULT 0,
    edge_count INTEGER NOT NULL DEFAULT 0,
    min_source_expires_at TIMESTAMPTZ,
    max_source_expires_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ,
    built_at TIMESTAMPTZ,
    invalidated_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_ptg_gen_status CHECK (status IN ('building', 'ready', 'invalidated', 'deleted')),
    CONSTRAINT uq_ptg_generations_composite UNIQUE (id, user_id, connection_id),
    CONSTRAINT fk_ptg_gen_mailbox_reg
        FOREIGN KEY (connection_id, user_id, provider)
        REFERENCES public.mailbox_registry(connection_id, user_id, provider)
        ON DELETE CASCADE,
    CONSTRAINT fk_ptg_gen_consent
        FOREIGN KEY (consent_id, user_id, connection_id, provider)
        REFERENCES public.ptg_consents(id, user_id, connection_id, provider)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_ptg_gen_user_conn_status
    ON public.ptg_generations(user_id, connection_id, status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_ptg_gen_expires_at
    ON public.ptg_generations(expires_at);

-- 3. Resumable Graph Construction Jobs
CREATE TABLE IF NOT EXISTS public.ptg_jobs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES public.user_profiles(user_id) ON DELETE CASCADE,
    connection_id UUID NOT NULL,
    consent_id UUID NOT NULL,
    generation_id UUID NOT NULL,
    provider VARCHAR(32) NOT NULL DEFAULT 'google',
    status VARCHAR(24) NOT NULL DEFAULT 'queued',
    last_cursor_ts TIMESTAMPTZ,
    last_cursor_id UUID,
    processed_messages INTEGER NOT NULL DEFAULT 0,
    total_source_messages INTEGER NOT NULL DEFAULT 0,
    error_count INTEGER NOT NULL DEFAULT 0,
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
    CONSTRAINT chk_ptg_job_status CHECK (
        status IN ('queued', 'running', 'paused', 'completed', 'failed', 'cancelled')
    ),
    CONSTRAINT fk_ptg_jobs_consent
        FOREIGN KEY (consent_id, user_id, connection_id, provider)
        REFERENCES public.ptg_consents(id, user_id, connection_id, provider)
        ON DELETE CASCADE,
    CONSTRAINT fk_ptg_jobs_generation
        FOREIGN KEY (generation_id, user_id, connection_id)
        REFERENCES public.ptg_generations(id, user_id, connection_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_ptg_jobs_user_conn
    ON public.ptg_jobs(user_id, connection_id, created_at DESC);

-- 4. Personal Trust Graph Nodes (Encrypted labels + HMAC-keyed IDs, NO trust scores)
CREATE TABLE IF NOT EXISTS public.ptg_nodes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL,
    connection_id UUID NOT NULL,
    generation_id UUID NOT NULL,
    node_type VARCHAR(24) NOT NULL,
    entity_key_id VARCHAR(64) NOT NULL,
    encrypted_label TEXT NOT NULL,
    domain_key_id VARCHAR(64),
    registrable_domain_key_id VARCHAR(64),
    resolution_method VARCHAR(48) NOT NULL,
    resolution_evidence VARCHAR(24) NOT NULL,
    uncertainty_level VARCHAR(24) NOT NULL DEFAULT 'low',
    is_public_provider BOOLEAN NOT NULL DEFAULT FALSE,
    is_mailing_list BOOLEAN NOT NULL DEFAULT FALSE,
    first_seen_at TIMESTAMPTZ,
    last_seen_at TIMESTAMPTZ,
    incoming_count INTEGER NOT NULL DEFAULT 0,
    outgoing_count INTEGER NOT NULL DEFAULT 0,
    unique_thread_count INTEGER NOT NULL DEFAULT 0,
    active_days_count INTEGER NOT NULL DEFAULT 0,
    spam_count INTEGER NOT NULL DEFAULT 0,
    trash_count INTEGER NOT NULL DEFAULT 0,
    spf_pass_count INTEGER NOT NULL DEFAULT 0,
    spf_fail_count INTEGER NOT NULL DEFAULT 0,
    spf_unknown_count INTEGER NOT NULL DEFAULT 0,
    dkim_pass_count INTEGER NOT NULL DEFAULT 0,
    dkim_fail_count INTEGER NOT NULL DEFAULT 0,
    dkim_unknown_count INTEGER NOT NULL DEFAULT 0,
    dmarc_pass_count INTEGER NOT NULL DEFAULT 0,
    dmarc_fail_count INTEGER NOT NULL DEFAULT 0,
    dmarc_unknown_count INTEGER NOT NULL DEFAULT 0,
    reply_to_mismatch_count INTEGER NOT NULL DEFAULT 0,
    bidirectional BOOLEAN NOT NULL DEFAULT FALSE,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_ptg_node_type CHECK (
        node_type IN ('ACCOUNT', 'EMAIL_IDENTITY', 'DOMAIN', 'ORGANISATION')
    ),
    CONSTRAINT chk_ptg_node_evidence CHECK (
        resolution_evidence IN ('observed', 'inferred', 'verified')
    ),
    CONSTRAINT chk_ptg_node_uncertainty CHECK (
        uncertainty_level IN ('low', 'medium', 'high')
    ),
    CONSTRAINT uq_ptg_nodes_gen_key UNIQUE (generation_id, node_type, entity_key_id),
    CONSTRAINT uq_ptg_nodes_composite UNIQUE (id, user_id, connection_id, generation_id),
    CONSTRAINT fk_ptg_nodes_gen
        FOREIGN KEY (generation_id, user_id, connection_id)
        REFERENCES public.ptg_generations(id, user_id, connection_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_ptg_nodes_gen_type
    ON public.ptg_nodes(generation_id, node_type, incoming_count DESC, outgoing_count DESC);
CREATE INDEX IF NOT EXISTS idx_ptg_nodes_user_expires
    ON public.ptg_nodes(user_id, expires_at);

-- 5. Personal Trust Graph Edges (Composite cross-tenant/cross-generation FK protection)
CREATE TABLE IF NOT EXISTS public.ptg_edges (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL,
    connection_id UUID NOT NULL,
    generation_id UUID NOT NULL,
    source_node_id UUID NOT NULL,
    target_node_id UUID NOT NULL,
    edge_type VARCHAR(32) NOT NULL,
    resolution_method VARCHAR(48) NOT NULL,
    resolution_evidence VARCHAR(24) NOT NULL,
    uncertainty_level VARCHAR(24) NOT NULL DEFAULT 'low',
    first_seen_at TIMESTAMPTZ,
    last_seen_at TIMESTAMPTZ,
    message_count INTEGER NOT NULL DEFAULT 0,
    incoming_count INTEGER NOT NULL DEFAULT 0,
    outgoing_count INTEGER NOT NULL DEFAULT 0,
    unique_thread_count INTEGER NOT NULL DEFAULT 0,
    active_days_count INTEGER NOT NULL DEFAULT 0,
    spam_count INTEGER NOT NULL DEFAULT 0,
    trash_count INTEGER NOT NULL DEFAULT 0,
    spf_pass_count INTEGER NOT NULL DEFAULT 0,
    spf_fail_count INTEGER NOT NULL DEFAULT 0,
    spf_unknown_count INTEGER NOT NULL DEFAULT 0,
    dkim_pass_count INTEGER NOT NULL DEFAULT 0,
    dkim_fail_count INTEGER NOT NULL DEFAULT 0,
    dkim_unknown_count INTEGER NOT NULL DEFAULT 0,
    dmarc_pass_count INTEGER NOT NULL DEFAULT 0,
    dmarc_fail_count INTEGER NOT NULL DEFAULT 0,
    dmarc_unknown_count INTEGER NOT NULL DEFAULT 0,
    reply_to_mismatch_count INTEGER NOT NULL DEFAULT 0,
    bidirectional BOOLEAN NOT NULL DEFAULT FALSE,
    provenance_encrypted TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_ptg_edge_type CHECK (
        edge_type IN (
            'COMMUNICATED_WITH',
            'SENT_TO',
            'RECEIVED_FROM',
            'BELONGS_TO_DOMAIN',
            'DOMAIN_ASSOCIATED_WITH',
            'OBSERVED_REPLY_TO',
            'OBSERVED_ALIAS',
            'VERIFIED_ALIAS_OF'
        )
    ),
    CONSTRAINT chk_ptg_edge_evidence CHECK (
        resolution_evidence IN ('observed', 'inferred', 'verified')
    ),
    CONSTRAINT uq_ptg_edges_gen_rel UNIQUE (generation_id, source_node_id, target_node_id, edge_type),
    CONSTRAINT fk_ptg_edges_gen
        FOREIGN KEY (generation_id, user_id, connection_id)
        REFERENCES public.ptg_generations(id, user_id, connection_id)
        ON DELETE CASCADE,
    CONSTRAINT fk_ptg_edges_src
        FOREIGN KEY (source_node_id, user_id, connection_id, generation_id)
        REFERENCES public.ptg_nodes(id, user_id, connection_id, generation_id)
        ON DELETE CASCADE,
    CONSTRAINT fk_ptg_edges_tgt
        FOREIGN KEY (target_node_id, user_id, connection_id, generation_id)
        REFERENCES public.ptg_nodes(id, user_id, connection_id, generation_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_ptg_edges_gen_msg
    ON public.ptg_edges(generation_id, message_count DESC);
CREATE INDEX IF NOT EXISTS idx_ptg_edges_src_tgt
    ON public.ptg_edges(source_node_id, target_node_id);
CREATE INDEX IF NOT EXISTS idx_ptg_edges_user_expires
    ON public.ptg_edges(user_id, expires_at);

-- 6. Generation-Scoped Deduplication Markers (Purged on finalization/expiry/deletion)
CREATE TABLE IF NOT EXISTS public.ptg_seen_markers (
    generation_id UUID NOT NULL,
    user_id UUID NOT NULL,
    connection_id UUID NOT NULL,
    scope_type VARCHAR(16) NOT NULL,
    owner_key VARCHAR(128) NOT NULL,
    marker_type VARCHAR(16) NOT NULL,
    marker_hash VARCHAR(64) NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (generation_id, scope_type, owner_key, marker_type, marker_hash),
    CONSTRAINT chk_ptg_marker_scope CHECK (scope_type IN ('node', 'edge')),
    CONSTRAINT chk_ptg_marker_type CHECK (marker_type IN ('msg', 'thread', 'day')),
    CONSTRAINT fk_ptg_markers_gen
        FOREIGN KEY (generation_id, user_id, connection_id)
        REFERENCES public.ptg_generations(id, user_id, connection_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_ptg_markers_expires
    ON public.ptg_seen_markers(expires_at);

-- 7. Strict RLS + Privilege Revocation
ALTER TABLE public.ptg_consents ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ptg_generations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ptg_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ptg_nodes ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ptg_edges ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ptg_seen_markers ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.ptg_consents FROM PUBLIC;
REVOKE ALL ON TABLE public.ptg_generations FROM PUBLIC;
REVOKE ALL ON TABLE public.ptg_jobs FROM PUBLIC;
REVOKE ALL ON TABLE public.ptg_nodes FROM PUBLIC;
REVOKE ALL ON TABLE public.ptg_edges FROM PUBLIC;
REVOKE ALL ON TABLE public.ptg_seen_markers FROM PUBLIC;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
        REVOKE ALL ON TABLE public.ptg_consents FROM anon;
        REVOKE ALL ON TABLE public.ptg_generations FROM anon;
        REVOKE ALL ON TABLE public.ptg_jobs FROM anon;
        REVOKE ALL ON TABLE public.ptg_nodes FROM anon;
        REVOKE ALL ON TABLE public.ptg_edges FROM anon;
        REVOKE ALL ON TABLE public.ptg_seen_markers FROM anon;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
        REVOKE ALL ON TABLE public.ptg_consents FROM authenticated;
        REVOKE ALL ON TABLE public.ptg_generations FROM authenticated;
        REVOKE ALL ON TABLE public.ptg_jobs FROM authenticated;
        REVOKE ALL ON TABLE public.ptg_nodes FROM authenticated;
        REVOKE ALL ON TABLE public.ptg_edges FROM authenticated;
        REVOKE ALL ON TABLE public.ptg_seen_markers FROM authenticated;
    END IF;

    DROP POLICY IF EXISTS "Service role full access on ptg_consents" ON public.ptg_consents;
    DROP POLICY IF EXISTS "Service role full access on ptg_generations" ON public.ptg_generations;
    DROP POLICY IF EXISTS "Service role full access on ptg_jobs" ON public.ptg_jobs;
    DROP POLICY IF EXISTS "Service role full access on ptg_nodes" ON public.ptg_nodes;
    DROP POLICY IF EXISTS "Service role full access on ptg_edges" ON public.ptg_edges;
    DROP POLICY IF EXISTS "Service role full access on ptg_seen_markers" ON public.ptg_seen_markers;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'service_role') THEN
        CREATE POLICY "Service role full access on ptg_consents"
            ON public.ptg_consents FOR ALL TO service_role USING (true) WITH CHECK (true);
        CREATE POLICY "Service role full access on ptg_generations"
            ON public.ptg_generations FOR ALL TO service_role USING (true) WITH CHECK (true);
        CREATE POLICY "Service role full access on ptg_jobs"
            ON public.ptg_jobs FOR ALL TO service_role USING (true) WITH CHECK (true);
        CREATE POLICY "Service role full access on ptg_nodes"
            ON public.ptg_nodes FOR ALL TO service_role USING (true) WITH CHECK (true);
        CREATE POLICY "Service role full access on ptg_edges"
            ON public.ptg_edges FOR ALL TO service_role USING (true) WITH CHECK (true);
        CREATE POLICY "Service role full access on ptg_seen_markers"
            ON public.ptg_seen_markers FOR ALL TO service_role USING (true) WITH CHECK (true);
    END IF;
END $$;
