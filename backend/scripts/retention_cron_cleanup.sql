-- ==============================================================================
-- Cyclops 15-Minute Retention Cleanup Cron Replacement (Supabase pg_cron)
-- Target Job Name: cyclops-gmail-retention-cleanup
-- Execution Order: Apply AFTER 008_universal_mailbox_connector.sql and
--                  009_personal_trust_graph.sql.
-- ==============================================================================

DO $$
DECLARE
    v_job RECORD;
BEGIN
    -- Replace any existing schedule(s) without creating duplicate jobs.
    FOR v_job IN
        SELECT jobid
        FROM cron.job
        WHERE jobname IN ('cyclops-gmail-retention-cleanup', 'cyclops_15min_retention_cleanup')
    LOOP
        PERFORM cron.unschedule(v_job.jobid);
    END LOOP;
END $$;

SELECT cron.schedule(
    'cyclops-gmail-retention-cleanup',
    '*/15 * * * *',
    $cron$
    DO $$
    BEGIN
        -- 1. Purge expired single-use OAuth PKCE/state transactions (006 & 008)
        DELETE FROM public.gmail_oauth_transactions
        WHERE expires_at <= NOW();

        DELETE FROM public.mailbox_oauth_transactions
        WHERE expires_at <= NOW();

        -- 2. Fence non-terminal Gmail ingestion jobs whose checkpoints have all expired (007)
        --    before deleting those checkpoints so stale workers cannot recreate deleted rows.
        UPDATE public.gmail_ingestion_jobs j
        SET status = 'cancelled',
            lease_token = NULL,
            lease_expires_at = NULL,
            lease_epoch = j.lease_epoch + 1,
            cancelled_at = COALESCE(j.cancelled_at, NOW()),
            last_error_code = COALESCE(j.last_error_code, 'retention_checkpoints_expired'),
            updated_at = NOW()
        WHERE j.status IN (
            'not_started', 'queued', 'running', 'paused',
            'rate_limited', 'reauth_required', 'interrupted'
        )
          AND EXISTS (
              SELECT 1
              FROM public.gmail_ingestion_checkpoints c
              WHERE c.job_id = j.id
                AND c.expires_at <= NOW()
          )
          AND NOT EXISTS (
              SELECT 1
              FROM public.gmail_ingestion_checkpoints c
              WHERE c.job_id = j.id
                AND c.expires_at > NOW()
          );

        -- 3. Purge expired Gmail metadata and checkpoints (007)
        DELETE FROM public.gmail_message_metadata
        WHERE expires_at <= NOW();

        DELETE FROM public.gmail_ingestion_checkpoints
        WHERE expires_at <= NOW();

        -- 4. Purge expired Universal Mailbox metadata (008)
        DELETE FROM public.mailbox_message_metadata
        WHERE expires_at <= NOW();

        -- 5a. Fence active PTG workers BEFORE deleting expired/invalidated/inconsistent generations (009)
        UPDATE public.ptg_jobs j
        SET status = 'cancelled',
            lease_token = NULL,
            lease_expires_at = NULL,
            lease_epoch = j.lease_epoch + 1,
            cancelled_at = COALESCE(j.cancelled_at, NOW()),
            last_error_code = COALESCE(j.last_error_code, 'retention_expired_or_invalidated'),
            updated_at = NOW()
        FROM public.ptg_generations g
        WHERE j.generation_id = g.id
          AND j.status IN ('queued', 'running', 'paused')
          AND (
              (g.expires_at IS NOT NULL AND g.expires_at <= NOW())
              OR g.status IN ('invalidated', 'deleted')
              OR EXISTS (
                  SELECT 1 FROM public.ptg_nodes n
                  WHERE n.generation_id = g.id AND n.expires_at <= NOW()
              )
              OR EXISTS (
                  SELECT 1 FROM public.ptg_edges e
                  WHERE e.generation_id = g.id AND e.expires_at <= NOW()
              )
          );

        -- 5b. Purge expired, invalidated, partial, or source-divergent PTG generations (009)
        --     Cascades strictly downward to ptg_jobs, ptg_nodes, ptg_edges, ptg_seen_markers;
        --     never touches valid source mailbox metadata.
        DELETE FROM public.ptg_generations g
        WHERE (g.expires_at IS NOT NULL AND g.expires_at <= NOW())
           OR g.status IN ('invalidated', 'deleted')
           OR EXISTS (
               SELECT 1 FROM public.ptg_nodes n
               WHERE n.generation_id = g.id AND n.expires_at <= NOW()
           )
           OR EXISTS (
               SELECT 1 FROM public.ptg_edges e
               WHERE e.generation_id = g.id AND e.expires_at <= NOW()
           )
           OR (
               g.status = 'ready'
               AND EXISTS (
                   SELECT 1 FROM public.mailbox_registry r
                   WHERE r.connection_id = g.connection_id
                     AND r.source_table = 'gmail_connections'
               )
               AND g.source_message_count <> (
                   SELECT COUNT(*) FROM public.gmail_message_metadata gm
                   WHERE gm.user_id = g.user_id
                     AND gm.connection_id = g.connection_id
                     AND gm.expires_at > NOW()
               )
           )
           OR (
               g.status = 'ready'
               AND EXISTS (
                   SELECT 1 FROM public.mailbox_registry r
                   WHERE r.connection_id = g.connection_id
                     AND r.source_table = 'mailbox_connections'
               )
               AND g.source_message_count <> (
                   SELECT COUNT(*) FROM public.mailbox_message_metadata mm
                   WHERE mm.user_id = g.user_id
                     AND mm.connection_id = g.connection_id
                     AND mm.expires_at > NOW()
               )
           );

        -- 5c. Clean expired derived PTG rows & markers belonging to non-building generations
        DELETE FROM public.ptg_seen_markers sm
        WHERE sm.expires_at <= NOW()
           OR EXISTS (
               SELECT 1 FROM public.ptg_generations g
               WHERE g.id = sm.generation_id AND g.status <> 'building'
           );

        DELETE FROM public.ptg_edges
        WHERE expires_at <= NOW();

        DELETE FROM public.ptg_nodes
        WHERE expires_at <= NOW();

        -- 6. Purge obsolete terminal ingestion & PTG jobs ONLY after 30 days AND
        --    ONLY when zero associated metadata or checkpoint rows remain (ON DELETE CASCADE safety).
        DELETE FROM public.gmail_ingestion_jobs j
        WHERE j.status IN ('completed', 'failed', 'cancelled')
          AND j.updated_at <= NOW() - INTERVAL '30 days'
          AND NOT EXISTS (
              SELECT 1 FROM public.gmail_message_metadata m WHERE m.job_id = j.id
          )
          AND NOT EXISTS (
              SELECT 1 FROM public.gmail_ingestion_checkpoints c WHERE c.job_id = j.id
          );

        DELETE FROM public.mailbox_ingestion_jobs j
        WHERE j.status IN ('completed', 'failed', 'cancelled')
          AND j.updated_at <= NOW() - INTERVAL '30 days'
          AND NOT EXISTS (
              SELECT 1 FROM public.mailbox_message_metadata m WHERE m.job_id = j.id
          );

        DELETE FROM public.ptg_jobs j
        WHERE j.status IN ('completed', 'failed', 'cancelled')
          AND j.updated_at <= NOW() - INTERVAL '30 days';
    END $$;
    $cron$
);
