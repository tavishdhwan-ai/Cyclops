-- ==============================================================================
-- Rollback: 007_rollback.sql
-- Description: Safely removes Gmail metadata ingestion tables, policies, and
--              the composite uniqueness constraint added to gmail_connections.
-- ==============================================================================

DROP TABLE IF EXISTS public.gmail_message_metadata CASCADE;
DROP TABLE IF EXISTS public.gmail_ingestion_checkpoints CASCADE;
DROP TABLE IF EXISTS public.gmail_ingestion_jobs CASCADE;
DROP TABLE IF EXISTS public.gmail_ingestion_consents CASCADE;

ALTER TABLE public.gmail_connections
    DROP CONSTRAINT IF EXISTS uq_gmail_connections_id_user;
