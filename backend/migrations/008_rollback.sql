-- ==============================================================================
-- Rollback: 008_rollback.sql
-- Execution Order: Run AFTER 009_rollback.sql.
-- Description: Cleanly removes Universal Mailbox Connector tables, registry,
--              and triggers without touching gmail_connections or
--              gmail_message_metadata.
-- ==============================================================================

DROP TRIGGER IF EXISTS trg_sync_universal_to_mailbox_registry ON public.mailbox_connections;
DROP TRIGGER IF EXISTS trg_sync_gmail_to_mailbox_registry ON public.gmail_connections;
DROP FUNCTION IF EXISTS public.fn_sync_universal_to_mailbox_registry();
DROP FUNCTION IF EXISTS public.fn_sync_gmail_to_mailbox_registry();

DROP TABLE IF EXISTS public.mailbox_message_metadata CASCADE;
DROP TABLE IF EXISTS public.mailbox_ingestion_jobs CASCADE;
DROP TABLE IF EXISTS public.mailbox_ingestion_consents CASCADE;
DROP TABLE IF EXISTS public.mailbox_oauth_transactions CASCADE;
DROP TABLE IF EXISTS public.mailbox_registry CASCADE;
DROP TABLE IF EXISTS public.mailbox_connections CASCADE;
