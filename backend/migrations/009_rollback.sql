-- ==============================================================================
-- Rollback: 009_rollback.sql
-- Execution Order: Run BEFORE 008_rollback.sql.
-- Description: Cleanly removes Phase 2 Personal Trust Graph tables.
-- ==============================================================================

DROP TABLE IF EXISTS public.ptg_seen_markers CASCADE;
DROP TABLE IF EXISTS public.ptg_edges CASCADE;
DROP TABLE IF EXISTS public.ptg_nodes CASCADE;
DROP TABLE IF EXISTS public.ptg_jobs CASCADE;
DROP TABLE IF EXISTS public.ptg_generations CASCADE;
DROP TABLE IF EXISTS public.ptg_consents CASCADE;
