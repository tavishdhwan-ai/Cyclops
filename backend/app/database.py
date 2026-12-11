"""
Sentinel AI Authoritative Database Persistence Layer.
Implements robust SQL persistence adhering to 001_sentinel_auth_schema.sql.
Provides transactional operations for auth_sessions, auth_challenges, user_profiles, and audit events.
"""
import os
import re
import json
import time
import secrets
import sqlite3
import threading
import logging
from typing import Dict, Any, Optional, List

logger = logging.getLogger("sentinel.database")

DB_PATH = os.getenv("SENTINEL_DB_PATH", os.path.join(os.path.dirname(os.path.dirname(__file__)), "sentinel_auth.db"))
_db_lock = threading.RLock()

# Optional PostgreSQL persistence backend adapter
try:
    from app import postgres_database
except ImportError:
    try:
        import postgres_database
    except ImportError:
        postgres_database = None


def get_db_path() -> str:
    """Returns the current SQLite database path from environment or default."""
    return os.getenv("SENTINEL_DB_PATH", DB_PATH)


def use_postgres() -> bool:
    """
    Returns True if the backend is configured to use PostgreSQL.
    Defaults to False (SQLite) when SENTINEL_DB_BACKEND is not set or set to 'sqlite'.
    When SENTINEL_DB_BACKEND is explicitly set to 'postgres', enforces PostgreSQL
    and fails fast if the driver or URL is missing (never silently falls back to SQLite).
    """
    backend_choice = os.getenv("SENTINEL_DB_BACKEND", "sqlite").strip().lower()
    if backend_choice != "postgres":
        return False
    if not postgres_database or not postgres_database.is_driver_available():
        raise RuntimeError(
            "PostgreSQL persistence explicitly requested via SENTINEL_DB_BACKEND=postgres, "
            "but no supported driver (psycopg/psycopg2) is installed. Failing fast to prevent silent fallback to SQLite."
        )
    pg_url = postgres_database.get_postgres_url() if hasattr(postgres_database, "get_postgres_url") else postgres_database.POSTGRES_URL
    if not pg_url:
        raise ValueError(
            "PostgreSQL persistence explicitly requested via SENTINEL_DB_BACKEND=postgres, "
            "but neither SENTINEL_DATABASE_URL nor DATABASE_URL is set. Failing fast to prevent silent fallback to SQLite."
        )
    return True


def get_db_connection() -> sqlite3.Connection:
    """Creates a thread-safe SQLite connection with optimized cache and row factory."""
    conn = sqlite3.connect(get_db_path(), timeout=10.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA cache_size=-64000;")  # 64MB memory cache
    return conn


def init_db():
    """Initializes tables matching 001_sentinel_auth_schema.sql and configures WAL mode."""
    with _db_lock:
        with get_db_connection() as conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.executescript("""
            CREATE TABLE IF NOT EXISTS user_profiles (
                id TEXT PRIMARY KEY,
                user_id TEXT UNIQUE,
                email TEXT NOT NULL,
                phone_number TEXT,
                phone_verified INTEGER NOT NULL DEFAULT 0,
                display_name TEXT DEFAULT '',
                goal TEXT DEFAULT '',
                concerns TEXT DEFAULT '[]',
                experience TEXT DEFAULT '',
                onboarding_completed INTEGER NOT NULL DEFAULT 0,
                security_tier INTEGER NOT NULL DEFAULT 1,
                account_status TEXT NOT NULL DEFAULT 'active',
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_user_profiles_user_id ON user_profiles(user_id);
            CREATE INDEX IF NOT EXISTS idx_user_profiles_email ON user_profiles(email);

            CREATE TABLE IF NOT EXISTS auth_sessions (
                id TEXT PRIMARY KEY,
                transaction_id TEXT UNIQUE NOT NULL,
                user_id TEXT,
                email TEXT NOT NULL,
                phone_number TEXT,
                email_verified INTEGER NOT NULL DEFAULT 0,
                mobile_verified INTEGER NOT NULL DEFAULT 0,
                biometric_verified INTEGER NOT NULL DEFAULT 0,
                biometric_status TEXT DEFAULT 'pending',
                state TEXT NOT NULL DEFAULT 'EMAIL_REQUIRED',
                user_agent TEXT,
                ip_address TEXT,
                expires_at REAL NOT NULL,
                last_active_at REAL NOT NULL,
                revoked_at REAL,
                is_revoked INTEGER NOT NULL DEFAULT 0,
                created_at REAL NOT NULL,
                FOREIGN KEY (user_id) REFERENCES user_profiles(user_id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_auth_sessions_tx_id ON auth_sessions(transaction_id);
            CREATE INDEX IF NOT EXISTS idx_auth_sessions_state ON auth_sessions(state);
            CREATE INDEX IF NOT EXISTS idx_auth_sessions_expires_at ON auth_sessions(expires_at);

            CREATE TABLE IF NOT EXISTS auth_challenges (
                id TEXT PRIMARY KEY,
                transaction_id TEXT NOT NULL,
                user_id TEXT,
                challenge_type TEXT NOT NULL,
                token_hash TEXT UNIQUE NOT NULL,
                webauthn_challenge TEXT,
                attempts INTEGER NOT NULL DEFAULT 0,
                max_attempts INTEGER NOT NULL DEFAULT 3,
                expires_at REAL NOT NULL,
                consumed_at REAL,
                created_at REAL NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_auth_challenges_hash ON auth_challenges(token_hash);
            CREATE INDEX IF NOT EXISTS idx_auth_challenges_tx ON auth_challenges(transaction_id);

            CREATE TABLE IF NOT EXISTS auth_audit_events (
                id TEXT PRIMARY KEY,
                transaction_id TEXT,
                user_id TEXT,
                event_type TEXT NOT NULL,
                status TEXT NOT NULL,
                details TEXT DEFAULT '{}',
                ip_address TEXT,
                user_agent TEXT,
                created_at REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS push_subscriptions (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                endpoint TEXT UNIQUE NOT NULL,
                p256dh TEXT NOT NULL,
                auth TEXT NOT NULL,
                device_id TEXT,
                user_agent TEXT,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_push_sub_user_id ON push_subscriptions(user_id);
            CREATE INDEX IF NOT EXISTS idx_push_sub_endpoint ON push_subscriptions(endpoint);

            CREATE TABLE IF NOT EXISTS registered_devices (
                id TEXT PRIMARY KEY,
                device_id TEXT UNIQUE NOT NULL,
                user_id TEXT NOT NULL,
                device_name TEXT,
                device_type TEXT DEFAULT 'mobile',
                platform TEXT,
                credential_id TEXT UNIQUE,
                public_key TEXT,
                sign_count INTEGER DEFAULT 0,
                is_active INTEGER NOT NULL DEFAULT 1,
                last_used_at REAL,
                created_at REAL NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_reg_dev_user_id ON registered_devices(user_id);
            CREATE INDEX IF NOT EXISTS idx_reg_dev_cred_id ON registered_devices(credential_id);

            CREATE TABLE IF NOT EXISTS push_login_transactions (
                id TEXT PRIMARY KEY,
                transaction_id TEXT UNIQUE NOT NULL,
                user_id TEXT NOT NULL,
                phone_number TEXT NOT NULL,
                mobile_token_hash TEXT UNIQUE NOT NULL,
                state TEXT NOT NULL DEFAULT 'PENDING_APPROVAL',
                webauthn_challenge TEXT,
                credential_id TEXT,
                ip_address TEXT,
                user_agent TEXT,
                browser_name TEXT,
                os_name TEXT,
                created_at REAL NOT NULL,
                expires_at REAL NOT NULL,
                approved_at REAL,
                rejected_at REAL,
                authenticated_at REAL,
                completed_at REAL
            );

            CREATE INDEX IF NOT EXISTS idx_push_login_tx ON push_login_transactions(transaction_id);
            CREATE INDEX IF NOT EXISTS idx_push_login_hash ON push_login_transactions(mobile_token_hash);
            CREATE INDEX IF NOT EXISTS idx_push_login_state ON push_login_transactions(state);
            """)

            # Safe additive migration for mobile_verification_url column
            try:
                conn.execute("ALTER TABLE auth_sessions ADD COLUMN mobile_verification_url TEXT;")
            except Exception:
                pass

            # Safe additive migrations for user_profiles extended fields
            for col, col_def in [
                ("full_name", "TEXT DEFAULT ''"),
                ("username", "TEXT DEFAULT ''"),
                ("country", "TEXT DEFAULT ''"),
                ("profile_picture_url", "TEXT DEFAULT ''"),
                ("date_of_birth", "TEXT DEFAULT ''"),
                ("preferred_language", "TEXT DEFAULT 'en'"),
                ("time_zone", "TEXT DEFAULT 'UTC'"),
                ("notify_new_device", "INTEGER DEFAULT 1"),
                ("notify_new_passkey", "INTEGER DEFAULT 1"),
                ("notify_failed_login", "INTEGER DEFAULT 1"),
                ("notify_security_changes", "INTEGER DEFAULT 1"),
            ]:
                try:
                    conn.execute(f"ALTER TABLE user_profiles ADD COLUMN {col} {col_def};")
                except Exception:
                    pass

            try:
                conn.execute(
                    "CREATE UNIQUE INDEX IF NOT EXISTS idx_user_profiles_username_clean ON user_profiles(username) WHERE username IS NOT NULL AND username != '';"
                )
            except Exception:
                pass

            try:
                conn.execute("ALTER TABLE registered_devices ADD COLUMN revoked_at REAL;")
            except Exception:
                pass

            # Isolated Gmail OAuth 2.0 integration tables (Migration 006 parity)
            conn.executescript("""
            CREATE TABLE IF NOT EXISTS gmail_connections (
                id TEXT PRIMARY KEY,
                user_id TEXT UNIQUE NOT NULL,
                gmail_address TEXT NOT NULL,
                encrypted_refresh_token TEXT NOT NULL,
                granted_scopes TEXT NOT NULL DEFAULT '["https://www.googleapis.com/auth/gmail.metadata"]',
                status TEXT NOT NULL DEFAULT 'connected',
                connected_at REAL NOT NULL,
                last_verified_at REAL,
                reauth_required INTEGER NOT NULL DEFAULT 0,
                reauth_reason TEXT,
                access_token_expires_at REAL,
                refresh_token_issued_at REAL,
                refresh_token_expires_estimate_at REAL,
                last_error_code TEXT,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL,
                UNIQUE(id, user_id),
                FOREIGN KEY (user_id) REFERENCES user_profiles(user_id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_gmail_connections_user_id ON gmail_connections(user_id);
            CREATE INDEX IF NOT EXISTS idx_gmail_connections_status ON gmail_connections(status);
            CREATE UNIQUE INDEX IF NOT EXISTS idx_gmail_connections_id_user ON gmail_connections(id, user_id);

            CREATE TABLE IF NOT EXISTS gmail_oauth_transactions (
                id TEXT PRIMARY KEY,
                state_hash TEXT UNIQUE NOT NULL,
                user_id TEXT NOT NULL,
                session_id TEXT NOT NULL,
                code_verifier_encrypted TEXT NOT NULL,
                redirect_uri TEXT NOT NULL,
                requested_scope TEXT NOT NULL DEFAULT 'https://www.googleapis.com/auth/gmail.metadata',
                action_type TEXT NOT NULL DEFAULT 'connect',
                expires_at REAL NOT NULL,
                consumed_at REAL,
                created_at REAL NOT NULL,
                FOREIGN KEY (user_id) REFERENCES user_profiles(user_id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_gmail_oauth_tx_state_hash ON gmail_oauth_transactions(state_hash);
            CREATE INDEX IF NOT EXISTS idx_gmail_oauth_tx_user_id ON gmail_oauth_transactions(user_id);
            CREATE INDEX IF NOT EXISTS idx_gmail_oauth_tx_expires_at ON gmail_oauth_transactions(expires_at);

            CREATE TABLE IF NOT EXISTS gmail_ingestion_consents (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                connection_id TEXT NOT NULL,
                gmail_address TEXT NOT NULL,
                consent_version TEXT NOT NULL DEFAULT 'v1.0-metadata-only',
                approved_scope TEXT NOT NULL DEFAULT 'gmail.metadata:metadata-only',
                pilot_tier TEXT NOT NULL DEFAULT 'developer_pilot_100',
                full_mailbox_confirmed INTEGER NOT NULL DEFAULT 0,
                retention_days INTEGER NOT NULL DEFAULT 30,
                is_active INTEGER NOT NULL DEFAULT 1,
                granted_at REAL NOT NULL,
                withdrawn_at REAL,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL,
                UNIQUE(user_id, connection_id),
                UNIQUE(id, user_id, connection_id),
                CHECK (retention_days >= 1 AND retention_days <= 30),
                FOREIGN KEY (user_id) REFERENCES user_profiles(user_id) ON DELETE CASCADE,
                FOREIGN KEY (connection_id, user_id) REFERENCES gmail_connections(id, user_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS gmail_ingestion_jobs (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                connection_id TEXT NOT NULL,
                consent_id TEXT NOT NULL,
                gmail_address TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'not_started',
                pilot_limit INTEGER NOT NULL DEFAULT 100,
                full_mailbox_approved INTEGER NOT NULL DEFAULT 0,
                estimated_mailbox_total INTEGER,
                latest_history_id TEXT,
                next_page_token_encrypted TEXT,
                discovery_completed INTEGER NOT NULL DEFAULT 0,
                unique_discovered_count INTEGER NOT NULL DEFAULT 0,
                processed_count INTEGER NOT NULL DEFAULT 0,
                skipped_count INTEGER NOT NULL DEFAULT 0,
                failed_count INTEGER NOT NULL DEFAULT 0,
                storage_bytes_used INTEGER NOT NULL DEFAULT 0,
                retry_after_at REAL,
                last_checkpoint_at REAL,
                lease_token TEXT,
                lease_expires_at REAL,
                lease_epoch INTEGER NOT NULL DEFAULT 0,
                last_error_code TEXT,
                last_error_message TEXT,
                started_at REAL,
                completed_at REAL,
                cancelled_at REAL,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL,
                UNIQUE(id, user_id, connection_id),
                CHECK (pilot_limit >= 1 AND pilot_limit <= 100),
                CHECK (status IN (
                    'not_started', 'queued', 'running', 'paused',
                    'rate_limited', 'reauth_required', 'interrupted',
                    'completed', 'failed', 'cancelled'
                )),
                FOREIGN KEY (user_id) REFERENCES user_profiles(user_id) ON DELETE CASCADE,
                FOREIGN KEY (connection_id, user_id) REFERENCES gmail_connections(id, user_id) ON DELETE CASCADE,
                FOREIGN KEY (consent_id, user_id, connection_id) REFERENCES gmail_ingestion_consents(id, user_id, connection_id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_gmail_ing_jobs_user_conn ON gmail_ingestion_jobs(user_id, connection_id, created_at);

            CREATE TABLE IF NOT EXISTS gmail_ingestion_checkpoints (
                id TEXT PRIMARY KEY,
                job_id TEXT NOT NULL,
                user_id TEXT NOT NULL,
                connection_id TEXT NOT NULL,
                gmail_message_id TEXT NOT NULL,
                gmail_thread_id TEXT,
                status TEXT NOT NULL DEFAULT 'pending',
                attempts INTEGER NOT NULL DEFAULT 0,
                last_error_code TEXT,
                discovered_at REAL NOT NULL,
                processed_at REAL,
                expires_at REAL NOT NULL DEFAULT 0,
                UNIQUE(connection_id, gmail_message_id),
                CHECK (status IN ('pending', 'processed', 'skipped', 'failed', 'deleted_upstream')),
                FOREIGN KEY (job_id, user_id, connection_id) REFERENCES gmail_ingestion_jobs(id, user_id, connection_id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_gmail_ing_cp_job_status ON gmail_ingestion_checkpoints(job_id, status, discovered_at);

            CREATE TABLE IF NOT EXISTS gmail_message_metadata (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                connection_id TEXT NOT NULL,
                job_id TEXT NOT NULL,
                gmail_message_id TEXT NOT NULL,
                gmail_thread_id TEXT NOT NULL,
                internal_timestamp REAL NOT NULL,
                direction TEXT NOT NULL DEFAULT 'unknown',
                is_spam INTEGER NOT NULL DEFAULT 0,
                is_trash INTEGER NOT NULL DEFAULT 0,
                is_unread INTEGER NOT NULL DEFAULT 0,
                spf_result TEXT NOT NULL DEFAULT 'unknown',
                dkim_result TEXT NOT NULL DEFAULT 'unknown',
                dmarc_result TEXT NOT NULL DEFAULT 'unknown',
                auth_trust_status TEXT NOT NULL DEFAULT 'unverified',
                recipient_count INTEGER NOT NULL DEFAULT 0,
                sender_key_id TEXT,
                sender_domain_key_id TEXT,
                encrypted_metadata TEXT NOT NULL,
                payload_bytes INTEGER NOT NULL DEFAULT 0,
                expires_at REAL NOT NULL,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL,
                UNIQUE(connection_id, gmail_message_id),
                CHECK (direction IN ('inbound', 'outbound', 'self', 'mailing_list', 'unknown')),
                CHECK (auth_trust_status IN ('header_observed', 'unverified', 'unknown')),
                FOREIGN KEY (user_id) REFERENCES user_profiles(user_id) ON DELETE CASCADE,
                FOREIGN KEY (connection_id, user_id) REFERENCES gmail_connections(id, user_id) ON DELETE CASCADE,
                FOREIGN KEY (job_id, user_id, connection_id) REFERENCES gmail_ingestion_jobs(id, user_id, connection_id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_gmail_msg_meta_user_ts ON gmail_message_metadata(user_id, internal_timestamp);
            CREATE INDEX IF NOT EXISTS idx_gmail_msg_meta_expires_at ON gmail_message_metadata(expires_at);
            """)
            try:
                conn.execute("ALTER TABLE gmail_ingestion_checkpoints ADD COLUMN expires_at REAL NOT NULL DEFAULT 0")
            except Exception:
                pass
            conn.execute("CREATE INDEX IF NOT EXISTS idx_gmail_ing_cp_expires_at ON gmail_ingestion_checkpoints(expires_at)")

            # Phase 2 Personal Trust Graph tables (Migration 009 parity)
            conn.executescript("""
            CREATE TABLE IF NOT EXISTS ptg_consents (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                connection_id TEXT NOT NULL,
                provider TEXT NOT NULL DEFAULT 'google',
                consent_version TEXT NOT NULL DEFAULT 'v1.0-ptg',
                is_active INTEGER NOT NULL DEFAULT 1,
                granted_at REAL NOT NULL,
                withdrawn_at REAL,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL,
                UNIQUE(user_id, connection_id),
                UNIQUE(id, user_id, connection_id, provider),
                FOREIGN KEY (user_id) REFERENCES user_profiles(user_id) ON DELETE CASCADE,
                FOREIGN KEY (connection_id, user_id, provider) REFERENCES mailbox_registry(connection_id, user_id, provider) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS ptg_generations (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                connection_id TEXT NOT NULL,
                consent_id TEXT NOT NULL,
                provider TEXT NOT NULL DEFAULT 'google',
                status TEXT NOT NULL DEFAULT 'building',
                source_message_count INTEGER NOT NULL DEFAULT 0,
                source_revision_hash TEXT,
                node_count INTEGER NOT NULL DEFAULT 0,
                edge_count INTEGER NOT NULL DEFAULT 0,
                min_source_expires_at REAL,
                max_source_expires_at REAL,
                expires_at REAL,
                built_at REAL,
                invalidated_at REAL,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL,
                CHECK (status IN ('building', 'ready', 'invalidated', 'deleted')),
                UNIQUE(id, user_id, connection_id),
                FOREIGN KEY (user_id) REFERENCES user_profiles(user_id) ON DELETE CASCADE,
                FOREIGN KEY (connection_id, user_id, provider) REFERENCES mailbox_registry(connection_id, user_id, provider) ON DELETE CASCADE,
                FOREIGN KEY (consent_id, user_id, connection_id, provider) REFERENCES ptg_consents(id, user_id, connection_id, provider) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_ptg_gen_user_conn_status ON ptg_generations(user_id, connection_id, status, created_at);
            CREATE INDEX IF NOT EXISTS idx_ptg_gen_expires_at ON ptg_generations(expires_at);

            CREATE TABLE IF NOT EXISTS ptg_jobs (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                connection_id TEXT NOT NULL,
                consent_id TEXT NOT NULL,
                generation_id TEXT NOT NULL,
                provider TEXT NOT NULL DEFAULT 'google',
                status TEXT NOT NULL DEFAULT 'queued',
                last_cursor_ts REAL,
                last_cursor_id TEXT,
                processed_messages INTEGER NOT NULL DEFAULT 0,
                total_source_messages INTEGER NOT NULL DEFAULT 0,
                error_count INTEGER NOT NULL DEFAULT 0,
                lease_token TEXT,
                lease_expires_at REAL,
                lease_epoch INTEGER NOT NULL DEFAULT 0,
                last_error_code TEXT,
                last_error_message TEXT,
                started_at REAL,
                completed_at REAL,
                cancelled_at REAL,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL,
                CHECK (status IN ('queued', 'running', 'paused', 'completed', 'failed', 'cancelled')),
                FOREIGN KEY (consent_id, user_id, connection_id, provider) REFERENCES ptg_consents(id, user_id, connection_id, provider) ON DELETE CASCADE,
                FOREIGN KEY (generation_id, user_id, connection_id) REFERENCES ptg_generations(id, user_id, connection_id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_ptg_jobs_user_conn ON ptg_jobs(user_id, connection_id, created_at);

            CREATE TABLE IF NOT EXISTS ptg_nodes (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                connection_id TEXT NOT NULL,
                generation_id TEXT NOT NULL,
                node_type TEXT NOT NULL,
                entity_key_id TEXT NOT NULL,
                encrypted_label TEXT NOT NULL,
                domain_key_id TEXT,
                registrable_domain_key_id TEXT,
                resolution_method TEXT NOT NULL,
                resolution_evidence TEXT NOT NULL,
                uncertainty_level TEXT NOT NULL DEFAULT 'low',
                is_public_provider INTEGER NOT NULL DEFAULT 0,
                is_mailing_list INTEGER NOT NULL DEFAULT 0,
                first_seen_at REAL,
                last_seen_at REAL,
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
                bidirectional INTEGER NOT NULL DEFAULT 0,
                expires_at REAL NOT NULL,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL,
                CHECK (node_type IN ('ACCOUNT', 'EMAIL_IDENTITY', 'DOMAIN', 'ORGANISATION')),
                CHECK (resolution_evidence IN ('observed', 'inferred', 'verified')),
                CHECK (uncertainty_level IN ('low', 'medium', 'high')),
                UNIQUE(generation_id, node_type, entity_key_id),
                UNIQUE(id, user_id, connection_id, generation_id),
                FOREIGN KEY (generation_id, user_id, connection_id) REFERENCES ptg_generations(id, user_id, connection_id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_ptg_nodes_gen_type ON ptg_nodes(generation_id, node_type, incoming_count, outgoing_count);
            CREATE INDEX IF NOT EXISTS idx_ptg_nodes_user_expires ON ptg_nodes(user_id, expires_at);

            CREATE TABLE IF NOT EXISTS ptg_edges (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                connection_id TEXT NOT NULL,
                generation_id TEXT NOT NULL,
                source_node_id TEXT NOT NULL,
                target_node_id TEXT NOT NULL,
                edge_type TEXT NOT NULL,
                resolution_method TEXT NOT NULL,
                resolution_evidence TEXT NOT NULL,
                uncertainty_level TEXT NOT NULL DEFAULT 'low',
                first_seen_at REAL,
                last_seen_at REAL,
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
                bidirectional INTEGER NOT NULL DEFAULT 0,
                provenance_encrypted TEXT NOT NULL,
                expires_at REAL NOT NULL,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL,
                CHECK (edge_type IN ('COMMUNICATED_WITH', 'SENT_TO', 'RECEIVED_FROM', 'BELONGS_TO_DOMAIN', 'DOMAIN_ASSOCIATED_WITH', 'OBSERVED_REPLY_TO', 'OBSERVED_ALIAS', 'VERIFIED_ALIAS_OF')),
                CHECK (resolution_evidence IN ('observed', 'inferred', 'verified')),
                UNIQUE(generation_id, source_node_id, target_node_id, edge_type),
                FOREIGN KEY (generation_id, user_id, connection_id) REFERENCES ptg_generations(id, user_id, connection_id) ON DELETE CASCADE,
                FOREIGN KEY (source_node_id, user_id, connection_id, generation_id) REFERENCES ptg_nodes(id, user_id, connection_id, generation_id) ON DELETE CASCADE,
                FOREIGN KEY (target_node_id, user_id, connection_id, generation_id) REFERENCES ptg_nodes(id, user_id, connection_id, generation_id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_ptg_edges_gen_msg ON ptg_edges(generation_id, message_count);
            CREATE INDEX IF NOT EXISTS idx_ptg_edges_src_tgt ON ptg_edges(source_node_id, target_node_id);
            CREATE INDEX IF NOT EXISTS idx_ptg_edges_user_expires ON ptg_edges(user_id, expires_at);

            CREATE TABLE IF NOT EXISTS ptg_seen_markers (
                generation_id TEXT NOT NULL,
                user_id TEXT NOT NULL,
                connection_id TEXT NOT NULL,
                scope_type TEXT NOT NULL,
                owner_key TEXT NOT NULL,
                marker_type TEXT NOT NULL,
                marker_hash TEXT NOT NULL,
                expires_at REAL NOT NULL,
                PRIMARY KEY (generation_id, scope_type, owner_key, marker_type, marker_hash),
                CHECK (scope_type IN ('node', 'edge')),
                CHECK (marker_type IN ('msg', 'thread', 'day')),
                FOREIGN KEY (generation_id, user_id, connection_id) REFERENCES ptg_generations(id, user_id, connection_id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_ptg_markers_expires ON ptg_seen_markers(expires_at);

            -- Universal Mailbox Connector tables (Migration 008 parity)
            CREATE TABLE IF NOT EXISTS mailbox_connections (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                provider TEXT NOT NULL,
                protocol TEXT NOT NULL,
                auth_method TEXT NOT NULL,
                account_scope TEXT NOT NULL DEFAULT 'personal',
                email_address TEXT NOT NULL,
                display_label TEXT,
                org_authorized INTEGER NOT NULL DEFAULT 0,
                tenant_id TEXT,
                encrypted_credentials TEXT NOT NULL,
                server_config_json TEXT NOT NULL DEFAULT '{}',
                granted_scopes TEXT NOT NULL DEFAULT '[]',
                status TEXT NOT NULL DEFAULT 'connected',
                reauth_required INTEGER NOT NULL DEFAULT 0,
                reauth_reason TEXT,
                last_verified_at REAL,
                last_error_code TEXT,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL,
                CHECK (provider IN ('google', 'microsoft', 'imap')),
                CHECK (
                    (provider = 'google' AND protocol = 'gmail_api' AND auth_method = 'oauth2_pkce')
                    OR (provider = 'microsoft' AND protocol = 'ms_graph' AND auth_method = 'oauth2_pkce')
                    OR (provider = 'imap' AND protocol = 'imap' AND auth_method IN ('app_password', 'oauth2_pkce'))
                ),
                CHECK (account_scope IN ('personal', 'corporate', 'educational', 'self_hosted')),
                CHECK (status IN ('connected', 'reauth_required', 'revoked', 'error')),
                UNIQUE(user_id, email_address, provider),
                UNIQUE(id, user_id),
                UNIQUE(id, user_id, provider),
                FOREIGN KEY (user_id) REFERENCES user_profiles(user_id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_mb_conn_user_id ON mailbox_connections(user_id);

            CREATE TABLE IF NOT EXISTS mailbox_registry (
                connection_id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                provider TEXT NOT NULL,
                source_table TEXT NOT NULL,
                created_at REAL NOT NULL,
                CHECK (provider IN ('google', 'microsoft', 'imap')),
                CHECK (source_table IN ('gmail_connections', 'mailbox_connections')),
                UNIQUE(connection_id, user_id),
                UNIQUE(connection_id, user_id, provider),
                FOREIGN KEY (user_id) REFERENCES user_profiles(user_id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_mb_reg_user_id ON mailbox_registry(user_id);

            INSERT OR IGNORE INTO mailbox_registry (connection_id, user_id, provider, source_table, created_at)
            SELECT id, user_id, 'google', 'gmail_connections', created_at FROM gmail_connections;

            CREATE TRIGGER IF NOT EXISTS trg_sync_gmail_to_mailbox_registry_ins
            AFTER INSERT ON gmail_connections
            BEGIN
                INSERT OR REPLACE INTO mailbox_registry (connection_id, user_id, provider, source_table, created_at)
                VALUES (NEW.id, NEW.user_id, 'google', 'gmail_connections', NEW.created_at);
            END;

            CREATE TRIGGER IF NOT EXISTS trg_sync_gmail_to_mailbox_registry_del
            AFTER DELETE ON gmail_connections
            BEGIN
                DELETE FROM mailbox_registry WHERE connection_id = OLD.id;
            END;

            CREATE TRIGGER IF NOT EXISTS trg_sync_universal_to_mailbox_registry_ins
            AFTER INSERT ON mailbox_connections
            BEGIN
                INSERT OR REPLACE INTO mailbox_registry (connection_id, user_id, provider, source_table, created_at)
                VALUES (NEW.id, NEW.user_id, NEW.provider, 'mailbox_connections', NEW.created_at);
            END;

            CREATE TRIGGER IF NOT EXISTS trg_sync_universal_to_mailbox_registry_upd
            AFTER UPDATE OF user_id, provider ON mailbox_connections
            BEGIN
                INSERT OR REPLACE INTO mailbox_registry (connection_id, user_id, provider, source_table, created_at)
                VALUES (NEW.id, NEW.user_id, NEW.provider, 'mailbox_connections', NEW.created_at);
            END;

            CREATE TRIGGER IF NOT EXISTS trg_sync_universal_to_mailbox_registry_del
            AFTER DELETE ON mailbox_connections
            BEGIN
                DELETE FROM mailbox_registry WHERE connection_id = OLD.id;
            END;

            CREATE TABLE IF NOT EXISTS mailbox_oauth_transactions (
                id TEXT PRIMARY KEY,
                state_hash TEXT UNIQUE NOT NULL,
                user_id TEXT NOT NULL,
                session_id TEXT NOT NULL,
                provider TEXT NOT NULL,
                expected_email TEXT,
                tenant_id TEXT,
                code_verifier_encrypted TEXT NOT NULL,
                redirect_uri TEXT NOT NULL,
                requested_scope TEXT NOT NULL,
                action_type TEXT NOT NULL DEFAULT 'connect',
                expires_at REAL NOT NULL,
                consumed_at REAL,
                created_at REAL NOT NULL,
                FOREIGN KEY (user_id) REFERENCES user_profiles(user_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS mailbox_ingestion_consents (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                connection_id TEXT NOT NULL,
                provider TEXT NOT NULL,
                consent_version TEXT NOT NULL DEFAULT 'v1.0-universal',
                approved_scope TEXT NOT NULL,
                retention_days INTEGER NOT NULL DEFAULT 30,
                org_authorized INTEGER NOT NULL DEFAULT 0,
                is_active INTEGER NOT NULL DEFAULT 1,
                granted_at REAL NOT NULL,
                withdrawn_at REAL,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL,
                CHECK (retention_days >= 1 AND retention_days <= 30),
                UNIQUE(user_id, connection_id),
                UNIQUE(id, user_id, connection_id, provider),
                FOREIGN KEY (connection_id, user_id, provider) REFERENCES mailbox_connections(id, user_id, provider) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS mailbox_ingestion_jobs (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                connection_id TEXT NOT NULL,
                consent_id TEXT NOT NULL,
                provider TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'queued',
                cursor_state_json TEXT NOT NULL DEFAULT '{}',
                processed_count INTEGER NOT NULL DEFAULT 0,
                skipped_count INTEGER NOT NULL DEFAULT 0,
                failed_count INTEGER NOT NULL DEFAULT 0,
                storage_bytes_used INTEGER NOT NULL DEFAULT 0,
                lease_token TEXT,
                lease_expires_at REAL,
                lease_epoch INTEGER NOT NULL DEFAULT 0,
                last_error_code TEXT,
                last_error_message TEXT,
                started_at REAL,
                completed_at REAL,
                cancelled_at REAL,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL,
                CHECK (status IN ('queued', 'running', 'paused', 'rate_limited', 'reauth_required', 'completed', 'failed', 'cancelled')),
                UNIQUE(id, user_id, connection_id, provider),
                FOREIGN KEY (connection_id, user_id, provider) REFERENCES mailbox_connections(id, user_id, provider) ON DELETE CASCADE,
                FOREIGN KEY (consent_id, user_id, connection_id, provider) REFERENCES mailbox_ingestion_consents(id, user_id, connection_id, provider) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS mailbox_message_metadata (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                connection_id TEXT NOT NULL,
                job_id TEXT NOT NULL,
                provider TEXT NOT NULL,
                provider_message_id TEXT NOT NULL,
                provider_thread_id TEXT,
                folder_key TEXT,
                uidvalidity INTEGER,
                imap_uid INTEGER,
                internal_timestamp REAL NOT NULL,
                direction TEXT NOT NULL DEFAULT 'unknown',
                is_spam INTEGER NOT NULL DEFAULT 0,
                is_trash INTEGER NOT NULL DEFAULT 0,
                is_unread INTEGER NOT NULL DEFAULT 0,
                spf_result TEXT NOT NULL DEFAULT 'unavailable',
                dkim_result TEXT NOT NULL DEFAULT 'unavailable',
                dmarc_result TEXT NOT NULL DEFAULT 'unavailable',
                auth_trust_status TEXT NOT NULL DEFAULT 'unknown',
                recipient_count INTEGER NOT NULL DEFAULT 0,
                sender_key_id TEXT,
                sender_domain_key_id TEXT,
                encrypted_metadata TEXT NOT NULL,
                payload_bytes INTEGER NOT NULL DEFAULT 0,
                expires_at REAL NOT NULL,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL,
                CHECK (direction IN ('inbound', 'outbound', 'self', 'mailing_list', 'unknown')),
                CHECK (auth_trust_status IN ('header_observed', 'unverified', 'unavailable', 'unknown')),
                UNIQUE(connection_id, provider_message_id),
                FOREIGN KEY (connection_id, user_id, provider) REFERENCES mailbox_connections(id, user_id, provider) ON DELETE CASCADE,
                FOREIGN KEY (job_id, user_id, connection_id, provider) REFERENCES mailbox_ingestion_jobs(id, user_id, connection_id, provider) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_mb_meta_conn_ts ON mailbox_message_metadata(user_id, connection_id, internal_timestamp, id);
            CREATE INDEX IF NOT EXISTS idx_mb_meta_expires ON mailbox_message_metadata(expires_at);
            """)
            for alter_stmt in (
                "ALTER TABLE ptg_generations ADD COLUMN provider TEXT NOT NULL DEFAULT 'google'",
                "ALTER TABLE ptg_generations ADD COLUMN source_revision_hash TEXT",
                "ALTER TABLE ptg_generations ADD COLUMN consent_id TEXT NOT NULL DEFAULT ''",
                "ALTER TABLE ptg_consents ADD COLUMN provider TEXT NOT NULL DEFAULT 'google'",
                "ALTER TABLE ptg_jobs ADD COLUMN provider TEXT NOT NULL DEFAULT 'google'",
            ):
                try:
                    conn.execute(alter_stmt)
                except Exception:
                    pass


# Initialize database tables immediately on import
init_db()


def save_transaction(tx_data: Dict[str, Any]) -> None:
    """Inserts or updates an authentication transaction record in auth_sessions."""
    if use_postgres():
        return postgres_database.save_transaction(tx_data)
    tx_id = tx_data.get("transactionId") or tx_data.get("transaction_id") or tx_data.get("id")
    row_id = tx_data.get("id") or tx_id
    with _db_lock:
        with get_db_connection() as conn:
            conn.execute(
                """
                INSERT INTO auth_sessions (
                    id, transaction_id, user_id, email, phone_number,
                    email_verified, mobile_verified, biometric_verified,
                    biometric_status, state, user_agent, ip_address,
                    expires_at, last_active_at, revoked_at, is_revoked, created_at,
                    mobile_verification_url
                ) VALUES (
                    ?, ?, ?, ?, ?,
                    ?, ?, ?,
                    ?, ?, ?, ?,
                    ?, ?, ?, ?, ?,
                    ?
                )
                ON CONFLICT(transaction_id) DO UPDATE SET
                    user_id = COALESCE(excluded.user_id, auth_sessions.user_id),
                    email = excluded.email,
                    phone_number = excluded.phone_number,
                    email_verified = excluded.email_verified,
                    mobile_verified = excluded.mobile_verified,
                    biometric_verified = excluded.biometric_verified,
                    biometric_status = excluded.biometric_status,
                    state = excluded.state,
                    last_active_at = excluded.last_active_at,
                    revoked_at = excluded.revoked_at,
                    is_revoked = excluded.is_revoked,
                    mobile_verification_url = excluded.mobile_verification_url
                """,
                (
                    row_id,
                    tx_id,
                    tx_data.get("userId"),
                    tx_data.get("email"),
                    tx_data.get("phoneNumber"),
                    1 if tx_data.get("emailVerified") else 0,
                    1 if tx_data.get("mobileVerified") else 0,
                    1 if tx_data.get("biometricVerified") else 0,
                    tx_data.get("biometricStatus", "pending"),
                    tx_data.get("state"),
                    tx_data.get("userAgent"),
                    tx_data.get("ipAddress"),
                    tx_data.get("expiresAt", time.time() + 900),
                    tx_data.get("lastActiveAt", time.time()),
                    tx_data.get("revokedAt"),
                    1 if tx_data.get("isRevoked") else 0,
                    tx_data.get("createdAt", time.time()),
                    tx_data.get("mobileVerificationUrl"),
                ),
            )


def load_transaction(tx_id: str) -> Optional[Dict[str, Any]]:
    """Retrieves an authentication transaction from auth_sessions."""
    if use_postgres():
        return postgres_database.load_transaction(tx_id)
    with _db_lock:
        with get_db_connection() as conn:
            cur = conn.execute("SELECT * FROM auth_sessions WHERE transaction_id = ?", (tx_id,))
            row = cur.fetchone()
            if not row:
                return None
            row_keys = row.keys()
            return {
                "id": row["transaction_id"],
                "userId": row["user_id"],
                "email": row["email"],
                "phoneNumber": row["phone_number"],
                "emailVerified": bool(row["email_verified"]),
                "mobileVerified": bool(row["mobile_verified"]),
                "biometricVerified": bool(row["biometric_verified"]),
                "biometricStatus": row["biometric_status"],
                "state": row["state"],
                "userAgent": row["user_agent"],
                "ipAddress": row["ip_address"],
                "expiresAt": row["expires_at"],
                "lastActiveAt": row["last_active_at"],
                "revokedAt": row["revoked_at"],
                "isRevoked": bool(row["is_revoked"]),
                "createdAt": row["created_at"],
                "mobileVerificationUrl": row["mobile_verification_url"] if "mobile_verification_url" in row_keys else None,
            }


def consume_authenticated_transaction_for_finalization(
    tx_id: str,
    user_agent: Optional[str] = None,
    ip_address: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """
    Atomically transitions an AUTHENTICATED two-channel transaction to 'session_finalized'.
    Delegates to PostgreSQL row-level UPDATE ... RETURNING * when PostgreSQL is active.
    """
    if use_postgres():
        return postgres_database.consume_authenticated_transaction_for_finalization(
            tx_id, user_agent=user_agent, ip_address=ip_address
        )
    now = time.time()
    with _db_lock:
        with get_db_connection() as conn:
            cur = conn.execute(
                """
                UPDATE auth_sessions
                SET biometric_status = 'session_finalized',
                    last_active_at = ?,
                    expires_at = ?,
                    user_agent = COALESCE(?, user_agent),
                    ip_address = COALESCE(?, ip_address)
                WHERE transaction_id = ?
                  AND email_verified = 1
                  AND mobile_verified = 1
                  AND biometric_verified = 1
                  AND state = 'AUTHENTICATED'
                  AND is_revoked = 0
                  AND expires_at >= ?
                  AND COALESCE(biometric_status, '') <> 'session_finalized'
                """,
                (now, now + 86400 * 7, user_agent, ip_address, tx_id, now),
            )
            if cur.rowcount != 1:
                return None
    return load_transaction(tx_id)



def save_challenge(challenge_data: Dict[str, Any]) -> None:
    """Inserts or updates an authentication challenge in auth_challenges."""
    if use_postgres():
        return postgres_database.save_challenge(challenge_data)
    with _db_lock:
        with get_db_connection() as conn:
            conn.execute(
                """
                INSERT INTO auth_challenges (
                    id, transaction_id, user_id, challenge_type,
                    token_hash, webauthn_challenge, attempts, max_attempts,
                    expires_at, consumed_at, created_at
                ) VALUES (
                    ?, ?, ?, ?,
                    ?, ?, ?, ?,
                    ?, ?, ?
                )
                ON CONFLICT(token_hash) DO UPDATE SET
                    attempts = excluded.attempts,
                    consumed_at = excluded.consumed_at
                """,
                (
                    f"ch_{challenge_data.get('tokenHash', '')[:16]}",
                    challenge_data.get("transactionId"),
                    challenge_data.get("userId"),
                    challenge_data.get("challengeType", "whatsapp_mobile_link"),
                    challenge_data.get("tokenHash"),
                    challenge_data.get("webauthnChallenge"),
                    challenge_data.get("attempts", 0),
                    challenge_data.get("maxAttempts", 3),
                    challenge_data.get("expiresAt", time.time() + 600),
                    challenge_data.get("consumedAt"),
                    challenge_data.get("createdAt", time.time()),
                ),
            )


def load_challenge(token_hash: str) -> Optional[Dict[str, Any]]:
    """Retrieves an authentication challenge by token hash."""
    if use_postgres():
        return postgres_database.load_challenge(token_hash)
    with _db_lock:
        with get_db_connection() as conn:
            cur = conn.execute("SELECT * FROM auth_challenges WHERE token_hash = ?", (token_hash,))
            row = cur.fetchone()
            if not row:
                return None
            return {
                "id": row["id"],
                "transactionId": row["transaction_id"],
                "userId": row["user_id"],
                "challengeType": row["challenge_type"],
                "tokenHash": row["token_hash"],
                "webauthnChallenge": row["webauthn_challenge"],
                "attempts": row["attempts"],
                "maxAttempts": row["max_attempts"],
                "expiresAt": row["expires_at"],
                "consumedAt": row["consumed_at"],
                "createdAt": row["created_at"],
            }


def record_db_audit(audit_entry: Dict[str, Any]) -> None:
    """Records an immutable audit event in auth_audit_events."""
    if use_postgres():
        return postgres_database.record_db_audit(audit_entry)
    with _db_lock:
        with get_db_connection() as conn:
            details_json = json.dumps(audit_entry.get("details", {}))
            conn.execute(
                """
                INSERT INTO auth_audit_events (
                    id, transaction_id, user_id, event_type,
                    status, details, ip_address, user_agent, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    audit_entry.get("id"),
                    audit_entry.get("transaction_id"),
                    audit_entry.get("user_id"),
                    audit_entry.get("event_type"),
                    audit_entry.get("status"),
                    details_json,
                    audit_entry.get("ip_address"),
                    audit_entry.get("user_agent"),
                    audit_entry.get("created_at", time.time()),
                ),
            )


def save_push_subscription(sub_data: Dict[str, Any]) -> None:
    """Inserts or updates a browser push subscription for a user."""
    if use_postgres():
        return postgres_database.save_push_subscription(sub_data)
    with _db_lock:
        with get_db_connection() as conn:
            existing = conn.execute(
                "SELECT user_id FROM push_subscriptions WHERE endpoint = ?",
                (sub_data["endpoint"],),
            ).fetchone()
            if existing and str(existing["user_id"]) != str(sub_data["user_id"]):
                raise ValueError("Push subscription endpoint is bound to another account.")
            conn.execute(
                """
                INSERT INTO push_subscriptions (
                    id, user_id, endpoint, p256dh, auth, device_id, user_agent, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(endpoint) DO UPDATE SET
                    p256dh = excluded.p256dh,
                    auth = excluded.auth,
                    device_id = excluded.device_id,
                    user_agent = excluded.user_agent,
                    updated_at = excluded.updated_at
                """,
                (
                    sub_data.get("id", f"sub_{secrets.token_hex(8)}"),
                    sub_data["user_id"],
                    sub_data["endpoint"],
                    sub_data["p256dh"],
                    sub_data["auth"],
                    sub_data.get("device_id"),
                    sub_data.get("user_agent"),
                    sub_data.get("created_at", time.time()),
                    time.time(),
                ),
            )


def get_push_subscriptions_for_user(user_id: str) -> List[Dict[str, Any]]:
    """Retrieves all active push subscriptions for a user."""
    if use_postgres():
        return postgres_database.get_push_subscriptions_for_user(user_id)
    with _db_lock:
        with get_db_connection() as conn:
            cur = conn.execute("SELECT * FROM push_subscriptions WHERE user_id = ?", (user_id,))
            rows = cur.fetchall()
            return [
                {
                    "id": r["id"],
                    "userId": r["user_id"],
                    "endpoint": r["endpoint"],
                    "p256dh": r["p256dh"],
                    "auth": r["auth"],
                    "deviceId": r["device_id"],
                    "userAgent": r["user_agent"],
                    "createdAt": r["created_at"],
                    "updatedAt": r["updated_at"],
                }
                for r in rows
            ]


def delete_push_subscription(endpoint: str) -> None:
    """Deletes an invalid or expired push subscription."""
    if use_postgres():
        return postgres_database.delete_push_subscription(endpoint)
    with _db_lock:
        with get_db_connection() as conn:
            conn.execute("DELETE FROM push_subscriptions WHERE endpoint = ?", (endpoint,))


def register_device(device_data: Dict[str, Any]) -> None:
    """Registers or updates trusted mobile device metadata (never accepts raw passkey keys)."""
    if use_postgres():
        return postgres_database.register_device(device_data)
    with _db_lock:
        with get_db_connection() as conn:
            existing = conn.execute(
                "SELECT user_id FROM registered_devices WHERE device_id = ?",
                (device_data["device_id"],),
            ).fetchone()
            if existing and str(existing["user_id"]) != str(device_data["user_id"]):
                raise ValueError("Device identifier is bound to another account.")
            conn.execute(
                """
                INSERT INTO registered_devices (
                    id, device_id, user_id, device_name, device_type, platform,
                    credential_id, public_key, sign_count, is_active, last_used_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, 0, ?, ?, ?)
                ON CONFLICT(device_id) DO UPDATE SET
                    device_name = excluded.device_name,
                    device_type = excluded.device_type,
                    platform = excluded.platform,
                    is_active = excluded.is_active,
                    last_used_at = excluded.last_used_at
                """,
                (
                    device_data.get("id", f"dev_{secrets.token_hex(8)}"),
                    device_data["device_id"],
                    device_data["user_id"],
                    device_data.get("device_name", "Mobile Device"),
                    device_data.get("device_type", "mobile"),
                    device_data.get("platform", "Unknown"),
                    1 if device_data.get("is_active", True) else 0,
                    device_data.get("last_used_at", time.time()),
                    device_data.get("created_at", time.time()),
                ),
            )


def get_devices_for_user(user_id: str) -> List[Dict[str, Any]]:
    """Retrieves all registered devices for a user."""
    if use_postgres():
        return postgres_database.get_devices_for_user(user_id)
    with _db_lock:
        with get_db_connection() as conn:
            cur = conn.execute(
                "SELECT * FROM registered_devices WHERE user_id = ? AND is_active = 1", (user_id,)
            )
            rows = cur.fetchall()
            return [
                {
                    "id": r["id"],
                    "deviceId": r["device_id"],
                    "userId": r["user_id"],
                    "deviceName": r["device_name"],
                    "deviceType": r["device_type"],
                    "platform": r["platform"],
                    "credentialId": r["credential_id"],
                    "publicKey": r["public_key"],
                    "signCount": r["sign_count"],
                    "isActive": bool(r["is_active"]),
                    "lastUsedAt": r["last_used_at"],
                    "createdAt": r["created_at"],
                }
                for r in rows
            ]


def get_active_passkeys_for_user(user_id: str) -> List[Dict[str, Any]]:
    """Retrieves all active WebAuthn passkey credentials for a user."""
    if use_postgres():
        return postgres_database.get_active_passkeys_for_user(user_id)
    with _db_lock:
        with get_db_connection() as conn:
            cur = conn.execute(
                """
                SELECT * FROM registered_devices
                WHERE user_id = ? AND is_active = 1 AND credential_id IS NOT NULL AND public_key IS NOT NULL
                ORDER BY created_at DESC
                """,
                (user_id,),
            )
            rows = cur.fetchall()
            return [
                {
                    "id": r["id"],
                    "deviceId": r["device_id"],
                    "userId": r["user_id"],
                    "deviceName": r["device_name"],
                    "deviceType": r["device_type"],
                    "platform": r["platform"],
                    "credentialId": r["credential_id"],
                    "publicKey": r["public_key"],
                    "signCount": r["sign_count"],
                    "isActive": bool(r["is_active"]),
                    "lastUsedAt": r["last_used_at"],
                    "createdAt": r["created_at"],
                }
                for r in rows
            ]


def get_device_by_credential_id(credential_id: str) -> Optional[Dict[str, Any]]:
    """Retrieves an active registered device by its WebAuthn credential ID."""
    if use_postgres():
        return postgres_database.get_device_by_credential_id(credential_id)
    with _db_lock:
        with get_db_connection() as conn:
            cur = conn.execute(
                "SELECT * FROM registered_devices WHERE credential_id = ? AND is_active = 1",
                (credential_id,),
            )
            r = cur.fetchone()
            if not r:
                return None
            return {
                "id": r["id"],
                "deviceId": r["device_id"],
                "userId": r["user_id"],
                "deviceName": r["device_name"],
                "deviceType": r["device_type"],
                "platform": r["platform"],
                "credentialId": r["credential_id"],
                "publicKey": r["public_key"],
                "signCount": r["sign_count"],
                "isActive": bool(r["is_active"]),
                "lastUsedAt": r["last_used_at"],
                "createdAt": r["created_at"],
            }


def save_verified_passkey_device(
    user_id: str,
    device_id: Optional[str],
    credential_id: str,
    public_key: str,
    sign_count: int = 0,
    device_name: str = "Mobile Platform Authenticator",
    platform: str = "Mobile",
) -> Dict[str, Any]:
    """
    Saves a cryptographically verified WebAuthn credential to registered_devices.
    Ensures safe persistence with single credential uniqueness.
    """
    if use_postgres():
        return postgres_database.save_verified_passkey_device(
            user_id, device_id, credential_id, public_key, sign_count, device_name, platform
        )
    final_device_id = device_id or f"dev_{secrets.token_hex(8)}"
    now = time.time()
    with _db_lock:
        with get_db_connection() as conn:
            existing_cred = conn.execute(
                "SELECT user_id FROM registered_devices WHERE credential_id = ?",
                (credential_id,),
            ).fetchone()
            if existing_cred and str(existing_cred["user_id"]) != str(user_id):
                raise ValueError("Passkey credential is already registered to another account.")
            # Check if this device_id already exists to prevent duplicate device_id clash
            existing = conn.execute(
                "SELECT id, user_id FROM registered_devices WHERE device_id = ?",
                (final_device_id,),
            ).fetchone()
            if existing:
                if str(existing["user_id"]) != str(user_id):
                    raise ValueError("Device identifier is already bound to another account.")
                conn.execute(
                    """
                    UPDATE registered_devices
                    SET credential_id = ?, public_key = ?, sign_count = ?,
                        is_active = 1, last_used_at = ?, device_name = ?, platform = ?
                    WHERE device_id = ? AND user_id = ?
                    """,
                    (credential_id, public_key, sign_count, now, device_name, platform, final_device_id, user_id),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO registered_devices (
                        id, device_id, user_id, device_name, device_type, platform,
                        credential_id, public_key, sign_count, is_active, last_used_at, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                    ON CONFLICT(credential_id) DO UPDATE SET
                        device_id = excluded.device_id,
                        public_key = excluded.public_key,
                        sign_count = excluded.sign_count,
                        is_active = 1,
                        last_used_at = excluded.last_used_at
                    """,
                    (
                        f"passkey_{secrets.token_hex(8)}",
                        final_device_id,
                        user_id,
                        device_name,
                        "mobile",
                        platform,
                        credential_id,
                        public_key,
                        sign_count,
                        now,
                        now,
                    ),
                )
    return {
        "deviceId": final_device_id,
        "credentialId": credential_id,
        "userId": user_id,
        "signCount": sign_count,
    }


def update_device_sign_count(credential_id: str, new_sign_count: int) -> None:
    """Updates the signature counter and last_used_at timestamp for a registered passkey."""
    if use_postgres():
        return postgres_database.update_device_sign_count(credential_id, new_sign_count)
    now = time.time()
    with _db_lock:
        with get_db_connection() as conn:
            conn.execute(
                """
                UPDATE registered_devices
                SET sign_count = ?, last_used_at = ?
                WHERE credential_id = ?
                """,
                (new_sign_count, now, credential_id),
            )


# ==============================================================================
# Extended User Profile & Security Management Persistence
# ==============================================================================

def get_user_profile_by_user_id(user_id: str) -> Optional[Dict[str, Any]]:
    """Retrieves full user profile by user_id from SQLite."""
    if use_postgres():
        return postgres_database.get_user_profile_by_user_id(user_id)
    with _db_lock:
        with get_db_connection() as conn:
            cur = conn.execute("SELECT * FROM user_profiles WHERE user_id = ?", (user_id,))
            r = cur.fetchone()
            if not r:
                return None
            keys = r.keys()
            concerns_raw = r["concerns"] if "concerns" in keys else "[]"
            try:
                concerns = json.loads(concerns_raw) if isinstance(concerns_raw, str) else []
            except Exception:
                concerns = []

            return {
                "userId": r["user_id"],
                "email": r["email"],
                "phoneNumber": r["phone_number"],
                "phoneVerified": bool(r["phone_verified"]),
                "displayName": r["display_name"] or "",
                "fullName": r["full_name"] if "full_name" in keys and r["full_name"] else "",
                "username": r["username"] if "username" in keys and r["username"] else "",
                "country": r["country"] if "country" in keys and r["country"] else "",
                "profilePictureUrl": r["profile_picture_url"] if "profile_picture_url" in keys and r["profile_picture_url"] else "",
                "dateOfBirth": r["date_of_birth"] if "date_of_birth" in keys and r["date_of_birth"] else "",
                "preferredLanguage": r["preferred_language"] if "preferred_language" in keys and r["preferred_language"] else "en",
                "timeZone": r["time_zone"] if "time_zone" in keys and r["time_zone"] else "UTC",
                "goal": r["goal"] or "",
                "concerns": concerns,
                "experience": r["experience"] or "",
                "onboardingCompleted": bool(r["onboarding_completed"]),
                "securityTier": r["security_tier"] if "security_tier" in keys else 1,
                "accountStatus": r["account_status"] if "account_status" in keys else "active",
                "createdAt": r["created_at"],
                "updatedAt": r["updated_at"],
            }


def get_user_profile_by_email(email: str) -> Optional[Dict[str, Any]]:
    """Retrieves user profile by normalized email address."""
    if use_postgres():
        return postgres_database.get_user_profile_by_email(email)
    with _db_lock:
        with get_db_connection() as conn:
            cur = conn.execute("SELECT user_id FROM user_profiles WHERE LOWER(email) = LOWER(?)", (email.strip(),))
            r = cur.fetchone()
            if not r:
                return None
            return get_user_profile_by_user_id(r["user_id"])


def check_username_available(username: str, exclude_user_id: Optional[str] = None) -> bool:
    """Checks if a username is valid and available (unique across all accounts)."""
    if use_postgres():
        return postgres_database.check_username_available(username, exclude_user_id)
    clean_username = username.strip().lower()
    if not clean_username or len(clean_username) < 3 or len(clean_username) > 30:
        return False
    # Only allow alphanumeric and underscore
    import re
    if not re.match(r"^[a-zA-Z0-9_]+$", clean_username):
        return False

    with _db_lock:
        with get_db_connection() as conn:
            if exclude_user_id:
                cur = conn.execute(
                    "SELECT id FROM user_profiles WHERE LOWER(username) = ? AND user_id != ?",
                    (clean_username, exclude_user_id),
                )
            else:
                cur = conn.execute(
                    "SELECT id FROM user_profiles WHERE LOWER(username) = ?",
                    (clean_username,),
                )
            return cur.fetchone() is None


def save_or_update_user_profile(user_id: str, profile_data: Dict[str, Any]) -> Dict[str, Any]:
    """Upserts full user profile into user_profiles with validation and atomic SQLite commit."""
    if use_postgres():
        return postgres_database.save_or_update_user_profile(user_id, profile_data)
    now = time.time()
    existing = get_user_profile_by_user_id(user_id)

    email = profile_data.get("email") or (existing.get("email") if existing else "")
    phone = profile_data.get("phoneNumber") or (existing.get("phoneNumber") if existing else "")
    display_name = profile_data.get("displayName") or (existing.get("displayName") if existing else "")
    full_name = profile_data.get("fullName") or (existing.get("fullName") if existing else "")
    username = profile_data.get("username") or (existing.get("username") if existing else "")
    country = profile_data.get("country") or (existing.get("country") if existing else "")
    profile_picture_url = profile_data.get("profilePictureUrl") or (existing.get("profilePictureUrl") if existing else "")
    date_of_birth = profile_data.get("dateOfBirth") or (existing.get("dateOfBirth") if existing else "")
    preferred_language = profile_data.get("preferredLanguage") or (existing.get("preferredLanguage") if existing else "en")
    time_zone = profile_data.get("timeZone") or (existing.get("timeZone") if existing else "UTC")
    goal = profile_data.get("goal") or (existing.get("goal") if existing else "")
    experience = profile_data.get("experience") or (existing.get("experience") if existing else "")

    concerns = profile_data.get("concerns") if "concerns" in profile_data else (existing.get("concerns") if existing else [])
    concerns_json = json.dumps(concerns) if isinstance(concerns, list) else "[]"

    onboarding_completed = 1 if (profile_data.get("onboardingCompleted", False) or (existing and existing.get("onboardingCompleted"))) else 0

    with _db_lock:
        with get_db_connection() as conn:
            conn.execute(
                """
                INSERT INTO user_profiles (
                    id, user_id, email, phone_number, display_name, full_name, username,
                    country, profile_picture_url, date_of_birth, preferred_language, time_zone,
                    goal, concerns, experience, onboarding_completed, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET
                    email = COALESCE(NULLIF(excluded.email, ''), user_profiles.email),
                    phone_number = COALESCE(NULLIF(excluded.phone_number, ''), user_profiles.phone_number),
                    display_name = COALESCE(NULLIF(excluded.display_name, ''), user_profiles.display_name),
                    full_name = COALESCE(NULLIF(excluded.full_name, ''), user_profiles.full_name),
                    username = COALESCE(NULLIF(excluded.username, ''), user_profiles.username),
                    country = COALESCE(NULLIF(excluded.country, ''), user_profiles.country),
                    profile_picture_url = COALESCE(NULLIF(excluded.profile_picture_url, ''), user_profiles.profile_picture_url),
                    date_of_birth = COALESCE(NULLIF(excluded.date_of_birth, ''), user_profiles.date_of_birth),
                    preferred_language = COALESCE(NULLIF(excluded.preferred_language, ''), user_profiles.preferred_language),
                    time_zone = COALESCE(NULLIF(excluded.time_zone, ''), user_profiles.time_zone),
                    goal = COALESCE(NULLIF(excluded.goal, ''), user_profiles.goal),
                    concerns = excluded.concerns,
                    experience = COALESCE(NULLIF(excluded.experience, ''), user_profiles.experience),
                    onboarding_completed = MAX(user_profiles.onboarding_completed, excluded.onboarding_completed),
                    updated_at = excluded.updated_at
                """,
                (
                    f"prof_{secrets.token_hex(8)}",
                    user_id,
                    email,
                    phone,
                    display_name,
                    full_name,
                    username,
                    country,
                    profile_picture_url,
                    date_of_birth,
                    preferred_language,
                    time_zone,
                    goal,
                    concerns_json,
                    experience,
                    onboarding_completed,
                    now,
                    now,
                ),
            )

    return get_user_profile_by_user_id(user_id) or {}


def get_user_registered_passkeys(user_id: str) -> List[Dict[str, Any]]:
    """
    Returns registered passkeys for security dashboard.
    Redacts private/public key raw cryptographic secrets.
    """
    if use_postgres():
        return postgres_database.get_user_registered_passkeys(user_id)
    with _db_lock:
        with get_db_connection() as conn:
            cur = conn.execute(
                """
                SELECT id, device_id, device_name, platform, credential_id, sign_count,
                       is_active, last_used_at, created_at, revoked_at
                FROM registered_devices
                WHERE user_id = ? AND credential_id IS NOT NULL
                ORDER BY created_at DESC
                """,
                (user_id,),
            )
            rows = cur.fetchall()
            return [
                {
                    "id": r["id"],
                    "deviceId": r["device_id"],
                    "deviceName": r["device_name"] or "Platform Passkey",
                    "platform": r["platform"] or "Mobile",
                    "credentialIdPreview": r["credential_id"][:12] + "..." if r["credential_id"] else "",
                    "credentialId": r["credential_id"],
                    "signCount": r["sign_count"],
                    "isActive": bool(r["is_active"]),
                    "lastUsedAt": r["last_used_at"],
                    "createdAt": r["created_at"],
                    "revokedAt": r["revoked_at"],
                }
                for r in rows
            ]


def revoke_passkey_credential(user_id: str, credential_id: str) -> bool:
    """Revokes a specific WebAuthn passkey credential for a user."""
    if use_postgres():
        return postgres_database.revoke_passkey_credential(user_id, credential_id)
    now = time.time()
    with _db_lock:
        with get_db_connection() as conn:
            cur = conn.execute(
                """
                UPDATE registered_devices
                SET is_active = 0, revoked_at = ?
                WHERE user_id = ? AND credential_id = ?
                """,
                (now, user_id, credential_id),
            )
            return cur.rowcount > 0


def get_user_trusted_devices(user_id: str) -> List[Dict[str, Any]]:
    """Returns trusted devices list for user."""
    if use_postgres():
        return postgres_database.get_user_trusted_devices(user_id)
    with _db_lock:
        with get_db_connection() as conn:
            cur = conn.execute(
                """
                SELECT id, device_id, device_name, device_type, platform,
                       is_active, last_used_at, created_at, revoked_at,
                       credential_id
                FROM registered_devices
                WHERE user_id = ?
                ORDER BY created_at DESC
                """,
                (user_id,),
            )
            rows = cur.fetchall()
            # Also get push subscriptions count for this device
            push_cur = conn.execute("SELECT device_id FROM push_subscriptions WHERE user_id = ?", (user_id,))
            push_device_ids = {p["device_id"] for p in push_cur.fetchall() if p["device_id"]}

            return [
                {
                    "id": r["id"],
                    "deviceId": r["device_id"],
                    "deviceName": r["device_name"] or "Mobile Device",
                    "deviceType": r["device_type"] or "mobile",
                    "platform": r["platform"] or "Mobile",
                    "hasPasskey": bool(r["credential_id"]),
                    "hasWebPush": r["device_id"] in push_device_ids,
                    "isActive": bool(r["is_active"]),
                    "lastUsedAt": r["last_used_at"],
                    "createdAt": r["created_at"],
                    "revokedAt": r["revoked_at"],
                }
                for r in rows
            ]


def revoke_trusted_device(user_id: str, device_id: str) -> bool:
    """Revokes a trusted device and its associated passkeys."""
    if use_postgres():
        return postgres_database.revoke_trusted_device(user_id, device_id)
    now = time.time()
    with _db_lock:
        with get_db_connection() as conn:
            cur = conn.execute(
                """
                UPDATE registered_devices
                SET is_active = 0, revoked_at = ?
                WHERE user_id = ? AND device_id = ?
                """,
                (now, user_id, device_id),
            )
            # Also delete push subscription for this device if any
            conn.execute(
                "DELETE FROM push_subscriptions WHERE user_id = ? AND device_id = ?",
                (user_id, device_id),
            )
            return cur.rowcount > 0


def get_user_audit_events(user_id: str, limit: int = 50) -> List[Dict[str, Any]]:
    """Retrieves real audit events for the authenticated user from SQLite."""
    if use_postgres():
        return postgres_database.get_user_audit_events(user_id, limit)
    with _db_lock:
        with get_db_connection() as conn:
            cur = conn.execute(
                """
                SELECT id, transaction_id, event_type, status, details, ip_address, user_agent, created_at
                FROM auth_audit_events
                WHERE user_id = ?
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (user_id, limit),
            )
            rows = cur.fetchall()
            events = []
            for r in rows:
                details = {}
                try:
                    details = json.loads(r["details"]) if r["details"] else {}
                except Exception:
                    pass
                events.append({
                    "id": r["id"],
                    "transactionId": r["transaction_id"],
                    "eventType": r["event_type"],
                    "status": r["status"],
                    "details": details,
                    "ipAddress": r["ip_address"] or "Direct Connection",
                    "userAgent": r["user_agent"] or "Secure Browser",
                    "createdAt": r["created_at"],
                })
            return events


def get_user_active_sessions(user_id: str) -> List[Dict[str, Any]]:
    """Retrieves active sessions for the user from auth_sessions."""
    if use_postgres():
        return postgres_database.get_user_active_sessions(user_id)
    now = time.time()
    with _db_lock:
        with get_db_connection() as conn:
            cur = conn.execute(
                """
                SELECT id, transaction_id, email, user_agent, ip_address,
                       created_at, last_active_at, expires_at, is_revoked, state
                FROM auth_sessions
                WHERE user_id = ? AND is_revoked = 0 AND expires_at > ?
                ORDER BY last_active_at DESC
                """,
                (user_id, now),
            )
            rows = cur.fetchall()
            return [
                {
                    "sessionId": r["transaction_id"],
                    "transactionId": r["transaction_id"],
                    "email": r["email"],
                    "userAgent": r["user_agent"] or "Desktop Web Browser",
                    "ipAddress": r["ip_address"] or "Active Session",
                    "createdAt": r["created_at"],
                    "lastActiveAt": r["last_active_at"],
                    "expiresAt": r["expires_at"],
                    "state": r["state"],
                }
                for r in rows
            ]


def revoke_user_session(user_id: str, session_id: str) -> bool:
    """Revokes a specific session for a user."""
    if use_postgres():
        return postgres_database.revoke_user_session(user_id, session_id)
    now = time.time()
    with _db_lock:
        with get_db_connection() as conn:
            cur = conn.execute(
                """
                UPDATE auth_sessions
                SET is_revoked = 1, revoked_at = ?, state = 'REVOKED'
                WHERE user_id = ? AND (transaction_id = ? OR id = ?)
                """,
                (now, user_id, session_id, session_id),
            )
            return cur.rowcount > 0


def revoke_all_other_sessions(user_id: str, current_session_id: str) -> int:
    """Revokes all active sessions for a user except the current session."""
    if use_postgres():
        return postgres_database.revoke_all_other_sessions(user_id, current_session_id)
    now = time.time()
    with _db_lock:
        with get_db_connection() as conn:
            cur = conn.execute(
                """
                UPDATE auth_sessions
                SET is_revoked = 1, revoked_at = ?, state = 'REVOKED'
                WHERE user_id = ? AND transaction_id != ? AND id != ? AND is_revoked = 0
                """,
                (now, user_id, current_session_id, current_session_id),
            )
            return cur.rowcount


def get_security_preferences(user_id: str) -> Dict[str, bool]:
    """Retrieves security notification preferences for user."""
    if use_postgres():
        return postgres_database.get_security_preferences(user_id)
    with _db_lock:
        with get_db_connection() as conn:
            cur = conn.execute(
                """
                SELECT notify_new_device, notify_new_passkey, notify_failed_login, notify_security_changes
                FROM user_profiles WHERE user_id = ?
                """,
                (user_id,),
            )
            r = cur.fetchone()
            if not r:
                return {
                    "notifyNewDevice": True,
                    "notifyNewPasskey": True,
                    "notifyFailedLogin": True,
                    "notifySecurityChanges": True,
                }
            keys = r.keys()
            return {
                "notifyNewDevice": bool(r["notify_new_device"]) if "notify_new_device" in keys else True,
                "notifyNewPasskey": bool(r["notify_new_passkey"]) if "notify_new_passkey" in keys else True,
                "notifyFailedLogin": bool(r["notify_failed_login"]) if "notify_failed_login" in keys else True,
                "notifySecurityChanges": bool(r["notify_security_changes"]) if "notify_security_changes" in keys else True,
            }


def update_security_preferences(user_id: str, prefs: Dict[str, bool]) -> Dict[str, bool]:
    """Updates security notification preferences for user, creating profile record if absent."""
    if use_postgres():
        return postgres_database.update_security_preferences(user_id, prefs)
    now = time.time()
    current = get_security_preferences(user_id)
    # Merge existing preferences with provided updates
    merged = {**current, **prefs}
    with _db_lock:
        with get_db_connection() as conn:
            conn.execute(
                """
                INSERT INTO user_profiles (
                    id, user_id, email, phone_number, display_name, full_name, username,
                    country, profile_picture_url, date_of_birth, preferred_language, time_zone,
                    goal, concerns, experience, onboarding_completed, created_at, updated_at,
                    notify_new_device, notify_new_passkey, notify_failed_login, notify_security_changes
                ) VALUES (?, ?, '', '', '', '', '', '', '', '', 'en', 'UTC', '', '[]', '', 0, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET
                    notify_new_device = excluded.notify_new_device,
                    notify_new_passkey = excluded.notify_new_passkey,
                    notify_failed_login = excluded.notify_failed_login,
                    notify_security_changes = excluded.notify_security_changes,
                    updated_at = excluded.updated_at
                """,
                (
                    f"prof_{secrets.token_hex(8)}",
                    user_id,
                    now,
                    now,
                    1 if merged.get("notifyNewDevice", True) else 0,
                    1 if merged.get("notifyNewPasskey", True) else 0,
                    1 if merged.get("notifyFailedLogin", True) else 0,
                    1 if merged.get("notifySecurityChanges", True) else 0,
                ),
            )
    return get_security_preferences(user_id)


def get_user_by_phone(phone_number: str) -> Optional[Dict[str, Any]]:
    """Retrieves verified user identity by normalized phone number."""
    if use_postgres():
        return postgres_database.get_user_by_phone(phone_number)
    if not phone_number:
        return None
    # Strip spaces, hyphens, and parens for uniform matching
    clean_digits = re.sub(r"[^\d+]", "", phone_number.strip())
    with _db_lock:
        with get_db_connection() as conn:
            # 1. Check user_profiles
            cur = conn.execute(
                """
                SELECT user_id, email, phone_number, full_name, display_name
                FROM user_profiles
                WHERE REPLACE(REPLACE(REPLACE(REPLACE(phone_number, ' ', ''), '-', ''), '(', ''), ')', '') = ?
                   OR phone_number = ?
                LIMIT 1
                """,
                (clean_digits, phone_number.strip()),
            )
            r = cur.fetchone()
            if r:
                return {
                    "userId": r["user_id"],
                    "email": r["email"],
                    "phoneNumber": r["phone_number"],
                    "displayName": r["display_name"] or r["full_name"] or r["email"].split("@")[0],
                }

            # 2. Fallback to auth_sessions where phone was verified
            cur2 = conn.execute(
                """
                SELECT user_id, email, phone_number
                FROM auth_sessions
                WHERE (REPLACE(REPLACE(REPLACE(REPLACE(phone_number, ' ', ''), '-', ''), '(', ''), ')', '') = ?
                   OR phone_number = ?)
                  AND user_id IS NOT NULL
                  AND mobile_verified = 1
                ORDER BY created_at DESC
                LIMIT 1
                """,
                (clean_digits, phone_number.strip()),
            )
            r2 = cur2.fetchone()
            if r2:
                return {
                    "userId": r2["user_id"],
                    "email": r2["email"],
                    "phoneNumber": r2["phone_number"],
                    "displayName": r2["email"].split("@")[0],
                }
            return None


def save_push_login_transaction(tx: Dict[str, Any]) -> None:
    """Inserts or replaces a push login transaction in SQLite."""
    if use_postgres():
        return postgres_database.save_push_login_transaction(tx)
    with _db_lock:
        with get_db_connection() as conn:
            conn.execute(
                """
                INSERT INTO push_login_transactions (
                    id, transaction_id, user_id, phone_number, mobile_token_hash,
                    state, webauthn_challenge, credential_id, ip_address, user_agent,
                    browser_name, os_name, created_at, expires_at, approved_at,
                    rejected_at, authenticated_at, completed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(transaction_id) DO UPDATE SET
                    state = excluded.state,
                    webauthn_challenge = excluded.webauthn_challenge,
                    credential_id = excluded.credential_id,
                    approved_at = excluded.approved_at,
                    rejected_at = excluded.rejected_at,
                    authenticated_at = excluded.authenticated_at,
                    completed_at = excluded.completed_at
                """,
                (
                    tx.get("id") or f"ptx_{secrets.token_hex(8)}",
                    tx["transactionId"],
                    tx["userId"],
                    tx["phoneNumber"],
                    tx["mobileTokenHash"],
                    tx.get("state", "PENDING_APPROVAL"),
                    tx.get("webauthnChallenge"),
                    tx.get("credentialId"),
                    tx.get("ipAddress"),
                    tx.get("userAgent"),
                    tx.get("browserName", "Browser"),
                    tx.get("osName", "Device"),
                    tx["createdAt"],
                    tx["expiresAt"],
                    tx.get("approvedAt"),
                    tx.get("rejectedAt"),
                    tx.get("authenticatedAt"),
                    tx.get("completedAt"),
                ),
            )


def get_push_login_transaction(transaction_id: str) -> Optional[Dict[str, Any]]:
    """Retrieves a push login transaction by transaction_id."""
    if use_postgres():
        return postgres_database.get_push_login_transaction(transaction_id)
    with _db_lock:
        with get_db_connection() as conn:
            cur = conn.execute(
                "SELECT * FROM push_login_transactions WHERE transaction_id = ?",
                (transaction_id,),
            )
            r = cur.fetchone()
            if not r:
                return None
            return {
                "id": r["id"],
                "transactionId": r["transaction_id"],
                "userId": r["user_id"],
                "phoneNumber": r["phone_number"],
                "mobileTokenHash": r["mobile_token_hash"],
                "state": r["state"],
                "webauthnChallenge": r["webauthn_challenge"],
                "credentialId": r["credential_id"],
                "ipAddress": r["ip_address"],
                "userAgent": r["user_agent"],
                "browserName": r["browser_name"],
                "osName": r["os_name"],
                "createdAt": r["created_at"],
                "expiresAt": r["expires_at"],
                "approvedAt": r["approved_at"],
                "rejectedAt": r["rejected_at"],
                "authenticatedAt": r["authenticated_at"],
                "completedAt": r["completed_at"],
            }


def get_push_login_transaction_by_hash(token_hash: str) -> Optional[Dict[str, Any]]:
    """Retrieves a push login transaction by mobile token hash."""
    if use_postgres():
        return postgres_database.get_push_login_transaction_by_hash(token_hash)
    with _db_lock:
        with get_db_connection() as conn:
            cur = conn.execute(
                "SELECT * FROM push_login_transactions WHERE mobile_token_hash = ?",
                (token_hash,),
            )
            r = cur.fetchone()
            if not r:
                return None
            return {
                "id": r["id"],
                "transactionId": r["transaction_id"],
                "userId": r["user_id"],
                "phoneNumber": r["phone_number"],
                "mobileTokenHash": r["mobile_token_hash"],
                "state": r["state"],
                "webauthnChallenge": r["webauthn_challenge"],
                "credentialId": r["credential_id"],
                "ipAddress": r["ip_address"],
                "userAgent": r["user_agent"],
                "browserName": r["browser_name"],
                "osName": r["os_name"],
                "createdAt": r["created_at"],
                "expiresAt": r["expires_at"],
                "approvedAt": r["approved_at"],
                "rejectedAt": r["rejected_at"],
                "authenticatedAt": r["authenticated_at"],
                "completedAt": r["completed_at"],
            }


def update_push_login_transaction_state(
    transaction_id: str,
    new_state: str,
    webauthn_challenge: Optional[str] = None,
    credential_id: Optional[str] = None,
    approved_at: Optional[float] = None,
    rejected_at: Optional[float] = None,
    authenticated_at: Optional[float] = None,
    completed_at: Optional[float] = None,
) -> bool:
    """Updates the state and lifecycle timestamps of a push login transaction."""
    if use_postgres():
        return postgres_database.update_push_login_transaction_state(
            transaction_id, new_state, webauthn_challenge, credential_id,
            approved_at, rejected_at, authenticated_at, completed_at
        )
    with _db_lock:
        with get_db_connection() as conn:
            cur = conn.execute(
                """
                UPDATE push_login_transactions
                SET state = ?,
                    webauthn_challenge = COALESCE(?, webauthn_challenge),
                    credential_id = COALESCE(?, credential_id),
                    approved_at = COALESCE(?, approved_at),
                    rejected_at = COALESCE(?, rejected_at),
                    authenticated_at = COALESCE(?, authenticated_at),
                    completed_at = COALESCE(?, completed_at)
                WHERE transaction_id = ?
                """,
                (
                    new_state,
                    webauthn_challenge,
                    credential_id,
                    approved_at,
                    rejected_at,
                    authenticated_at,
                    completed_at,
                    transaction_id,
                ),
            )
            return cur.rowcount > 0


def consume_push_login_for_finalization(transaction_id: str) -> Optional[Dict[str, Any]]:
    """
    Atomically transitions an AUTHENTICATED push login transaction to COMPLETED.
    Only one concurrent request/worker can claim the row.
    """
    if use_postgres():
        return postgres_database.consume_push_login_for_finalization(transaction_id)
    now = time.time()
    with _db_lock:
        with get_db_connection() as conn:
            cur = conn.execute(
                """
                UPDATE push_login_transactions
                SET state = 'COMPLETED',
                    completed_at = ?
                WHERE transaction_id = ?
                  AND state = 'AUTHENTICATED'
                  AND expires_at >= ?
                """,
                (now, transaction_id, now),
            )
            if cur.rowcount != 1:
                return None
    return get_push_login_transaction(transaction_id)


def revoke_auth_session(session_or_tx_id: str) -> bool:
    """Revokes an active session by transaction_id or session id."""
    if use_postgres():
        return postgres_database.revoke_auth_session(session_or_tx_id)
    now = time.time()
    with _db_lock:
        with get_db_connection() as conn:
            cur = conn.execute(
                """
                UPDATE auth_sessions
                SET is_revoked = 1, revoked_at = ?, state = 'REVOKED'
                WHERE transaction_id = ? OR id = ?
                """,
                (now, session_or_tx_id, session_or_tx_id),
            )
            return cur.rowcount > 0


def delete_user_account(user_id: str) -> bool:
    """Deletes all data for a user across all persistence tables."""
    if use_postgres():
        return postgres_database.delete_user_account(user_id)
    with _db_lock:
        with get_db_connection() as conn:
            conn.execute("DELETE FROM gmail_message_metadata WHERE user_id = ?", (user_id,))
            conn.execute("DELETE FROM gmail_ingestion_checkpoints WHERE user_id = ?", (user_id,))
            conn.execute("DELETE FROM gmail_ingestion_jobs WHERE user_id = ?", (user_id,))
            conn.execute("DELETE FROM gmail_ingestion_consents WHERE user_id = ?", (user_id,))
            conn.execute("DELETE FROM gmail_oauth_transactions WHERE user_id = ?", (user_id,))
            conn.execute("DELETE FROM gmail_connections WHERE user_id = ?", (user_id,))
            conn.execute("DELETE FROM auth_challenges WHERE user_id = ?", (user_id,))
            conn.execute("DELETE FROM auth_sessions WHERE user_id = ?", (user_id,))
            conn.execute("DELETE FROM registered_devices WHERE user_id = ?", (user_id,))
            conn.execute("DELETE FROM push_subscriptions WHERE user_id = ?", (user_id,))
            conn.execute("DELETE FROM push_login_transactions WHERE user_id = ?", (user_id,))
            conn.execute("DELETE FROM auth_audit_events WHERE user_id = ?", (user_id,))
            conn.execute("DELETE FROM user_profiles WHERE user_id = ?", (user_id,))
    return True


# ==============================================================================
# Gmail OAuth Integration Persistence (Isolated Layer)
# ==============================================================================

def _row_to_gmail_connection(r: sqlite3.Row) -> Dict[str, Any]:
    scopes: List[str] = ["https://www.googleapis.com/auth/gmail.metadata"]
    try:
        parsed = json.loads(r["granted_scopes"]) if r["granted_scopes"] else []
        if isinstance(parsed, list):
            scopes = parsed
    except Exception:
        pass
    return {
        "id": r["id"],
        "userId": r["user_id"],
        "gmailAddress": r["gmail_address"],
        "encryptedRefreshToken": r["encrypted_refresh_token"],
        "grantedScopes": scopes,
        "status": r["status"],
        "connectedAt": r["connected_at"],
        "lastVerifiedAt": r["last_verified_at"],
        "reauthRequired": bool(r["reauth_required"]),
        "reauthReason": r["reauth_reason"],
        "accessTokenExpiresAt": r["access_token_expires_at"],
        "refreshTokenIssuedAt": r["refresh_token_issued_at"],
        "refreshTokenExpiresEstimateAt": r["refresh_token_expires_estimate_at"],
        "lastErrorCode": r["last_error_code"],
        "createdAt": r["created_at"],
        "updatedAt": r["updated_at"],
    }


def save_gmail_oauth_transaction(tx_data: Dict[str, Any]) -> None:
    """Persists a short-lived, single-use Gmail OAuth state & encrypted PKCE verifier."""
    if use_postgres():
        return postgres_database.save_gmail_oauth_transaction(tx_data)
    now = time.time()
    tx_id = tx_data.get("id") or f"goauth_{secrets.token_hex(12)}"
    with _db_lock:
        with get_db_connection() as conn:
            conn.execute(
                """
                INSERT INTO gmail_oauth_transactions (
                    id, state_hash, user_id, session_id, code_verifier_encrypted,
                    redirect_uri, requested_scope, action_type, expires_at,
                    consumed_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    tx_id,
                    tx_data["stateHash"],
                    tx_data["userId"],
                    tx_data["sessionId"],
                    tx_data["codeVerifierEncrypted"],
                    tx_data["redirectUri"],
                    tx_data.get("requestedScope", "https://www.googleapis.com/auth/gmail.metadata"),
                    tx_data.get("actionType", "connect"),
                    tx_data.get("expiresAt", now + 600),
                    tx_data.get("consumedAt"),
                    tx_data.get("createdAt", now),
                ),
            )


def consume_gmail_oauth_transaction(
    state_hash: str,
    user_id: str,
    session_id: str,
    now_ts: Optional[float] = None,
) -> Dict[str, Any]:
    """
    Atomically validates ownership, expiry, and single-use consumption of a Gmail OAuth state.
    Returns { outcome: 'consumed' | 'not_found' | 'replayed' | 'expired' | 'ownership_mismatch', transaction: dict|None }.
    """
    if use_postgres():
        return postgres_database.consume_gmail_oauth_transaction(state_hash, user_id, session_id, now_ts)
    now = now_ts if now_ts is not None else time.time()
    with _db_lock:
        with get_db_connection() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            cur = conn.execute(
                "SELECT * FROM gmail_oauth_transactions WHERE state_hash = ? LIMIT 1",
                (state_hash,),
            )
            r = cur.fetchone()
            if not r:
                return {"outcome": "not_found", "transaction": None}

            if r["consumed_at"] is not None:
                return {"outcome": "replayed", "transaction": None}

            if r["expires_at"] < now:
                return {"outcome": "expired", "transaction": None}

            if r["user_id"] != user_id or r["session_id"] != session_id:
                # Burn the leaked/hijacked state token immediately so it cannot be retried
                conn.execute(
                    "UPDATE gmail_oauth_transactions SET consumed_at = ? WHERE state_hash = ? AND consumed_at IS NULL",
                    (now, state_hash),
                )
                return {"outcome": "ownership_mismatch", "transaction": None}

            upd = conn.execute(
                "UPDATE gmail_oauth_transactions SET consumed_at = ? WHERE state_hash = ? AND consumed_at IS NULL",
                (now, state_hash),
            )
            if upd.rowcount != 1:
                return {"outcome": "replayed", "transaction": None}

            return {
                "outcome": "consumed",
                "transaction": {
                    "id": r["id"],
                    "userId": r["user_id"],
                    "sessionId": r["session_id"],
                    "codeVerifierEncrypted": r["code_verifier_encrypted"],
                    "redirectUri": r["redirect_uri"],
                    "requestedScope": r["requested_scope"],
                    "actionType": r["action_type"],
                    "expiresAt": r["expires_at"],
                    "consumedAt": now,
                    "createdAt": r["created_at"],
                },
            }


def delete_user_gmail_oauth_transactions(user_id: str) -> int:
    """Removes all pending/historical Gmail OAuth transactions for a user."""
    if use_postgres():
        return postgres_database.delete_user_gmail_oauth_transactions(user_id)
    with _db_lock:
        with get_db_connection() as conn:
            cur = conn.execute("DELETE FROM gmail_oauth_transactions WHERE user_id = ?", (user_id,))
            return cur.rowcount


def get_gmail_connection(user_id: str) -> Optional[Dict[str, Any]]:
    """Retrieves the single Gmail connection record isolated to `user_id`."""
    if use_postgres():
        return postgres_database.get_gmail_connection(user_id)
    with _db_lock:
        with get_db_connection() as conn:
            cur = conn.execute(
                "SELECT * FROM gmail_connections WHERE user_id = ? LIMIT 1",
                (user_id,),
            )
            r = cur.fetchone()
            return _row_to_gmail_connection(r) if r else None


def save_gmail_connection(conn_data: Dict[str, Any]) -> Dict[str, Any]:
    """Inserts or updates the isolated Gmail connection for a single user."""
    if use_postgres():
        return postgres_database.save_gmail_connection(conn_data)
    now = time.time()
    conn_id = conn_data.get("id") or f"gmconn_{secrets.token_hex(12)}"
    scopes_json = json.dumps(conn_data.get("grantedScopes", ["https://www.googleapis.com/auth/gmail.metadata"]))
    with _db_lock:
        with get_db_connection() as conn:
            conn.execute(
                """
                INSERT INTO gmail_connections (
                    id, user_id, gmail_address, encrypted_refresh_token, granted_scopes,
                    status, connected_at, last_verified_at, reauth_required, reauth_reason,
                    access_token_expires_at, refresh_token_issued_at, refresh_token_expires_estimate_at,
                    last_error_code, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET
                    gmail_address = excluded.gmail_address,
                    encrypted_refresh_token = excluded.encrypted_refresh_token,
                    granted_scopes = excluded.granted_scopes,
                    status = excluded.status,
                    connected_at = excluded.connected_at,
                    last_verified_at = excluded.last_verified_at,
                    reauth_required = excluded.reauth_required,
                    reauth_reason = excluded.reauth_reason,
                    access_token_expires_at = excluded.access_token_expires_at,
                    refresh_token_issued_at = excluded.refresh_token_issued_at,
                    refresh_token_expires_estimate_at = excluded.refresh_token_expires_estimate_at,
                    last_error_code = excluded.last_error_code,
                    updated_at = excluded.updated_at
                """,
                (
                    conn_id,
                    conn_data["userId"],
                    conn_data["gmailAddress"].strip().lower(),
                    conn_data["encryptedRefreshToken"],
                    scopes_json,
                    conn_data.get("status", "connected"),
                    conn_data.get("connectedAt", now),
                    conn_data.get("lastVerifiedAt", now),
                    1 if conn_data.get("reauthRequired", False) else 0,
                    conn_data.get("reauthReason"),
                    conn_data.get("accessTokenExpiresAt"),
                    conn_data.get("refreshTokenIssuedAt", now),
                    conn_data.get("refreshTokenExpiresEstimateAt"),
                    conn_data.get("lastErrorCode"),
                    conn_data.get("createdAt", now),
                    now,
                ),
            )
    return get_gmail_connection(conn_data["userId"])


def mark_gmail_connection_reauth_required(
    user_id: str,
    reason: str,
    error_code: Optional[str] = None,
) -> bool:
    """Flags an existing Gmail connection as requiring user reauthorisation."""
    if use_postgres():
        return postgres_database.mark_gmail_connection_reauth_required(user_id, reason, error_code)
    now = time.time()
    with _db_lock:
        with get_db_connection() as conn:
            cur = conn.execute(
                """
                UPDATE gmail_connections
                SET status = 'reauth_required',
                    reauth_required = 1,
                    reauth_reason = ?,
                    last_error_code = ?,
                    access_token_expires_at = NULL,
                    updated_at = ?
                WHERE user_id = ?
                """,
                (reason, error_code, now, user_id),
            )
            return cur.rowcount > 0


def update_gmail_connection_verified(
    user_id: str,
    verified_at: float,
    access_token_expires_at: Optional[float] = None,
    encrypted_refresh_token: Optional[str] = None,
    refresh_token_issued_at: Optional[float] = None,
    refresh_token_expires_estimate_at: Optional[float] = None,
) -> bool:
    """Updates verification and credential expiry metadata after a live Gmail profile verification."""
    if use_postgres():
        return postgres_database.update_gmail_connection_verified(
            user_id,
            verified_at,
            access_token_expires_at=access_token_expires_at,
            encrypted_refresh_token=encrypted_refresh_token,
            refresh_token_issued_at=refresh_token_issued_at,
            refresh_token_expires_estimate_at=refresh_token_expires_estimate_at,
        )
    now = time.time()
    with _db_lock:
        with get_db_connection() as conn:
            cur = conn.execute(
                """
                UPDATE gmail_connections
                SET status = 'connected',
                    reauth_required = 0,
                    reauth_reason = NULL,
                    last_error_code = NULL,
                    last_verified_at = ?,
                    access_token_expires_at = COALESCE(?, access_token_expires_at),
                    encrypted_refresh_token = COALESCE(?, encrypted_refresh_token),
                    refresh_token_issued_at = COALESCE(?, refresh_token_issued_at),
                    refresh_token_expires_estimate_at = COALESCE(?, refresh_token_expires_estimate_at),
                    updated_at = ?
                WHERE user_id = ?
                """,
                (
                    verified_at,
                    access_token_expires_at,
                    encrypted_refresh_token,
                    refresh_token_issued_at,
                    refresh_token_expires_estimate_at,
                    now,
                    user_id,
                ),
            )
            return cur.rowcount > 0


def delete_gmail_connection(user_id: str) -> bool:
    """Permanently deletes stored Gmail credentials and connection metadata for `user_id`."""
    if use_postgres():
        return postgres_database.delete_gmail_connection(user_id)
    with _db_lock:
        with get_db_connection() as conn:
            conn.execute("DELETE FROM gmail_message_metadata WHERE user_id = ?", (user_id,))
            conn.execute("DELETE FROM gmail_ingestion_checkpoints WHERE user_id = ?", (user_id,))
            conn.execute("DELETE FROM gmail_ingestion_jobs WHERE user_id = ?", (user_id,))
            conn.execute("DELETE FROM gmail_ingestion_consents WHERE user_id = ?", (user_id,))
            cur = conn.execute("DELETE FROM gmail_connections WHERE user_id = ?", (user_id,))
            return cur.rowcount > 0


# Method aliases for parity across layers
revoke_device = revoke_trusted_device
load_push_login_transaction_by_id = get_push_login_transaction
update_push_login_state = update_push_login_transaction_state



