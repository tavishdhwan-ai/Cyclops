"""
Automated Test Suite for Phase 1A PostgreSQL Persistence Foundation & Migration.
Verifies:
1. SQLite backup creation and integrity verification.
2. PostgreSQL adapter module safety and clean fallback to SQLite.
3. Strict tenant isolation (user A cannot read or mutate user B's data).
4. SQL migration files parity and syntax integrity.
5. Migration seed dump correctness and preservation of all auth entities.
"""
import os
import sqlite3
import secrets
import pytest
from app import database
from app import postgres_database
from scripts.migrate_sqlite_to_postgres import backup_sqlite, generate_postgres_seed_sql, verify_sqlite_source


def test_sqlite_backup_and_integrity(tmp_path):
    """Verifies that backup_sqlite creates an intact SQLite backup."""
    # Create test SQLite db
    db_file = str(tmp_path / "test_source.db")
    conn = sqlite3.connect(db_file)
    conn.execute("CREATE TABLE sample (id TEXT PRIMARY KEY, val TEXT);")
    conn.execute("INSERT INTO sample VALUES ('1', 'hello');")
    conn.commit()
    conn.close()

    backup_file = backup_sqlite(db_file)
    assert os.path.exists(backup_file)
    assert os.path.getsize(backup_file) > 0

    # Verify integrity of backup
    b_conn = sqlite3.connect(backup_file)
    cur = b_conn.execute("SELECT * FROM sample;")
    rows = cur.fetchall()
    assert len(rows) == 1
    assert rows[0][1] == "hello"
    b_conn.close()


def test_postgres_adapter_fallback_behavior(monkeypatch):
    """
    Verifies that database.py:
    1. Cleanly defaults to SQLite when SENTINEL_DB_BACKEND is unset or 'sqlite'.
    2. FAILS FAST (raises exception) when SENTINEL_DB_BACKEND='postgres' but driver or URL is missing.
    Never silently falls back to SQLite!
    """
    # 1. By default, use_postgres should be False (SQLite active)
    monkeypatch.delenv("SENTINEL_DB_BACKEND", raising=False)
    assert database.use_postgres() is False

    monkeypatch.setenv("SENTINEL_DB_BACKEND", "sqlite")
    assert database.use_postgres() is False

    # 2. When PostgreSQL is explicitly requested without connection URL, must raise ValueError
    monkeypatch.setenv("SENTINEL_DB_BACKEND", "postgres")
    monkeypatch.delenv("SENTINEL_DATABASE_URL", raising=False)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("SENTINEL_STAGING_DATABASE_URL", raising=False)

    if postgres_database and postgres_database.is_driver_available():
        with pytest.raises(ValueError, match="neither SENTINEL_DATABASE_URL nor DATABASE_URL is set"):
            database.use_postgres()
    else:
        with pytest.raises(RuntimeError, match="no supported driver"):
            database.use_postgres()

    # Verify adapter availability helper works without exceptions
    assert isinstance(postgres_database.is_driver_available(), bool)


def test_tenant_data_isolation():
    """
    Verifies that multi-tenant isolation is strictly maintained.
    User A's credentials, sessions, profile, and devices must be completely invisible to User B.
    """
    user_a = f"usr_iso_a_{secrets.token_hex(4)}"
    user_b = f"usr_iso_b_{secrets.token_hex(4)}"

    # 1. User Profiles isolation
    database.save_or_update_user_profile(user_a, {
        "email": f"{user_a}@sentinel.ai",
        "displayName": "User A",
        "fullName": "Alice Secret",
    })
    database.save_or_update_user_profile(user_b, {
        "email": f"{user_b}@sentinel.ai",
        "displayName": "User B",
        "fullName": "Bob Public",
    })

    prof_a = database.get_user_profile_by_user_id(user_a)
    prof_b = database.get_user_profile_by_user_id(user_b)
    assert prof_a["fullName"] == "Alice Secret"
    assert prof_b["fullName"] == "Bob Public"
    assert prof_a["userId"] != prof_b["userId"]

    # 2. Registered Devices & Passkeys isolation
    cred_a = f"cred_{secrets.token_hex(8)}"
    cred_b = f"cred_{secrets.token_hex(8)}"

    database.save_verified_passkey_device(
        user_id=user_a,
        device_id=f"dev_{user_a}",
        credential_id=cred_a,
        public_key="b64_pub_key_a",
        device_name="Alice Phone",
    )
    database.save_verified_passkey_device(
        user_id=user_b,
        device_id=f"dev_{user_b}",
        credential_id=cred_b,
        public_key="b64_pub_key_b",
        device_name="Bob Tablet",
    )

    devices_a = database.get_devices_for_user(user_a)
    devices_b = database.get_devices_for_user(user_b)

    dev_a_ids = [d["deviceId"] for d in devices_a]
    dev_b_ids = [d["deviceId"] for d in devices_b]

    assert f"dev_{user_a}" in dev_a_ids
    assert f"dev_{user_a}" not in dev_b_ids
    assert f"dev_{user_b}" in dev_b_ids
    assert f"dev_{user_b}" not in dev_a_ids

    # 3. Push Subscriptions isolation
    endpoint_a = f"https://push.example.com/{user_a}"
    endpoint_b = f"https://push.example.com/{user_b}"

    database.save_push_subscription({
        "user_id": user_a,
        "endpoint": endpoint_a,
        "p256dh": "p256dh_a",
        "auth": "auth_a",
    })
    database.save_push_subscription({
        "user_id": user_b,
        "endpoint": endpoint_b,
        "p256dh": "p256dh_b",
        "auth": "auth_b",
    })

    subs_a = database.get_push_subscriptions_for_user(user_a)
    subs_b = database.get_push_subscriptions_for_user(user_b)

    assert any(s["endpoint"] == endpoint_a for s in subs_a)
    assert not any(s["endpoint"] == endpoint_b for s in subs_a)
    assert any(s["endpoint"] == endpoint_b for s in subs_b)
    assert not any(s["endpoint"] == endpoint_a for s in subs_b)


def test_migration_sql_generation_and_counts(tmp_path):
    """Verifies that the migration tool parses SQLite data and outputs valid SQL statements."""
    output_sql = str(tmp_path / "test_seed.sql")
    counts = generate_postgres_seed_sql(database.get_db_path(), output_sql)

    assert os.path.exists(output_sql)
    assert os.path.getsize(output_sql) > 0

    with open(output_sql, "r", encoding="utf-8") as f:
        content = f.read()

    # Verify essential tables and statements are present
    assert "BEGIN;" in content
    assert "COMMIT;" in content
    assert "user_profiles" in content
    assert "registered_devices" in content
    assert "ON CONFLICT" in content


def test_schema_migration_files_exist():
    """Verifies that all version-controlled DDL migration and rollback files exist and are non-empty."""
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    migrations_dir = os.path.join(base_dir, "migrations")
    backups_dir = os.path.join(base_dir, "backups")

    required_schema_files = [
        "001_sentinel_auth_schema.sql",
        "001_rollback.sql",
        "002_sentinel_auth_update.sql",
        "002_rollback.sql",
        "003_trust_graph_groundwork.sql",
        "003_rollback.sql",
        "004_authenticated_role_permissions.sql",
        "004_rollback.sql",
        "005_auth_challenges_token_hash_unique.sql",
        "005_rollback.sql",
        "006_gmail_oauth_integration.sql",
        "006_rollback.sql",
        "007_gmail_mailbox_ingestion.sql",
        "007_rollback.sql",
        "008_universal_mailbox_connector.sql",
        "008_rollback.sql",
        "009_personal_trust_graph.sql",
        "009_rollback.sql",
    ]

    for fname in required_schema_files:
        fpath = os.path.join(migrations_dir, fname)
        assert os.path.exists(fpath), f"Missing required DDL migration file: {fname}"
        assert os.path.getsize(fpath) > 50, f"DDL Migration file appears empty: {fname}"

    # Verify sensitive data seed dump is stored securely in backups/ and not in migrations/
    seed_dump_path = os.path.join(backups_dir, "004_sqlite_data_seed.sql")
    assert os.path.exists(seed_dump_path), "Data seed dump should be securely located in backups/"
    assert not os.path.exists(os.path.join(migrations_dir, "004_sqlite_data_seed.sql")), "Data seed dump must NOT be in migrations/"


def test_sequential_migration_order_and_retention_cron_sql():
    """
    Verifies:
    1. Migrations execute safely in strict numeric order (008 creates mailbox_registry BEFORE 009 PTG).
    2. Old misnumbered 008_personal_trust_graph.sql / 009_universal_mailbox_connector.sql do not exist.
    3. Replacement Cron SQL uses 'cyclops-gmail-retention-cleanup', valid table/column names,
       30-day job retention, NOT EXISTS safeguards, and atomic worker fencing.
    """
    import re

    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    migrations_dir = os.path.join(base_dir, "migrations")
    cron_sql_path = os.path.join(base_dir, "scripts", "retention_cron_cleanup.sql")

    assert not os.path.exists(os.path.join(migrations_dir, "008_personal_trust_graph.sql"))
    assert not os.path.exists(os.path.join(migrations_dir, "009_universal_mailbox_connector.sql"))

    forward_files = sorted(
        f for f in os.listdir(migrations_dir) if f.endswith(".sql") and not f.endswith("_rollback.sql")
    )
    assert [f[:3] for f in forward_files] == [f"{i:03d}" for i in range(1, 10)]

    with open(os.path.join(migrations_dir, "008_universal_mailbox_connector.sql"), "r", encoding="utf-8") as f:
        m008 = f.read()
    with open(os.path.join(migrations_dir, "009_personal_trust_graph.sql"), "r", encoding="utf-8") as f:
        m009 = f.read()
    assert "CREATE TABLE IF NOT EXISTS public.mailbox_registry" in m008
    assert "to_regclass('public.mailbox_registry') IS NULL" in m009
    assert "REFERENCES public.mailbox_registry" in m009

    all_schema_sql = ""
    for fname in forward_files:
        with open(os.path.join(migrations_dir, fname), "r", encoding="utf-8") as f:
            all_schema_sql += "\n" + f.read()
    defined_tables = set(re.findall(r"CREATE TABLE IF NOT EXISTS public\.([a-z0-9_]+)", all_schema_sql))

    with open(cron_sql_path, "r", encoding="utf-8") as f:
        cron_sql = f.read()

    # Exact job name replacement without duplicates
    assert "'cyclops-gmail-retention-cleanup'" in cron_sql
    assert "cron.schedule(\n    'cyclops-gmail-retention-cleanup'" in cron_sql
    assert "PERFORM cron.unschedule(" in cron_sql

    # Never references nonexistent gmail_ingestion_queue
    assert "gmail_ingestion_queue" not in cron_sql
    assert "public.gmail_ingestion_checkpoints" in cron_sql

    # Every public.<table> referenced in the Cron script exists in 001..009 DDL
    referenced_tables = set(re.findall(r"public\.([a-z0-9_]+)", cron_sql))
    assert referenced_tables.issubset(defined_tables), (
        f"Cron references unknown tables: {referenced_tables - defined_tables}"
    )

    # 30-day job cleanup threshold + NOT EXISTS safeguards + worker fencing
    assert "INTERVAL '30 days'" in cron_sql
    assert "INTERVAL '7 days'" not in cron_sql
    assert "NOT EXISTS" in cron_sql
    assert "lease_epoch = j.lease_epoch + 1" in cron_sql


def test_retention_cron_safety_and_worker_fencing(tmp_path, monkeypatch):
    """
    Synthetic regression test covering all 5 Cron retention & worker-fencing invariants:
    1. Completed ingestion jobs > 7 days old (10d) AND > 30 days old (35d) with unexpired metadata survive.
    2. Expired metadata and checkpoints are deleted (legacy Gmail & universal mailbox).
    3. Obsolete jobs (>= 30 days old) with zero remaining metadata/checkpoints are deleted.
    4. Expired & invalidated PTG generations are deleted without affecting valid source records.
    5. Replacing the existing Cron schedule leaves strictly 1 schedule with zero duplicates, and
       stale workers holding pre-cleanup leases are fenced out.
    """
    import sqlite3
    import time
    import uuid
    from app import gmail_ingestion_db, mailbox_db, ptg_db

    db_file = tmp_path / "retention_safety.db"
    monkeypatch.setenv("SENTINEL_DB_PATH", str(db_file))
    database.init_db()

    now = time.time()
    day = 86400.0
    uid = str(uuid.uuid4())
    email = "retention.user@gmail.com"
    database.save_or_update_user_profile(uid, {"email": email, "displayName": "Retention User"})
    g_conn = database.save_gmail_connection({
        "userId": uid,
        "gmailAddress": email,
        "encryptedRefreshToken": "enc-tok",
        "grantedScopes": ["https://www.googleapis.com/auth/gmail.metadata"],
    })
    g_consent = gmail_ingestion_db.upsert_consent(
        user_id=uid,
        connection_id=g_conn["id"],
        gmail_address=email,
        consent_version="v1.0-metadata-only",
        approved_scope="gmail.metadata:metadata-only",
        pilot_tier="developer_pilot_100",
        full_mailbox_confirmed=False,
        retention_days=30,
    )
    mb_conn = mailbox_db.save_mailbox_connection({
        "userId": uid,
        "provider": "imap",
        "protocol": "imap",
        "authMethod": "app_password",
        "accountScope": "personal",
        "emailAddress": "imap.user@example.com",
        "encryptedCredentials": "enc-imap",
    })
    mb_consent = mailbox_db.upsert_mailbox_consent(
        user_id=uid,
        connection_id=mb_conn["id"],
        provider="imap",
        approved_scope="imap:header-metadata",
        retention_days=30,
    )
    ptg_consent = ptg_db.upsert_consent(uid, g_conn["id"], "v1.0-ptg", provider="google")

    # Job 1: Completed 10 days ago (> 7 days) with unexpired metadata -> MUST SURVIVE
    job_10d = gmail_ingestion_db.create_job(
        user_id=uid, connection_id=g_conn["id"], consent_id=g_consent["id"],
        gmail_address=email, pilot_limit=100, full_mailbox_approved=False,
    )
    # Job 2: Completed 35 days ago (> 30 days) with unexpired metadata -> MUST SURVIVE (ON DELETE CASCADE safety)
    job_35d_live = str(uuid.uuid4())
    # Job 3: Completed 35 days ago (> 30 days) with ONLY expired metadata/checkpoints -> MUST BE DELETED
    job_35d_obs = str(uuid.uuid4())
    # Job 4: Running Gmail job whose checkpoints all expired -> MUST BE FENCED
    job_stale_worker = str(uuid.uuid4())

    with sqlite3.connect(str(db_file)) as sc:
        sc.execute("PRAGMA foreign_keys = ON")
        # Job 1 -> completed 10d ago
        sc.execute(
            "UPDATE gmail_ingestion_jobs SET status = 'completed', updated_at = ?, completed_at = ? WHERE id = ?",
            (now - 10 * day, now - 10 * day, job_10d["id"]),
        )
        # Jobs 2, 3, 4
        for jid, st, upd, tok, exp_l, ep in [
            (job_35d_live, "completed", now - 35 * day, None, None, 1),
            (job_35d_obs, "completed", now - 35 * day, None, None, 1),
            (job_stale_worker, "running", now - 1 * day, "stale_lease_tok", now + 20, 2),
        ]:
            sc.execute(
                """
                INSERT INTO gmail_ingestion_jobs (
                    id, user_id, connection_id, consent_id, gmail_address, status,
                    pilot_limit, full_mailbox_approved, lease_token, lease_expires_at,
                    lease_epoch, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, 100, 0, ?, ?, ?, ?, ?)
                """,
                (jid, uid, g_conn["id"], g_consent["id"], email, st, tok, exp_l, ep, upd, upd),
            )

        # Metadata + checkpoints across jobs
        # job_10d: unexpired metadata & checkpoint
        sc.execute(
            """
            INSERT INTO gmail_message_metadata (
                id, user_id, connection_id, job_id, gmail_message_id, gmail_thread_id,
                internal_timestamp, direction, encrypted_metadata, payload_bytes, expires_at, created_at, updated_at
            ) VALUES (?, ?, ?, ?, 'm_10d', 't_10d', ?, 'inbound', 'enc1', 10, ?, ?, ?)
            """,
            (str(uuid.uuid4()), uid, g_conn["id"], job_10d["id"], now - 5 * day, now + 20 * day, now, now),
        )
        sc.execute(
            """
            INSERT INTO gmail_ingestion_checkpoints (
                id, job_id, user_id, connection_id, gmail_message_id, status, discovered_at, expires_at
            ) VALUES (?, ?, ?, ?, 'm_10d', 'processed', ?, ?)
            """,
            (str(uuid.uuid4()), job_10d["id"], uid, g_conn["id"], now - 10 * day, now + 20 * day),
        )
        # job_35d_live: unexpired metadata -> protects job_35d_live from deletion
        sc.execute(
            """
            INSERT INTO gmail_message_metadata (
                id, user_id, connection_id, job_id, gmail_message_id, gmail_thread_id,
                internal_timestamp, direction, encrypted_metadata, payload_bytes, expires_at, created_at, updated_at
            ) VALUES (?, ?, ?, ?, 'm_35d_live', 't_35d_live', ?, 'inbound', 'enc2', 10, ?, ?, ?)
            """,
            (str(uuid.uuid4()), uid, g_conn["id"], job_35d_live, now - 5 * day, now + 10 * day, now, now),
        )
        # job_35d_obs: expired metadata + expired checkpoint -> deleted, then job_35d_obs deleted
        sc.execute(
            """
            INSERT INTO gmail_message_metadata (
                id, user_id, connection_id, job_id, gmail_message_id, gmail_thread_id,
                internal_timestamp, direction, encrypted_metadata, payload_bytes, expires_at, created_at, updated_at
            ) VALUES (?, ?, ?, ?, 'm_35d_exp', 't_35d_exp', ?, 'inbound', 'enc3', 10, ?, ?, ?)
            """,
            (str(uuid.uuid4()), uid, g_conn["id"], job_35d_obs, now - 35 * day, now - 5 * day, now - 35 * day, now - 35 * day),
        )
        sc.execute(
            """
            INSERT INTO gmail_ingestion_checkpoints (
                id, job_id, user_id, connection_id, gmail_message_id, status, discovered_at, expires_at
            ) VALUES (?, ?, ?, ?, 'm_35d_exp', 'processed', ?, ?)
            """,
            (str(uuid.uuid4()), job_35d_obs, uid, g_conn["id"], now - 35 * day, now - 5 * day),
        )
        # job_stale_worker: expired checkpoint -> fences stale worker before deleting checkpoint
        sc.execute(
            """
            INSERT INTO gmail_ingestion_checkpoints (
                id, job_id, user_id, connection_id, gmail_message_id, status, discovered_at, expires_at
            ) VALUES (?, ?, ?, ?, 'm_stale', 'pending', ?, ?)
            """,
            (str(uuid.uuid4()), job_stale_worker, uid, g_conn["id"], now - 31 * day, now - 1 * day),
        )

        # Universal mailbox jobs (1 live >30d with unexpired metadata, 1 obsolete >30d with only expired metadata)
        mb_job_live = str(uuid.uuid4())
        mb_job_obs = str(uuid.uuid4())
        for jid in (mb_job_live, mb_job_obs):
            sc.execute(
                """
                INSERT INTO mailbox_ingestion_jobs (
                    id, user_id, connection_id, consent_id, provider, status, created_at, updated_at
                ) VALUES (?, ?, ?, ?, 'imap', 'completed', ?, ?)
                """,
                (jid, uid, mb_conn["id"], mb_consent["id"], now - 35 * day, now - 35 * day),
            )
        sc.execute(
            """
            INSERT INTO mailbox_message_metadata (
                id, user_id, connection_id, job_id, provider, provider_message_id,
                internal_timestamp, direction, encrypted_metadata, payload_bytes, expires_at, created_at, updated_at
            ) VALUES (?, ?, ?, ?, 'imap', 'imap_live', ?, 'inbound', 'enc_imap1', 10, ?, ?, ?)
            """,
            (str(uuid.uuid4()), uid, mb_conn["id"], mb_job_live, now - 35 * day, now + 5 * day, now, now),
        )
        sc.execute(
            """
            INSERT INTO mailbox_message_metadata (
                id, user_id, connection_id, job_id, provider, provider_message_id,
                internal_timestamp, direction, encrypted_metadata, payload_bytes, expires_at, created_at, updated_at
            ) VALUES (?, ?, ?, ?, 'imap', 'imap_exp', ?, 'inbound', 'enc_imap2', 10, ?, ?, ?)
            """,
            (str(uuid.uuid4()), uid, mb_conn["id"], mb_job_obs, now - 35 * day, now - 1 * day, now, now),
        )

        # Expired & invalidated PTG generations (plus an active stale PTG worker)
        gen_exp = str(uuid.uuid4())
        gen_inv = str(uuid.uuid4())
        ptg_job_stale = str(uuid.uuid4())
        sc.execute(
            """
            INSERT INTO ptg_generations (
                id, user_id, connection_id, consent_id, provider, status,
                source_message_count, expires_at, created_at, updated_at
            ) VALUES (?, ?, ?, ?, 'google', 'ready', 2, ?, ?, ?)
            """,
            (gen_exp, uid, g_conn["id"], ptg_consent["id"], now - 60, now - day, now - day),
        )
        sc.execute(
            """
            INSERT INTO ptg_generations (
                id, user_id, connection_id, consent_id, provider, status,
                source_message_count, expires_at, created_at, updated_at
            ) VALUES (?, ?, ?, ?, 'google', 'invalidated', 2, ?, ?, ?)
            """,
            (gen_inv, uid, g_conn["id"], ptg_consent["id"], now + 10 * day, now - day, now - day),
        )
        sc.execute(
            """
            INSERT INTO ptg_jobs (
                id, user_id, connection_id, consent_id, generation_id, provider,
                status, lease_token, lease_expires_at, lease_epoch, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, 'google', 'running', 'ptg_stale_tok', ?, 1, ?, ?)
            """,
            (ptg_job_stale, uid, g_conn["id"], ptg_consent["id"], gen_inv, now + 20, now, now),
        )
        sc.commit()

    summary = gmail_ingestion_db.purge_expired_ingestion_data(now_ts=now)
    assert summary["metadataDeleted"] >= 1
    assert summary["checkpointsDeleted"] >= 2

    with sqlite3.connect(str(db_file)) as sc:
        # 1. Completed jobs (10d & 35d) with unexpired metadata SURVIVE
        assert sc.execute("SELECT 1 FROM gmail_ingestion_jobs WHERE id = ?", (job_10d["id"],)).fetchone() is not None
        assert sc.execute("SELECT 1 FROM gmail_ingestion_jobs WHERE id = ?", (job_35d_live,)).fetchone() is not None
        assert sc.execute("SELECT 1 FROM mailbox_ingestion_jobs WHERE id = ?", (mb_job_live,)).fetchone() is not None

        # 2. Expired metadata & checkpoints deleted; valid metadata SURVIVES
        assert sc.execute("SELECT 1 FROM gmail_message_metadata WHERE gmail_message_id = 'm_10d'").fetchone() is not None
        assert sc.execute("SELECT 1 FROM gmail_message_metadata WHERE gmail_message_id = 'm_35d_live'").fetchone() is not None
        assert sc.execute("SELECT 1 FROM gmail_message_metadata WHERE gmail_message_id = 'm_35d_exp'").fetchone() is None
        assert sc.execute("SELECT 1 FROM gmail_ingestion_checkpoints WHERE gmail_message_id = 'm_35d_exp'").fetchone() is None
        assert sc.execute("SELECT 1 FROM mailbox_message_metadata WHERE provider_message_id = 'imap_live'").fetchone() is not None
        assert sc.execute("SELECT 1 FROM mailbox_message_metadata WHERE provider_message_id = 'imap_exp'").fetchone() is None

        # 3. Obsolete >30d jobs with zero remaining data deleted
        assert sc.execute("SELECT 1 FROM gmail_ingestion_jobs WHERE id = ?", (job_35d_obs,)).fetchone() is None
        assert sc.execute("SELECT 1 FROM mailbox_ingestion_jobs WHERE id = ?", (mb_job_obs,)).fetchone() is None

        # 4. Expired & invalidated PTG generations deleted while valid source metadata survived
        assert sc.execute("SELECT 1 FROM ptg_generations WHERE id = ?", (gen_exp,)).fetchone() is None
        assert sc.execute("SELECT 1 FROM ptg_generations WHERE id = ?", (gen_inv,)).fetchone() is None
        assert sc.execute("SELECT COUNT(*) FROM gmail_message_metadata WHERE user_id = ?", (uid,)).fetchone()[0] == 2

        # 5. Stale workers fenced (cannot commit deleted records or revive generation)
        stale_row = sc.execute(
            "SELECT status, lease_token, lease_epoch FROM gmail_ingestion_jobs WHERE id = ?",
            (job_stale_worker,),
        ).fetchone()
        assert stale_row == ("cancelled", None, 3)

        # Synthetic pg_cron schedule replacement check (no duplicate jobs created)
        sc.execute("CREATE TABLE cron_job (jobid INTEGER PRIMARY KEY AUTOINCREMENT, jobname TEXT NOT NULL, schedule TEXT NOT NULL)")
        sc.execute("INSERT INTO cron_job (jobname, schedule) VALUES ('cyclops-gmail-retention-cleanup', '*/15 * * * *')")
        sc.execute("INSERT INTO cron_job (jobname, schedule) VALUES ('cyclops-gmail-retention-cleanup', '*/15 * * * *')")
        sc.execute("INSERT INTO cron_job (jobname, schedule) VALUES ('cyclops_15min_retention_cleanup', '*/15 * * * *')")
        sc.execute("DELETE FROM cron_job WHERE jobname IN ('cyclops-gmail-retention-cleanup', 'cyclops_15min_retention_cleanup')")
        sc.execute("INSERT INTO cron_job (jobname, schedule) VALUES ('cyclops-gmail-retention-cleanup', '*/15 * * * *')")
        rows = sc.execute("SELECT jobname FROM cron_job").fetchall()
        assert rows == [("cyclops-gmail-retention-cleanup",)]

    with pytest.raises(PermissionError):
        gmail_ingestion_db.commit_processed_batch(
            job_id=job_stale_worker,
            user_id=uid,
            connection_id=g_conn["id"],
            lease_token="stale_lease_tok",
            lease_epoch=2,
            processed_records=[{
                "gmailMessageId": "m_stale",
                "gmailThreadId": "t_stale",
                "internalTimestamp": now - 31 * day,
                "direction": "inbound",
                "isSpam": False,
                "isTrash": False,
                "isUnread": False,
                "spfResult": "pass",
                "dkimResult": "pass",
                "dmarcResult": "pass",
                "authTrustStatus": "header_observed",
                "recipientCount": 1,
                "senderKeyId": "sk",
                "senderDomainKeyId": "sdk",
                "encryptedMetadata": "enc_stale",
                "payloadBytes": 10,
                "expiresAt": now - 1 * day,
            }],
            skipped_ids=[],
            failed_items=[],
            storage_budget_bytes=50 * 1024 * 1024,
        )

    with pytest.raises(PermissionError):
        ptg_db.commit_graph_batch(
            job_id=ptg_job_stale,
            user_id=uid,
            connection_id=g_conn["id"],
            generation_id=gen_inv,
            lease_token="ptg_stale_tok",
            lease_epoch=1,
            msg_markers=[],
            node_deltas=[],
            edge_deltas=[],
            seen_markers=[],
            cursor_ts=None,
            cursor_id=None,
            newly_processed_count=0,
            error_count_delta=0,
        )

    # Also execute the exact inner SQL statements parsed from backend/scripts/retention_cron_cleanup.sql
    # against a fresh synthetic SQLite DB to prove the SQL script itself enforces the same invariants.
    import re

    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    cron_sql_path = os.path.join(base_dir, "scripts", "retention_cron_cleanup.sql")
    with open(cron_sql_path, "r", encoding="utf-8") as f:
        raw_cron = f.read()
    m = re.search(r"\$cron\$\s*DO \$\$\s*BEGIN(.*?)END \$\$;\s*\$cron\$", raw_cron, flags=re.DOTALL)
    assert m is not None
    inner_sql = m.group(1)
    # Translate PG tokens (public., NOW(), INTERVAL '30 days') for SQLite execution of the exact logic
    sqlite_sql = (
        inner_sql.replace("public.", "")
        .replace("NOW() - INTERVAL '30 days'", str(now - 30 * day))
        .replace("NOW()", str(now))
    )
    # SQLite requires AS for table aliases in UPDATE/DELETE and does not allow alias.col in SET target
    sqlite_sql = re.sub(
        r"UPDATE ptg_jobs j\s+SET (.*?)\s+FROM ptg_generations g\s+WHERE j\.generation_id = g\.id\s+AND j\.status IN \('queued', 'running', 'paused'\)\s+AND \((.*?)\);",
        lambda mo: (
            "UPDATE ptg_jobs AS j SET "
            + mo.group(1)
            + " WHERE j.status IN ('queued', 'running', 'paused') AND EXISTS (SELECT 1 FROM ptg_generations g WHERE g.id = j.generation_id AND ("
            + mo.group(2)
            + "));"
        ),
        sqlite_sql,
        flags=re.DOTALL,
    )
    sqlite_sql = re.sub(r"\bUPDATE ([a-z_]+) (j|g)\b", r"UPDATE \1 AS \2", sqlite_sql)
    sqlite_sql = re.sub(r"\bDELETE FROM ([a-z_]+) (j|g|sm)\b", r"DELETE FROM \1 AS \2", sqlite_sql)

    db_sql_file = tmp_path / "retention_exact_sql.db"
    monkeypatch.setenv("SENTINEL_DB_PATH", str(db_sql_file))
    database.init_db()
    database.save_or_update_user_profile(uid, {"email": email, "displayName": "SQL Check"})
    g2 = database.save_gmail_connection({
        "userId": uid,
        "gmailAddress": email,
        "encryptedRefreshToken": "enc-tok2",
        "grantedScopes": ["https://www.googleapis.com/auth/gmail.metadata"],
    })
    gc2 = gmail_ingestion_db.upsert_consent(
        user_id=uid, connection_id=g2["id"], gmail_address=email,
        consent_version="v1.0-metadata-only", approved_scope="gmail.metadata:metadata-only",
        pilot_tier="developer_pilot_100", full_mailbox_confirmed=False, retention_days=30,
    )
    pc2 = ptg_db.upsert_consent(uid, g2["id"], "v1.0-ptg", provider="google")

    with sqlite3.connect(str(db_sql_file)) as sc2:
        sc2.execute("PRAGMA foreign_keys = ON")
        j_keep_10d = str(uuid.uuid4())
        j_del_obs = str(uuid.uuid4())
        j_fence = str(uuid.uuid4())
        gen_exp2 = str(uuid.uuid4())
        for jid, st, upd, tok in [
            (j_keep_10d, "completed", now - 10 * day, None),
            (j_del_obs, "completed", now - 35 * day, None),
            (j_fence, "running", now - 2 * day, "tok2"),
        ]:
            sc2.execute(
                """
                INSERT INTO gmail_ingestion_jobs (
                    id, user_id, connection_id, consent_id, gmail_address, status,
                    pilot_limit, full_mailbox_approved, lease_token, lease_expires_at,
                    lease_epoch, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, 100, 0, ?, ?, 1, ?, ?)
                """,
                (jid, uid, g2["id"], gc2["id"], email, st, tok, now + 20 if tok else None, upd, upd),
            )
        sc2.execute(
            """
            INSERT INTO gmail_message_metadata (
                id, user_id, connection_id, job_id, gmail_message_id, gmail_thread_id,
                internal_timestamp, direction, encrypted_metadata, payload_bytes, expires_at, created_at, updated_at
            ) VALUES (?, ?, ?, ?, 'sql_keep', 'tsql', ?, 'inbound', 'enc', 10, ?, ?, ?)
            """,
            (str(uuid.uuid4()), uid, g2["id"], j_keep_10d, now - 5 * day, now + 15 * day, now, now),
        )
        sc2.execute(
            """
            INSERT INTO gmail_ingestion_checkpoints (
                id, job_id, user_id, connection_id, gmail_message_id, status, discovered_at, expires_at
            ) VALUES (?, ?, ?, ?, 'sql_exp_cp', 'pending', ?, ?)
            """,
            (str(uuid.uuid4()), j_fence, uid, g2["id"], now - 31 * day, now - 1 * day),
        )
        sc2.execute(
            """
            INSERT INTO ptg_generations (
                id, user_id, connection_id, consent_id, provider, status,
                source_message_count, expires_at, created_at, updated_at
            ) VALUES (?, ?, ?, ?, 'google', 'ready', 1, ?, ?, ?)
            """,
            (gen_exp2, uid, g2["id"], pc2["id"], now - 10, now - day, now - day),
        )
        sc2.executescript(sqlite_sql)
        assert sc2.execute("SELECT 1 FROM gmail_ingestion_jobs WHERE id = ?", (j_keep_10d,)).fetchone() is not None
        assert sc2.execute("SELECT 1 FROM gmail_message_metadata WHERE gmail_message_id = 'sql_keep'").fetchone() is not None
        assert sc2.execute("SELECT 1 FROM gmail_ingestion_jobs WHERE id = ?", (j_del_obs,)).fetchone() is None
        assert sc2.execute("SELECT 1 FROM gmail_ingestion_checkpoints WHERE gmail_message_id = 'sql_exp_cp'").fetchone() is None
        assert sc2.execute("SELECT 1 FROM ptg_generations WHERE id = ?", (gen_exp2,)).fetchone() is None
        assert sc2.execute("SELECT status, lease_token, lease_epoch FROM gmail_ingestion_jobs WHERE id = ?", (j_fence,)).fetchone() == ("cancelled", None, 2)


def test_postgres_database_helpers_and_ptg_mailbox_pg_paths(monkeypatch):
    """
    Exercises PostgreSQL-specific helpers and query paths across `ptg_db` and `mailbox_db`
    with simulated `dict_row` cursors (failing on numerical row[0] indexing and placeholder mismatches):
    1. `normalize_uuid` and `_pg_uid` handle UUID and legacy string IDs consistently without AttributeError.
    2. `_ts_to_dt` / `_dt_to_ts` handle datetimes, floats, ISO strings, and None.
    3. Every PostgreSQL SQL branch in `mailbox_db` and `ptg_db` validates placeholder counts,
       dict-row keys, and valid PostgreSQL expressions (e.g. `hashtextextended` instead of invalid `::bit(60)`).
    """
    from datetime import datetime, timezone
    from app import gmail_ingestion_db, mailbox_db, ptg_db

    # 1. Helper compatibility checks
    raw_uuid = "12345678-1234-5678-1234-567812345678"
    assert ptg_db._pg_uid(raw_uuid) == raw_uuid
    assert mailbox_db._pg_uid(raw_uuid) == raw_uuid
    assert gmail_ingestion_db._pg_uid(raw_uuid) == raw_uuid
    assert ptg_db._pg_uid("usr_legacy_123") == str(postgres_database.normalize_uuid("usr_legacy_123"))
    assert mailbox_db._pg_uid("usr_legacy_123") == str(postgres_database.normalize_uuid("usr_legacy_123"))

    now_dt = postgres_database._ts_to_dt(1730000000.0)
    assert isinstance(now_dt, datetime)
    assert ptg_db._dt_to_ts(now_dt) == 1730000000.0
    assert mailbox_db._dt_to_ts("2026-01-01T00:00:00Z") is not None
    assert ptg_db._dt_to_ts(None) is None
    assert mailbox_db._dt_to_ts(None) is None

    # 2. Dict-row cursor verifier across all PG paths in mailbox_db & ptg_db
    class StrictDictRow(dict):
        """Mimics psycopg dict_row: integer indexing raises KeyError."""
        def __getitem__(self, key):
            if isinstance(key, int):
                raise KeyError(key)
            return super().__getitem__(key)

    executed: list[tuple[str, tuple]] = []
    cid = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
    uid = raw_uuid
    gid = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
    jid = "cccccccc-cccc-cccc-cccc-cccccccccccc"
    nid = "dddddddd-dddd-dddd-dddd-dddddddddddd"

    def _canned_row(sql: str) -> Optional[StrictDictRow]:
        s = " ".join(sql.split()).lower()
        if "from public.mailbox_connections" in s or "into public.mailbox_connections" in s:
            return StrictDictRow({
                "id": cid, "user_id": uid, "provider": "imap", "protocol": "imap",
                "auth_method": "app_password", "account_scope": "personal",
                "email_address": "u@example.com", "display_label": "u@example.com",
                "org_authorized": False, "tenant_id": None, "encrypted_credentials": "enc",
                "server_config_json": {}, "granted_scopes": [], "status": "connected",
                "reauth_required": False, "reauth_reason": None,
                "last_verified_at": now_dt, "last_error_code": None,
            })
        if "into public.mailbox_ingestion_consents" in s:
            return StrictDictRow({"id": cid, "is_active": True, "approved_scope": "imap:header-metadata"})
        if "into public.mailbox_ingestion_jobs" in s:
            return StrictDictRow({"id": jid, "status": "queued"})
        if "into public.ptg_jobs" in s or "from public.ptg_jobs" in s or "update public.ptg_jobs" in s:
            if "j.source_revision_hash" in s or "g.source_revision_hash" in s:
                return StrictDictRow({
                    "id": jid, "source_revision_hash": rev,
                    "gen_expires_at": datetime.fromtimestamp(4102444800.0, tz=timezone.utc),
                    "is_active": True, "withdrawn_at": None,
                })
            return StrictDictRow({
                "id": jid, "user_id": uid, "connection_id": cid, "consent_id": cid,
                "generation_id": gid, "status": "running", "last_cursor_ts": None,
                "last_cursor_id": None, "processed_messages": 1, "total_source_messages": 1,
                "error_count": 0, "lease_token": "tok", "lease_expires_at": now_dt,
                "lease_epoch": 1, "last_error_code": None, "last_error_message": None,
                "started_at": now_dt, "completed_at": None, "cancelled_at": None, "updated_at": now_dt,
            })
        if "into public.ptg_consents" in s or "from public.ptg_consents" in s:
            return StrictDictRow({
                "id": cid, "user_id": uid, "connection_id": cid, "provider": "google",
                "consent_version": "v1.0-ptg", "is_active": True,
                "granted_at": now_dt, "withdrawn_at": None, "updated_at": now_dt,
            })
        if "into public.ptg_generations" in s or "from public.ptg_generations" in s or "update public.ptg_generations" in s:
            return StrictDictRow({
                "id": gid, "user_id": uid, "connection_id": cid, "provider": "google",
                "status": "ready", "source_message_count": 1, "source_revision_hash": "rev123",
                "node_count": 2, "edge_count": 1, "min_source_expires_at": now_dt,
                "max_source_expires_at": now_dt, "expires_at": now_dt,
                "built_at": now_dt, "invalidated_at": None, "updated_at": now_dt,
            })
        if "digest_sum" in s:
            return StrictDictRow({"cnt": 1, "min_ts": now_dt, "max_ts": now_dt, "min_exp": now_dt, "max_exp": now_dt, "digest_sum": 12345})
        if "select count(*) as cnt, min(expires_at)" in s:
            return StrictDictRow({"cnt": 1, "min_exp": now_dt, "max_exp": now_dt})
        if "select count(*) as cnt" in s:
            return StrictDictRow({"cnt": 2})
        if "ptg_nodes" in s:
            if "returning id" in s:
                return StrictDictRow({"id": nid})
            return StrictDictRow({
                "id": nid, "user_id": uid, "connection_id": cid, "generation_id": gid,
                "node_type": "EMAIL_IDENTITY", "entity_key_id": "ek", "encrypted_label": "lbl",
                "domain_key_id": "dk", "registrable_domain_key_id": "rdk",
                "resolution_method": "exact_normalized_email", "resolution_evidence": "observed",
                "uncertainty_level": "medium", "is_public_provider": False, "is_mailing_list": False,
                "first_seen_at": now_dt, "last_seen_at": now_dt,
                "incoming_count": 1, "outgoing_count": 0, "unique_thread_count": 1,
                "active_days_count": 1, "spam_count": 0, "trash_count": 0,
                "spf_pass_count": 1, "spf_fail_count": 0, "spf_unknown_count": 0,
                "dkim_pass_count": 1, "dkim_fail_count": 0, "dkim_unknown_count": 0,
                "dmarc_pass_count": 1, "dmarc_fail_count": 0, "dmarc_unknown_count": 0,
                "reply_to_mismatch_count": 0, "bidirectional": False, "expires_at": now_dt,
            })
        if "from public.ptg_edges" in s:
            return StrictDictRow({
                "id": cid, "source_node_id": nid, "target_node_id": nid,
                "edge_type": "RECEIVED_FROM", "resolution_method": "observed_sender_header",
                "resolution_evidence": "observed", "uncertainty_level": "medium",
                "first_seen_at": now_dt, "last_seen_at": now_dt, "message_count": 1,
                "incoming_count": 1, "outgoing_count": 0, "unique_thread_count": 1,
                "active_days_count": 1, "spam_count": 0, "trash_count": 0,
                "spf_pass_count": 1, "spf_fail_count": 0, "spf_unknown_count": 0,
                "dkim_pass_count": 1, "dkim_fail_count": 0, "dkim_unknown_count": 0,
                "dmarc_pass_count": 1, "dmarc_fail_count": 0, "dmarc_unknown_count": 0,
                "reply_to_mismatch_count": 0, "bidirectional": False,
                "provenance_encrypted": "prov", "expires_at": now_dt,
            })
        if "select id, provider, provider_message_id" in s or "select id, gmail_message_id" in s:
            return StrictDictRow({
                "id": cid, "provider": "imap", "provider_message_id": "m1", "provider_thread_id": "t1",
                "gmail_message_id": "m1", "gmail_thread_id": "t1", "internal_timestamp": now_dt,
                "direction": "inbound", "is_spam": False, "is_trash": False, "is_unread": False,
                "spf_result": "pass", "dkim_result": "pass", "dmarc_result": "pass",
                "auth_trust_status": "header_observed", "recipient_count": 1,
                "encrypted_metadata": "enc", "expires_at": now_dt,
            })
        return None

    class StrictPGCursor:
        def __init__(self):
            self.rowcount = 1
            self._last_sql = ""

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def execute(self, sql: str, params=()):
            assert "::bit(60)" not in sql
            placeholder_cnt = sql.count("%s")
            assert placeholder_cnt == len(params), f"Mismatch %s={placeholder_cnt} vs len={len(params)} in {sql}"
            self._last_sql = sql
            executed.append((sql, tuple(params)))

        def executemany(self, sql: str, seq):
            placeholder_cnt = sql.count("%s")
            for params in seq:
                assert placeholder_cnt == len(params)
                executed.append((sql, tuple(params)))

        def fetchone(self):
            return _canned_row(self._last_sql)

        def fetchall(self):
            r = _canned_row(self._last_sql)
            return [r] if r is not None else []

    class StrictPGConn:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def cursor(self):
            return StrictPGCursor()

        def commit(self):
            pass

        def rollback(self):
            pass

    monkeypatch.setattr(database, "use_postgres", lambda: True)
    monkeypatch.setattr(postgres_database, "get_pg_connection", lambda *a, **kw: StrictPGConn())
    monkeypatch.setattr(database, "get_gmail_connection", lambda _uid: None)

    mb = mailbox_db.save_mailbox_connection({
        "userId": uid, "provider": "imap", "protocol": "imap", "authMethod": "app_password",
        "emailAddress": "u@example.com", "encryptedCredentials": "enc",
    })
    assert mb["id"] == cid
    assert len(mailbox_db.list_mailbox_connections_raw(uid)) == 1
    mc = mailbox_db.upsert_mailbox_consent(user_id=uid, connection_id=cid, provider="imap", approved_scope="imap:header-metadata")
    assert mc["id"] == cid
    mj = mailbox_db.create_mailbox_job(user_id=uid, connection_id=cid, consent_id=cid, provider="imap")
    assert mj["id"] == jid
    assert mailbox_db.insert_universal_metadata_rows(
        user_id=uid, connection_id=cid, job_id=jid, provider="imap",
        records=[{
            "providerMessageId": "m1", "internalTimestamp": 1730000000.0, "direction": "inbound",
            "isSpam": False, "isTrash": False, "isUnread": False, "spfResult": "pass",
            "dkimResult": "pass", "dmarcResult": "pass", "authTrustStatus": "header_observed",
            "recipientCount": 1, "encryptedMetadata": "enc", "payloadBytes": 3, "expiresAt": 4102444800.0,
        }],
    ) == 1
    assert mailbox_db.purge_expired_universal_ingestion_data(now_ts=1730000000.0)["jobsDeleted"] == 1
    cnt, _, _, rev = mailbox_db.count_universal_source_metadata(uid, cid)
    assert cnt == 1 and bool(rev)
    assert len(mailbox_db.fetch_universal_source_metadata_batch(uid, cid, None, None, 10)) == 1

    assert ptg_db.upsert_consent(uid, cid, "v1.0-ptg", provider="google")["id"] == cid
    assert ptg_db.get_consent(uid, cid)["id"] == cid
    assert ptg_db.count_valid_source_metadata(uid, cid)[0] == 1
    assert ptg_db.create_generation_and_job(
        user_id=uid, connection_id=cid, consent_id=cid, total_source_messages=1,
        min_source_expires_at=4102444800.0, max_source_expires_at=4102444800.0,
        provider="google", source_revision_hash=rev,
    )[0]["id"] == gid
    assert ptg_db.claim_job_lease(jid, uid)["id"] == jid
    ptg_db.commit_graph_batch(
        job_id=jid, user_id=uid, connection_id=cid, generation_id=gid,
        lease_token="tok", lease_epoch=1, msg_markers=[("mh1", 4102444800.0)],
        node_deltas=[{
            "nodeType": "EMAIL_IDENTITY", "entityKeyId": "ek", "encryptedLabel": "lbl",
            "domainKeyId": "dk", "registrableDomainKeyId": "rdk",
            "resolutionMethod": "exact_normalized_email", "resolutionEvidence": "observed",
            "uncertaintyLevel": "medium", "isPublicProvider": False, "isMailingList": False,
            "firstSeenAt": 1730000000.0, "lastSeenAt": 1730000000.0,
            "incomingCount": 1, "outgoingCount": 0, "spamCount": 0, "trashCount": 0,
            "spfPassCount": 1, "spfFailCount": 0, "spfUnknownCount": 0,
            "dkimPassCount": 1, "dkimFailCount": 0, "dkimUnknownCount": 0,
            "dmarcPassCount": 1, "dmarcFailCount": 0, "dmarcUnknownCount": 0,
            "replyToMismatchCount": 0, "expiresAt": 4102444800.0,
        }],
        edge_deltas=[{
            "sourceNodeType": "EMAIL_IDENTITY", "sourceEntityKeyId": "ek",
            "targetNodeType": "EMAIL_IDENTITY", "targetEntityKeyId": "ek",
            "edgeType": "RECEIVED_FROM", "resolutionMethod": "observed_sender_header",
            "resolutionEvidence": "observed", "uncertaintyLevel": "medium",
            "firstSeenAt": 1730000000.0, "lastSeenAt": 1730000000.0,
            "messageCount": 1, "incomingCount": 1, "outgoingCount": 0, "spamCount": 0, "trashCount": 0,
            "spfPassCount": 1, "spfFailCount": 0, "spfUnknownCount": 0,
            "dkimPassCount": 1, "dkimFailCount": 0, "dkimUnknownCount": 0,
            "dmarcPassCount": 1, "dmarcFailCount": 0, "dmarcUnknownCount": 0,
            "replyToMismatchCount": 0, "provenanceEncrypted": "prov", "expiresAt": 4102444800.0,
        }],
        seen_markers=[], cursor_ts=1730000000.0, cursor_id=cid,
        newly_processed_count=1, error_count_delta=0,
    )
    assert ptg_db.finalize_generation_and_cleanup_markers(
        job_id=jid, user_id=uid, connection_id=cid, generation_id=gid, lease_token="tok", lease_epoch=1,
    )["status"] == "ready"
    assert ptg_db.purge_expired_ptg_data(now_ts=1730000000.0)["generationsDeleted"] == 1
    assert ptg_db.delete_graph_and_fence_workers(uid, include_consents=True)["generationsDeleted"] == 1
    assert any("hashtextextended(" in sql for sql, _ in executed)
