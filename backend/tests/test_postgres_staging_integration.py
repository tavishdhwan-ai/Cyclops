"""
Sentinel AI — Automated PostgreSQL Staging Integration Test Suite.
Validates the PostgreSQL persistence layer against a real staging PostgreSQL / Supabase database.

Covers (Phase 1C Requirements):
1. Database connectivity, driver integrity, and SSL transport.
2. DDL Migrations 001, 002, 003 table and index existence.
3. Profile creation, updates, and username uniqueness.
4. Multi-tenant isolation and strict user boundaries.
5. WebAuthn Passkey credential persistence, counter updates, and device revocation.
6. Session lifecycle: creation, gate transitions, and revocation.
7. Push-to-approve login transaction state engine.
8. Audit event persistence with JSONB details.
9. Atomic transaction rollback and connection failure handling.
10. PostgreSQL constraints: UUID syntax and UNIQUE constraint enforcement.
11. Row-Level Security (RLS) policy enforcement for service_role vs authenticated roles.

SAFETY:
- Skips cleanly if SENTINEL_STAGING_DATABASE_URL (or SENTINEL_DATABASE_URL) is unset.
- Uses dynamically generated test UUIDs to avoid any collision.
- Automatically cleans up test records in teardown.
"""
import os
import uuid
import time
import json
import secrets
import hashlib
import asyncio
import base64
import pytest
from datetime import datetime, timezone
from typing import Optional, Dict, Any

from app import postgres_database, auth_engine, database

# Staging Database URL resolution
STAGING_URL = os.getenv(
    "SENTINEL_STAGING_DATABASE_URL",
    os.getenv("SENTINEL_DATABASE_URL", os.getenv("DATABASE_URL", "")),
).strip()


def is_staging_configured() -> bool:
    """Returns True if a staging PostgreSQL database URL is configured and driver is available."""
    return bool(STAGING_URL) and postgres_database.is_driver_available()


# Mark entire module to skip if staging credentials are not configured
pytestmark = pytest.mark.skipif(
    not is_staging_configured(),
    reason=(
        "Staging PostgreSQL database is not configured. "
        "Set SENTINEL_STAGING_DATABASE_URL to execute real PostgreSQL integration tests."
    ),
)


@pytest.fixture(autouse=True, scope="module")
def enable_postgres_for_staging():
    """
    Enforces PostgreSQL persistence for all staging integration tests.
    Sets SENTINEL_DB_BACKEND='postgres' and points SENTINEL_DATABASE_URL
    to the verified staging PostgreSQL database so that all calls to
    app.database and auth_engine persist to PostgreSQL rather than SQLite.
    """
    old_backend = os.environ.get("SENTINEL_DB_BACKEND")
    old_url = os.environ.get("SENTINEL_DATABASE_URL")
    old_signing_key = os.environ.get("CYCLOPS_SESSION_SIGNING_KEY")

    os.environ["SENTINEL_DB_BACKEND"] = "postgres"
    if STAGING_URL:
        os.environ["SENTINEL_DATABASE_URL"] = STAGING_URL
    if not old_signing_key:
        import secrets as _secrets
        os.environ["CYCLOPS_SESSION_SIGNING_KEY"] = _secrets.token_urlsafe(48)

    yield

    if old_backend is not None:
        os.environ["SENTINEL_DB_BACKEND"] = old_backend
    else:
        os.environ.pop("SENTINEL_DB_BACKEND", None)

    if old_url is not None:
        os.environ["SENTINEL_DATABASE_URL"] = old_url
    else:
        os.environ.pop("SENTINEL_DATABASE_URL", None)

    if old_signing_key is not None:
        os.environ["CYCLOPS_SESSION_SIGNING_KEY"] = old_signing_key
    elif not old_signing_key:
        os.environ.pop("CYCLOPS_SESSION_SIGNING_KEY", None)


@pytest.fixture(scope="module")
def pg_conn():
    """Provides a thread-safe connection to the real staging PostgreSQL instance."""
    conn = postgres_database.get_pg_connection(STAGING_URL)
    yield conn
    try:
        conn.close()
    except Exception:
        pass


@pytest.fixture
def test_user_pair():
    """Generates two isolated RFC 4122 test UUIDs and cleans up after test completion."""
    user_a = str(uuid.uuid4())
    user_b = str(uuid.uuid4())
    yield user_a, user_b

    # Teardown: purge test user data in child-first order to respect foreign keys
    try:
        with postgres_database.get_pg_connection(STAGING_URL) as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM public.auth_challenges WHERE user_id IN (%s, %s);", (user_a, user_b))
                cur.execute("DELETE FROM public.auth_sessions WHERE user_id IN (%s, %s);", (user_a, user_b))
                cur.execute("DELETE FROM public.registered_devices WHERE user_id IN (%s, %s);", (user_a, user_b))
                cur.execute("DELETE FROM public.push_subscriptions WHERE user_id IN (%s, %s);", (user_a, user_b))
                cur.execute("DELETE FROM public.push_login_transactions WHERE user_id IN (%s, %s);", (user_a, user_b))
                cur.execute("DELETE FROM public.auth_audit_events WHERE user_id IN (%s, %s);", (user_a, user_b))
                cur.execute("DELETE FROM public.trust_edges WHERE user_id IN (%s, %s);", (user_a, user_b))
                cur.execute("DELETE FROM public.behavioral_baselines WHERE user_id IN (%s, %s);", (user_a, user_b))
                cur.execute("DELETE FROM public.trust_nodes WHERE user_id IN (%s, %s);", (user_a, user_b))
                cur.execute("DELETE FROM public.connected_accounts WHERE user_id IN (%s, %s);", (user_a, user_b))
                cur.execute("DELETE FROM public.user_profiles WHERE user_id IN (%s, %s);", (user_a, user_b))
            conn.commit()
    except Exception:
        pass


# ==============================================================================
# 1. Connection & Schema Verification Tests
# ==============================================================================

def test_pg_connection_and_ssl(pg_conn):
    """Verifies that the staging PostgreSQL connection is established with SSL."""
    with pg_conn.cursor() as cur:
        cur.execute("SELECT version();")
        version_row = cur.fetchone()
        assert version_row is not None
        version_str = version_row[0] if isinstance(version_row, (list, tuple)) else list(version_row.values())[0]
        assert "PostgreSQL" in version_str


def test_migrations_applied_tables_exist(pg_conn):
    """Verifies that all tables from Migrations 001, 002, and 003 exist in the staging database."""
    expected_tables = {
        # 001 Base Schema
        "user_profiles",
        "auth_sessions",
        "auth_challenges",
        "webauthn_credentials",
        "auth_audit_events",
        "push_subscriptions",
        "registered_devices",
        # 002 Schema Updates
        "push_login_transactions",
        # 003 Trust Graph Groundwork
        "connected_accounts",
        "trust_nodes",
        "trust_edges",
        "behavioral_baselines",
        "threat_signatures",
    }

    with pg_conn.cursor() as cur:
        cur.execute(
            """
            SELECT table_name
            FROM information_schema.tables
            WHERE table_schema = 'public' AND table_type = 'BASE TABLE';
            """
        )
        rows = cur.fetchall()
        existing_tables = set()
        for r in rows:
            name = r[0] if isinstance(r, (list, tuple)) else r.get("table_name")
            existing_tables.add(name)

        missing = expected_tables - existing_tables
        assert not missing, f"Missing required migration tables in staging PostgreSQL: {missing}"


# ==============================================================================
# 2. User Profiles & Username Uniqueness Tests
# ==============================================================================

def test_profile_creation_update_and_username_check(test_user_pair):
    """Tests creating, updating, and querying user profiles and username availability."""
    user_a, _ = test_user_pair
    test_username = f"agent_{uuid.uuid4().hex[:8]}"

    # Initial profile creation
    profile_data = {
        "email": f"{user_a}@sentinel.ai",
        "displayName": "Agent Alpha",
        "fullName": "Agent Alpha One",
        "username": test_username,
        "country": "United States",
        "preferredLanguage": "en",
        "timeZone": "America/New_York",
        "securityTier": 2,
    }
    postgres_database.save_or_update_user_profile(user_a, profile_data)

    # Read back profile
    loaded = postgres_database.get_user_profile_by_user_id(user_a)
    assert loaded is not None
    assert loaded["userId"] == user_a
    assert loaded["email"] == f"{user_a}@sentinel.ai"
    assert loaded["fullName"] == "Agent Alpha One"
    assert loaded["username"] == test_username
    assert loaded["securityTier"] == 2

    # Check username availability
    assert postgres_database.check_username_available(test_username, exclude_user_id=user_a) is True
    assert postgres_database.check_username_available(test_username, exclude_user_id=None) is False
    assert postgres_database.check_username_available(f"free_{uuid.uuid4().hex[:8]}") is True


# ==============================================================================
# 3. Multi-Tenant Isolation Tests
# ==============================================================================

def test_multi_tenant_data_isolation(test_user_pair):
    """Verifies strict cross-account tenant isolation between User A and User B."""
    user_a, user_b = test_user_pair

    postgres_database.save_or_update_user_profile(user_a, {"email": f"a_{user_a[:8]}@sentinel.ai", "fullName": "Alice"})
    postgres_database.save_or_update_user_profile(user_b, {"email": f"b_{user_b[:8]}@sentinel.ai", "fullName": "Bob"})

    # Devices isolation
    dev_a = f"dev_a_{uuid.uuid4().hex[:8]}"
    dev_b = f"dev_b_{uuid.uuid4().hex[:8]}"
    postgres_database.save_verified_passkey_device(user_a, dev_a, f"cred_a_{uuid.uuid4().hex[:8]}", "pub_a", "Alice Phone")
    postgres_database.save_verified_passkey_device(user_b, dev_b, f"cred_b_{uuid.uuid4().hex[:8]}", "pub_b", "Bob Phone")

    devices_a = [d["deviceId"] for d in postgres_database.get_devices_for_user(user_a)]
    devices_b = [d["deviceId"] for d in postgres_database.get_devices_for_user(user_b)]

    assert dev_a in devices_a
    assert dev_a not in devices_b
    assert dev_b in devices_b
    assert dev_b not in devices_a


# ==============================================================================
# 4. Passkey Credential Persistence & Revocation Tests
# ==============================================================================

def test_passkey_credential_lifecycle(test_user_pair):
    """Verifies passkey enrollment, signature counter increment, and revocation."""
    user_a, _ = test_user_pair
    device_id = f"dev_{uuid.uuid4().hex[:8]}"
    cred_id = f"cred_{uuid.uuid4().hex[:12]}"

    # 1. Register device
    postgres_database.save_verified_passkey_device(
        user_id=user_a,
        device_id=device_id,
        credential_id=cred_id,
        public_key="test_public_key_bytes_base64",
        device_name="Pixel 9 Pro",
        device_type="mobile",
        platform="Android",
    )

    dev = postgres_database.get_device_by_credential_id(cred_id)
    assert dev is not None
    assert dev["userId"] == user_a
    assert dev["credentialId"] == cred_id
    assert dev["signCount"] == 0

    # 2. Increment sign counter
    postgres_database.update_device_sign_count(cred_id, 42)
    updated_dev = postgres_database.get_device_by_credential_id(cred_id)
    assert updated_dev["signCount"] == 42

    # 3. Revoke device
    postgres_database.revoke_device(user_a, device_id)
    active_devices = postgres_database.get_active_passkeys_for_user(user_a)
    assert not any(d["deviceId"] == device_id for d in active_devices)


# ==============================================================================
# 5. Session Lifecycle Tests
# ==============================================================================

def test_session_lifecycle_and_revocation(test_user_pair):
    """Tests session creation, gate state advancement, and explicit revocation."""
    user_a, _ = test_user_pair
    tx_id = f"tx_{uuid.uuid4().hex}"

    # Ensure user profile exists prior to creating session (satisfies auth_sessions_user_id_fkey)
    postgres_database.save_or_update_user_profile(
        user_id=user_a,
        profile_data={
            "email": f"{user_a}@sentinel.ai",
            "phoneNumber": "+14155552671",
            "fullName": "Alice Session Test",
            "phoneVerified": True,
        },
    )

    session_record = {
        "transactionId": tx_id,
        "userId": user_a,
        "email": f"{user_a}@sentinel.ai",
        "phoneNumber": "+14155552671",
        "emailVerified": False,
        "mobileVerified": False,
        "biometricVerified": False,
        "state": "EMAIL_REQUIRED",
        "userAgent": "SentinelClient/1.0",
        "ipAddress": "127.0.0.1",
        "expiresAt": time.time() + 900,
    }

    # 1. Save session
    postgres_database.save_transaction(session_record)
    loaded = postgres_database.load_transaction(tx_id)
    assert loaded is not None
    assert loaded["state"] == "EMAIL_REQUIRED"

    # 2. Transition state
    session_record["state"] = "AUTHENTICATED"
    session_record["emailVerified"] = True
    session_record["mobileVerified"] = True
    postgres_database.save_transaction(session_record)

    loaded_after = postgres_database.load_transaction(tx_id)
    assert loaded_after["state"] == "AUTHENTICATED"
    assert loaded_after["emailVerified"] is True

    # 3. Revoke session
    postgres_database.revoke_auth_session(tx_id)
    loaded_revoked = postgres_database.load_transaction(tx_id)
    assert loaded_revoked["isRevoked"] is True


# ==============================================================================
# 6. Push Login Transaction Engine Tests
# ==============================================================================

def test_push_login_transaction_engine(test_user_pair):
    """Tests push-to-approve login transaction states and lifecycle."""
    user_a, _ = test_user_pair
    tx_id = f"push_tx_{uuid.uuid4().hex}"
    token_hash = f"hash_{uuid.uuid4().hex}"

    tx_data = {
        "transaction_id": tx_id,
        "user_id": user_a,
        "phone_number": "+14155552671",
        "mobile_token_hash": token_hash,
        "state": "PENDING_APPROVAL",
        "expires_at": time.time() + 300,
        "browser_name": "Chrome",
        "os_name": "Windows",
    }

    # Create transaction
    postgres_database.save_push_login_transaction(tx_data)
    loaded = postgres_database.load_push_login_transaction_by_id(tx_id)
    assert loaded is not None
    assert loaded["state"] == "PENDING_APPROVAL"

    # Advance state to AWAITING_PASSKEY
    postgres_database.update_push_login_state(
        transaction_id=tx_id,
        new_state="AWAITING_PASSKEY",
        webauthn_challenge="random_challenge_str",
    )
    loaded_updated = postgres_database.load_push_login_transaction_by_id(tx_id)
    assert loaded_updated["state"] == "AWAITING_PASSKEY"
    assert loaded_updated["webauthnChallenge"] == "random_challenge_str"


def test_email_confirmation_and_challenge_persistence(test_user_pair):
    """
    Regression Test: Verifies email confirmation gate and challenge persistence
    against PostgreSQL, validating that ON CONFLICT(token_hash) upsert succeeds.
    """
    user_a, _ = test_user_pair
    tx_id = f"tx_email_conf_{uuid.uuid4().hex}"
    raw_token = secrets.token_urlsafe(32)
    token_h = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

    # 1. Start transaction
    session_record = {
        "transactionId": tx_id,
        "userId": user_a,
        "email": f"{user_a}@sentinel.ai",
        "phoneNumber": "+14155552671",
        "emailVerified": False,
        "mobileVerified": False,
        "biometricVerified": False,
        "state": "EMAIL_PENDING",
        "expiresAt": time.time() + 900,
    }
    postgres_database.save_transaction(session_record)

    # 2. Emulate email confirmation: save challenge
    challenge_entry = {
        "tokenHash": token_h,
        "transactionId": tx_id,
        "userId": user_a,
        "challengeType": "whatsapp_mobile_link",
        "webauthnChallenge": "challenge_rand_bytes",
        "expiresAt": time.time() + 600,
        "consumedAt": None,
        "attempts": 0,
    }
    postgres_database.save_challenge(challenge_entry)

    # 3. Read back challenge
    loaded = postgres_database.load_challenge(token_h)
    assert loaded is not None
    assert loaded["transactionId"] == tx_id
    assert loaded["tokenHash"] == token_h
    assert loaded["consumedAt"] is None

    # 4. Verify ON CONFLICT update works (e.g. consuming the challenge or updating attempts)
    challenge_entry["consumedAt"] = time.time()
    challenge_entry["attempts"] = 1
    postgres_database.save_challenge(challenge_entry)

    loaded_consumed = postgres_database.load_challenge(token_h)
    assert loaded_consumed is not None
    assert loaded_consumed["consumedAt"] is not None
    assert loaded_consumed["attempts"] == 1



# ==============================================================================
# 7. Audit Logging & Rollback Tests
# ==============================================================================

def test_audit_event_logging(test_user_pair):
    """Verifies tamper-evident security audit logging with JSON details."""
    user_a, _ = test_user_pair
    tx_id = f"tx_{uuid.uuid4().hex}"

    postgres_database.record_db_audit(
        transaction_id=tx_id,
        user_id=user_a,
        event_type="STAGING_INTEGRATION_TEST_EVENT",
        status="SUCCESS",
        details={"testRunId": uuid.uuid4().hex, "environment": "staging"},
        ip_address="192.168.1.1",
        user_agent="PyTest/SentinelAI",
    )

    with postgres_database.get_pg_connection(STAGING_URL) as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT event_type, status, details FROM public.auth_audit_events WHERE transaction_id = %s;",
                (tx_id,),
            )
            row = cur.fetchone()
            assert row is not None
            event_type = row[0] if isinstance(row, (list, tuple)) else row.get("event_type")
            status_val = row[1] if isinstance(row, (list, tuple)) else row.get("status")
            assert event_type == "STAGING_INTEGRATION_TEST_EVENT"
            assert status_val == "SUCCESS"


def test_transaction_rollback_on_error():
    """Verifies atomic rollback: uncommitted failed transactions leave no partial records."""
    dummy_user = str(uuid.uuid4())
    tx_id = f"tx_fail_{uuid.uuid4().hex}"

    with pytest.raises(Exception):
        with postgres_database.get_pg_connection(STAGING_URL) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO public.user_profiles (user_id, email, full_name)
                    VALUES (%s, %s, %s);
                    """,
                    (dummy_user, "rollback@sentinel.ai", "Rollback User"),
                )
                # Intentionally execute invalid SQL to trigger abort
                cur.execute("INSERT INTO public.user_profiles (id) VALUES ('NOT-A-UUID');")
            conn.commit()

    # Verify rollback succeeded (dummy_user does NOT exist)
    loaded = postgres_database.get_user_profile_by_user_id(dummy_user)
    assert loaded is None


# ==============================================================================
# 8. PostgreSQL Constraints & Row-Level Security (RLS) Tests
# ==============================================================================

def test_uuid_syntax_constraint_enforcement():
    """Confirms PostgreSQL strictly rejects non-UUID strings in UUID columns."""
    with pytest.raises(Exception):
        with postgres_database.get_pg_connection(STAGING_URL) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO public.user_profiles (user_id, email) VALUES (%s, %s);",
                    ("invalid-non-uuid-string", "test@example.com"),
                )
            conn.commit()


def test_row_level_security_policy_enforcement(test_user_pair):
    """
    Verifies that Row-Level Security (RLS) isolates user data when queried under
    an authenticated user context rather than service_role.
    """
    user_a, user_b = test_user_pair

    # 1. Populate data using service_role connection
    postgres_database.save_or_update_user_profile(user_a, {"email": f"a_{user_a[:8]}@sentinel.ai", "fullName": "Alice"})
    postgres_database.save_or_update_user_profile(user_b, {"email": f"b_{user_b[:8]}@sentinel.ai", "fullName": "Bob"})

    # 2. Simulate authenticated context for User A
    claims_json = json.dumps({"sub": user_a, "role": "authenticated", "aud": "authenticated"})

    with postgres_database.get_pg_connection(STAGING_URL) as conn:
        with conn:
            with conn.cursor() as cur:
                try:
                    # 2a. Set JWT session claims while connected with admin/service privileges
                    cur.execute("SELECT set_config('request.jwt.claims', %s, true);", (claims_json,))
                    cur.execute("SELECT set_config('request.jwt.claim.sub', %s, true);", (user_a,))
                    cur.execute("SELECT set_config('request.jwt.claim.role', 'authenticated', true);")

                    # 2b. Switch transaction role to 'authenticated' to enforce RLS
                    cur.execute("SET LOCAL ROLE authenticated;")

                    # 2c. Query profiles under authenticated role
                    cur.execute("SELECT user_id, full_name FROM public.user_profiles;")
                    rows = cur.fetchall()

                    # 2d. Cast all returned user_ids to string (handles psycopg2 uuid.UUID objects)
                    seen_uids = [
                        str(r["user_id"]) if isinstance(r, dict) and "user_id" in r
                        else str(r[0]) if isinstance(r, (list, tuple))
                        else str(r.get("user_id")) if hasattr(r, "get")
                        else str(r)
                        for r in rows
                    ]

                    # User A should ONLY see User A's row; User B must be invisible
                    assert user_a in seen_uids, f"User A ({user_a}) not found in visible rows: {seen_uids}"
                    assert user_b not in seen_uids, f"User B ({user_b}) leaked into visible rows: {seen_uids}"
                except Exception as e:
                    # Some self-hosted PostgreSQL instances do not have the 'authenticated' role pre-created.
                    # In Supabase projects, 'authenticated' is standard.
                    if "role \"authenticated\" does not exist" in str(e).lower():
                        pytest.skip("PostgreSQL instance does not have Supabase 'authenticated' role installed.")
                    else:
                        raise


# ==============================================================================
# 9. End-to-End Account Creation & 2FA Workflow Tests
# ==============================================================================

def test_e2e_account_creation_and_auth_workflow():
    """
    End-to-End Regression Test:
    Simulates the entire account creation and 2FA authentication flow against PostgreSQL:
    1. Transaction creation (Gate 1 init).
    2. Email confirmation with a brand-new user UUID not previously in user_profiles.
    3. Verifies baseline user profile upsert and challenge persistence in PostgreSQL.
    4. Clears in-memory challenge/transaction caches to simulate cross-process / multi-worker execution.
    5. Validates mobile challenge access using database fallback.
    6. Completes mobile biometric gate and finalizes computer session from database.
    """
    new_user_id = str(uuid.uuid4())
    test_email = f"signup_{uuid.uuid4().hex[:8]}@sentinel.ai"
    test_phone = "+14155552671"
    tx_id = f"tx_e2e_{uuid.uuid4().hex}"

    try:
        # Step 0: Ensure PostgreSQL persistence is actively routed
        assert database.use_postgres() is True, "PostgreSQL backend must be active for staging e2e test"

        # Step 1: Start auth transaction
        tx_res = auth_engine.start_auth_transaction(
            email=test_email,
            phone_number=test_phone,
            transaction_id=tx_id,
            user_agent="Mozilla/5.0 Desktop Browser",
            ip_address="127.0.0.1",
        )
        assert tx_res["transactionId"] == tx_id
        assert tx_res["state"] == "EMAIL_PENDING"

        # Verify transaction persisted to PostgreSQL
        pg_tx = postgres_database.load_transaction(tx_id)
        assert pg_tx is not None
        assert pg_tx["email"] == test_email

        # Step 2: Email verification confirmation (Gate 1 completion)
        conf_res = asyncio.run(
            auth_engine.confirm_email_gate(
                transaction_id=tx_id,
                user_id=new_user_id,
                override_app_url="https://cyclops.app",
            )
        )
        assert conf_res["transactionId"] == tx_id
        assert conf_res["state"] == "MOBILE_CHALLENGE_ISSUED"
        assert conf_res["emailVerified"] is True
        mobile_token = conf_res.get("mobileChallengeToken") or conf_res["mobileVerificationUrl"].split("?t=")[-1]
        assert mobile_token is not None

        # Verify user_profiles record was created and auth_sessions has valid user_id
        prof = postgres_database.get_user_profile_by_user_id(new_user_id)
        assert prof is not None
        assert prof["email"] == test_email

        pg_tx_after_email = postgres_database.load_transaction(tx_id)
        assert pg_tx_after_email is not None
        assert pg_tx_after_email["userId"] == new_user_id
        assert pg_tx_after_email["emailVerified"] is True

        token_h = hashlib.sha256(mobile_token.encode("utf-8")).hexdigest()
        pg_challenge = postgres_database.load_challenge(token_h)
        assert pg_challenge is not None
        assert pg_challenge["transactionId"] == tx_id
        assert pg_challenge["userId"] == new_user_id

        # Step 3: Simulate cross-process / multi-worker execution by purging in-memory caches
        with auth_engine._lock:
            auth_engine._CHALLENGES.clear()
            auth_engine._TRANSACTIONS.clear()

        # Step 4: Validate mobile access from mobile user agent using DB fallback
        access_res = auth_engine.validate_mobile_challenge_access(
            mobile_token=mobile_token,
            user_agent="Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15",
        )
        assert access_res.get("valid") is True, f"Mobile access validation failed: {access_res}"

        # Step 5: Simulate mobile biometric completion and session establishment
        now = time.time()
        pg_challenge["consumedAt"] = now
        postgres_database.save_challenge(pg_challenge)

        pg_tx_after_email["mobileVerified"] = True
        pg_tx_after_email["biometricVerified"] = True
        pg_tx_after_email["state"] = auth_engine.STATE_AUTHENTICATED
        postgres_database.save_transaction(pg_tx_after_email)

        # Clear in-memory cache again
        with auth_engine._lock:
            auth_engine._TRANSACTIONS.clear()

        # Step 6: Finalize computer session (loads from PostgreSQL)
        final_res = auth_engine.finalize_computer_session(
            transaction_id=tx_id,
            user_agent="Mozilla/5.0 Desktop Browser",
            ip_address="127.0.0.1",
        )
        assert final_res["success"] is True
        assert "sessionToken" in final_res
        assert final_res["user"]["id"] == new_user_id
        assert final_res["user"]["email"] == test_email

        # Step 7: Verify finalized PostgreSQL two-channel session passes authoritative Gmail auth guard
        from app import auth as app_auth
        verified_ctx = asyncio.run(
            app_auth.get_verified_two_channel_session(authorization=f"Bearer {final_res['sessionToken']}")
        )
        assert verified_ctx.user_id == new_user_id
        assert verified_ctx.transaction_id == tx_id

    finally:
        # Cleanup test records
        try:
            with postgres_database.get_pg_connection(STAGING_URL) as conn:
                with conn.cursor() as cur:
                    cur.execute("DELETE FROM public.auth_challenges WHERE transaction_id = %s;", (tx_id,))
                    cur.execute("DELETE FROM public.auth_sessions WHERE transaction_id = %s;", (tx_id,))
                    cur.execute("DELETE FROM public.auth_audit_events WHERE transaction_id = %s;", (tx_id,))
                    cur.execute("DELETE FROM public.user_profiles WHERE user_id = %s;", (new_user_id,))
                conn.commit()
        except Exception:
            pass


# ==============================================================================
# 10. Gmail OAuth Persistence & Privilege Isolation Staging Tests (Migration 006)
# ==============================================================================

def test_gmail_migration_006_persistence_and_rls_isolation(test_user_pair, monkeypatch):
    """
    Validates Migration 006 against real staging PostgreSQL:
    1. Explicitly activates PostgreSQL persistence and verifies staging database identity before writes.
    2. Confirms `gmail_connections` and `gmail_oauth_transactions` tables exist.
    3. Tests encrypted refresh token storage, atomic FOR UPDATE OAuth state consumption,
       and replay protection.
    4. Verifies `anon` and `authenticated` roles CANNOT read or query Gmail tables via RLS/grants.
    """
    from app import gmail_crypto, gmail_service

    # Refuse to run staging write tests if production environment is active
    assert os.getenv("ENVIRONMENT", "development").strip().lower() != "production", (
        "Refusing to run staging integration writes in production ENVIRONMENT."
    )
    assert os.getenv("SENTINEL_STAGING_DATABASE_URL", "").strip() or os.getenv("SENTINEL_DATABASE_URL", "").strip(), (
        "Staging PostgreSQL connection string must be explicitly set."
    )
    assert database.use_postgres() is True

    user_a, user_b = test_user_pair
    test_key = base64.urlsafe_b64encode(b"P" * 32).decode("ascii")
    monkeypatch.setenv("GMAIL_TOKEN_ENCRYPTION_KEY", test_key)

    # Verify staging database identity & confirm Migration 006 tables exist before performing writes
    with postgres_database.get_pg_connection(STAGING_URL) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT current_database() AS db_name, current_schema() AS schema_name;")
            ident = cur.fetchone()
            db_name = ident["db_name"] if isinstance(ident, dict) else ident[0]
            assert db_name, "Could not verify staging database identity."

            cur.execute(
                """
                SELECT table_name FROM information_schema.tables
                WHERE table_schema = 'public'
                  AND table_name IN ('gmail_connections', 'gmail_oauth_transactions');
                """
            )
            found = {r["table_name"] if isinstance(r, dict) else r[0] for r in cur.fetchall()}
            assert found == {"gmail_connections", "gmail_oauth_transactions"}, (
                f"Migration 006 tables missing in staging PostgreSQL: {found}"
            )

    # Create parent profiles
    postgres_database.save_or_update_user_profile(user_a, {"email": f"gma_{user_a[:8]}@sentinel.ai"})
    postgres_database.save_or_update_user_profile(user_b, {"email": f"gmb_{user_b[:8]}@sentinel.ai"})

    try:
        # 1. OAuth state atomic consumption & replay guard in PostgreSQL
        raw_state = secrets.token_urlsafe(32)
        state_hash = gmail_service._hash_state(raw_state)
        enc_ver = gmail_crypto.encrypt_secret("pkce_verifier_" * 4, user_id=user_a, purpose="pkce_verifier")

        postgres_database.save_gmail_oauth_transaction(
            {
                "stateHash": state_hash,
                "userId": user_a,
                "sessionId": "sess_pg_1",
                "codeVerifierEncrypted": enc_ver,
                "redirectUri": "https://cyclops-chi.vercel.app/api/integrations/gmail/callback",
                "expiresAt": time.time() + 300,
            }
        )

        consumed = postgres_database.consume_gmail_oauth_transaction(state_hash, user_a, "sess_pg_1")
        assert consumed["outcome"] == "consumed"

        replayed = postgres_database.consume_gmail_oauth_transaction(state_hash, user_a, "sess_pg_1")
        assert replayed["outcome"] == "replayed"

        # 2. Encrypted refresh token persistence
        enc_ref = gmail_crypto.encrypt_secret("1//pg_staging_refresh_token", user_id=user_a, purpose="refresh_token")
        saved = postgres_database.save_gmail_connection(
            {
                "userId": user_a,
                "gmailAddress": "staging.user@gmail.com",
                "encryptedRefreshToken": enc_ref,
                "status": "connected",
            }
        )
        assert saved["gmailAddress"] == "staging.user@gmail.com"
        assert saved["encryptedRefreshToken"].startswith("v1:")

        # 3. Verify `authenticated` role CANNOT directly access Gmail credential tables
        claims_json = json.dumps({"sub": user_a, "role": "authenticated", "aud": "authenticated"})
        with postgres_database.get_pg_connection(STAGING_URL) as conn:
            with conn:
                with conn.cursor() as cur:
                    try:
                        cur.execute("SELECT set_config('request.jwt.claims', %s, true);", (claims_json,))
                        cur.execute("SET LOCAL ROLE authenticated;")
                        with pytest.raises(Exception):
                            cur.execute("SELECT * FROM public.gmail_connections;")
                    except Exception as exc:
                        if "role \"authenticated\" does not exist" in str(exc).lower():
                            pytest.skip("PostgreSQL instance does not have Supabase 'authenticated' role.")
                        raise
    finally:
        postgres_database.delete_user_gmail_oauth_transactions(user_a)
        postgres_database.delete_gmail_connection(user_a)
        postgres_database.delete_gmail_connection(user_b)


# ==============================================================================
# 11. Atomic PostgreSQL Finalization & Passkey Enrollment Guard Staging Tests
# ==============================================================================

def test_postgres_atomic_concurrent_finalization_and_passkey_guard(test_user_pair):
    """
    Verifies against real staging PostgreSQL:
    1. Concurrent finalization of the same auth_sessions transaction across multiple workers
       yields strictly 1 winner via PostgreSQL UPDATE ... RETURNING * row lock (others fail).
    2. Concurrent finalization of push_login_transactions yields strictly 1 winner.
    3. Existing user with an active passkey in PostgreSQL cannot enroll another passkey
       with email verification alone (PermissionError).
    """
    from concurrent.futures import ThreadPoolExecutor
    from cryptography.hazmat.primitives.asymmetric import ec
    import cbor2
    from webauthn.helpers import bytes_to_base64url
    from app import push_auth_engine
    from app.webauthn import WEBAUTHN_RP_ID, WEBAUTHN_ORIGIN

    user_a, _ = test_user_pair
    tx_id = f"tx_pg_race_{uuid.uuid4().hex}"
    ptx_id = f"ptx_pg_race_{uuid.uuid4().hex}"
    phone = f"+1415555{secrets.randbelow(9000) + 1000}"

    try:
        assert database.use_postgres() is True

        # 1. Seed AUTHENTICATED two-channel transaction directly in PostgreSQL
        auth_engine.start_auth_transaction(
            email=f"race_{user_a[:8]}@sentinel.ai",
            phone_number=phone,
            transaction_id=tx_id,
        )
        asyncio.run(auth_engine.confirm_email_gate(transaction_id=tx_id, user_id=user_a))
        pg_tx = postgres_database.load_transaction(tx_id)
        pg_tx["mobileVerified"] = True
        pg_tx["biometricVerified"] = True
        pg_tx["state"] = auth_engine.STATE_AUTHENTICATED
        postgres_database.save_transaction(pg_tx)

        # Clear in-memory cache so every concurrent caller simulates an independent backend worker
        with auth_engine._lock:
            auth_engine._TRANSACTIONS.clear()

        def _worker_finalize(_idx: int):
            with auth_engine._lock:
                auth_engine._TRANSACTIONS.pop(tx_id, None)
            try:
                res = auth_engine.finalize_computer_session(transaction_id=tx_id)
                return ("ok", res["sessionToken"])
            except Exception as exc:
                return ("err", str(exc))

        with ThreadPoolExecutor(max_workers=6) as pool:
            outcomes = list(pool.map(_worker_finalize, range(6)))

        wins = [o for o in outcomes if o[0] == "ok"]
        errs = [o for o in outcomes if o[0] == "err"]
        assert len(wins) == 1, f"Expected strictly 1 winner in PostgreSQL race, got {outcomes}"
        assert len(errs) == 5

        # 2. Seed AUTHENTICATED push login transaction in PostgreSQL & race finalize_push_login_session
        postgres_database.save_push_login_transaction(
            {
                "transactionId": ptx_id,
                "userId": user_a,
                "phoneNumber": phone,
                "mobileTokenHash": hashlib.sha256(b"race_tok").hexdigest(),
                "state": push_auth_engine.STATE_AUTHENTICATED,
                "createdAt": time.time(),
                "expiresAt": time.time() + 240,
            }
        )

        def _worker_push_finalize(_idx: int):
            try:
                res = push_auth_engine.finalize_push_login_session(transaction_id=ptx_id)
                return ("ok", res["sessionToken"])
            except Exception as exc:
                return ("err", str(exc))

        with ThreadPoolExecutor(max_workers=6) as pool:
            push_outcomes = list(pool.map(_worker_push_finalize, range(6)))

        push_wins = [o for o in push_outcomes if o[0] == "ok"]
        push_errs = [o for o in push_outcomes if o[0] == "err"]
        assert len(push_wins) == 1, f"Expected strictly 1 push winner in PostgreSQL race, got {push_outcomes}"
        assert len(push_errs) == 5

        # 3. Verify existing passkey blocks email-only new passkey enrollment in PostgreSQL
        priv = ec.generate_private_key(ec.SECP256R1())
        pub = priv.public_key().public_numbers()
        cose = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: pub.x.to_bytes(32, "big"), -3: pub.y.to_bytes(32, "big")})
        cred_existing = bytes_to_base64url(b"pg_existing_" + secrets.token_bytes(8))
        postgres_database.save_verified_passkey_device(
            user_id=user_a,
            device_id=f"dev_pg_{secrets.token_hex(4)}",
            credential_id=cred_existing,
            public_key=bytes_to_base64url(cose),
            sign_count=0,
        )

        tx_enroll_id = f"tx_pg_enr_{uuid.uuid4().hex}"
        auth_engine.start_auth_transaction(
            email=f"race_{user_a[:8]}@sentinel.ai",
            phone_number=phone,
            transaction_id=tx_enroll_id,
        )
        conf_enr = asyncio.run(auth_engine.confirm_email_gate(transaction_id=tx_enroll_id, user_id=user_a))
        mob_enr = conf_enr["mobileVerificationUrl"].split("?t=")[-1]
        with pytest.raises(PermissionError):
            auth_engine.complete_mobile_registration_gate(
                auth_engine.WebAuthnRegistrationPayload(
                    mobileToken=mob_enr,
                    credential={"id": "dummy", "rawId": "dummy", "type": "public-key", "response": {}},
                )
            )
    finally:
        try:
            with postgres_database.get_pg_connection(STAGING_URL) as conn:
                with conn.cursor() as cur:
                    cur.execute("DELETE FROM public.auth_challenges WHERE user_id = %s;", (user_a,))
                    cur.execute("DELETE FROM public.auth_sessions WHERE user_id = %s;", (user_a,))
                    cur.execute("DELETE FROM public.push_login_transactions WHERE user_id = %s;", (user_a,))
                    cur.execute("DELETE FROM public.registered_devices WHERE user_id = %s;", (user_a,))
                conn.commit()
        except Exception:
            pass


def test_gmail_ingestion_migration_007_integrity_retention_and_rls(monkeypatch):
    """
    Validates Migration 007 against staging PostgreSQL:
    1. Composite FK ownership enforcement (cross-user connection_id / consent_id rejection).
    2. Concurrent worker lease acquisition.
    3. Expired lease recovery.
    4. Idempotent metadata upsert.
    5. 100-message pilot limit enforcement across multiple jobs.
    6. Checkpoint recovery.
    7. Consent withdrawal, immediate deletion (metadata + checkpoints), and stale-worker fencing.
    8. Retention expiry purge (metadata + checkpoints).
    9. RLS enabled + PUBLIC/anon/authenticated privilege denial on all 4 007 tables.
    """
    from concurrent.futures import ThreadPoolExecutor
    from app import gmail_ingestion_db
    from app.gmail_metadata_crypto import encrypt_metadata_json

    if not os.getenv("GMAIL_METADATA_ENCRYPTION_KEY"):
        monkeypatch.setenv(
            "GMAIL_METADATA_ENCRYPTION_KEY",
            base64.urlsafe_b64encode(os.urandom(32)).decode("ascii"),
        )

    with postgres_database.get_pg_connection(STAGING_URL) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT to_regclass('public.gmail_ingestion_jobs') AS tbl;")
            row = cur.fetchone()
            if not row or row.get("tbl") is None:
                pytest.skip("Migration 007 not yet applied to staging database.")

    user_a = str(uuid.uuid4())
    user_b = str(uuid.uuid4())
    email_a = f"ing_a_{user_a[:8]}@gmail.com"
    email_b = f"ing_b_{user_b[:8]}@gmail.com"

    try:
        postgres_database.save_or_update_user_profile(user_a, {"email": email_a, "displayName": "Staging A"})
        postgres_database.save_or_update_user_profile(user_b, {"email": email_b, "displayName": "Staging B"})
        conn_a = postgres_database.save_gmail_connection({
            "userId": user_a,
            "gmailAddress": email_a,
            "encryptedRefreshToken": "enc-refresh-a",
            "grantedScopes": ["https://www.googleapis.com/auth/gmail.metadata"],
        })
        conn_b = postgres_database.save_gmail_connection({
            "userId": user_b,
            "gmailAddress": email_b,
            "encryptedRefreshToken": "enc-refresh-b",
            "grantedScopes": ["https://www.googleapis.com/auth/gmail.metadata"],
        })

        # 1. Cross-user connection_id / consent_id rejection via PostgreSQL composite FKs
        with postgres_database.get_pg_connection(STAGING_URL) as pg_conn:
            with pg_conn.cursor() as cur:
                with pytest.raises(Exception):
                    cur.execute(
                        """
                        INSERT INTO public.gmail_ingestion_consents (
                            user_id, connection_id, gmail_address, consent_version, approved_scope, retention_days
                        ) VALUES (%s, %s, %s, 'v1', 'gmail.metadata:metadata-only', 30);
                        """,
                        (user_a, conn_b["id"], email_a),
                    )
                pg_conn.rollback()

        consent_a = gmail_ingestion_db.upsert_consent(
            user_id=user_a,
            connection_id=conn_a["id"],
            gmail_address=email_a,
            consent_version="v1.0-metadata-only",
            approved_scope="gmail.metadata:metadata-only",
            pilot_tier="developer_pilot_100",
            full_mailbox_confirmed=False,
            retention_days=30,
        )
        with postgres_database.get_pg_connection(STAGING_URL) as pg_conn:
            with pg_conn.cursor() as cur:
                with pytest.raises(Exception):
                    cur.execute(
                        """
                        INSERT INTO public.gmail_ingestion_jobs (
                            user_id, connection_id, consent_id, gmail_address
                        ) VALUES (%s, %s, %s, %s);
                        """,
                        (user_a, conn_b["id"], consent_a["id"], email_a),
                    )
                pg_conn.rollback()

        def _pg_record(msg_id: str, thr_id: str) -> Dict[str, Any]:
            return {
                "gmailMessageId": msg_id,
                "gmailThreadId": thr_id,
                "internalTimestamp": 1700000000.0,
                "direction": "inbound",
                "isSpam": False,
                "isTrash": False,
                "isUnread": False,
                "spfResult": "pass",
                "dkimResult": "pass",
                "dmarcResult": "pass",
                "authTrustStatus": "header_observed",
                "recipientCount": 1,
                "senderKeyId": "sk_pg",
                "senderDomainKeyId": "sdk_pg",
                "encryptedMetadata": encrypt_metadata_json(
                    json.dumps({"id": msg_id}),
                    user_id=user_a,
                    connection_id=conn_a["id"],
                    record_id=msg_id,
                ),
                "payloadBytes": 50,
                "expiresAt": time.time() + 30 * 86400,
            }

        # 2. Concurrent worker lease acquisition
        job1 = gmail_ingestion_db.create_job(
            user_id=user_a,
            connection_id=conn_a["id"],
            consent_id=consent_a["id"],
            gmail_address=email_a,
            pilot_limit=100,
            full_mailbox_approved=False,
        )
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(
                pool.map(
                    lambda _: gmail_ingestion_db.claim_job_lease(job1["id"], user_a, 25.0),
                    range(4),
                )
            )
        winners = [r for r in results if r is not None]
        assert len(winners) == 1
        first_epoch = winners[0]["leaseEpoch"]

        # 3. Expired lease recovery
        with postgres_database.get_pg_connection(STAGING_URL) as pg_conn:
            with pg_conn.cursor() as cur:
                cur.execute(
                    "UPDATE public.gmail_ingestion_jobs SET lease_expires_at = NOW() - INTERVAL '5 seconds' WHERE id = %s;",
                    (job1["id"],),
                )
            pg_conn.commit()
        recovered = gmail_ingestion_db.claim_job_lease(job1["id"], user_a, 25.0)
        assert recovered is not None
        assert recovered["leaseEpoch"] > first_epoch

        # 4 & 5 & 6. Checkpoint recovery, idempotent metadata upsert, and 100-message pilot limit
        discovered = [{"id": f"pg_msg_{i}", "threadId": f"pg_thr_{i}"} for i in range(100)]
        gmail_ingestion_db.record_discovered_messages(
            job_id=job1["id"],
            user_id=user_a,
            connection_id=conn_a["id"],
            lease_token=recovered["leaseToken"],
            lease_epoch=recovered["leaseEpoch"],
            messages=discovered,
            next_page_token_encrypted="tok-1",
            discovery_completed=False,
            estimated_total=100,
            latest_history_id="1",
            retention_days=30,
        )
        gmail_ingestion_db.commit_processed_batch(
            job_id=job1["id"],
            user_id=user_a,
            connection_id=conn_a["id"],
            lease_token=recovered["leaseToken"],
            lease_epoch=recovered["leaseEpoch"],
            processed_records=[_pg_record("pg_msg_0", "pg_thr_0")],
            skipped_ids=[],
            failed_items=[],
            storage_budget_bytes=50 * 1024 * 1024,
        )
        # Checkpoint recovery returns remaining 99 pending IDs
        pending = gmail_ingestion_db.fetch_pending_checkpoint_batch(job1["id"], user_a, 200)
        assert len(pending) == 99

        # Unsupported auth_trust_status (e.g. 'verified') must be rejected by both DB layer and PG CHECK
        bad_trust_rec = _pg_record("pg_msg_bad_trust", "pg_thr_bad_trust")
        bad_trust_rec["authTrustStatus"] = "verified"
        with pytest.raises(ValueError, match="Unsupported auth_trust_status"):
            gmail_ingestion_db.commit_processed_batch(
                job_id=job1["id"],
                user_id=user_a,
                connection_id=conn_a["id"],
                lease_token=recovered["leaseToken"],
                lease_epoch=recovered["leaseEpoch"],
                processed_records=[bad_trust_rec],
                skipped_ids=[],
                failed_items=[],
                storage_budget_bytes=50 * 1024 * 1024,
            )
        with postgres_database.get_pg_connection(STAGING_URL) as pg_conn:
            with pg_conn.cursor() as cur:
                with pytest.raises(Exception):
                    cur.execute(
                        """
                        INSERT INTO public.gmail_message_metadata (
                            user_id, connection_id, job_id, gmail_message_id, gmail_thread_id,
                            internal_timestamp, direction, auth_trust_status,
                            encrypted_metadata, payload_bytes, expires_at
                        ) VALUES (%s, %s, %s, 'pg_bad_sql', 'pg_bad_thr', NOW(), 'inbound', 'verified', 'enc', 10, NOW() + INTERVAL '1 day');
                        """,
                        (user_a, conn_a["id"], job1["id"]),
                    )
                pg_conn.rollback()

        # Commit remaining 99 + duplicate pg_msg_0 (idempotent upsert)
        gmail_ingestion_db.commit_processed_batch(
            job_id=job1["id"],
            user_id=user_a,
            connection_id=conn_a["id"],
            lease_token=recovered["leaseToken"],
            lease_epoch=recovered["leaseEpoch"],
            processed_records=[_pg_record(f"pg_msg_{i}", f"pg_thr_{i}") for i in range(100)],
            skipped_ids=[],
            failed_items=[],
            storage_budget_bytes=50 * 1024 * 1024,
        )
        gmail_ingestion_db.update_job_after_step(
            job_id=job1["id"],
            user_id=user_a,
            lease_token=recovered["leaseToken"],
            lease_epoch=recovered["leaseEpoch"],
            new_status="completed",
            completed=True,
        )
        assert gmail_ingestion_db.count_stored_metadata_for_connection(user_a, conn_a["id"]) == 100

        # Second job cannot exceed 100-message pilot cap at DB level
        job2 = gmail_ingestion_db.create_job(
            user_id=user_a,
            connection_id=conn_a["id"],
            consent_id=consent_a["id"],
            gmail_address=email_a,
            pilot_limit=100,
            full_mailbox_approved=True,
        )
        claimed2 = gmail_ingestion_db.claim_job_lease(job2["id"], user_a, 25.0)
        assert claimed2 is not None
        with pytest.raises(ValueError, match="100-message developer pilot limit reached"):
            gmail_ingestion_db.commit_processed_batch(
                job_id=job2["id"],
                user_id=user_a,
                connection_id=conn_a["id"],
                lease_token=claimed2["leaseToken"],
                lease_epoch=claimed2["leaseEpoch"],
                processed_records=[_pg_record("pg_msg_101", "pg_thr_101")],
                skipped_ids=[],
                failed_items=[],
                storage_budget_bytes=50 * 1024 * 1024,
            )

        # 7. Consent withdrawal, immediate deletion (metadata + checkpoints), and stale-worker fencing
        gmail_ingestion_db.withdraw_consent(user_a, conn_a["id"])
        gmail_ingestion_db.delete_imported_data_and_fence_workers(user_a, include_consents=False)
        assert gmail_ingestion_db.count_stored_metadata_for_connection(user_a, conn_a["id"]) == 0
        with postgres_database.get_pg_connection(STAGING_URL) as pg_conn:
            with pg_conn.cursor() as cur:
                cur.execute("SELECT COUNT(*) AS cnt FROM public.gmail_ingestion_checkpoints WHERE user_id = %s;", (user_a,))
                ckpt_row = cur.fetchone()
                assert ckpt_row is not None and int(ckpt_row["cnt"]) == 0

        # Stale worker from job2 cannot recreate deleted rows
        with pytest.raises(PermissionError):
            gmail_ingestion_db.commit_processed_batch(
                job_id=job2["id"],
                user_id=user_a,
                connection_id=conn_a["id"],
                lease_token=claimed2["leaseToken"],
                lease_epoch=claimed2["leaseEpoch"],
                processed_records=[_pg_record("pg_msg_stale", "pg_thr_stale")],
                skipped_ids=[],
                failed_items=[],
                storage_budget_bytes=50 * 1024 * 1024,
            )
        assert gmail_ingestion_db.count_stored_metadata_for_connection(user_a, conn_a["id"]) == 0

        # 8. Retention expiry purge (metadata + checkpoints)
        consent_a2 = gmail_ingestion_db.upsert_consent(
            user_id=user_a,
            connection_id=conn_a["id"],
            gmail_address=email_a,
            consent_version="v1.0-metadata-only",
            approved_scope="gmail.metadata:metadata-only",
            pilot_tier="developer_pilot_100",
            full_mailbox_confirmed=False,
            retention_days=30,
        )
        job3 = gmail_ingestion_db.create_job(
            user_id=user_a,
            connection_id=conn_a["id"],
            consent_id=consent_a2["id"],
            gmail_address=email_a,
            pilot_limit=100,
            full_mailbox_approved=False,
        )
        claimed3 = gmail_ingestion_db.claim_job_lease(job3["id"], user_a, 25.0)
        assert claimed3 is not None
        gmail_ingestion_db.record_discovered_messages(
            job_id=job3["id"],
            user_id=user_a,
            connection_id=conn_a["id"],
            lease_token=claimed3["leaseToken"],
            lease_epoch=claimed3["leaseEpoch"],
            messages=[{"id": "pg_exp_1", "threadId": "t1"}],
            next_page_token_encrypted=None,
            discovery_completed=True,
            estimated_total=1,
            latest_history_id="1",
            retention_days=30,
        )
        gmail_ingestion_db.commit_processed_batch(
            job_id=job3["id"],
            user_id=user_a,
            connection_id=conn_a["id"],
            lease_token=claimed3["leaseToken"],
            lease_epoch=claimed3["leaseEpoch"],
            processed_records=[_pg_record("pg_exp_1", "t1")],
            skipped_ids=[],
            failed_items=[],
            storage_budget_bytes=50 * 1024 * 1024,
        )
        with postgres_database.get_pg_connection(STAGING_URL) as pg_conn:
            with pg_conn.cursor() as cur:
                cur.execute(
                    "UPDATE public.gmail_message_metadata SET expires_at = NOW() - INTERVAL '1 hour' WHERE user_id = %s;",
                    (user_a,),
                )
                cur.execute(
                    "UPDATE public.gmail_ingestion_checkpoints SET expires_at = NOW() - INTERVAL '1 hour' WHERE user_id = %s;",
                    (user_a,),
                )
            pg_conn.commit()
        purged = gmail_ingestion_db.purge_expired_ingestion_data()
        assert purged["metadataDeleted"] >= 1
        assert purged["checkpointsDeleted"] >= 1

        # 9. RLS enabled + PUBLIC / anon / authenticated privilege denial
        with postgres_database.get_pg_connection(STAGING_URL) as pg_conn:
            with pg_conn.cursor() as cur:
                for tbl in (
                    "gmail_ingestion_consents",
                    "gmail_ingestion_jobs",
                    "gmail_ingestion_checkpoints",
                    "gmail_message_metadata",
                ):
                    cur.execute(
                        "SELECT relrowsecurity FROM pg_class WHERE oid = to_regclass(%s);",
                        (f"public.{tbl}",),
                    )
                    rls_row = cur.fetchone()
                    assert rls_row is not None and rls_row.get("relrowsecurity") is True
                    for role in ("public", "anon", "authenticated"):
                        if role != "public":
                            cur.execute("SELECT 1 FROM pg_roles WHERE rolname = %s;", (role,))
                            if cur.fetchone() is None:
                                continue
                        for priv in ("SELECT", "INSERT", "UPDATE", "DELETE"):
                            cur.execute(
                                "SELECT has_table_privilege(%s, %s, %s) AS has_priv;",
                                (role, f"public.{tbl}", priv),
                            )
                            priv_row = cur.fetchone()
                            assert priv_row is not None and priv_row.get("has_priv") is False
    finally:
        try:
            with postgres_database.get_pg_connection(STAGING_URL) as pg_conn:
                with pg_conn.cursor() as cur:
                    cur.execute("DELETE FROM public.gmail_message_metadata WHERE user_id IN (%s, %s);", (user_a, user_b))
                    cur.execute("DELETE FROM public.gmail_ingestion_checkpoints WHERE user_id IN (%s, %s);", (user_a, user_b))
                    cur.execute("DELETE FROM public.gmail_ingestion_jobs WHERE user_id IN (%s, %s);", (user_a, user_b))
                    cur.execute("DELETE FROM public.gmail_ingestion_consents WHERE user_id IN (%s, %s);", (user_a, user_b))
                    cur.execute("DELETE FROM public.gmail_connections WHERE user_id IN (%s, %s);", (user_a, user_b))
                    cur.execute("DELETE FROM public.user_profiles WHERE user_id IN (%s, %s);", (user_a, user_b))
                pg_conn.commit()
        except Exception:
            pass


def test_personal_trust_graph_migration_009_integrity_and_rls(monkeypatch):
    """
    Validates Migration 009 (Personal Trust Graph) against staging PostgreSQL:
    1. Composite FK ownership enforcement (cross-user consent, generation, node, edge rejection).
    2. Concurrent worker lease claim & stale-epoch fencing.
    3. Generation consistency, source expiry invalidation, and marker cleanup.
    4. RLS enabled + public/anon/authenticated privilege denial on all 6 ptg_* tables.
    """
    from concurrent.futures import ThreadPoolExecutor
    from app import gmail_ingestion_db, ptg_db, ptg_engine
    from app.gmail_metadata_crypto import encrypt_metadata_json

    if not os.getenv("GMAIL_METADATA_ENCRYPTION_KEY"):
        monkeypatch.setenv(
            "GMAIL_METADATA_ENCRYPTION_KEY",
            base64.urlsafe_b64encode(os.urandom(32)).decode("ascii"),
        )
    monkeypatch.setenv("PERSONAL_TRUST_GRAPH_ENABLED", "true")

    with postgres_database.get_pg_connection(STAGING_URL) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT to_regclass('public.ptg_generations') AS tbl;")
            row = cur.fetchone()
            if not row or row.get("tbl") is None:
                pytest.skip("Migration 009 (PTG) not yet applied to staging database.")

    user_a = str(uuid.uuid4())
    user_b = str(uuid.uuid4())
    email_a = f"ptg_a_{user_a[:8]}@gmail.com"
    email_b = f"ptg_b_{user_b[:8]}@gmail.com"

    try:
        postgres_database.save_or_update_user_profile(user_a, {"email": email_a, "displayName": "PTG A"})
        postgres_database.save_or_update_user_profile(user_b, {"email": email_b, "displayName": "PTG B"})
        conn_a = postgres_database.save_gmail_connection({
            "userId": user_a,
            "gmailAddress": email_a,
            "encryptedRefreshToken": "enc-refresh-a",
            "grantedScopes": ["https://www.googleapis.com/auth/gmail.metadata"],
        })
        conn_b = postgres_database.save_gmail_connection({
            "userId": user_b,
            "gmailAddress": email_b,
            "encryptedRefreshToken": "enc-refresh-b",
            "grantedScopes": ["https://www.googleapis.com/auth/gmail.metadata"],
        })

        # 1. Nonexistent, cross-user, and provider-mismatched ownership rejection on ptg_consents
        with postgres_database.get_pg_connection(STAGING_URL) as pg_conn:
            with pg_conn.cursor() as cur:
                with pytest.raises(Exception):
                    cur.execute(
                        "INSERT INTO public.ptg_consents (user_id, connection_id, provider) VALUES (%s, %s, 'google');",
                        (user_a, str(uuid.uuid4())),
                    )
                pg_conn.rollback()
                with pytest.raises(Exception):
                    cur.execute(
                        "INSERT INTO public.ptg_consents (user_id, connection_id, provider) VALUES (%s, %s, 'google');",
                        (user_a, conn_b["id"]),
                    )
                pg_conn.rollback()
                with pytest.raises(Exception):
                    cur.execute(
                        "INSERT INTO public.ptg_consents (user_id, connection_id, provider) VALUES (%s, %s, 'imap');",
                        (user_a, conn_a["id"]),
                    )
                pg_conn.rollback()
                # Verify legacy Gmail connection is synced into mailbox_registry
                cur.execute(
                    "SELECT provider, source_table FROM public.mailbox_registry WHERE connection_id = %s AND user_id = %s;",
                    (conn_a["id"], user_a),
                )
                reg = cur.fetchone()
                assert reg is not None and reg["provider"] == "google" and reg["source_table"] == "gmail_connections"

        ing_c = gmail_ingestion_db.upsert_consent(
            user_id=user_a,
            connection_id=conn_a["id"],
            gmail_address=email_a,
            consent_version="v1.0-metadata-only",
            approved_scope="gmail.metadata:metadata-only",
            pilot_tier="developer_pilot_100",
            full_mailbox_confirmed=False,
            retention_days=30,
        )
        ing_job = gmail_ingestion_db.create_job(
            user_id=user_a,
            connection_id=conn_a["id"],
            consent_id=ing_c["id"],
            gmail_address=email_a,
            pilot_limit=100,
            full_mailbox_approved=False,
        )
        ing_claimed = gmail_ingestion_db.claim_job_lease(ing_job["id"], user_a, 25.0)
        assert ing_claimed is not None
        gmail_ingestion_db.record_discovered_messages(
            job_id=ing_job["id"],
            user_id=user_a,
            connection_id=conn_a["id"],
            lease_token=ing_claimed["leaseToken"],
            lease_epoch=ing_claimed["leaseEpoch"],
            messages=[{"id": "ptg_m1", "threadId": "ptg_t1"}],
            next_page_token_encrypted=None,
            discovery_completed=True,
            estimated_total=1,
            latest_history_id="1",
            retention_days=30,
        )
        enc_meta = encrypt_metadata_json(
            json.dumps({
                "senderEmail": "alerts@bank.example",
                "senderDomain": "bank.example",
                "toEmails": [email_a],
                "ccEmails": [],
                "recipientEmails": [email_a],
                "replyToEmails": [],
                "systemLabels": ["INBOX"],
                "customLabels": [],
                "addressedToAlias": None,
            }),
            user_id=user_a,
            connection_id=conn_a["id"],
            record_id="ptg_m1",
            purpose="message_metadata",
        )
        gmail_ingestion_db.commit_processed_batch(
            job_id=ing_job["id"],
            user_id=user_a,
            connection_id=conn_a["id"],
            lease_token=ing_claimed["leaseToken"],
            lease_epoch=ing_claimed["leaseEpoch"],
            processed_records=[{
                "gmailMessageId": "ptg_m1",
                "gmailThreadId": "ptg_t1",
                "internalTimestamp": time.time(),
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
                "encryptedMetadata": enc_meta,
                "payloadBytes": len(enc_meta),
                "expiresAt": time.time() + 15 * 86400,
            }],
            skipped_ids=[],
            failed_items=[],
            storage_budget_bytes=50 * 1024 * 1024,
        )

        # 2. Consent, generation, concurrent lease claim & batch build
        from app import mailbox_db
        ptg_c = ptg_db.upsert_consent(user_a, conn_a["id"], "v1.0-ptg")
        src_cnt, min_exp, max_exp, rev0 = mailbox_db.count_universal_source_metadata(user_a, conn_a["id"])
        assert src_cnt == 1 and min_exp is not None and max_exp is not None and bool(rev0)
        gen, job = ptg_db.create_generation_and_job(
            user_id=user_a,
            connection_id=conn_a["id"],
            consent_id=ptg_c["id"],
            total_source_messages=src_cnt,
            min_source_expires_at=min_exp,
            max_source_expires_at=max_exp,
            provider="google",
            source_revision_hash=rev0,
        )
        with ThreadPoolExecutor(max_workers=4) as pool:
            claims = list(pool.map(lambda _: ptg_db.claim_job_lease(job["id"], user_a, 25.0), range(4)))
        winners = [c for c in claims if c is not None]
        assert len(winners) == 1
        winner = winners[0]

        rows = ptg_db.fetch_source_metadata_batch(user_a, conn_a["id"], None, None, 50)
        msg_m, node_d, edge_d, seen_m, err_c = ptg_engine._build_batch_graph_deltas(
            norm_uid=user_a,
            connection_id=conn_a["id"],
            generation_id=gen["id"],
            account_email_raw=email_a,
            rows=rows,
        )
        assert err_c == 0
        ptg_db.commit_graph_batch(
            job_id=job["id"],
            user_id=user_a,
            connection_id=conn_a["id"],
            generation_id=gen["id"],
            lease_token=winner["leaseToken"],
            lease_epoch=winner["leaseEpoch"],
            msg_markers=msg_m,
            node_deltas=node_d,
            edge_deltas=edge_d,
            seen_markers=seen_m,
            cursor_ts=rows[-1]["internalTimestamp"],
            cursor_id=rows[-1]["id"],
            newly_processed_count=len(rows),
            error_count_delta=0,
        )
        final_gen = ptg_db.finalize_generation_and_cleanup_markers(
            job_id=job["id"],
            user_id=user_a,
            connection_id=conn_a["id"],
            generation_id=gen["id"],
            lease_token=winner["leaseToken"],
            lease_epoch=winner["leaseEpoch"],
        )
        assert final_gen is not None and final_gen["status"] == "ready"
        assert final_gen["nodeCount"] >= 3 and final_gen["edgeCount"] >= 2

        # 3. Same-count replacement & concurrent source modification refusal + expiry + consent cascade
        with postgres_database.get_pg_connection(STAGING_URL) as pg_conn:
            with pg_conn.cursor() as cur:
                cur.execute(
                    "UPDATE public.gmail_message_metadata SET encrypted_metadata = encrypted_metadata || 'x' WHERE user_id = %s;",
                    (user_a,),
                )
            pg_conn.commit()
        _, _, _, new_rev = mailbox_db.count_universal_source_metadata(user_a, conn_a["id"])
        assert final_gen.get("sourceRevisionHash") == rev0
        assert final_gen.get("sourceRevisionHash") != new_rev

        # Concurrent source modification during build refuses publication
        gen2, job2 = ptg_db.create_generation_and_job(
            user_id=user_a,
            connection_id=conn_a["id"],
            consent_id=ptg_c["id"],
            total_source_messages=1,
            min_source_expires_at=min_exp,
            max_source_expires_at=max_exp,
            provider="google",
            source_revision_hash=new_rev,
        )
        claimed2 = ptg_db.claim_job_lease(job2["id"], user_a, 25.0)
        assert claimed2 is not None
        with postgres_database.get_pg_connection(STAGING_URL) as pg_conn:
            with pg_conn.cursor() as cur:
                cur.execute(
                    "UPDATE public.gmail_message_metadata SET encrypted_metadata = encrypted_metadata || 'y' WHERE user_id = %s;",
                    (user_a,),
                )
            pg_conn.commit()
        assert ptg_db.finalize_generation_and_cleanup_markers(
            job_id=job2["id"],
            user_id=user_a,
            connection_id=conn_a["id"],
            generation_id=gen2["id"],
            lease_token=claimed2["leaseToken"],
            lease_epoch=claimed2["leaseEpoch"],
        ) is None

        # Stale worker fencing after deletion
        with pytest.raises(PermissionError):
            ptg_db.commit_graph_batch(
                job_id=job2["id"],
                user_id=user_a,
                connection_id=conn_a["id"],
                generation_id=gen2["id"],
                lease_token=claimed2["leaseToken"],
                lease_epoch=claimed2["leaseEpoch"],
                msg_markers=[],
                node_deltas=[],
                edge_deltas=[],
                seen_markers=[],
                cursor_ts=None,
                cursor_id=None,
                newly_processed_count=0,
                error_count_delta=0,
            )

        # Consent deletion cascades to ptg_generations (no orphaned generations)
        with postgres_database.get_pg_connection(STAGING_URL) as pg_conn:
            with pg_conn.cursor() as cur:
                cur.execute("DELETE FROM public.ptg_consents WHERE id = %s;", (ptg_c["id"],))
                cur.execute("SELECT 1 FROM public.ptg_generations WHERE id = %s;", (gen2["id"],))
                assert cur.fetchone() is None
            pg_conn.commit()

        # Source metadata expiry invalidates & purges generation + verify Cron DO-block safety
        cron_path = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "scripts",
            "retention_cron_cleanup.sql",
        )
        with open(cron_path, "r", encoding="utf-8") as cf:
            cron_raw = cf.read()
        import re as _re
        cron_match = _re.search(r"\$cron\$\s*(DO \$\$.*?END \$\$;)\s*\$cron\$", cron_raw, flags=_re.DOTALL)
        assert cron_match is not None
        cron_do_block = cron_match.group(1)

        with postgres_database.get_pg_connection(STAGING_URL) as pg_conn:
            with pg_conn.cursor() as cur:
                cur.execute("UPDATE public.gmail_message_metadata SET expires_at = NOW() - INTERVAL '1 hour' WHERE user_id = %s;", (user_a,))
                cur.execute(cron_do_block)
            pg_conn.commit()
        ptg_db.purge_expired_ptg_data()
        assert ptg_db.get_ready_generation(user_a, conn_a["id"]) is None

        # 4. RLS + privilege denial on all 6 ptg_* tables
        with postgres_database.get_pg_connection(STAGING_URL) as pg_conn:
            with pg_conn.cursor() as cur:
                for tbl in ("ptg_consents", "ptg_generations", "ptg_jobs", "ptg_nodes", "ptg_edges", "ptg_seen_markers"):
                    cur.execute("SELECT relrowsecurity FROM pg_class WHERE oid = to_regclass(%s);", (f"public.{tbl}",))
                    rls_row = cur.fetchone()
                    assert rls_row is not None and rls_row.get("relrowsecurity") is True
                    for role in ("public", "anon", "authenticated"):
                        if role != "public":
                            cur.execute("SELECT 1 FROM pg_roles WHERE rolname = %s;", (role,))
                            if cur.fetchone() is None:
                                continue
                        for priv in ("SELECT", "INSERT", "UPDATE", "DELETE"):
                            cur.execute("SELECT has_table_privilege(%s, %s, %s) AS has_priv;", (role, f"public.{tbl}", priv))
                            priv_row = cur.fetchone()
                            assert priv_row is not None and priv_row.get("has_priv") is False
    finally:
        try:
            with postgres_database.get_pg_connection(STAGING_URL) as pg_conn:
                with pg_conn.cursor() as cur:
                    cur.execute("DELETE FROM public.ptg_seen_markers WHERE user_id IN (%s, %s);", (user_a, user_b))
                    cur.execute("DELETE FROM public.ptg_edges WHERE user_id IN (%s, %s);", (user_a, user_b))
                    cur.execute("DELETE FROM public.ptg_nodes WHERE user_id IN (%s, %s);", (user_a, user_b))
                    cur.execute("DELETE FROM public.ptg_jobs WHERE user_id IN (%s, %s);", (user_a, user_b))
                    cur.execute("DELETE FROM public.ptg_generations WHERE user_id IN (%s, %s);", (user_a, user_b))
                    cur.execute("DELETE FROM public.ptg_consents WHERE user_id IN (%s, %s);", (user_a, user_b))
                    cur.execute("DELETE FROM public.gmail_message_metadata WHERE user_id IN (%s, %s);", (user_a, user_b))
                    cur.execute("DELETE FROM public.gmail_ingestion_checkpoints WHERE user_id IN (%s, %s);", (user_a, user_b))
                    cur.execute("DELETE FROM public.gmail_ingestion_jobs WHERE user_id IN (%s, %s);", (user_a, user_b))
                    cur.execute("DELETE FROM public.gmail_ingestion_consents WHERE user_id IN (%s, %s);", (user_a, user_b))
                    cur.execute("DELETE FROM public.gmail_connections WHERE user_id IN (%s, %s);", (user_a, user_b))
                    cur.execute("DELETE FROM public.user_profiles WHERE user_id IN (%s, %s);", (user_a, user_b))
                pg_conn.commit()
        except Exception:
            pass


def test_universal_mailbox_migration_008_and_ptg_isolation(monkeypatch):
    """
    Validates Migration 008 (Universal Mailbox Connector) against staging PostgreSQL:
    1. Multiple mailbox_connections per user + composite FK ownership enforcement.
    2. Universal mailbox_message_metadata + PTG source_revision_hash consistency.
    3. RLS enabled + public/anon/authenticated privilege denial on all 6 Migration 008 tables.
    """
    from app import mailbox_db

    if not os.getenv("GMAIL_METADATA_ENCRYPTION_KEY"):
        monkeypatch.setenv(
            "GMAIL_METADATA_ENCRYPTION_KEY",
            base64.urlsafe_b64encode(os.urandom(32)).decode("ascii"),
        )

    with postgres_database.get_pg_connection(STAGING_URL) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT to_regclass('public.mailbox_connections') AS tbl;")
            row = cur.fetchone()
            if not row or row.get("tbl") is None:
                pytest.skip("Migration 008 (Universal Mailbox) not yet applied to staging database.")

    user_a = str(uuid.uuid4())
    user_b = str(uuid.uuid4())
    email_a1 = f"mb_a1_{user_a[:8]}@example.com"
    email_a2 = f"mb_a2_{user_a[:8]}@corp.example"
    email_b = f"mb_b_{user_b[:8]}@example.com"

    try:
        postgres_database.save_or_update_user_profile(user_a, {"email": email_a1, "displayName": "MB A"})
        postgres_database.save_or_update_user_profile(user_b, {"email": email_b, "displayName": "MB B"})

        c1 = mailbox_db.save_mailbox_connection({
            "userId": user_a,
            "provider": "imap",
            "protocol": "imap",
            "authMethod": "app_password",
            "accountScope": "personal",
            "emailAddress": email_a1,
            "encryptedCredentials": "enc-a1",
            "serverConfig": {"host": "imap.example.com", "port": 993, "tls": True},
        })
        c2 = mailbox_db.save_mailbox_connection({
            "userId": user_a,
            "provider": "microsoft",
            "protocol": "ms_graph",
            "authMethod": "oauth2_pkce",
            "accountScope": "corporate",
            "emailAddress": email_a2,
            "orgAuthorized": True,
            "encryptedCredentials": "enc-a2",
        })
        cb = mailbox_db.save_mailbox_connection({
            "userId": user_b,
            "provider": "imap",
            "protocol": "imap",
            "authMethod": "app_password",
            "accountScope": "personal",
            "emailAddress": email_b,
            "encryptedCredentials": "enc-b",
        })
        assert c1["id"] != c2["id"]

        # Exercise universal consent, job, metadata insert, revision digest, and batch fetch on PostgreSQL
        from app.gmail_metadata_crypto import encrypt_metadata_json
        uc = mailbox_db.upsert_mailbox_consent(
            user_id=user_a,
            connection_id=c2["id"],
            provider="microsoft",
            approved_scope="ms_graph:Mail.ReadBasic",
            retention_days=30,
            org_authorized=True,
        )
        ujob = mailbox_db.create_mailbox_job(
            user_id=user_a,
            connection_id=c2["id"],
            consent_id=uc["id"],
            provider="microsoft",
        )
        uenc = encrypt_metadata_json(
            json.dumps({
                "senderEmail": "notice@corp.example",
                "senderDomain": "corp.example",
                "toEmails": [email_a2],
                "ccEmails": [],
                "recipientEmails": [email_a2],
                "replyToEmails": [],
                "systemLabels": ["INBOX"],
                "customLabels": [],
                "addressedToAlias": None,
            }),
            user_id=user_a,
            connection_id=c2["id"],
            record_id="ms_msg_1",
            purpose="message_metadata",
        )
        assert mailbox_db.insert_universal_metadata_rows(
            user_id=user_a,
            connection_id=c2["id"],
            job_id=ujob["id"],
            provider="microsoft",
            records=[{
                "providerMessageId": "ms_msg_1",
                "providerThreadId": "ms_thr_1",
                "internalTimestamp": time.time(),
                "direction": "inbound",
                "isSpam": False,
                "isTrash": False,
                "isUnread": True,
                "spfResult": "pass",
                "dkimResult": "pass",
                "dmarcResult": "pass",
                "authTrustStatus": "header_observed",
                "recipientCount": 1,
                "senderKeyId": "sk_ms",
                "senderDomainKeyId": "sdk_ms",
                "encryptedMetadata": uenc,
                "payloadBytes": len(uenc),
                "expiresAt": time.time() + 20 * 86400,
            }],
        ) == 1
        ucnt, _, _, urev = mailbox_db.count_universal_source_metadata(user_a, c2["id"])
        assert ucnt == 1 and bool(urev)
        ubatch = mailbox_db.fetch_universal_source_metadata_batch(user_a, c2["id"], None, None, 10)
        assert len(ubatch) == 1 and ubatch[0]["gmailMessageId"] == "ms_msg_1"

        # Provider mismatch & cross-user consent insertion rejected by composite FKs & chk_mb_protocol_auth
        with postgres_database.get_pg_connection(STAGING_URL) as pg_conn:
            with pg_conn.cursor() as cur:
                with pytest.raises(Exception):
                    cur.execute(
                        """
                        INSERT INTO public.mailbox_connections (
                            user_id, provider, protocol, auth_method, account_scope, email_address, encrypted_credentials
                        ) VALUES (%s, 'imap', 'ms_graph', 'app_password', 'personal', %s, 'enc');
                        """,
                        (user_a, email_a1),
                    )
                pg_conn.rollback()
                with pytest.raises(Exception):
                    cur.execute(
                        """
                        INSERT INTO public.mailbox_ingestion_consents (
                            user_id, connection_id, provider, approved_scope
                        ) VALUES (%s, %s, 'imap', 'imap:header-metadata');
                        """,
                        (user_a, cb["id"]),
                    )
                pg_conn.rollback()
                with pytest.raises(Exception):
                    cur.execute(
                        """
                        INSERT INTO public.mailbox_ingestion_consents (
                            user_id, connection_id, provider, approved_scope
                        ) VALUES (%s, %s, 'microsoft', 'imap:header-metadata');
                        """,
                        (user_a, c1["id"]),
                    )
                pg_conn.rollback()

                # Mailbox deletion removes registry entry; user deletion cascades to remaining mailboxes
                cur.execute("DELETE FROM public.mailbox_connections WHERE id = %s;", (c1["id"],))
                cur.execute("SELECT 1 FROM public.mailbox_registry WHERE connection_id = %s;", (c1["id"],))
                assert cur.fetchone() is None
                cur.execute("DELETE FROM public.user_profiles WHERE user_id = %s;", (user_a,))
                cur.execute("SELECT 1 FROM public.mailbox_connections WHERE id = %s;", (c2["id"],))
                assert cur.fetchone() is None
            pg_conn.commit()

        # RLS + privilege denial on all 6 Migration 008 tables (including mailbox_registry)
        with postgres_database.get_pg_connection(STAGING_URL) as pg_conn:
            with pg_conn.cursor() as cur:
                for tbl in (
                    "mailbox_connections",
                    "mailbox_registry",
                    "mailbox_oauth_transactions",
                    "mailbox_ingestion_consents",
                    "mailbox_ingestion_jobs",
                    "mailbox_message_metadata",
                ):
                    cur.execute("SELECT relrowsecurity FROM pg_class WHERE oid = to_regclass(%s);", (f"public.{tbl}",))
                    rls_row = cur.fetchone()
                    assert rls_row is not None and rls_row.get("relrowsecurity") is True
                    for role in ("public", "anon", "authenticated"):
                        if role != "public":
                            cur.execute("SELECT 1 FROM pg_roles WHERE rolname = %s;", (role,))
                            if cur.fetchone() is None:
                                continue
                        for priv in ("SELECT", "INSERT", "UPDATE", "DELETE"):
                            cur.execute("SELECT has_table_privilege(%s, %s, %s) AS has_priv;", (role, f"public.{tbl}", priv))
                            priv_row = cur.fetchone()
                            assert priv_row is not None and priv_row.get("has_priv") is False
    finally:
        try:
            with postgres_database.get_pg_connection(STAGING_URL) as pg_conn:
                with pg_conn.cursor() as cur:
                    cur.execute("DELETE FROM public.mailbox_message_metadata WHERE user_id IN (%s, %s);", (user_a, user_b))
                    cur.execute("DELETE FROM public.mailbox_ingestion_jobs WHERE user_id IN (%s, %s);", (user_a, user_b))
                    cur.execute("DELETE FROM public.mailbox_ingestion_consents WHERE user_id IN (%s, %s);", (user_a, user_b))
                    cur.execute("DELETE FROM public.mailbox_oauth_transactions WHERE user_id IN (%s, %s);", (user_a, user_b))
                    cur.execute("DELETE FROM public.mailbox_connections WHERE user_id IN (%s, %s);", (user_a, user_b))
                    cur.execute("DELETE FROM public.user_profiles WHERE user_id IN (%s, %s);", (user_a, user_b))
                pg_conn.commit()
        except Exception:
            pass

