"""
Unit tests for Cyclops Authentication, Authorization, and User Data Isolation.
"""
import base64
import json
import os
import secrets
import time
import uuid
from unittest.mock import MagicMock, patch
import pytest
import jwt
from fastapi.testclient import TestClient
from app import auth, database
from app.main import app

client = TestClient(app)


def make_jwt(user_id: str, email: str, expired: bool = False) -> str:
    """Create a real two-channel session record in DB and issue a signed Cyclops JWT."""
    tx_id = f"tx_test_{uuid.uuid4().hex[:16]}"
    now = time.time()
    database.save_transaction(
        {
            "id": tx_id,
            "transactionId": tx_id,
            "userId": user_id,
            "email": email,
            "phoneNumber": "+14155550100",
            "emailVerified": True,
            "mobileVerified": True,
            "biometricVerified": True,
            "biometricStatus": "verified",
            "state": "AUTHENTICATED",
            "expiresAt": now + (-3600 if expired else 3600),
            "lastActiveAt": now,
            "isRevoked": False,
            "createdAt": now,
        }
    )
    return auth.issue_cyclops_session_jwt(
        user_id=user_id,
        session_id=tx_id,
        transaction_id=tx_id,
        email=email,
        phone_number="+14155550100",
        security_tier=2,
        ttl_seconds=-3600 if expired else 3600,
    )


def test_profile_requires_auth_header():
    """Unauthenticated requests must be rejected with 401."""
    response = client.get("/api/user/profile")
    assert response.status_code == 401
    assert "detail" in response.json()


def test_profile_rejects_malformed_token():
    """Malformed tokens must return 401 Unauthorized."""
    response = client.get(
        "/api/user/profile",
        headers={"Authorization": "Bearer not-a-valid-token-format"},
    )
    assert response.status_code == 401


def test_profile_rejects_expired_token():
    """Expired tokens must return 401 Unauthorized."""
    expired_token = make_jwt("expired-user", "expired@example.com", expired=True)
    response = client.get(
        "/api/user/profile",
        headers={"Authorization": f"Bearer {expired_token}"},
    )
    assert response.status_code == 401


def test_profile_access_with_valid_token():
    """Valid tokens must authenticate and return the user profile."""
    valid_token = make_jwt("alice-123", "alice@example.com")
    response = client.get(
        "/api/user/profile",
        headers={"Authorization": f"Bearer {valid_token}"},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["userId"] == "alice-123"


def test_user_data_isolation():
    """Verify that User A cannot see or tamper with User B's profile data."""
    token_alice = make_jwt("alice-id", "alice@example.com")
    token_bob = make_jwt("bob-id", "bob@example.com")

    # 1. Alice sets her goal to personal
    resp_a = client.post(
        "/api/user/profile",
        headers={"Authorization": f"Bearer {token_alice}"},
        json={
            "userId": "alice-id",
            "displayName": "Alice Vance",
            "goal": "personal",
            "concerns": ["phishing"],
            "experience": "intermediate",
        },
    )
    assert resp_a.status_code == 200

    # 2. Bob sets his goal to family
    resp_b = client.post(
        "/api/user/profile",
        headers={"Authorization": f"Bearer {token_bob}"},
        json={
            "userId": "bob-id",
            "displayName": "Bob Builder",
            "goal": "family",
            "concerns": ["documents", "downloads"],
            "experience": "beginner",
        },
    )
    assert resp_b.status_code == 200

    # 3. Alice retrieves profile: only gets her own data
    get_a = client.get(
        "/api/user/profile",
        headers={"Authorization": f"Bearer {token_alice}"},
    )
    assert get_a.status_code == 200
    assert get_a.json()["displayName"] == "Alice Vance"
    assert get_a.json()["goal"] == "personal"

    # 4. Bob retrieves profile: only gets his own data
    get_b = client.get(
        "/api/user/profile",
        headers={"Authorization": f"Bearer {token_bob}"},
    )
    assert get_b.status_code == 200
    assert get_b.json()["displayName"] == "Bob Builder"
    assert get_b.json()["goal"] == "family"

    # 5. Alice attempts to overwrite Bob's profile -> 403 Forbidden
    tamper_attempt = client.post(
        "/api/user/profile",
        headers={"Authorization": f"Bearer {token_alice}"},
        json={
            "userId": "bob-id",
            "displayName": "Hacked Bob",
        },
    )
    assert tamper_attempt.status_code == 403


def test_account_deletion_clears_records():
    """Verify that deleting an account purges user data."""
    token_charlie = make_jwt("charlie-id", "charlie@example.com")

    # Save data first
    client.post(
        "/api/user/profile",
        headers={"Authorization": f"Bearer {token_charlie}"},
        json={"userId": "charlie-id", "displayName": "Charlie"},
    )

    # Delete account (revokes all sessions for charlie-id)
    del_resp = client.delete(
        "/api/user/account",
        headers={"Authorization": f"Bearer {token_charlie}"},
    )
    assert del_resp.status_code == 200
    assert del_resp.json()["deleted"] is True

    # Old token is immediately rejected because its DB session was purged
    old_session_resp = client.get(
        "/api/user/profile",
        headers={"Authorization": f"Bearer {token_charlie}"},
    )
    assert old_session_resp.status_code == 401

    # Fresh session sees cleared profile
    fresh_charlie = make_jwt("charlie-id", "charlie@example.com")
    get_resp = client.get(
        "/api/user/profile",
        headers={"Authorization": f"Bearer {fresh_charlie}"},
    )
    assert get_resp.status_code == 200
    assert get_resp.json()["displayName"] == ""


# ==============================================================================
# Security Hardening Regression Tests
# ==============================================================================


def _make_unsigned_alg_none_jwt(claims: dict) -> str:
    """Construct an unsigned JWT using alg=none."""
    def _b64url(obj: dict) -> str:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    return f"{_b64url({'alg': 'none', 'typ': 'JWT'})}.{_b64url(claims)}."


def test_rejects_unsigned_forged_demo_and_legacy_fallback_tokens():
    """Verify unsigned alg=none, demo-token-*, wrong-key, and legacy fallback secrets are rejected."""
    victim_id = f"victim-{uuid.uuid4().hex[:8]}"
    unsigned_token = _make_unsigned_alg_none_jwt(
        {
            "iss": auth.CYCLOPS_JWT_ISSUER,
            "aud": auth.CYCLOPS_JWT_AUDIENCE,
            "purpose": auth.CYCLOPS_JWT_PURPOSE,
            "sub": victim_id,
            "jti": "tx_forged",
            "session_id": "tx_forged",
            "transaction_id": "tx_forged",
            "security_tier": 2,
            "iat": int(time.time()),
            "exp": int(time.time()) + 3600,
        }
    )

    legacy_secrets = [
        "sentinel-auth-secret-key-32-bytes-minimum!",
        "sentinel-push-auth-secret-change-in-production",
        "super-secret-jwt-token-with-at-least-32-bytes-long",
        "your-super-secret-jwt-token-with-at-least-32-characters-long",
        "wrong-signing-key-32-bytes-long-00000000",
    ]
    forged_tokens = [
        unsigned_token,
        f"demo-token-{victim_id}",
        "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ2aWN0aW0ifQ.",
    ] + [
        jwt.encode(
            {
                "iss": auth.CYCLOPS_JWT_ISSUER,
                "aud": auth.CYCLOPS_JWT_AUDIENCE,
                "purpose": auth.CYCLOPS_JWT_PURPOSE,
                "sub": victim_id,
                "jti": "tx_legacy",
                "session_id": "tx_legacy",
                "transaction_id": "tx_legacy",
                "security_tier": 2,
                "iat": int(time.time()),
                "exp": int(time.time()) + 3600,
            },
            secret,
            algorithm="HS256",
        )
        for secret in legacy_secrets
    ]

    for tok in forged_tokens:
        headers = {"Authorization": f"Bearer {tok}"}
        assert client.get("/api/user/profile", headers=headers).status_code == 401
        assert client.get("/api/security/devices", headers=headers).status_code == 401
        assert client.get("/api/integrations/gmail/status", headers=headers).status_code == 401


def test_rejects_unauthenticated_body_user_id_bypasses():
    """Verify protected user endpoints cannot be accessed via unauthenticated userId payloads."""
    victim_id = f"victim-{uuid.uuid4().hex[:8]}"
    assert client.post("/api/user/profile", json={"userId": victim_id, "displayName": "Pwned"}).status_code == 401
    assert client.request("DELETE", "/api/user/account", json={"userId": victim_id}).status_code == 401
    assert (
        client.post(
            "/api/user/avatar",
            files={"avatar": ("a.png", b"png", "image/png")},
        ).status_code
        == 401
    )
    assert (
        client.get(
            "/api/user/check-username?username=alice_test",
            headers={"Authorization": f"Bearer demo-token-{victim_id}"},
        ).status_code
        == 401
    )


def test_rejects_supabase_gate1_token_on_two_channel_routes(monkeypatch):
    """Verify valid Gate-1 Supabase JWTs are rejected on all two-channel protected routes."""
    supabase_secret = "supabase-gate1-only-secret-at-least-32-bytes!"
    monkeypatch.setenv("SUPABASE_JWT_SECRET", supabase_secret)

    uid = str(uuid.uuid4())
    gate1_token = jwt.encode(
        {
            "sub": uid,
            "email": "gate1@example.com",
            "aud": "authenticated",
            "role": "authenticated",
            "iat": int(time.time()),
            "exp": int(time.time()) + 3600,
        },
        supabase_secret,
        algorithm="HS256",
    )
    headers = {"Authorization": f"Bearer {gate1_token}"}

    # Valid for Gate-1 verification helper itself
    verified_claims = auth.verify_supabase_gate1_token(f"Bearer {gate1_token}")
    assert verified_claims["sub"] == uid

    # Rejected on ALL two-channel endpoints
    assert client.get("/api/user/profile", headers=headers).status_code == 401
    assert client.get("/api/security/passkeys", headers=headers).status_code == 401
    assert client.get("/api/security/devices", headers=headers).status_code == 401
    assert client.get("/api/security/sessions", headers=headers).status_code == 401
    assert client.get("/api/integrations/gmail/status", headers=headers).status_code == 401


def test_supabase_gate1_token_verification_hs256_jwks_and_fail_closed(monkeypatch):
    """Verify Supabase Gate-1 HS256, ES256 (JWKS), domain separation, and fail-closed config errors."""
    from fastapi import HTTPException
    from cryptography.hazmat.primitives.asymmetric import ec

    # 1. Fail closed if HS256 token submitted without SUPABASE_JWT_SECRET
    monkeypatch.delenv("SUPABASE_JWT_SECRET", raising=False)
    hs256_tok = jwt.encode(
        {"sub": "u-1", "aud": "authenticated", "exp": int(time.time()) + 300},
        "some-supabase-secret-at-least-32-bytes!",
        algorithm="HS256",
    )
    with pytest.raises(HTTPException) as missing_secret_exc:
        auth.verify_supabase_gate1_token(hs256_tok)
    assert missing_secret_exc.value.status_code == 503

    # 2. Reject Cyclops two-channel token presented to Supabase Gate-1 verifier
    monkeypatch.setenv("SUPABASE_JWT_SECRET", "separate-supabase-jwt-secret-32-bytes-long!")
    with pytest.raises(HTTPException) as domain_exc:
        auth.verify_supabase_gate1_token(
            jwt.encode(
                {
                    "sub": "u-cyclops",
                    "aud": "authenticated",
                    "purpose": auth.CYCLOPS_JWT_PURPOSE,
                    "exp": int(time.time()) + 300,
                },
                "separate-supabase-jwt-secret-32-bytes-long!",
                algorithm="HS256",
            )
        )
    assert domain_exc.value.status_code == 401

    # 3. Verify ES256 Supabase token via mocked PyJWKClient & SUPABASE_URL
    priv_ec = ec.generate_private_key(ec.SECP256R1())
    pub_ec = priv_ec.public_key()
    es256_tok = jwt.encode(
        {
            "sub": "u-es256",
            "aud": "authenticated",
            "iss": "https://example-project.supabase.co/auth/v1",
            "email": "ec@example.com",
            "exp": int(time.time()) + 300,
        },
        priv_ec,
        algorithm="ES256",
        headers={"kid": "kid-1"},
    )

    monkeypatch.delenv("SUPABASE_URL", raising=False)
    monkeypatch.delenv("NEXT_PUBLIC_SUPABASE_URL", raising=False)
    with pytest.raises(HTTPException) as missing_url_exc:
        auth.verify_supabase_gate1_token(es256_tok)
    assert missing_url_exc.value.status_code == 503

    monkeypatch.setenv("SUPABASE_URL", "https://example-project.supabase.co")
    fake_jwk_client = MagicMock()
    fake_jwk_client.get_signing_key_from_jwt.return_value = MagicMock(key=pub_ec)
    with patch("app.auth._get_jwk_client", return_value=fake_jwk_client):
        claims = auth.verify_supabase_gate1_token(es256_tok)
    assert claims["sub"] == "u-es256"


def test_cyclops_signing_key_fails_closed_when_missing_weak_or_reused(monkeypatch):
    """Verify server fails closed (503) if CYCLOPS_SESSION_SIGNING_KEY is missing, weak, or reused."""
    valid_token = make_jwt("u-failclosed", "failclosed@example.com")
    headers = {"Authorization": f"Bearer {valid_token}"}

    # Missing key
    monkeypatch.delenv("CYCLOPS_SESSION_SIGNING_KEY", raising=False)
    assert client.get("/api/user/profile", headers=headers).status_code == 503

    # Weak (< 32 bytes) key
    monkeypatch.setenv("CYCLOPS_SESSION_SIGNING_KEY", "too-short-key")
    assert client.get("/api/user/profile", headers=headers).status_code == 503

    # Reused with SUPABASE_JWT_SECRET
    reused_key = "shared-secret-key-must-be-at-least-32-bytes-long!"
    monkeypatch.setenv("CYCLOPS_SESSION_SIGNING_KEY", reused_key)
    monkeypatch.setenv("SUPABASE_JWT_SECRET", reused_key)
    assert client.get("/api/user/profile", headers=headers).status_code == 503


def test_forged_logout_cannot_revoke_victim_session():
    """Verify unsigned/forged tokens on POST /api/auth/logout are rejected and do not revoke victim session."""
    victim_token = make_jwt("victim-logout", "victim.logout@example.com")
    victim_claims = auth.decode_cyclops_two_channel_token(victim_token)

    unsigned_logout = _make_unsigned_alg_none_jwt(
        {
            "iss": auth.CYCLOPS_JWT_ISSUER,
            "aud": auth.CYCLOPS_JWT_AUDIENCE,
            "purpose": auth.CYCLOPS_JWT_PURPOSE,
            "sub": "victim-logout",
            "jti": victim_claims["session_id"],
            "session_id": victim_claims["session_id"],
            "transaction_id": victim_claims["transaction_id"],
            "security_tier": 2,
            "iat": int(time.time()),
            "exp": int(time.time()) + 3600,
        }
    )
    attack_resp = client.post("/api/auth/logout", headers={"Authorization": f"Bearer {unsigned_logout}"})
    assert attack_resp.status_code in (200, 401)
    if attack_resp.status_code == 200:
        assert attack_resp.json()["revoked"] is False

    # Victim's genuine session MUST remain active
    assert client.get("/api/user/profile", headers={"Authorization": f"Bearer {victim_token}"}).status_code == 200

    # Victim's own logout succeeds and revokes the session
    ok_logout = client.post("/api/auth/logout", headers={"Authorization": f"Bearer {victim_token}"})
    assert ok_logout.status_code == 200
    assert ok_logout.json()["revoked"] is True
    assert client.get("/api/user/profile", headers={"Authorization": f"Bearer {victim_token}"}).status_code == 401


def test_auth_session_endpoint_and_diagnostic_reasons(monkeypatch):
    """Verify GET /api/auth/session validates sessions and sets sanitized X-Cyclops-Auth-Reason diagnostics."""
    # Missing token
    missing_res = client.get("/api/auth/session")
    assert missing_res.status_code == 401
    assert missing_res.headers.get("x-cyclops-auth-reason") == "missing_session_token"

    # Valid session returns 200 with user/profile payload
    valid_token = make_jwt("sess-endpoint-usr", "sessuser@example.com")
    ok_res = client.get("/api/auth/session", headers={"Authorization": f"Bearer {valid_token}"})
    assert ok_res.status_code == 200
    body = ok_res.json()
    assert body["authenticated"] is True
    assert body["user"]["id"] == "sess-endpoint-usr"
    assert body["user"]["securityTier"] == 2

    # Expired session
    expired_token = make_jwt("sess-exp-usr", "expuser@example.com", expired=True)
    exp_res = client.get("/api/auth/session", headers={"Authorization": f"Bearer {expired_token}"})
    assert exp_res.status_code == 401
    assert exp_res.headers.get("x-cyclops-auth-reason") == "expired_session"

    # Invalid signature
    wrong_sig = jwt.encode(
        {
            "iss": auth.CYCLOPS_JWT_ISSUER,
            "aud": auth.CYCLOPS_JWT_AUDIENCE,
            "purpose": auth.CYCLOPS_JWT_PURPOSE,
            "sub": "sess-endpoint-usr",
            "jti": "s1",
            "session_id": "s1",
            "transaction_id": "tx1",
            "security_tier": 2,
            "iat": int(time.time()),
            "exp": int(time.time()) + 300,
        },
        "completely-wrong-signing-key-32-bytes-long!",
        algorithm="HS256",
    )
    sig_res = client.get("/api/auth/session", headers={"Authorization": f"Bearer {wrong_sig}"})
    assert sig_res.status_code == 401
    assert sig_res.headers.get("x-cyclops-auth-reason") == "invalid_jwt_signature"

    # Revoked session
    claims = auth.decode_cyclops_two_channel_token(valid_token)
    database.revoke_auth_session(claims["transaction_id"])
    rev_res = client.get("/api/auth/session", headers={"Authorization": f"Bearer {valid_token}"})
    assert rev_res.status_code == 401
    assert rev_res.headers.get("x-cyclops-auth-reason") == "revoked_session"

    # Database unavailable returns 503 with database_unavailable reason
    valid_token_2 = make_jwt("sess-db-usr", "dbuser@example.com")
    with patch("app.database.load_transaction", side_effect=RuntimeError("pg timeout")):
        db_res = client.get("/api/auth/session", headers={"Authorization": f"Bearer {valid_token_2}"})
    assert db_res.status_code == 503
    assert db_res.headers.get("x-cyclops-auth-reason") == "database_unavailable"

    # Missing signing key returns 503 with missing_signing_config reason
    monkeypatch.delenv("CYCLOPS_SESSION_SIGNING_KEY", raising=False)
    cfg_res = client.get("/api/auth/session", headers={"Authorization": f"Bearer {valid_token_2}"})
    assert cfg_res.status_code == 503
    assert cfg_res.headers.get("x-cyclops-auth-reason") == "missing_signing_config"


def test_session_verify_mode_skips_profile_query_and_pg_pool_reuses_connections(monkeypatch):
    """Verify lightweight ?mode=verify skips get_user_profile and PGConnectionPool reuses connections safely."""
    from unittest.mock import patch, MagicMock
    from app import postgres_database

    tok = make_jwt("sess-verify-mode-usr", "verify@example.com")
    with patch("app.main.get_user_profile") as prof_mock:
        res = client.get("/api/auth/session?mode=verify", headers={"Authorization": f"Bearer {tok}"})
        assert res.status_code == 200
        body = res.json()
        assert body["authenticated"] is True
        assert body["userId"] == "sess-verify-mode-usr"
        assert "profile" not in body
        assert res.headers.get("server-timing") == "profile;dur=0.0"
        prof_mock.assert_not_called()

    # Verify PostgreSQL connection pooling reuses a single live connection across multiple queries
    opened_conns = []

    class FakeConn:
        def __init__(self):
            self.closed = False
            self.broken = False
            self.rollbacks = 0

        def cursor(self):
            cur = MagicMock()
            cur.__enter__ = lambda s: s
            cur.__exit__ = lambda s, *a: False
            return cur

        def rollback(self):
            self.rollbacks += 1

        def commit(self):
            pass

        def close(self):
            self.closed = True

    def fake_open(_url):
        c = FakeConn()
        opened_conns.append(c)
        return c

    postgres_database._PG_POOLS.clear()
    monkeypatch.setenv("SENTINEL_DATABASE_URL", "postgresql://user:pass@localhost:5432/cyclops_pool_test")
    with patch.object(postgres_database, "_open_raw_pg_connection", side_effect=fake_open):
        for _ in range(5):
            with postgres_database.get_pg_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT 1;")
        assert len(opened_conns) == 1, f"Expected pooled connection reuse (1 open), got {len(opened_conns)}"
        assert not opened_conns[0].closed
        assert opened_conns[0].rollbacks == 5

        # Broken/erroring transaction must discard and close connection instead of returning it to pool
        try:
            with postgres_database.get_pg_connection() as conn:
                raise RuntimeError("simulated query failure")
        except RuntimeError:
            pass
        assert opened_conns[0].closed is True
    postgres_database._PG_POOLS.clear()
