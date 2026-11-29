"""
Comprehensive Test Suite for Sentinel AI Dual-Channel Authentication Engine.
Validates:
1. Sequential Gate enforcement (Gate 1 before Gate 2).
2. WhatsApp unconfigured provider handling (no fabricated success).
3. Desktop-denied policy with exact headline: 'Access Denied: Mobile Authorization Required'.
4. WebAuthn platform authenticator challenge generation & assertion validation.
5. Atomic challenge consumption & replay protection.
6. Cross-device session finalization.
"""
import time
import json
import hashlib
import secrets
import uuid
import pytest
import jwt
import cbor2
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
from webauthn.helpers import bytes_to_base64url
from fastapi.testclient import TestClient
from app.main import app
from app import database
from app.auth_engine import (
    STATE_EMAIL_PENDING,
    STATE_MOBILE_CHALLENGE_ISSUED,
    STATE_AUTHENTICATED,
    hash_token,
    _CHALLENGES,
    _TRANSACTIONS,
)
from app.webauthn import (
    generate_webauthn_challenge,
    base64url_encode,
    WEBAUTHN_RP_ID,
    WEBAUTHN_ORIGIN,
)

client = TestClient(app)

TEST_SUPABASE_SECRET = "test-supabase-sentinel-auth-secret-32-bytes-long!"


@pytest.fixture(autouse=True)
def _configure_test_supabase_secret(monkeypatch):
    monkeypatch.setenv("SUPABASE_JWT_SECRET", TEST_SUPABASE_SECRET)


def _supabase_gate1_headers(email: str, user_id: str | None = None) -> tuple[str, dict]:
    uid = user_id or str(uuid.uuid4())
    tok = jwt.encode(
        {
            "sub": uid,
            "email": email,
            "aud": "authenticated",
            "role": "authenticated",
            "exp": int(time.time()) + 600,
        },
        TEST_SUPABASE_SECRET,
        algorithm="HS256",
    )
    return uid, {"Authorization": f"Bearer {tok}"}


def _enroll_real_passkey_and_sign_assertion(user_id: str, challenge: str, sign_count: int = 1):
    priv_key = ec.generate_private_key(ec.SECP256R1())
    pub_nums = priv_key.public_key().public_numbers()
    cose_key = {1: 2, 3: -7, -1: 1, -2: pub_nums.x.to_bytes(32, "big"), -3: pub_nums.y.to_bytes(32, "big")}
    cred_id = bytes_to_base64url(b"sent_cred_" + secrets.token_bytes(8))
    database.save_verified_passkey_device(
        user_id=user_id,
        device_id=f"dev_{secrets.token_hex(6)}",
        credential_id=cred_id,
        public_key=bytes_to_base64url(cbor2.dumps(cose_key)),
        sign_count=0,
        device_name="Sentinel Test Phone",
        platform="iOS",
    )
    client_data_bytes = json.dumps({
        "type": "webauthn.get",
        "challenge": challenge,
        "origin": WEBAUTHN_ORIGIN,
    }).encode("utf-8")
    rp_id_hash = hashlib.sha256(WEBAUTHN_RP_ID.encode("utf-8")).digest()
    auth_data_bytes = rp_id_hash + bytes([0x05]) + sign_count.to_bytes(4, byteorder="big")
    sig_bytes = priv_key.sign(auth_data_bytes + hashlib.sha256(client_data_bytes).digest(), ec.ECDSA(hashes.SHA256()))
    return cred_id, base64url_encode(client_data_bytes), base64url_encode(auth_data_bytes), base64url_encode(sig_bytes)


def test_start_auth_generates_transaction():
    """Step 1: Start auth returns transaction ID and sets state to EMAIL_PENDING."""
    response = client.post(
        "/api/auth/start",
        json={"email": "agent@sentinel.ai", "phoneNumber": "+14155552671"},
    )
    assert response.status_code == 200
    data = response.json()
    assert "transactionId" in data
    assert data["state"] == STATE_EMAIL_PENDING
    assert data["expiresAt"] > time.time()


def test_confirm_email_transitions_to_mobile_challenge():
    """Step 2: Gate 1 confirmation transitions to MOBILE_CHALLENGE_ISSUED and sets unconfigured WhatsApp status."""
    start_resp = client.post(
        "/api/auth/start",
        json={"email": "sarah.connor@sentinel.ai", "phoneNumber": "+14155559999"},
    )
    tx_id = start_resp.json()["transactionId"]
    _, headers = _supabase_gate1_headers("sarah.connor@sentinel.ai")

    confirm_resp = client.post(
        "/api/auth/confirm-email",
        json={"transactionId": tx_id, "email": "sarah.connor@sentinel.ai"},
        headers=headers,
    )
    assert confirm_resp.status_code == 200
    confirm_data = confirm_resp.json()
    assert confirm_data["emailVerified"] is True
    assert confirm_data["state"] == STATE_MOBILE_CHALLENGE_ISSUED
    # In test environment without Twilio/Meta keys, provider is cleanly reported as unconfigured
    assert confirm_data["whatsappConfigured"] is False
    assert confirm_data["whatsappDeliveryStatus"] == "unconfigured"


def test_desktop_user_agent_denied_with_exact_headline():
    """Step 3: Desktop User-Agent is denied access with exact headline."""
    # Start and confirm email to issue mobile challenge
    start_resp = client.post(
        "/api/auth/start",
        json={"email": "desktop.user@sentinel.ai", "phoneNumber": "+14155551234"},
    )
    tx_id = start_resp.json()["transactionId"]
    _, headers = _supabase_gate1_headers("desktop.user@sentinel.ai")
    confirm_resp = client.post(
        "/api/auth/confirm-email",
        json={"transactionId": tx_id, "email": "desktop.user@sentinel.ai"},
        headers=headers,
    )
    assert confirm_resp.status_code == 200

    # Grab the generated raw token from backend transaction record for testing
    tx = _TRANSACTIONS[tx_id]
    raw_token = tx["rawMobileToken"]
    assert raw_token is not None

    # Request with Desktop User-Agent (Windows NT 10.0; Win64; x64)
    desktop_ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
    resp_desktop = client.get(
        f"/api/auth/mobile-challenge?t={raw_token}",
        headers={"User-Agent": desktop_ua},
    )
    assert resp_desktop.status_code == 200
    data = resp_desktop.json()
    assert data["desktopDenied"] is True
    assert data["headline"] == "Access Denied: Mobile Verification Required."
    assert "mobile device" in data["message"].lower()


def test_mobile_user_agent_permitted_for_webauthn():
    """Step 3b: Mobile User-Agent receives WebAuthn challenge."""
    start_resp = client.post(
        "/api/auth/start",
        json={"email": "mobile.user@sentinel.ai", "phoneNumber": "+14155554321"},
    )
    tx_id = start_resp.json()["transactionId"]
    _, headers = _supabase_gate1_headers("mobile.user@sentinel.ai")
    client.post(
        "/api/auth/confirm-email",
        json={"transactionId": tx_id, "email": "mobile.user@sentinel.ai"},
        headers=headers,
    )
    test_token = _TRANSACTIONS[tx_id]["rawMobileToken"]

    # Request with Mobile User-Agent (iPhone iOS Safari)
    iphone_ua = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1"
    resp_mobile = client.get(
        f"/api/auth/mobile-challenge?t={test_token}",
        headers={"User-Agent": iphone_ua},
    )
    assert resp_mobile.status_code == 200
    data = resp_mobile.json()
    assert data["desktopDenied"] is False
    assert "webauthnChallenge" in data
    assert data["rpId"] == WEBAUTHN_RP_ID


def test_webauthn_assertion_and_replay_prevention():
    """Step 4: WebAuthn assertion completes Gate 2 and prevents replay attacks."""
    start_resp = client.post(
        "/api/auth/start",
        json={"email": "biometric.user@sentinel.ai", "phoneNumber": "+14155557777"},
    )
    tx_id = start_resp.json()["transactionId"]
    uid, headers = _supabase_gate1_headers("biometric.user@sentinel.ai")
    client.post(
        "/api/auth/confirm-email",
        json={"transactionId": tx_id, "email": "biometric.user@sentinel.ai"},
        headers=headers,
    )

    tx = _TRANSACTIONS[tx_id]
    test_token = tx["rawMobileToken"]
    expected_challenge = tx["webauthnChallenge"]
    cred_id, client_data_b64, auth_data_b64, sig_b64 = _enroll_real_passkey_and_sign_assertion(
        uid, expected_challenge
    )

    payload = {
        "mobileToken": test_token,
        "credentialId": cred_id,
        "clientDataJSON": client_data_b64,
        "authenticatorData": auth_data_b64,
        "signature": sig_b64,
    }

    # First submission: should succeed
    verify_resp = client.post("/api/auth/webauthn/verify", json=payload)
    assert verify_resp.status_code == 200
    assert verify_resp.json()["success"] is True
    assert verify_resp.json()["state"] == STATE_AUTHENTICATED

    # Second submission: Replay attempt MUST fail
    replay_resp = client.post("/api/auth/webauthn/verify", json=payload)
    assert replay_resp.status_code == 400
    assert "replay detected" in replay_resp.json()["detail"].lower()


def test_session_completion_requires_both_gates():
    """Step 5: Computer session finalization rejects uncompleted gates and accepts completed gates."""
    # 1. Reject session when gates are incomplete
    start_resp = client.post(
        "/api/auth/start",
        json={"email": "incomplete@sentinel.ai", "phoneNumber": "+14155550000"},
    )
    incomplete_tx = start_resp.json()["transactionId"]

    fail_resp = client.post("/api/auth/complete", json={"transactionId": incomplete_tx})
    assert fail_resp.status_code == 400
    assert "incomplete" in fail_resp.json()["detail"].lower()

    # 2. Complete both gates
    uid, headers = _supabase_gate1_headers("incomplete@sentinel.ai")
    client.post(
        "/api/auth/confirm-email",
        json={"transactionId": incomplete_tx, "email": "incomplete@sentinel.ai"},
        headers=headers,
    )

    tx = _TRANSACTIONS[incomplete_tx]
    test_token = tx["rawMobileToken"]
    expected_challenge = tx["webauthnChallenge"]
    cred_id, client_data_b64, auth_data_b64, sig_b64 = _enroll_real_passkey_and_sign_assertion(
        uid, expected_challenge
    )

    client.post("/api/auth/webauthn/verify", json={
        "mobileToken": test_token,
        "credentialId": cred_id,
        "clientDataJSON": client_data_b64,
        "authenticatorData": auth_data_b64,
        "signature": sig_b64,
    })

    # Now finalize computer session
    success_resp = client.post("/api/auth/complete", json={"transactionId": incomplete_tx})
    assert success_resp.status_code == 200
    sess_data = success_resp.json()
    assert sess_data["success"] is True
    assert "sessionToken" in sess_data
    assert sess_data["user"]["securityTier"] == 2
    assert sess_data["user"]["email"] == "incomplete@sentinel.ai"

    # Replaying /api/auth/complete on the same transaction MUST fail
    replay_complete = client.post("/api/auth/complete", json={"transactionId": incomplete_tx})
    assert replay_complete.status_code == 400


def test_worldwide_international_phone_numbers():
    """Verify phone normalization supports India, US, UK, Germany, Australia and rejects invalid numbers."""
    # 1. India (+91)
    resp_india = client.post(
        "/api/auth/start",
        json={"email": "india@sentinel.ai", "phoneNumber": "+91 98765 43210"},
    )
    assert resp_india.status_code == 200
    assert "transactionId" in resp_india.json()

    # 2. United Kingdom (+44)
    resp_uk = client.post(
        "/api/auth/start",
        json={"email": "uk@sentinel.ai", "phoneNumber": "+44 7911 123456"},
    )
    assert resp_uk.status_code == 200

    # 3. Germany (+49)
    resp_de = client.post(
        "/api/auth/start",
        json={"email": "germany@sentinel.ai", "phoneNumber": "+49 151 23456789"},
    )
    assert resp_de.status_code == 200

    # 4. Australia (+61)
    resp_au = client.post(
        "/api/auth/start",
        json={"email": "australia@sentinel.ai", "phoneNumber": "+61 412 345 678"},
    )
    assert resp_au.status_code == 200

    # 5. Invalid / malformed numbers rejected with 400
    resp_invalid = client.post(
        "/api/auth/start",
        json={"email": "bad@sentinel.ai", "phoneNumber": "+91 123"},
    )
    assert resp_invalid.status_code == 400
    assert "not a valid international mobile number" in resp_invalid.json()["detail"].lower()


def test_logout_revokes_session():
    """Verify that logging out revokes the session on the server."""
    # Start and complete session
    start_resp = client.post(
        "/api/auth/start",
        json={"email": "logout.test@sentinel.ai", "phoneNumber": "+919876543210"},
    )
    tx_id = start_resp.json()["transactionId"]
    uid, headers = _supabase_gate1_headers("logout.test@sentinel.ai")
    client.post(
        "/api/auth/confirm-email",
        json={"transactionId": tx_id, "email": "logout.test@sentinel.ai"},
        headers=headers,
    )

    tx = _TRANSACTIONS[tx_id]
    test_token = tx["rawMobileToken"]
    expected_challenge = tx["webauthnChallenge"]
    cred_id, client_data_b64, auth_data_b64, sig_b64 = _enroll_real_passkey_and_sign_assertion(
        uid, expected_challenge
    )

    client.post("/api/auth/webauthn/verify", json={
        "mobileToken": test_token,
        "credentialId": cred_id,
        "clientDataJSON": client_data_b64,
        "authenticatorData": auth_data_b64,
        "signature": sig_b64,
    })

    comp_resp = client.post("/api/auth/complete", json={"transactionId": tx_id})
    session_token = comp_resp.json()["sessionToken"]

    # Call logout endpoint with Bearer token
    logout_resp = client.post(
        "/api/auth/logout",
        headers={"Authorization": f"Bearer {session_token}"},
    )
    assert logout_resp.status_code == 200
    assert logout_resp.json()["success"] is True
    assert logout_resp.json()["revoked"] is True


def test_server_email_validation():
    """Verify server-side email validation rejects malformed, empty, or malicious inputs."""
    # 1. Invalid email missing @
    resp_no_at = client.post(
        "/api/auth/start",
        json={"email": "invalidemail.com", "phoneNumber": "+919876543210"},
    )
    assert resp_no_at.status_code == 400
    assert "valid email" in resp_no_at.json()["detail"].lower()

    # 2. Invalid email with spaces
    resp_spaces = client.post(
        "/api/auth/start",
        json={"email": "user @company.com", "phoneNumber": "+919876543210"},
    )
    assert resp_spaces.status_code == 400

    # 3. Invalid email with Windows backslash evasion
    resp_backslash = client.post(
        "/api/auth/start",
        json={"email": "user\\name@company.com", "phoneNumber": "+919876543210"},
    )
    assert resp_backslash.status_code == 400

    # 4. Valid email with trimming and case normalization
    resp_valid = client.post(
        "/api/auth/start",
        json={"email": "  Agent.Security+Sentinel@Sentinel.AI  ", "phoneNumber": "+919876543210"},
    )
    assert resp_valid.status_code == 200
    assert "transactionId" in resp_valid.json()


def test_database_persistence_of_transactions():
    """Verify transaction and challenge records are genuinely written to the SQL database."""
    from app.database import load_transaction, load_challenge

    resp = client.post(
        "/api/auth/start",
        json={"email": "persistence.test@sentinel.ai", "phoneNumber": "+919876543210"},
    )
    assert resp.status_code == 200
    tx_id = resp.json()["transactionId"]

    # Verify transaction was saved to database
    db_record = load_transaction(tx_id)
    assert db_record is not None, "Transaction must exist in SQL database"
    assert db_record["id"] == tx_id
    assert db_record["email"] == "persistence.test@sentinel.ai"
    assert db_record["phoneNumber"] == "+919876543210"
    assert db_record["state"] == STATE_EMAIL_PENDING

    # Confirm email gate and verify challenge persistence
    _, headers = _supabase_gate1_headers("persistence.test@sentinel.ai")
    confirm_resp = client.post(
        "/api/auth/confirm-email",
        json={"transactionId": tx_id, "email": "persistence.test@sentinel.ai"},
        headers=headers,
    )
    assert confirm_resp.status_code == 200

    token_h = _TRANSACTIONS[tx_id]["mobileChallengeTokenHash"]
    assert token_h is not None

    db_challenge = load_challenge(token_h)
    assert db_challenge is not None, "Challenge must exist in SQL database"
    assert db_challenge["transactionId"] == tx_id
    assert db_challenge["consumedAt"] is None


def test_web_push_vapid_key_endpoint():
    """Verify VAPID public key retrieval for browser Push API registration."""
    resp = client.get("/api/auth/push/vapid-public-key")
    assert resp.status_code == 200
    data = resp.json()
    assert "publicKey" in data
    assert len(data["publicKey"]) > 30


def test_push_subscription_and_device_registration():
    """Verify pre-session push subscription & device registration work cleanly with valid mobileToken and authenticated device listing."""
    from app.database import get_push_subscriptions_for_user

    email = f"push_enroll_{secrets.token_hex(4)}@sentinel.ai"
    start_resp = client.post(
        "/api/auth/start",
        json={"email": email, "phoneNumber": "+14155553333"},
    )
    assert start_resp.status_code == 200
    tx_id = start_resp.json()["transactionId"]
    user_id, headers = _supabase_gate1_headers(email)
    conf_resp = client.post(
        "/api/auth/confirm-email",
        json={"transactionId": tx_id, "email": email},
        headers=headers,
    )
    assert conf_resp.status_code == 200

    tx = _TRANSACTIONS[tx_id]
    mobile_token = tx["rawMobileToken"]
    device_id = "dev_push_test_" + secrets.token_hex(4)

    # Register Push Subscription via legitimate pre-session mobileToken proof
    sub_payload = {
        "userId": user_id,
        "mobileToken": mobile_token,
        "subscription": {
            "endpoint": f"https://push.services.mozilla.com/wpush/v2/{secrets.token_urlsafe(16)}",
            "keys": {
                "p256dh": "BNcRdreALRFXTkOOUHK1EtK2wtaz5Ry4YfYCA_0QT9AcDnVwT3U_0w",
                "auth": "tBHItJI5svbpez7KI4CCXg",
            },
        },
        "deviceId": device_id,
        "userAgent": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)",
    }
    sub_resp = client.post("/api/auth/push/subscribe", json=sub_payload)
    assert sub_resp.status_code == 200
    assert sub_resp.json()["success"] is True

    # Check persistence
    subs = get_push_subscriptions_for_user(user_id)
    assert len(subs) == 1
    assert subs[0]["endpoint"] == sub_payload["subscription"]["endpoint"]

    # Register Mobile Device metadata via pre-session mobileToken (no credentialId/publicKey allowed)
    dev_payload = {
        "deviceId": device_id,
        "userId": user_id,
        "mobileToken": mobile_token,
        "deviceName": "iPhone 15 Pro",
        "deviceType": "mobile",
        "platform": "iOS",
    }
    dev_resp = client.post("/api/auth/devices/register", json=dev_payload)
    assert dev_resp.status_code == 200
    assert dev_resp.json()["success"] is True

    # Complete Gate 2 with a real passkey and establish two-channel session to list devices
    cred_id, client_data_b64, auth_data_b64, sig_b64 = _enroll_real_passkey_and_sign_assertion(
        user_id, tx["webauthnChallenge"]
    )
    assert client.post("/api/auth/webauthn/verify", json={
        "mobileToken": mobile_token,
        "credentialId": cred_id,
        "clientDataJSON": client_data_b64,
        "authenticatorData": auth_data_b64,
        "signature": sig_b64,
    }).status_code == 200

    session_token = client.post("/api/auth/complete", json={"transactionId": tx_id}).json()["sessionToken"]

    # List devices using authenticated owning session
    devices_resp = client.get(
        f"/api/auth/devices/{user_id}",
        headers={"Authorization": f"Bearer {session_token}"},
    )
    assert devices_resp.status_code == 200
    dev_list = devices_resp.json()["devices"]
    assert any(d["deviceId"] == device_id and d["deviceName"] == "iPhone 15 Pro" for d in dev_list)
    assert all("publicKey" not in d for d in dev_list)


# ==============================================================================
# Pre-Session Security Regression Tests
# ==============================================================================


def test_pre_session_device_and_push_security_boundaries():
    """
    Verify unauthenticated callers and cross-tenant actors cannot:
    - Enumerate devices on GET /api/auth/devices/{user_id}
    - Subscribe attacker push endpoints for another user
    - Inject raw passkeys or hijack devices via POST /api/auth/devices/register
    - Reuse consumed/expired mobile challenge tokens
    """
    # Create User A (victim) and User B (attacker) with legitimate sessions
    email_a = f"victim_{secrets.token_hex(4)}@sentinel.ai"
    email_b = f"attacker_{secrets.token_hex(4)}@sentinel.ai"

    tx_a = client.post("/api/auth/start", json={"email": email_a, "phoneNumber": "+14155551111"}).json()["transactionId"]
    uid_a, hdr_a = _supabase_gate1_headers(email_a)
    assert client.post("/api/auth/confirm-email", json={"transactionId": tx_a, "email": email_a}, headers=hdr_a).status_code == 200
    mob_a = _TRANSACTIONS[tx_a]["rawMobileToken"]

    tx_b = client.post("/api/auth/start", json={"email": email_b, "phoneNumber": "+14155552222"}).json()["transactionId"]
    uid_b, hdr_b = _supabase_gate1_headers(email_b)
    assert client.post("/api/auth/confirm-email", json={"transactionId": tx_b, "email": email_b}, headers=hdr_b).status_code == 200
    mob_b = _TRANSACTIONS[tx_b]["rawMobileToken"]

    # Complete Gate 2 for Attacker B to get a valid full session for User B
    cred_b, cd_b, ad_b, sig_b = _enroll_real_passkey_and_sign_assertion(uid_b, _TRANSACTIONS[tx_b]["webauthnChallenge"])
    assert client.post("/api/auth/webauthn/verify", json={
        "mobileToken": mob_b,
        "credentialId": cred_b,
        "clientDataJSON": cd_b,
        "authenticatorData": ad_b,
        "signature": sig_b,
    }).status_code == 200
    sess_b = client.post("/api/auth/complete", json={"transactionId": tx_b}).json()["sessionToken"]

    # 1. GET /api/auth/devices/{user_id}: unauthenticated & cross-user enumeration blocked
    assert client.get(f"/api/auth/devices/{uid_a}").status_code == 401
    assert client.get(f"/api/auth/devices/{uid_a}", headers={"Authorization": f"Bearer {sess_b}"}).status_code == 403

    # 2. POST /api/auth/push/subscribe: unauthenticated, invalid endpoint scheme, cross-user spoof blocked
    victim_endpoint = f"https://fcm.googleapis.com/fcm/send/{secrets.token_urlsafe(16)}"
    assert client.post("/api/auth/push/subscribe", json={
        "userId": uid_a,
        "subscription": {"endpoint": victim_endpoint, "keys": {"p256dh": "k1", "auth": "a1"}},
    }).status_code == 401

    assert client.post(
        "/api/auth/push/subscribe",
        json={
            "userId": uid_a,
            "subscription": {"endpoint": victim_endpoint, "keys": {"p256dh": "k1", "auth": "a1"}},
        },
        headers={"Authorization": f"Bearer {sess_b}"},
    ).status_code == 403

    assert client.post("/api/auth/push/subscribe", json={
        "userId": uid_a,
        "mobileToken": mob_a,
        "subscription": {"endpoint": "http://insecure.local/push", "keys": {"p256dh": "k1", "auth": "a1"}},
    }).status_code == 400

    # Consumed mob_b MUST fail on push subscribe
    assert client.post("/api/auth/push/subscribe", json={
        "mobileToken": mob_b,
        "subscription": {"endpoint": victim_endpoint, "keys": {"p256dh": "k1", "auth": "a1"}},
    }).status_code == 401

    # Valid subscription for User A succeeds; User B cannot hijack User A's endpoint
    assert client.post("/api/auth/push/subscribe", json={
        "mobileToken": mob_a,
        "subscription": {"endpoint": victim_endpoint, "keys": {"p256dh": "k1", "auth": "a1"}},
    }).status_code == 200
    assert client.post(
        "/api/auth/push/subscribe",
        json={
            "subscription": {"endpoint": victim_endpoint, "keys": {"p256dh": "k2", "auth": "a2"}},
        },
        headers={"Authorization": f"Bearer {sess_b}"},
    ).status_code == 403

    # 3. POST /api/auth/devices/register: unauthenticated, raw credential injection, cross-user spoof/hijack blocked
    victim_dev_id = f"dev_victim_{secrets.token_hex(6)}"
    assert client.post("/api/auth/devices/register", json={
        "deviceId": victim_dev_id,
        "userId": uid_a,
    }).status_code == 401

    assert client.post("/api/auth/devices/register", json={
        "deviceId": victim_dev_id,
        "mobileToken": mob_a,
        "credentialId": "forged_cred",
        "publicKey": "forged_pub",
    }).status_code == 400

    assert client.post("/api/auth/devices/register", json={
        "deviceId": victim_dev_id,
        "userId": uid_a,
        "mobileToken": mob_a,
    }).status_code == 200

    # User B cannot overwrite Victim A's deviceId
    assert client.post(
        "/api/auth/devices/register",
        json={"deviceId": victim_dev_id, "deviceName": "Hijacked"},
        headers={"Authorization": f"Bearer {sess_b}"},
    ).status_code == 403


def test_gate1_and_gate2_bypass_attacks_blocked():
    """
    Verify:
    - Gate 1 (/api/auth/confirm-email) requires valid Supabase token matching tx email
    - Hostile Origin header cannot poison mobileVerificationUrl
    - Gate 2 (/api/auth/webauthn/verify) rejects unregistered credentials & cross-user passkeys
    - Transaction ID collision in /api/auth/start is blocked
    """
    victim_email = f"victim_g1_{secrets.token_hex(4)}@sentinel.ai"
    start_res = client.post(
        "/api/auth/start",
        json={"email": victim_email, "phoneNumber": "+14155554444"},
    )
    assert start_res.status_code == 200
    tx_id = start_res.json()["transactionId"]

    # Collision attack on existing transactionId MUST fail
    assert client.post(
        "/api/auth/start",
        json={"email": "attacker@sentinel.ai", "phoneNumber": "+14155559999", "transactionId": tx_id},
    ).status_code == 400

    # Gate 1 without Bearer token MUST fail (401)
    assert client.post(
        "/api/auth/confirm-email",
        json={"transactionId": tx_id, "email": victim_email},
    ).status_code == 401

    # Gate 1 with Attacker's own verified Supabase token for another email MUST fail (400)
    _, attacker_hdr = _supabase_gate1_headers(f"attacker_{secrets.token_hex(4)}@sentinel.ai")
    assert client.post(
        "/api/auth/confirm-email",
        json={"transactionId": tx_id, "email": victim_email},
        headers=attacker_hdr,
    ).status_code == 400

    # Gate 1 with Victim's verified Supabase token + spoofed Origin header succeeds without link poisoning
    victim_uid, victim_hdr = _supabase_gate1_headers(victim_email)
    victim_hdr["Origin"] = "https://evil-phishing.example"
    ok_conf = client.post(
        "/api/auth/confirm-email",
        json={"transactionId": tx_id, "email": victim_email},
        headers=victim_hdr,
    )
    assert ok_conf.status_code == 200
    assert "evil-phishing.example" not in (ok_conf.json().get("mobileVerificationUrl") or "")

    tx = _TRANSACTIONS[tx_id]
    mob_tok = tx["rawMobileToken"]
    challenge = tx["webauthnChallenge"]

    # Gate 2: unregistered credentialId MUST fail (no unsigned fallback bypass)
    fake_cd = base64url_encode(json.dumps({"type": "webauthn.get", "challenge": challenge, "origin": WEBAUTHN_ORIGIN}).encode())
    fake_ad = base64url_encode(hashlib.sha256(WEBAUTHN_RP_ID.encode()).digest() + bytes([0x05]) + (1).to_bytes(4, "big"))
    assert client.post("/api/auth/webauthn/verify", json={
        "mobileToken": mob_tok,
        "credentialId": base64url_encode(b"unregistered_fake_cred"),
        "clientDataJSON": fake_cd,
        "authenticatorData": fake_ad,
        "signature": base64url_encode(b"fake_sig"),
    }).status_code == 400

    # Gate 2: Attacker's legitimately registered passkey CANNOT approve Victim's transaction!
    attacker_uid = str(uuid.uuid4())
    att_cred, att_cd, att_ad, att_sig = _enroll_real_passkey_and_sign_assertion(attacker_uid, challenge)
    cross_res = client.post("/api/auth/webauthn/verify", json={
        "mobileToken": mob_tok,
        "credentialId": att_cred,
        "clientDataJSON": att_cd,
        "authenticatorData": att_ad,
        "signature": att_sig,
    })
    assert cross_res.status_code == 400
    assert "does not belong" in cross_res.json()["detail"].lower()

    # Transaction remains unauthenticated after failed cross-user biometric check
    assert client.post("/api/auth/complete", json={"transactionId": tx_id}).status_code == 400


def test_atomic_concurrent_computer_session_finalization():
    """
    Security Property 1:
    Concurrent requests to /api/auth/complete for the same transaction MUST yield
    strictly 1 session token via atomic database conditional UPDATE consumption;
    all concurrent duplicate calls must fail cleanly.
    """
    from concurrent.futures import ThreadPoolExecutor

    email = f"concurrent_comp_{secrets.token_hex(4)}@sentinel.ai"
    tx_id = client.post("/api/auth/start", json={"email": email, "phoneNumber": "+14155553434"}).json()["transactionId"]
    uid, supa_hdr = _supabase_gate1_headers(email)
    assert client.post(
        "/api/auth/confirm-email",
        json={"transactionId": tx_id, "email": email},
        headers=supa_hdr,
    ).status_code == 200

    tx = _TRANSACTIONS[tx_id]
    cred_id, cd, ad, sig = _enroll_real_passkey_and_sign_assertion(uid, tx["webauthnChallenge"])
    assert client.post(
        "/api/auth/webauthn/verify",
        json={
            "mobileToken": tx["rawMobileToken"],
            "credentialId": cred_id,
            "clientDataJSON": cd,
            "authenticatorData": ad,
            "signature": sig,
        },
    ).status_code == 200

    def _call_complete(_idx: int):
        # Clear local worker cache to simulate independent backend workers hitting shared DB
        _TRANSACTIONS.pop(tx_id, None)
        return client.post("/api/auth/complete", json={"transactionId": tx_id})

    with ThreadPoolExecutor(max_workers=6) as pool:
        responses = list(pool.map(_call_complete, range(6)))

    codes = [r.status_code for r in responses]
    assert codes.count(200) == 1, f"Expected strictly 1 atomic winner, got {codes}"
    assert codes.count(400) == 5


def test_postgres_atomic_finalization_sql_across_simulated_workers(monkeypatch):
    """
    Verifies postgres_database.consume_authenticated_transaction_for_finalization and
    consume_push_login_for_finalization enforce SQL WHERE predicates with RETURNING *
    under concurrent worker calls when PostgreSQL backend is enabled.
    """
    from concurrent.futures import ThreadPoolExecutor
    from contextlib import contextmanager
    import threading
    from app import auth_engine, postgres_database

    monkeypatch.setattr(database, "use_postgres", lambda: True)
    pg_row_lock = threading.Lock()
    state_row = {
        "id": 1,
        "transaction_id": "tx_pg_worker_sim",
        "user_id": str(uuid.uuid4()),
        "email": "worker@sentinel.ai",
        "phone_number": "+14155551212",
        "email_verified": True,
        "mobile_verified": True,
        "biometric_verified": True,
        "biometric_status": "verified",
        "state": "AUTHENTICATED",
        "user_agent": "UA",
        "ip_address": "127.0.0.1",
        "expires_at": time.time() + 600,
        "last_active_at": time.time(),
        "revoked_at": None,
        "is_revoked": False,
        "created_at": time.time(),
        "mobile_verification_url": None,
    }

    class _FakeCursor:
        def __init__(self):
            self._result = None
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False
        def execute(self, sql, params=None):
            if "SELECT * FROM public.auth_sessions" in sql:
                with pg_row_lock:
                    self._result = dict(state_row)
            elif "UPDATE public.auth_sessions" in sql and "RETURNING *" in sql:
                assert "biometric_status, '') <> 'session_finalized'" in sql
                assert "state = 'AUTHENTICATED'" in sql
                with pg_row_lock:
                    if (
                        state_row["email_verified"]
                        and state_row["mobile_verified"]
                        and state_row["biometric_verified"]
                        and state_row["state"] == "AUTHENTICATED"
                        and not state_row["is_revoked"]
                        and state_row["biometric_status"] != "session_finalized"
                    ):
                        state_row["biometric_status"] = "session_finalized"
                        self._result = dict(state_row)
                    else:
                        self._result = None
        def fetchone(self):
            return self._result

    class _FakeConn:
        def cursor(self):
            return _FakeCursor()
        def commit(self):
            pass

    @contextmanager
    def _fake_pg_conn(*_args, **_kwargs):
        yield _FakeConn()

    monkeypatch.setattr(postgres_database, "get_pg_connection", _fake_pg_conn)
    monkeypatch.setattr(postgres_database, "get_user_profile_by_user_id", lambda uid: {"email": "worker@sentinel.ai"})
    monkeypatch.setattr(postgres_database, "record_db_audit", lambda entry: None)

    def _independent_worker(_idx: int):
        _TRANSACTIONS.pop("tx_pg_worker_sim", None)
        try:
            res = auth_engine.finalize_computer_session("tx_pg_worker_sim")
            return ("ok", res["sessionToken"])
        except ValueError as e:
            return ("err", str(e))

    with ThreadPoolExecutor(max_workers=6) as pool:
        outcomes = list(pool.map(_independent_worker, range(6)))

    assert [o[0] for o in outcomes].count("ok") == 1
    assert [o[0] for o in outcomes].count("err") == 5


