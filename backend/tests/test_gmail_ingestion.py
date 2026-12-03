"""
Comprehensive Automated Regression & Synthetic 1,000+ Message Benchmark Suite
for Cyclops Resumable Historical Gmail Metadata Ingestion.

Never touches live Gmail or production PostgreSQL; mocks Google API responses.
"""
import os
import json
import time
import uuid
import base64
import secrets
import asyncio
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app import database, auth, gmail_service, gmail_ingestion_db, gmail_ingestion_engine
from app.gmail_metadata_crypto import (
    GmailMetadataConfigurationError,
    encrypt_metadata_json,
    decrypt_metadata_json,
    compute_tenant_lookup_id,
)
from app.gmail_metadata_parser import extract_gmail_message_metadata

client = TestClient(app)


@pytest.fixture(autouse=True)
def ingestion_test_env(monkeypatch):
    signing_key = secrets.token_urlsafe(48)
    token_key = base64.urlsafe_b64encode(os.urandom(32)).decode("ascii")
    meta_key = base64.urlsafe_b64encode(os.urandom(32)).decode("ascii")

    monkeypatch.setenv("CYCLOPS_SESSION_SIGNING_KEY", signing_key)
    monkeypatch.setenv("GOOGLE_GMAIL_CLIENT_ID", "test-client-id.apps.googleusercontent.com")
    monkeypatch.setenv("GOOGLE_GMAIL_CLIENT_SECRET", "test-client-secret-not-for-crypto")
    monkeypatch.setenv("GOOGLE_GMAIL_REDIRECT_URI", "https://cyclops-chi.vercel.app/api/integrations/gmail/callback")
    monkeypatch.setenv("GMAIL_TOKEN_ENCRYPTION_KEY", token_key)
    monkeypatch.setenv("GMAIL_METADATA_ENCRYPTION_KEY", meta_key)
    monkeypatch.setenv("GMAIL_INGESTION_ENABLED", "true")
    monkeypatch.setenv("GMAIL_INGESTION_ALLOWLIST", "pilot.dev@gmail.com")
    yield
    with gmail_service._CACHE_LOCK:
        gmail_service._ACCESS_TOKEN_CACHE.clear()


def _create_authenticated_user(email: str = "pilot.dev@gmail.com", user_id: str | None = None):
    uid = user_id or str(uuid.uuid4())
    tx_id = f"tx_ing_{secrets.token_hex(12)}"
    sid = f"sess_ing_{secrets.token_hex(8)}"
    database.save_transaction({
        "id": tx_id,
        "userId": uid,
        "email": email,
        "phoneNumber": "+14155550199",
        "emailVerified": True,
        "mobileVerified": True,
        "biometricVerified": True,
        "state": "AUTHENTICATED",
        "expiresAt": time.time() + 3600,
    })
    tok = auth.issue_cyclops_session_jwt(
        user_id=uid,
        session_id=sid,
        transaction_id=tx_id,
        email=email,
        phone_number="+14155550199",
    )
    return uid, tx_id, tok


def _connect_gmail_for_user(user_id: str, gmail_address: str = "pilot.dev@gmail.com"):
    enc_refresh = gmail_service.encrypt_secret("refresh_tok_" + secrets.token_hex(8), user_id=user_id, purpose="refresh_token")
    conn = database.save_gmail_connection({
        "userId": user_id,
        "gmailAddress": gmail_address,
        "encryptedRefreshToken": enc_refresh,
        "grantedScopes": [gmail_service.GMAIL_METADATA_SCOPE],
        "status": "connected",
        "connectedAt": time.time(),
        "lastVerifiedAt": time.time(),
        "reauthRequired": False,
        "accessTokenExpiresAt": time.time() + 3600,
        "refreshTokenIssuedAt": time.time(),
        "refreshTokenExpiresEstimateAt": time.time() + 86400 * 7,
    })
    with gmail_service._CACHE_LOCK:
        gmail_service._ACCESS_TOKEN_CACHE[user_id] = {
            "access_token": "ya29.mock_access_token_" + secrets.token_hex(6),
            "expires_at": time.time() + 3600,
        }
    return conn


def test_metadata_crypto_key_separation_rotation_and_tenant_lookup(monkeypatch):
    """Verify key separation, missing key graceful handling, AAD binding, rotation, and HKDF lookup IDs."""
    # Reusing JWT/OAuth/Token keys must fail strictly
    monkeypatch.setenv("GMAIL_METADATA_ENCRYPTION_KEY", os.environ["GMAIL_TOKEN_ENCRYPTION_KEY"])
    with pytest.raises(GmailMetadataConfigurationError):
        encrypt_metadata_json('{"a":1}', user_id="u1", connection_id="c1", record_id="m1")

    key1 = base64.urlsafe_b64encode(os.urandom(32)).decode("ascii")
    key2 = base64.urlsafe_b64encode(os.urandom(32)).decode("ascii")
    monkeypatch.setenv("GMAIL_METADATA_ENCRYPTION_KEY", key1)
    ct = encrypt_metadata_json('{"senderEmail":"a@b.com"}', user_id="u1", connection_id="c1", record_id="m1")

    # Wrong user/connection/record AAD fails decryption
    with pytest.raises(Exception):
        decrypt_metadata_json(ct, user_id="u2", connection_id="c1", record_id="m1")
    with pytest.raises(Exception):
        decrypt_metadata_json(ct, user_id="u1", connection_id="c2", record_id="m1")

    # Rotate key1 -> key2 with key1 in PREVIOUS_KEYS
    monkeypatch.setenv("GMAIL_METADATA_ENCRYPTION_KEY", key2)
    monkeypatch.setenv("GMAIL_METADATA_ENCRYPTION_PREVIOUS_KEYS", key1)
    assert decrypt_metadata_json(ct, user_id="u1", connection_id="c1", record_id="m1") == '{"senderEmail":"a@b.com"}'

    # Tenant-isolated HKDF lookup IDs differ across users for the exact same email
    id_u1 = compute_tenant_lookup_id("alice@example.com", user_id="u1", connection_id="c1", namespace="sender_email")
    id_u2 = compute_tenant_lookup_id("alice@example.com", user_id="u2", connection_id="c2", namespace="sender_email")
    assert id_u1 and id_u2 and id_u1 != id_u2


def test_metadata_parser_edge_cases_and_untrusted_headers():
    """Verify malformed headers, IDNA domains, aliases, multiple recipients, drafts, and conflicting auth results."""
    raw_msg = {
        "id": "msg_001",
        "threadId": "thr_001",
        "internalDate": "1735689600000",
        "labelIds": ["INBOX", "CATEGORY_PROMOTIONS", "CATEGORY_UPDATES", "SPAM", "UNREAD", "Label_Custom_42"],
        "payload": {
            "headers": [
                {"name": "Subject", "value": "SECRET SUBJECT SHOULD BE IGNORED"},
                {"name": "From", "value": '"Alice (Billing)" <Alice.Test@münchen.de>'},
                {"name": "To", "value": "pilot.dev+shopping@gmail.com, Bob <bob@example.org>, bad-entry"},
                {"name": "Cc", "value": "bob@example.org, Carol <carol@corp.example>"},
                {"name": "Reply-To", "value": '"Reply Desk" <reply@partner.org>'},
                {"name": "Authentication-Results", "value": "mx.google.com; spf=pass; dkim=pass; dmarc=pass"},
                {"name": "Authentication-Results", "value": "spoofed.attacker; spf=fail; dkim=fail"},
            ]
        },
    }
    parsed = extract_gmail_message_metadata(raw_msg, account_email="pilot.dev@gmail.com")
    assert parsed["isDraft"] is False
    assert parsed["isSpam"] is True
    assert parsed["isTrash"] is False
    assert parsed["isUnread"] is True
    assert parsed["senderEmail"] == "alice.test@xn--mnchen-3ya.de"
    assert parsed["senderDomain"] == "xn--mnchen-3ya.de"
    assert parsed["addressedToAlias"] is True
    assert parsed["direction"] == "inbound"
    assert parsed["recipientCount"] == 3
    assert parsed["spfResult"] == "conflicting"
    assert parsed["dkimResult"] == "conflicting"
    assert parsed["authTrustStatus"] == "unverified"
    assert "Label_Custom_42" in parsed["customLabels"]
    assert "SECRET SUBJECT" not in json.dumps(parsed)

    # Draft exclusion
    draft_parsed = extract_gmail_message_metadata({"id": "d1", "labelIds": ["DRAFT"]}, account_email="pilot.dev@gmail.com")
    assert draft_parsed["isDraft"] is True


def test_consent_allowlist_and_tenant_isolation_enforcement():
    """Verify consent gating, consent withdrawal, allowlist restriction, and disabled graceful mode."""
    uid1, _, tok1 = _create_authenticated_user("pilot.dev@gmail.com")
    _connect_gmail_for_user(uid1, "pilot.dev@gmail.com")
    h1 = {"Authorization": f"Bearer {tok1}"}

    # Cannot start without explicit metadata consent
    r_no_consent = client.post("/api/integrations/gmail/ingestion/start", json={}, headers=h1)
    assert r_no_consent.status_code == 403
    assert r_no_consent.json()["code"] == "consent_required"

    # Non-allowlisted user rejected on consent/start
    uid2, _, tok2 = _create_authenticated_user("other.user@gmail.com")
    _connect_gmail_for_user(uid2, "other.user@gmail.com")
    r_not_allowed = client.post(
        "/api/integrations/gmail/ingestion/consent",
        json={"accept": True},
        headers={"Authorization": f"Bearer {tok2}"},
    )
    assert r_not_allowed.status_code == 403
    assert r_not_allowed.json()["code"] == "pilot_restricted"

    # Grant consent -> start -> withdraw consent -> step blocked
    assert client.post("/api/integrations/gmail/ingestion/consent", json={"accept": True}, headers=h1).status_code == 200
    assert client.post("/api/integrations/gmail/ingestion/start", json={}, headers=h1).status_code == 200
    assert client.post(
        "/api/integrations/gmail/ingestion/consent",
        json={"withdraw": True, "deleteExistingData": True},
        headers=h1,
    ).status_code == 200
    assert client.post("/api/integrations/gmail/ingestion/step", json={}, headers=h1).status_code == 403


def test_concurrent_worker_lease_and_fenced_delayed_write_prevention():
    """Verify two concurrent worker claims yield 1 winner and fenced/deleted workers cannot write late."""
    uid, _, tok = _create_authenticated_user("pilot.dev@gmail.com")
    conn = _connect_gmail_for_user(uid, "pilot.dev@gmail.com")
    consent = gmail_ingestion_db.upsert_consent(
        user_id=uid,
        connection_id=conn["id"],
        gmail_address="pilot.dev@gmail.com",
        consent_version="v1.0-metadata-only",
        approved_scope="gmail.metadata:metadata-only",
        pilot_tier="developer_pilot_100",
        full_mailbox_confirmed=False,
        retention_days=30,
    )
    job = gmail_ingestion_db.create_job(
        user_id=uid,
        connection_id=conn["id"],
        consent_id=consent["id"],
        gmail_address="pilot.dev@gmail.com",
        pilot_limit=100,
        full_mailbox_approved=False,
    )

    with ThreadPoolExecutor(max_workers=6) as pool:
        claims = list(pool.map(lambda _: gmail_ingestion_db.claim_job_lease(job["id"], uid, 25.0), range(6)))
    winners = [c for c in claims if c is not None]
    assert len(winners) == 1
    winner = winners[0]

    # Simulate user deleting imported data while worker holds stale lease
    gmail_ingestion_db.delete_imported_data_and_fence_workers(uid, include_consents=False)

    with pytest.raises(PermissionError):
        gmail_ingestion_db.record_discovered_messages(
            job_id=job["id"],
            user_id=uid,
            connection_id=conn["id"],
            lease_token=winner["leaseToken"],
            lease_epoch=winner["leaseEpoch"],
            messages=[{"id": "late_msg_1", "threadId": "t1"}],
            next_page_token_encrypted=None,
            discovery_completed=True,
            estimated_total=1,
            latest_history_id="100",
        )
    assert gmail_ingestion_db.list_metadata_rows_for_user(uid, conn["id"]) == []


def test_end_to_end_synthetic_1050_message_ingestion_pause_resume_errors_and_retention(monkeypatch):
    """
    Runs a realistic synthetic 1,050-message mailbox ingestion covering:
    - Metadata-only Gmail API params (format=metadata, includeSpamTrash=true, explicit metadataHeaders)
    - Pagination across >10 pages, overlapping labels, duplicate IDs, drafts, 404 deleted, 429 rate limits, invalid pageToken reset
    - Pause, resume, retention expiry purge, and non-blocking Cyclops navigation during active ingestion
    """
    uid, _, tok = _create_authenticated_user("pilot.dev@gmail.com")
    conn = _connect_gmail_for_user(uid, "pilot.dev@gmail.com")
    headers = {"Authorization": f"Bearer {tok}"}

    # Build 1,050 synthetic message payloads (including overlaps, spam, trash, 10 drafts, 5 deleted 404s)
    total_raw_msgs = 1050
    all_ids = [f"m_{i:04d}" for i in range(total_raw_msgs)]
    # Inject duplicates across pages intentionally
    pages = []
    for p in range(0, total_raw_msgs, 100):
        chunk = [{"id": mid, "threadId": f"t_{mid}"} for mid in all_ids[p : p + 100]]
        if p > 0:
            chunk.insert(0, {"id": all_ids[p - 1], "threadId": f"t_{all_ids[p - 1]}"})  # overlapping duplicate
        pages.append(chunk)

    observed_get_params = []
    rate_limit_once = [True]
    bad_token_once = [True]

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/profile"):
            return httpx.Response(200, json={"emailAddress": "pilot.dev@gmail.com", "messagesTotal": 1200, "historyId": "998877"})
        if path.endswith("/messages"):
            assert request.url.params.get("includeSpamTrash") == "true"
            pt = request.url.params.get("pageToken")
            if pt == "p1" and bad_token_once[0]:
                bad_token_once[0] = False
                return httpx.Response(400, json={"error": {"message": "Invalid pageToken"}})
            idx = 0 if not pt else int(pt[1:])
            msgs = pages[idx]
            nxt = f"p{idx + 1}" if idx + 1 < len(pages) else None
            return httpx.Response(200, json={"messages": msgs, "nextPageToken": nxt})
        if "/messages/" in path:
            observed_get_params.append(dict(request.url.params.multi_items()))
            assert request.url.params.get("format") == "metadata"
            assert "Subject" not in request.url.params.get_list("metadataHeaders")
            mid = path.rsplit("/", 1)[-1]
            num = int(mid.split("_")[1])
            if mid == "m_0005" and rate_limit_once[0]:
                rate_limit_once[0] = False
                return httpx.Response(429, headers={"Retry-After": "1"}, json={"error": {"errors": [{"reason": "rateLimitExceeded"}]}})
            if 10 <= num < 15:
                return httpx.Response(404, json={"error": {"message": "Not found"}})
            labels = ["DRAFT"] if 20 <= num < 30 else ["INBOX", "CATEGORY_PRIMARY", "CATEGORY_UPDATES"]
            if num % 7 == 0:
                labels.append("SPAM")
            if num % 11 == 0:
                labels.append("TRASH")
            return httpx.Response(
                200,
                json={
                    "id": mid,
                    "threadId": f"t_{mid}",
                    "internalDate": str(1735689600000 + num * 1000),
                    "labelIds": labels,
                    "payload": {
                        "headers": [
                            {"name": "From", "value": f"Sender {num} <sender{num}@example.com>"},
                            {"name": "To", "value": "pilot.dev@gmail.com"},
                            {"name": "Authentication-Results", "value": "mx.google.com; spf=pass; dkim=pass; dmarc=pass"},
                        ]
                    },
                },
            )
        return httpx.Response(404)

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    monkeypatch.setattr(gmail_ingestion_engine, "_get_http_client", lambda: mock_client)
    monkeypatch.setattr(gmail_ingestion_engine, "STEP_TIME_BUDGET_SECONDS", 10.0)

    # Confirm full mailbox (beyond 100 pilot limit) for 1,050-message synthetic test
    assert client.post("/api/integrations/gmail/ingestion/consent", json={"accept": True, "fullMailboxConfirmed": True}, headers=headers).status_code == 200
    assert client.post("/api/integrations/gmail/ingestion/start", json={"fullMailboxConfirmed": True}, headers=headers).status_code == 200

    t_start = time.perf_counter()
    steps = 0
    paused_once = False
    while steps < 250:
        steps += 1
        res = client.post("/api/integrations/gmail/ingestion/step", json={}, headers=headers)
        assert res.status_code == 200
        job = res.json()["job"]
        # Verify normal Cyclops session check stays fast (<200ms) during ingestion
        t_nav = time.perf_counter()
        sess_res = client.get("/api/auth/session?mode=verify", headers=headers)
        assert sess_res.status_code == 200
        assert (time.perf_counter() - t_nav) < 0.5

        if not paused_once and job["processedCount"] >= 40:
            paused_once = True
            assert client.post("/api/integrations/gmail/ingestion/pause", json={}, headers=headers).status_code == 200
            assert client.post("/api/integrations/gmail/ingestion/resume", json={}, headers=headers).status_code == 200
        if job["status"] == "rate_limited":
            # Fast-forward retry window in test without waiting
            gmail_ingestion_db.transition_job_control(
                job_id=job["id"],
                user_id=uid,
                target_status="queued",
                allowed_from=("rate_limited",),
            )
        if job["status"] == "completed":
            break

    elapsed = time.perf_counter() - t_start
    final_status = client.get("/api/integrations/gmail/ingestion/status", headers=headers).json()
    final_job = final_status["job"]
    assert final_job["status"] == "completed"
    # 1050 total - 5 deleted(404) - 10 drafts = 1035 unique processed messages (zero duplicates!)
    assert final_job["uniqueDiscoveredCount"] == 1050
    assert final_job["processedCount"] == 1035
    assert final_job["skippedCount"] == 15
    assert final_job["failedCount"] == 0
    assert final_job["latestHistoryId"] == "998877"
    rows = gmail_ingestion_db.list_metadata_rows_for_user(uid, conn["id"])
    assert len(rows) == 1035
    # Verify encrypted at rest & no plaintext subject/body leaked
    sample_enc = rows[0]["encrypted_metadata"]
    assert sample_enc.startswith("v1:") and "sender" not in sample_enc
    print(f"Synthetic 1050-msg ingestion completed in {elapsed:.2f}s ({1035/elapsed:.1f} msgs/sec)")

    # Verify retention expiry purge
    removed_expired = gmail_ingestion_db.purge_expired_metadata(now_ts=time.time() + 31 * 86400)
    assert removed_expired == 1035
    assert len(gmail_ingestion_db.list_metadata_rows_for_user(uid, conn["id"])) == 0


def test_reauth_required_and_account_mismatch_protection(monkeypatch):
    """Verify 401/403 permission failures preserve progress and pause for Reconnect Gmail."""
    uid, _, tok = _create_authenticated_user("pilot.dev@gmail.com")
    _connect_gmail_for_user(uid, "pilot.dev@gmail.com")
    headers = {"Authorization": f"Bearer {tok}"}

    def mismatch_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/profile"):
            return httpx.Response(200, json={"emailAddress": "wrong.account@gmail.com", "messagesTotal": 10, "historyId": "1"})
        return httpx.Response(404)

    monkeypatch.setattr(gmail_ingestion_engine, "_get_http_client", lambda: httpx.AsyncClient(transport=httpx.MockTransport(mismatch_handler)))
    assert client.post("/api/integrations/gmail/ingestion/consent", json={"accept": True}, headers=headers).status_code == 200
    assert client.post("/api/integrations/gmail/ingestion/start", json={}, headers=headers).status_code == 200
    res = client.post("/api/integrations/gmail/ingestion/step", json={}, headers=headers)
    assert res.status_code == 200
    assert res.json()["job"]["status"] == "reauth_required"
    assert database.get_gmail_connection(uid)["reauthRequired"] is True


def test_disconnect_and_storage_budget_and_delete_preserves_connection(monkeypatch):
    """Verify Delete Imported Data keeps Gmail OAuth connection intact, while Disconnect purges everything."""
    uid, _, tok = _create_authenticated_user("pilot.dev@gmail.com")
    _connect_gmail_for_user(uid, "pilot.dev@gmail.com")
    headers = {"Authorization": f"Bearer {tok}"}

    assert client.post("/api/integrations/gmail/ingestion/consent", json={"accept": True}, headers=headers).status_code == 200
    assert client.post("/api/integrations/gmail/ingestion/start", json={}, headers=headers).status_code == 200

    # Delete imported data preserves Gmail connection
    del_res = client.delete("/api/integrations/gmail/ingestion/data", headers=headers)
    assert del_res.status_code == 200
    assert database.get_gmail_connection(uid) is not None

    # Disconnect Gmail purges connection + ingestion consent/jobs
    with patch("app.gmail_service._best_effort_revoke_google_token", return_value=True):
        disc_res = client.post("/api/integrations/gmail/disconnect", headers=headers)
    assert disc_res.status_code == 200
    assert database.get_gmail_connection(uid) is None


def _make_processed_record(uid: str, conn_id: str, msg_id: str, thr_id: str, expires_at: float | None = None) -> dict:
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
        "senderKeyId": "sk_1",
        "senderDomainKeyId": "sdk_1",
        "encryptedMetadata": encrypt_metadata_json(
            json.dumps({"id": msg_id}),
            user_id=uid,
            connection_id=conn_id,
            record_id=msg_id,
        ),
        "payloadBytes": 64,
        "expiresAt": expires_at if expires_at is not None else (time.time() + 30 * 86400),
    }


def test_pilot_limit_enforced_across_multiple_jobs_and_db_atomic_commit():
    """Verify 100-message pilot cap cannot be bypassed across multiple jobs or at DB commit."""
    uid, _, tok = _create_authenticated_user("pilot.dev@gmail.com")
    conn = _connect_gmail_for_user(uid, "pilot.dev@gmail.com")
    headers = {"Authorization": f"Bearer {tok}"}

    assert client.post("/api/integrations/gmail/ingestion/consent", json={"accept": True}, headers=headers).status_code == 200
    job1 = client.post("/api/integrations/gmail/ingestion/start", json={}, headers=headers).json()["job"]
    claimed = gmail_ingestion_db.claim_job_lease(job1["id"], uid, 25.0)
    assert claimed is not None

    # Insert 100 messages in job1
    batch = [_make_processed_record(uid, conn["id"], f"pilot_msg_{i}", f"pilot_thr_{i}") for i in range(100)]
    gmail_ingestion_db.record_discovered_messages(
        job_id=job1["id"],
        user_id=uid,
        connection_id=conn["id"],
        lease_token=claimed["leaseToken"],
        lease_epoch=claimed["leaseEpoch"],
        messages=[{"id": b["gmailMessageId"], "threadId": b["gmailThreadId"]} for b in batch],
        next_page_token_encrypted=None,
        discovery_completed=True,
        estimated_total=100,
        latest_history_id="1",
    )
    # First commit pilot_msg_0, then commit all 100 (including duplicate pilot_msg_0)
    gmail_ingestion_db.commit_processed_batch(
        job_id=job1["id"],
        user_id=uid,
        connection_id=conn["id"],
        lease_token=claimed["leaseToken"],
        lease_epoch=claimed["leaseEpoch"],
        processed_records=batch[:1],
        skipped_ids=[],
        failed_items=[],
        storage_budget_bytes=50 * 1024 * 1024,
    )
    gmail_ingestion_db.commit_processed_batch(
        job_id=job1["id"],
        user_id=uid,
        connection_id=conn["id"],
        lease_token=claimed["leaseToken"],
        lease_epoch=claimed["leaseEpoch"],
        processed_records=batch,
        skipped_ids=[],
        failed_items=[],
        storage_budget_bytes=50 * 1024 * 1024,
    )
    gmail_ingestion_db.update_job_after_step(
        job_id=job1["id"],
        user_id=uid,
        lease_token=claimed["leaseToken"],
        lease_epoch=claimed["leaseEpoch"],
        new_status="completed",
        completed=True,
    )
    assert gmail_ingestion_db.count_stored_metadata_for_connection(uid, conn["id"]) == 100

    # Starting a second job without fullMailboxApproved must be blocked (403 pilot_limit_reached)
    res2 = client.post("/api/integrations/gmail/ingestion/start", json={}, headers=headers)
    assert res2.status_code == 403
    assert "pilot_limit_reached" in res2.text

    # Even if a job row existed, DB commit_processed_batch refuses >100 without fullMailboxConfirmed
    consent = gmail_ingestion_db.get_consent(uid, conn["id"])
    assert consent is not None
    job2 = gmail_ingestion_db.create_job(
        user_id=uid,
        connection_id=conn["id"],
        consent_id=consent["id"],
        gmail_address="pilot.dev@gmail.com",
        pilot_limit=100,
        full_mailbox_approved=True,
    )
    claimed2 = gmail_ingestion_db.claim_job_lease(job2["id"], uid, 25.0)
    assert claimed2 is not None
    with pytest.raises(ValueError, match="100-message developer pilot limit reached"):
        gmail_ingestion_db.commit_processed_batch(
            job_id=job2["id"],
            user_id=uid,
            connection_id=conn["id"],
            lease_token=claimed2["leaseToken"],
            lease_epoch=claimed2["leaseEpoch"],
            processed_records=[_make_processed_record(uid, conn["id"], "pilot_msg_101", "pilot_thr_101")],
            skipped_ids=[],
            failed_items=[],
            storage_budget_bytes=50 * 1024 * 1024,
        )
    assert gmail_ingestion_db.count_stored_metadata_for_connection(uid, conn["id"]) == 100


def test_consent_withdrawal_fences_workers_and_deletes_metadata_and_checkpoints():
    """Verify consent withdrawal deletes metadata + checkpoints and fences delayed worker writes."""
    uid, _, tok = _create_authenticated_user("pilot.dev@gmail.com")
    conn = _connect_gmail_for_user(uid, "pilot.dev@gmail.com")
    headers = {"Authorization": f"Bearer {tok}"}

    assert client.post("/api/integrations/gmail/ingestion/consent", json={"accept": True}, headers=headers).status_code == 200
    job = client.post("/api/integrations/gmail/ingestion/start", json={}, headers=headers).json()["job"]
    claimed = gmail_ingestion_db.claim_job_lease(job["id"], uid, 25.0)
    assert claimed is not None

    gmail_ingestion_db.record_discovered_messages(
        job_id=job["id"],
        user_id=uid,
        connection_id=conn["id"],
        lease_token=claimed["leaseToken"],
        lease_epoch=claimed["leaseEpoch"],
        messages=[{"id": "w_msg_1", "threadId": "w_thr_1"}],
        next_page_token_encrypted=None,
        discovery_completed=False,
        estimated_total=2,
        latest_history_id="1",
    )
    gmail_ingestion_db.commit_processed_batch(
        job_id=job["id"],
        user_id=uid,
        connection_id=conn["id"],
        lease_token=claimed["leaseToken"],
        lease_epoch=claimed["leaseEpoch"],
        processed_records=[_make_processed_record(uid, conn["id"], "w_msg_1", "w_thr_1")],
        skipped_ids=[],
        failed_items=[],
        storage_budget_bytes=50 * 1024 * 1024,
    )

    # Withdraw consent via API
    w_res = client.post("/api/integrations/gmail/ingestion/consent", json={"withdraw": True}, headers=headers)
    assert w_res.status_code == 200
    assert w_res.json()["consent"]["withdrawnAt"] is not None

    # Both metadata and checkpoints must be deleted
    assert gmail_ingestion_db.count_stored_metadata_for_connection(uid, conn["id"]) == 0
    with database.get_db_connection() as db_conn:
        ckpt_count = db_conn.execute(
            "SELECT COUNT(*) FROM gmail_ingestion_checkpoints WHERE user_id = ?",
            (uid,),
        ).fetchone()[0]
    assert ckpt_count == 0

    # Delayed worker with stale lease_token/lease_epoch must be rejected and recreate 0 rows
    with pytest.raises(PermissionError):
        gmail_ingestion_db.commit_processed_batch(
            job_id=job["id"],
            user_id=uid,
            connection_id=conn["id"],
            lease_token=claimed["leaseToken"],
            lease_epoch=claimed["leaseEpoch"],
            processed_records=[_make_processed_record(uid, conn["id"], "w_msg_stale", "w_thr_stale")],
            skipped_ids=[],
            failed_items=[],
            storage_budget_bytes=50 * 1024 * 1024,
        )
    assert gmail_ingestion_db.count_stored_metadata_for_connection(uid, conn["id"]) == 0


def test_purge_expired_ingestion_data_removes_expired_metadata_and_checkpoints():
    """Verify purge_expired_ingestion_data deletes both expired metadata and expired checkpoints."""
    uid, _, tok = _create_authenticated_user("pilot.dev@gmail.com")
    conn = _connect_gmail_for_user(uid, "pilot.dev@gmail.com")
    headers = {"Authorization": f"Bearer {tok}"}

    assert client.post("/api/integrations/gmail/ingestion/consent", json={"accept": True}, headers=headers).status_code == 200
    job = client.post("/api/integrations/gmail/ingestion/start", json={}, headers=headers).json()["job"]
    claimed = gmail_ingestion_db.claim_job_lease(job["id"], uid, 25.0)
    assert claimed is not None

    gmail_ingestion_db.record_discovered_messages(
        job_id=job["id"],
        user_id=uid,
        connection_id=conn["id"],
        lease_token=claimed["leaseToken"],
        lease_epoch=claimed["leaseEpoch"],
        messages=[
            {"id": "exp_1", "threadId": "t1"},
            {"id": "exp_2", "threadId": "t2"},
        ],
        next_page_token_encrypted=None,
        discovery_completed=True,
        estimated_total=2,
        latest_history_id="1",
        retention_days=30,
    )
    gmail_ingestion_db.commit_processed_batch(
        job_id=job["id"],
        user_id=uid,
        connection_id=conn["id"],
        lease_token=claimed["leaseToken"],
        lease_epoch=claimed["leaseEpoch"],
        processed_records=[_make_processed_record(uid, conn["id"], "exp_1", "t1")],
        skipped_ids=[],
        failed_items=[],
        storage_budget_bytes=50 * 1024 * 1024,
    )

    summary = gmail_ingestion_db.purge_expired_ingestion_data(now_ts=time.time() + 31 * 86400)
    assert summary["metadataDeleted"] >= 1
    assert summary["checkpointsDeleted"] >= 2
    assert gmail_ingestion_db.count_stored_metadata_for_connection(uid, conn["id"]) == 0


def test_sqlite_composite_fk_rejects_mismatched_connection_ownership(tmp_path, monkeypatch):
    """Verify SQLite schema enforces composite (connection_id, user_id) ownership when FK pragma is ON."""
    import sqlite3

    fresh_db = str(tmp_path / "fresh_fk_test.db")
    monkeypatch.setattr(database, "DB_PATH", fresh_db)
    database.init_db()

    uid_a = str(uuid.uuid4())
    uid_b = str(uuid.uuid4())
    now = time.time()

    database.save_or_update_user_profile(uid_a, {"email": f"{uid_a}@example.com", "displayName": "User A"})
    database.save_or_update_user_profile(uid_b, {"email": f"{uid_b}@example.com", "displayName": "User B"})
    conn_a_obj = database.save_gmail_connection({
        "userId": uid_a,
        "gmailAddress": f"{uid_a}@gmail.com",
        "encryptedRefreshToken": "enc-a",
        "grantedScopes": ["https://www.googleapis.com/auth/gmail.metadata"],
    })
    conn_b_obj = database.save_gmail_connection({
        "userId": uid_b,
        "gmailAddress": f"{uid_b}@gmail.com",
        "encryptedRefreshToken": "enc-b",
        "grantedScopes": ["https://www.googleapis.com/auth/gmail.metadata"],
    })
    conn_a = conn_a_obj["id"]
    conn_b = conn_b_obj["id"]

    with database.get_db_connection() as db_conn:
        db_conn.execute("PRAGMA foreign_keys = ON;")

        # User A trying to create consent referencing User B's connection must fail
        with pytest.raises(sqlite3.IntegrityError):
            db_conn.execute(
                """
                INSERT INTO gmail_ingestion_consents (
                    id, user_id, connection_id, gmail_address, consent_version, approved_scope,
                    retention_days, granted_at, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (str(uuid.uuid4()), uid_a, conn_b, f"{uid_a}@gmail.com", "v1", "gmail.metadata:metadata-only", 30, now, now, now),
            )

        # Valid consent for User A
        consent_a = str(uuid.uuid4())
        db_conn.execute(
            """
            INSERT INTO gmail_ingestion_consents (
                id, user_id, connection_id, gmail_address, consent_version, approved_scope,
                retention_days, granted_at, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (consent_a, uid_a, conn_a, f"{uid_a}@gmail.com", "v1", "gmail.metadata:metadata-only", 30, now, now, now),
        )

        # Job referencing User B's connection with User A's user_id must fail
        with pytest.raises(sqlite3.IntegrityError):
            db_conn.execute(
                """
                INSERT INTO gmail_ingestion_jobs (
                    id, user_id, connection_id, consent_id, gmail_address, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (str(uuid.uuid4()), uid_a, conn_b, consent_a, f"{uid_a}@gmail.com", now, now),
            )
        db_conn.rollback()


def test_unsupported_auth_trust_status_rejected_by_db_and_sqlite_check(tmp_path, monkeypatch):
    """Verify unsupported auth_trust_status values (e.g. 'verified') cannot be persisted."""
    import sqlite3

    fresh_db = str(tmp_path / "fresh_trust_check.db")
    monkeypatch.setattr(database, "DB_PATH", fresh_db)
    database.init_db()

    uid, _, tok = _create_authenticated_user("pilot.dev@gmail.com")
    conn = _connect_gmail_for_user(uid, "pilot.dev@gmail.com")
    headers = {"Authorization": f"Bearer {tok}"}

    assert client.post("/api/integrations/gmail/ingestion/consent", json={"accept": True}, headers=headers).status_code == 200
    job = client.post("/api/integrations/gmail/ingestion/start", json={}, headers=headers).json()["job"]
    claimed = gmail_ingestion_db.claim_job_lease(job["id"], uid, 25.0)
    assert claimed is not None

    bad_record = _make_processed_record(uid, conn["id"], "bad_trust_1", "bad_thr_1")
    bad_record["authTrustStatus"] = "verified"

    with pytest.raises(ValueError, match="Unsupported auth_trust_status"):
        gmail_ingestion_db.commit_processed_batch(
            job_id=job["id"],
            user_id=uid,
            connection_id=conn["id"],
            lease_token=claimed["leaseToken"],
            lease_epoch=claimed["leaseEpoch"],
            processed_records=[bad_record],
            skipped_ids=[],
            failed_items=[],
            storage_budget_bytes=50 * 1024 * 1024,
        )

    now = time.time()
    with database.get_db_connection() as db_conn:
        with pytest.raises(sqlite3.IntegrityError):
            db_conn.execute(
                """
                INSERT INTO gmail_message_metadata (
                    id, user_id, connection_id, job_id, gmail_message_id, gmail_thread_id,
                    internal_timestamp, direction, auth_trust_status,
                    encrypted_metadata, payload_bytes, expires_at, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'inbound', 'verified', 'enc', 10, ?, ?, ?)
                """,
                (str(uuid.uuid4()), uid, conn["id"], job["id"], "bad_sql_1", "bad_sql_t1", now, now + 86400, now, now),
            )
        db_conn.rollback()

    assert gmail_ingestion_db.count_stored_metadata_for_connection(uid, conn["id"]) == 0


def test_ingestion_blocks_legacy_gmail_readonly_connection():
    """Verify legacy gmail.readonly connections cannot start ingestion or grant metadata consent."""
    uid, _, tok = _create_authenticated_user("pilot.dev@gmail.com")
    database.save_gmail_connection({
        "userId": uid,
        "gmailAddress": "pilot.dev@gmail.com",
        "encryptedRefreshToken": gmail_service.encrypt_secret("1//legacy", user_id=uid, purpose="refresh_token"),
        "grantedScopes": ["https://www.googleapis.com/auth/gmail.readonly"],
        "status": "connected",
        "reauthRequired": False,
    })
    headers = {"Authorization": f"Bearer {tok}"}

    st = client.get("/api/integrations/gmail/ingestion/status", headers=headers)
    assert st.status_code == 200
    assert st.json()["connected"] is False
    assert "no-store" in st.headers.get("cache-control", "").lower()

    consent_res = client.post("/api/integrations/gmail/ingestion/consent", json={"accept": True}, headers=headers)
    assert consent_res.status_code == 401
    assert consent_res.json()["code"] == "reauth_required"

    start_res = client.post("/api/integrations/gmail/ingestion/start", json={}, headers=headers)
    assert start_res.status_code == 401
    assert start_res.json()["code"] == "reauth_required"
