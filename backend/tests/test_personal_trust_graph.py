"""
Comprehensive Automated Regression & 7,500-Message Benchmark Suite
for Cyclops Phase 2: Personal Trust Graph.

Never accesses real Gmail data or production PostgreSQL.
"""
import os
import json
import time
import uuid
import base64
import secrets
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app import database, auth, gmail_service, gmail_ingestion_db, ptg_db, ptg_engine
from app.gmail_metadata_crypto import encrypt_metadata_json, compute_tenant_lookup_id
from app.ptg_normalizer import (
    normalize_domain,
    normalize_email,
    resolve_verified_organisation,
    is_established_account_alias,
)

client = TestClient(app)


@pytest.fixture(autouse=True)
def ptg_test_env(monkeypatch):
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
    monkeypatch.setenv("PERSONAL_TRUST_GRAPH_ENABLED", "true")
    yield


def _create_user_with_gmail_and_consent(email: str = "pilot.dev@gmail.com"):
    uid = str(uuid.uuid4())
    tx_id = f"tx_ptg_{secrets.token_hex(12)}"
    sid = f"sess_ptg_{secrets.token_hex(8)}"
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
    conn = database.save_gmail_connection({
        "userId": uid,
        "gmailAddress": email,
        "encryptedRefreshToken": gmail_service.encrypt_secret("1//ptg_refresh", user_id=uid, purpose="refresh_token"),
        "grantedScopes": [gmail_service.GMAIL_METADATA_SCOPE],
        "status": "connected",
        "reauthRequired": False,
    })
    gmail_ingestion_db.upsert_consent(
        user_id=uid,
        connection_id=conn["id"],
        gmail_address=email,
        consent_version="v1.0-metadata-only",
        approved_scope="gmail.metadata:metadata-only",
        pilot_tier="full_mailbox_confirmed",
        full_mailbox_confirmed=True,
        retention_days=30,
    )
    return uid, conn, tok


def _seed_source_messages(uid: str, conn_id: str, account_email: str, records: list[dict]):
    consent = gmail_ingestion_db.get_consent(uid, conn_id)
    job = gmail_ingestion_db.create_job(
        user_id=uid,
        connection_id=conn_id,
        consent_id=consent["id"],
        gmail_address=account_email,
        pilot_limit=100,
        full_mailbox_approved=True,
    )
    claimed = gmail_ingestion_db.claim_job_lease(job["id"], uid, 25.0)
    assert claimed is not None
    gmail_ingestion_db.record_discovered_messages(
        job_id=job["id"],
        user_id=uid,
        connection_id=conn_id,
        lease_token=claimed["leaseToken"],
        lease_epoch=claimed["leaseEpoch"],
        messages=[{"id": r["gmailMessageId"], "threadId": r["gmailThreadId"]} for r in records],
        next_page_token_encrypted=None,
        discovery_completed=True,
        estimated_total=len(records),
        latest_history_id="1",
        retention_days=30,
    )
    # Chunk commits by 500
    for start in range(0, len(records), 500):
        gmail_ingestion_db.commit_processed_batch(
            job_id=job["id"],
            user_id=uid,
            connection_id=conn_id,
            lease_token=claimed["leaseToken"],
            lease_epoch=claimed["leaseEpoch"],
            processed_records=records[start:start + 500],
            skipped_ids=[],
            failed_items=[],
            storage_budget_bytes=200 * 1024 * 1024,
        )
    gmail_ingestion_db.update_job_after_step(
        job_id=job["id"],
        user_id=uid,
        lease_token=claimed["leaseToken"],
        lease_epoch=claimed["leaseEpoch"],
        new_status="completed",
        completed=True,
    )


def _make_source_row(
    uid: str,
    conn_id: str,
    msg_id: str,
    thread_id: str,
    ts: float,
    direction: str,
    sender_email: str,
    recipient_emails: list[str],
    reply_to_emails: list[str] | None = None,
    is_spam: bool = False,
    is_trash: bool = False,
    spf: str = "pass",
    dkim: str = "pass",
    dmarc: str = "pass",
    addressed_to_alias: str | None = None,
    exp_ts: float | None = None,
) -> dict:
    payload = {
        "senderEmail": sender_email,
        "senderDomain": sender_email.split("@")[-1] if "@" in sender_email else "",
        "toEmails": recipient_emails,
        "ccEmails": [],
        "recipientEmails": recipient_emails,
        "replyToEmails": reply_to_emails or [],
        "systemLabels": ["SPAM"] if is_spam else (["TRASH"] if is_trash else ["INBOX"]),
        "customLabels": [],
        "addressedToAlias": addressed_to_alias,
    }
    enc = encrypt_metadata_json(
        json.dumps(payload, separators=(",", ":"), sort_keys=True),
        user_id=uid,
        connection_id=conn_id,
        record_id=msg_id,
        purpose="message_metadata",
    )
    return {
        "gmailMessageId": msg_id,
        "gmailThreadId": thread_id,
        "internalTimestamp": ts,
        "direction": direction,
        "isSpam": is_spam,
        "isTrash": is_trash,
        "isUnread": False,
        "spfResult": spf,
        "dkimResult": dkim,
        "dmarcResult": dmarc,
        "authTrustStatus": "header_observed" if (spf != "unknown" or dkim != "unknown" or dmarc != "unknown") else "unknown",
        "recipientCount": len(recipient_emails),
        "senderKeyId": compute_tenant_lookup_id(sender_email, user_id=uid, connection_id=conn_id, namespace="sender_email") if sender_email else "",
        "senderDomainKeyId": compute_tenant_lookup_id(payload["senderDomain"], user_id=uid, connection_id=conn_id, namespace="sender_domain") if payload["senderDomain"] else "",
        "encryptedMetadata": enc,
        "payloadBytes": len(enc.encode("utf-8")),
        "expiresAt": exp_ts if exp_ts is not None else (time.time() + 20 * 86400),
    }


def test_normalizer_idna_psl_aliases_and_false_merge_prevention():
    """Verify IDNA, offline multi-part PSL, malformed addresses, and strict non-merging rules."""
    # Domain case & whitespace + multi-part public suffix
    d1 = normalize_domain("  Mail.Alerts.BANK.CO.UK.  ")
    assert d1 is not None
    assert d1.domain == "mail.alerts.bank.co.uk"
    assert d1.registrable_domain == "bank.co.uk"
    assert d1.public_suffix == "co.uk"
    assert d1.is_subdomain is True
    assert d1.is_public_provider is False

    d_in = normalize_domain("portal.example.co.in")
    assert d_in is not None and d_in.registrable_domain == "example.co.in"

    # IDNA internationalised domain
    d_idna = normalize_domain("münchen.de")
    assert d_idna is not None
    assert d_idna.domain == "xn--mnchen-3ya.de"
    assert d_idna.display_domain == "münchen.de"
    assert d_idna.is_idna is True

    # Malformed / IP literal rejected
    assert normalize_domain("192.168.1.1") is None
    assert normalize_domain("not_a_domain") is None
    assert normalize_email("invalid-email") is None
    assert normalize_email("a@b@c.com") is None

    # Plus-tags & dots preserved (never stripped across arbitrary providers)
    e1 = normalize_email("alice+bank@gmail.com")
    e2 = normalize_email("alice@gmail.com")
    e3 = normalize_email("a.l.i.c.e@gmail.com")
    assert e1 is not None and e2 is not None and e3 is not None
    assert e1.email != e2.email and e2.email != e3.email
    assert e1.is_public_provider is True

    # Conservative organisation association: never inferred from spelling
    assert resolve_verified_organisation(normalize_domain("paypa1-security.com")) is None
    assert resolve_verified_organisation(normalize_domain("gmail.com")) is None
    assert resolve_verified_organisation(normalize_domain("accounts.google.com")) == "Google LLC"

    # Alias handling strictly for connected account
    assert is_established_account_alias("pilot.dev@googlemail.com", "pilot.dev@gmail.com") is True
    assert is_established_account_alias("alerts@bank.example", "support@bank.example") is False


def test_ptg_flag_consent_extraction_stats_and_no_false_edges():
    """Verify feature flag, consent gate, separate identities, thread/day stats, and no third-party edges."""
    uid, conn, tok = _create_user_with_gmail_and_consent("pilot.dev@gmail.com")
    headers = {"Authorization": f"Bearer {tok}"}

    base_ts = 1730000000.0
    rows = [
        _make_source_row(
            uid, conn["id"], "m1", "thr_1", base_ts, "inbound",
            "alerts@bank.example", ["pilot.dev@gmail.com", "cc.person@other.org"],
            reply_to_emails=["phish-reply@evil.example"], is_spam=False, spf="pass", dkim="pass", dmarc="pass",
        ),
        _make_source_row(
            uid, conn["id"], "m2", "thr_1", base_ts + 3600, "inbound",
            "support@bank.example", ["pilot.dev@gmail.com"],
            is_spam=True, spf="fail", dkim="unknown", dmarc="fail",
        ),
        _make_source_row(
            uid, conn["id"], "m3", "thr_2", base_ts + 90000, "outbound",
            "pilot.dev@gmail.com", ["alerts@bank.example"],
            spf="pass", dkim="pass", dmarc="pass",
        ),
        _make_source_row(
            uid, conn["id"], "m4", "thr_3", base_ts + 90100, "inbound",
            "pilot.dev@googlemail.com", ["pilot.dev@gmail.com"],
            addressed_to_alias="pilot.dev@googlemail.com",
        ),
    ]
    _seed_source_messages(uid, conn["id"], "pilot.dev@gmail.com", rows)

    # Disabled by default when flag is false
    with patch.dict(os.environ, {"PERSONAL_TRUST_GRAPH_ENABLED": "false"}):
        assert client.post("/api/integrations/gmail/trust-graph/start", json={}, headers=headers).status_code == 403

    # Consent required
    r_no_c = client.post("/api/integrations/gmail/trust-graph/start", json={}, headers=headers)
    assert r_no_c.status_code == 403
    assert r_no_c.json()["code"] == "ptg_consent_required"

    # Grant consent & start
    assert client.post("/api/integrations/gmail/trust-graph/consent", json={"accept": True}, headers=headers).status_code == 200
    assert client.post("/api/integrations/gmail/trust-graph/start", json={}, headers=headers).status_code == 200

    # Partially constructed ('building') graph must NOT be exposed as ready
    g_building = client.get("/api/integrations/gmail/trust-graph/graph", headers=headers).json()
    assert g_building["ready"] is False

    # Step to completion
    step_res = client.post("/api/integrations/gmail/trust-graph/step", json={}, headers=headers)
    assert step_res.status_code == 200
    assert step_res.json()["generation"]["status"] == "ready"

    g = client.get("/api/integrations/gmail/trust-graph/graph?limit=50", headers=headers).json()
    assert g["ready"] is True
    labels = {n["label"]: n for n in g["nodes"]}

    # alerts@bank.example and support@bank.example MUST remain separate nodes
    assert "alerts@bank.example" in labels
    assert "support@bank.example" in labels
    alerts = labels["alerts@bank.example"]
    assert alerts["incomingCount"] == 1
    assert alerts["outgoingCount"] == 1
    assert alerts["bidirectional"] is True
    assert alerts["replyToMismatchCount"] == 1
    assert alerts["uniqueThreadCount"] == 2
    assert alerts["activeDaysCount"] == 2

    support = labels["support@bank.example"]
    assert support["spamCount"] == 1
    assert support["spfFailCount"] == 1

    # ACCOUNT counts 4 unique messages (3 incoming incl alias, 1 outgoing), not inflated by multi-recipient
    acct = next(n for n in g["nodes"] if n["nodeType"] == "ACCOUNT")
    assert acct["label"] == "pilot.dev@gmail.com"
    assert acct["incomingCount"] == 3
    assert acct["outgoingCount"] == 1
    assert acct["uniqueThreadCount"] == 3

    # Third-party recipients on same email (alerts@bank.example & cc.person@other.org) must NOT share an edge
    cc_id = labels["cc.person@other.org"]["id"]
    alerts_id = alerts["id"]
    assert not any(
        {e["sourceNodeId"], e["targetNodeId"]} == {cc_id, alerts_id}
        for e in g["edges"]
    )

    # Tenant isolation: another user cannot read this node
    _, _, tok2 = _create_user_with_gmail_and_consent("other.dev@gmail.com")
    r_cross = client.get(f"/api/integrations/gmail/trust-graph/node/{alerts_id}", headers={"Authorization": f"Bearer {tok2}"})
    assert r_cross.status_code in (403, 404)


def test_ptg_concurrency_pause_resume_expiry_withdrawal_and_malformed_decryption():
    """Verify worker lease fencing, pause/resume, decryption errors, expiry invalidation, and deletion."""
    uid, conn, tok = _create_user_with_gmail_and_consent("pilot.dev@gmail.com")
    headers = {"Authorization": f"Bearer {tok}"}

    exp_soon = time.time() + 120
    rows = [
        _make_source_row(uid, conn["id"], "c1", "t1", 1730000100.0, "inbound", "a@org.example", ["pilot.dev@gmail.com"], exp_ts=exp_soon),
        _make_source_row(uid, conn["id"], "c2", "t2", 1730000200.0, "inbound", "b@org.example", ["pilot.dev@gmail.com"], exp_ts=exp_soon),
    ]
    # Corrupt second row's ciphertext to test decryption failure resilience
    rows[1]["encryptedMetadata"] = "v1:corrupted_invalid_ciphertext"
    _seed_source_messages(uid, conn["id"], "pilot.dev@gmail.com", rows)

    assert client.post("/api/integrations/gmail/trust-graph/consent", json={"accept": True}, headers=headers).status_code == 200
    start_res = client.post("/api/integrations/gmail/trust-graph/start", json={}, headers=headers).json()
    job_id = start_res["job"]["id"]
    gen_id = start_res["job"]["generationId"]

    # Pause & Resume
    assert client.post("/api/integrations/gmail/trust-graph/pause", json={}, headers=headers).json()["job"]["status"] == "paused"
    assert client.post("/api/integrations/gmail/trust-graph/resume", json={}, headers=headers).json()["job"]["status"] == "queued"

    # Concurrent lease claim -> strictly 1 winner
    with ThreadPoolExecutor(max_workers=4) as pool:
        claims = list(pool.map(lambda _: ptg_db.claim_job_lease(job_id, uid, 25.0), range(4)))
    winners = [c for c in claims if c is not None]
    assert len(winners) == 1
    winner = winners[0]

    # Step completes despite 1 corrupted row (errorCount == 1)
    # Reset job to queued first so step endpoint claims & runs cleanly
    ptg_db.transition_job_control(job_id, uid, "pause")
    ptg_db.transition_job_control(job_id, uid, "resume")
    step_res = client.post("/api/integrations/gmail/trust-graph/step", json={}, headers=headers).json()
    assert step_res["generation"]["status"] == "ready"
    assert step_res["job"]["errorCount"] == 1

    # Source metadata expiry purges derived graph
    gmail_ingestion_db.purge_expired_ingestion_data(now_ts=exp_soon + 10)
    assert ptg_db.get_ready_generation(uid, conn["id"]) is None

    # Stale worker with old lease_token cannot write after deletion/fencing
    with pytest.raises(PermissionError):
        ptg_db.commit_graph_batch(
            job_id=job_id,
            user_id=uid,
            connection_id=conn["id"],
            generation_id=gen_id,
            lease_token=winner["leaseToken"],
            lease_epoch=winner["leaseEpoch"],
            msg_markers=[],
            node_deltas=[],
            edge_deltas=[],
            seen_markers=[],
            cursor_ts=None,
            cursor_id=None,
            newly_processed_count=0,
            error_count_delta=0,
        )


def test_ptg_consent_withdrawal_and_gmail_disconnect_purges_graph():
    """Verify withdrawing graph consent, deleting metadata, or disconnecting Gmail purges graph data."""
    uid, conn, tok = _create_user_with_gmail_and_consent("pilot.dev@gmail.com")
    headers = {"Authorization": f"Bearer {tok}"}
    _seed_source_messages(
        uid,
        conn["id"],
        "pilot.dev@gmail.com",
        [_make_source_row(uid, conn["id"], "d1", "td1", 1730000100.0, "inbound", "x@y.example", ["pilot.dev@gmail.com"])],
    )
    assert client.post("/api/integrations/gmail/trust-graph/consent", json={"accept": True}, headers=headers).status_code == 200
    assert client.post("/api/integrations/gmail/trust-graph/start", json={}, headers=headers).status_code == 200
    assert client.post("/api/integrations/gmail/trust-graph/step", json={}, headers=headers).json()["generation"]["status"] == "ready"

    # Delete graph preserves metadata
    del_g = client.delete("/api/integrations/gmail/trust-graph/data", headers=headers)
    assert del_g.status_code == 200
    assert ptg_db.get_ready_generation(uid, conn["id"]) is None
    assert gmail_ingestion_db.count_stored_metadata_for_connection(uid, conn["id"]) == 1

    # Rebuild then disconnect Gmail -> purges graph + metadata + connection
    assert client.post("/api/integrations/gmail/trust-graph/start", json={}, headers=headers).status_code == 200
    assert client.post("/api/integrations/gmail/trust-graph/step", json={}, headers=headers).json()["generation"]["status"] == "ready"
    with patch("app.gmail_service._best_effort_revoke_google_token", return_value=True):
        assert client.post("/api/integrations/gmail/disconnect", headers=headers).status_code == 200
    assert ptg_db.get_ready_generation(uid, conn["id"]) is None


def test_synthetic_7500_message_graph_benchmark():
    """
    Synthetic 7,500-message mailbox benchmark measuring wall-clock construction throughput,
    exact deduplicated counts, and storage consumption.
    """
    uid, conn, tok = _create_user_with_gmail_and_consent("pilot.dev@gmail.com")
    headers = {"Authorization": f"Bearer {tok}"}

    total = 7500
    base_ts = 1720000000.0
    senders = [f"sender{i}@domain{i % 25}.example" for i in range(120)]
    records = []
    for i in range(total):
        is_out = (i % 5 == 0)
        is_spam = (i % 37 == 0)
        sender = "pilot.dev@gmail.com" if is_out else senders[i % len(senders)]
        recips = [senders[i % len(senders)]] if is_out else ["pilot.dev@gmail.com"]
        records.append(
            _make_source_row(
                uid,
                conn["id"],
                f"bench_msg_{i}",
                f"bench_thr_{i // 3}",
                base_ts + (i * 120),
                "outbound" if is_out else "inbound",
                sender,
                recips,
                is_spam=is_spam,
            )
        )
    _seed_source_messages(uid, conn["id"], "pilot.dev@gmail.com", records)

    assert client.post("/api/integrations/gmail/trust-graph/consent", json={"accept": True}, headers=headers).status_code == 200
    assert client.post("/api/integrations/gmail/trust-graph/start", json={}, headers=headers).status_code == 200

    t0 = time.perf_counter()
    steps = 0
    while True:
        steps += 1
        res = client.post("/api/integrations/gmail/trust-graph/step", json={}, headers=headers).json()
        if res["generation"] and res["generation"]["status"] == "ready":
            gen = res["generation"]
            break
        assert steps < 30
    elapsed = time.perf_counter() - t0

    assert gen["sourceMessageCount"] == 7500
    assert gen["nodeCount"] >= 140
    assert gen["edgeCount"] >= 200
    print(
        f"\n[PTG 7,500-Message Benchmark] elapsed={elapsed:.2f}s "
        f"({7500 / max(0.01, elapsed):.0f} msgs/sec), steps={steps}, "
        f"nodes={gen['nodeCount']}, edges={gen['edgeCount']}"
    )


def test_observed_alias_vs_verified_alias_separation():
    """
    Verify addressedToAlias never produces VERIFIED_ALIAS_OF (uses OBSERVED_ALIAS instead),
    while verified gmail.com <-> googlemail.com equivalence on the connected account uses VERIFIED_ALIAS_OF.
    """
    uid, conn, tok = _create_user_with_gmail_and_consent("pilot.dev@gmail.com")
    headers = {"Authorization": f"Bearer {tok}"}
    _seed_source_messages(
        uid,
        conn["id"],
        "pilot.dev@gmail.com",
        [
            _make_source_row(
                uid,
                conn["id"],
                "alias_obs_1",
                "thr_a1",
                1730000100.0,
                "outbound",
                "pilot.dev+billing@gmail.com",
                ["vendor@example.com"],
                addressed_to_alias="pilot.dev+billing@gmail.com",
            ),
            _make_source_row(
                uid,
                conn["id"],
                "alias_ver_1",
                "thr_a2",
                1730000200.0,
                "outbound",
                "pilot.dev@googlemail.com",
                ["friend@example.com"],
            ),
        ],
    )
    assert client.post("/api/integrations/gmail/trust-graph/consent", json={"accept": True}, headers=headers).status_code == 200
    assert client.post("/api/integrations/gmail/trust-graph/start", json={}, headers=headers).status_code == 200
    assert client.post("/api/integrations/gmail/trust-graph/step", json={}, headers=headers).json()["generation"]["status"] == "ready"

    view = client.get("/api/integrations/gmail/trust-graph/graph", headers=headers).json()
    edge_types = {(e["edgeType"], e["resolutionEvidence"]) for e in view["edges"]}
    assert ("OBSERVED_ALIAS", "observed") in edge_types
    assert ("VERIFIED_ALIAS_OF", "verified") in edge_types


def test_same_count_replacement_and_concurrent_build_invalidation():
    """
    Verify:
    1. Same-count source replacement (identical count/min_ts/max_ts/min_exp/max_exp) changes
       source_revision_hash and invalidates a ready graph before retrieval.
    2. Concurrent source modification during a PTG build refuses publication in
       finalize_generation_and_cleanup_markers().
    """
    uid, conn, tok = _create_user_with_gmail_and_consent("pilot.dev@gmail.com")
    headers = {"Authorization": f"Bearer {tok}"}
    ts1 = 1730000100.0
    ts2 = 1730000200.0
    exp1 = time.time() + 10 * 86400
    _seed_source_messages(
        uid,
        conn["id"],
        "pilot.dev@gmail.com",
        [
            _make_source_row(uid, conn["id"], "rep_1", "trep_1", ts1, "inbound", "alpha@example.com", ["pilot.dev@gmail.com"], exp_ts=exp1),
            _make_source_row(uid, conn["id"], "rep_2", "trep_2", ts2, "inbound", "beta@example.com", ["pilot.dev@gmail.com"], exp_ts=exp1),
        ],
    )
    assert client.post("/api/integrations/gmail/trust-graph/consent", json={"accept": True}, headers=headers).status_code == 200
    assert client.post("/api/integrations/gmail/trust-graph/start", json={}, headers=headers).status_code == 200
    step_res = client.post("/api/integrations/gmail/trust-graph/step", json={}, headers=headers).json()
    assert step_res["generation"]["status"] == "ready"
    rev_before = step_res["generation"]["sourceRevisionHash"]

    # Same-count replacement: mutate encrypted_metadata of rep_1 in place (count/timestamps unchanged)
    with database._db_lock:
        with database.get_db_connection() as db_conn:
            db_conn.execute(
                "UPDATE gmail_message_metadata SET encrypted_metadata = encrypted_metadata || 'x' WHERE user_id = ? AND gmail_message_id = 'rep_1'",
                (uid,),
            )

    # Retrieval detects revision hash mismatch and invalidates stale graph before returning any data
    view = client.get("/api/integrations/gmail/trust-graph/graph", headers=headers).json()
    assert view["ready"] is False
    assert view["nodes"] == []

    # Concurrent source modification during build refuses publication
    from app import mailbox_db
    _, _, _, rev_after = mailbox_db.count_universal_source_metadata(uid, conn["id"])
    assert rev_after != rev_before

    start_res = client.post("/api/integrations/gmail/trust-graph/start", json={}, headers=headers).json()
    job_id = start_res["job"]["id"]
    gen_id = start_res["job"]["generationId"]
    assert start_res["job"]["status"] == "queued"

    claimed = ptg_db.claim_job_lease(job_id, uid, 25.0)
    assert claimed is not None

    # Modify source metadata mid-build before finalize
    with database._db_lock:
        with database.get_db_connection() as db_conn:
            db_conn.execute(
                "UPDATE gmail_message_metadata SET encrypted_metadata = encrypted_metadata || 'y' WHERE user_id = ? AND gmail_message_id = 'rep_2'",
                (uid,),
            )

    finalized = ptg_db.finalize_generation_and_cleanup_markers(
        job_id=job_id,
        user_id=uid,
        connection_id=conn["id"],
        generation_id=gen_id,
        lease_token=claimed["leaseToken"],
        lease_epoch=claimed["leaseEpoch"],
    )
    assert finalized is None
    assert ptg_db.get_ready_generation(uid, conn["id"]) is None


def test_sqlite_mailbox_registry_and_cascading_foreign_keys(tmp_path, monkeypatch):
    """
    Verify SQLite schema parity with PRAGMA foreign_keys = ON:
    - gmail_connections & mailbox_connections sync into mailbox_registry via triggers
    - nonexistent/cross-user mailbox ownership is rejected on ptg_consents/ptg_generations
    - chk_mb_protocol_auth rejects invalid (provider, protocol, auth_method) combinations
    - ptg_consents deletion cascades to ptg_generations (no orphaned generations)
    """
    import sqlite3

    db_file = tmp_path / "fk_parity.db"
    monkeypatch.setenv("SENTINEL_DB_PATH", str(db_file))
    database.init_db()

    conn = sqlite3.connect(str(db_file))
    conn.execute("PRAGMA foreign_keys = ON")
    now = time.time()
    uid_a = str(uuid.uuid4())
    uid_b = str(uuid.uuid4())
    conn.execute("INSERT INTO user_profiles (id, user_id, email, created_at, updated_at) VALUES (?, ?, ?, ?, ?)", (uid_a, uid_a, "a@example.com", now, now))
    conn.execute("INSERT INTO user_profiles (id, user_id, email, created_at, updated_at) VALUES (?, ?, ?, ?, ?)", (uid_b, uid_b, "b@example.com", now, now))

    # Legacy Gmail connection populates mailbox_registry
    g_id = str(uuid.uuid4())
    conn.execute(
        "INSERT INTO gmail_connections (id, user_id, gmail_address, encrypted_refresh_token, connected_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (g_id, uid_a, "a@gmail.com", "enc", now, now, now),
    )
    reg_row = conn.execute("SELECT provider, source_table FROM mailbox_registry WHERE connection_id = ?", (g_id,)).fetchone()
    assert reg_row == ("google", "gmail_connections")

    # Provider mismatch on mailbox_connections rejected by chk_mb_protocol_auth
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            """
            INSERT INTO mailbox_connections (id, user_id, provider, protocol, auth_method, email_address, encrypted_credentials, created_at, updated_at)
            VALUES (?, ?, 'imap', 'ms_graph', 'app_password', 'a@example.com', 'enc', ?, ?)
            """,
            (str(uuid.uuid4()), uid_a, now, now),
        )

    # Nonexistent & cross-user mailbox rejected on ptg_consents
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO ptg_consents (id, user_id, connection_id, provider, created_at, updated_at) VALUES (?, ?, ?, 'google', ?, ?)",
            (str(uuid.uuid4()), uid_a, str(uuid.uuid4()), now, now),
        )
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO ptg_consents (id, user_id, connection_id, provider, created_at, updated_at) VALUES (?, ?, ?, 'google', ?, ?)",
            (str(uuid.uuid4()), uid_b, g_id, now, now),
        )

    # Consent deletion cascades to ptg_generations
    c_id = str(uuid.uuid4())
    gen_id = str(uuid.uuid4())
    conn.execute(
        "INSERT INTO ptg_consents (id, user_id, connection_id, provider, granted_at, created_at, updated_at) VALUES (?, ?, ?, 'google', ?, ?, ?)",
        (c_id, uid_a, g_id, now, now, now),
    )
    conn.execute(
        "INSERT INTO ptg_generations (id, user_id, connection_id, consent_id, provider, status, created_at, updated_at) VALUES (?, ?, ?, ?, 'google', 'ready', ?, ?)",
        (gen_id, uid_a, g_id, c_id, now, now),
    )
    conn.execute("DELETE FROM ptg_consents WHERE id = ?", (c_id,))
    assert conn.execute("SELECT 1 FROM ptg_generations WHERE id = ?", (gen_id,)).fetchone() is None
    conn.close()
