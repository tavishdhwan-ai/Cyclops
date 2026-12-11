"""
Comprehensive Automated Test Suite for Cyclops Universal Mailbox Connector.

Covers:
- Automatic provider discovery (personal, Google Workspace MX, Microsoft 365 MX, IMAP SRV/autoconfig)
- Malicious DNS / XML autoconfig XXE & redirect blocking
- SSRF & DNS rebinding protection (IPv4/IPv6 private, loopback, link-local, 169.254.169.254, raw IPs)
- Microsoft Graph Mail.ReadBasic mapping (auth_status='unavailable', disabled by default)
- IMAP UIDVALIDITY & multi-folder identity isolation, BODY.PEEK header parsing, disabled by default
- Corporate/educational organisation authorisation enforcement
- Multi-mailbox isolation & universal PTG source revision tracking
- Existing Gmail regression compatibility
"""
import os
import json
import time
import uuid
import base64
import secrets
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app import database, auth, gmail_service, mailbox_discovery, mailbox_db, ptg_db
from app.gmail_metadata_crypto import encrypt_metadata_json
from app.mailbox_contract import build_imap_provider_message_id, compute_source_revision_hash
from app.mailbox_providers import MicrosoftMailboxAdapter, UniversalImapAdapter
from app.ssrf_guard import SSRFBlockedError, is_public_ip, resolve_and_validate_host, safe_https_get_bounded

client = TestClient(app)


@pytest.fixture(autouse=True)
def universal_test_env(monkeypatch):
    monkeypatch.setenv("CYCLOPS_SESSION_SIGNING_KEY", secrets.token_urlsafe(48))
    monkeypatch.setenv("GOOGLE_GMAIL_CLIENT_ID", "test-client-id.apps.googleusercontent.com")
    monkeypatch.setenv("GOOGLE_GMAIL_CLIENT_SECRET", "test-client-secret")
    monkeypatch.setenv("GOOGLE_GMAIL_REDIRECT_URI", "https://cyclops-chi.vercel.app/api/integrations/gmail/callback")
    monkeypatch.setenv("GMAIL_TOKEN_ENCRYPTION_KEY", base64.urlsafe_b64encode(os.urandom(32)).decode("ascii"))
    monkeypatch.setenv("GMAIL_METADATA_ENCRYPTION_KEY", base64.urlsafe_b64encode(os.urandom(32)).decode("ascii"))
    monkeypatch.setenv("MICROSOFT_MAIL_ENABLED", "false")
    monkeypatch.setenv("IMAP_CONNECTOR_ENABLED", "false")
    yield


def _make_auth_headers(email: str = "pilot.dev@gmail.com"):
    uid = str(uuid.uuid4())
    tx_id = f"tx_mb_{secrets.token_hex(10)}"
    sid = f"sess_mb_{secrets.token_hex(8)}"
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
    return uid, {"Authorization": f"Bearer {tok}"}


def test_ssrf_and_dns_rebinding_protection():
    """Verify loopback, private, link-local, metadata, IPv4-mapped IPv6, raw IPs, and bad ports are blocked."""
    assert is_public_ip("8.8.8.8") is True
    assert is_public_ip("127.0.0.1") is False
    assert is_public_ip("10.0.0.5") is False
    assert is_public_ip("172.16.0.1") is False
    assert is_public_ip("192.168.1.10") is False
    assert is_public_ip("169.254.169.254") is False
    assert is_public_ip("100.64.0.1") is False
    assert is_public_ip("::1") is False
    assert is_public_ip("fe80::1") is False
    assert is_public_ip("::ffff:127.0.0.1") is False

    for bad_host in ("localhost", "metadata.google.internal", "127.0.0.1", "169.254.169.254"):
        with pytest.raises(SSRFBlockedError):
            resolve_and_validate_host(bad_host, 993, allowed_ports={993})

    with pytest.raises(SSRFBlockedError):
        resolve_and_validate_host("imap.gmail.com", 143, allowed_ports={993})

    with pytest.raises(SSRFBlockedError):
        safe_https_get_bounded("http://autoconfig.example.com/mail/config-v1.1.xml")

    # DNS resolution returning mixed public + private IP must fail closed
    with patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("8.8.8.8", 993)), (2, 1, 6, "", ("10.0.0.1", 993))]):
        with pytest.raises(SSRFBlockedError):
            resolve_and_validate_host("rebind.attacker.example", 993, allowed_ports={993})


def test_provider_discovery_google_microsoft_imap_and_malicious_xml():
    """Verify personal, Google Workspace MX, Microsoft 365 MX, and malicious autoconfig handling."""
    # Personal Gmail
    g = mailbox_discovery.discover_email_provider("user@gmail.com")
    assert g["detectedProvider"] == "google"
    assert g["operational"] is True
    assert g["availabilityStatus"] == "supported"

    # Personal Outlook (disabled by default -> configuration_required)
    m = mailbox_discovery.discover_email_provider("user@outlook.com")
    assert m["detectedProvider"] == "microsoft"
    assert m["operational"] is False
    assert m["availabilityStatus"] == "configuration_required"

    # Proton Mail unsupported
    p = mailbox_discovery.discover_email_provider("user@proton.me")
    assert p["detectedProvider"] == "unsupported"
    assert p["availabilityStatus"] == "unsupported"

    # Corporate custom domain -> Google Workspace MX hint
    with patch("app.mailbox_discovery.query_dns_records", return_value=[(1, "aspmx.l.google.com")]):
        gw = mailbox_discovery.discover_email_provider("employee@company.com")
    assert gw["detectedProvider"] == "google"
    assert gw["mxHintOnly"] is True
    assert gw["accountScope"] == "corporate"

    # Educational domain -> Microsoft 365 MX hint
    with patch("app.mailbox_discovery.query_dns_records", return_value=[(10, "uni-edu.mail.protection.outlook.com")]):
        edu = mailbox_discovery.discover_email_provider("student@ox.ac.uk")
    assert edu["detectedProvider"] == "microsoft"
    assert edu["accountScope"] == "educational"
    assert edu["operational"] is False

    # Malicious XML with <!ENTITY / XXE must be safely ignored without crashing
    with patch("app.mailbox_discovery.query_dns_records", return_value=[]), patch(
        "app.mailbox_discovery.safe_https_get_bounded",
        return_value=b'<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><clientConfig/>',
    ):
        unk = mailbox_discovery.discover_email_provider("self@myserver.example")
    assert unk["detectedProvider"] == "imap"
    assert unk["operational"] is False
    assert unk["manualFallbackAllowed"] is True


def test_microsoft_graph_and_imap_contracts_and_disabled_guards():
    """Verify Microsoft Mail.ReadBasic 'unavailable' auth status, IMAP UIDVALIDITY identity, and disabled guards."""
    assert MicrosoftMailboxAdapter().is_operational() is False
    assert UniversalImapAdapter().is_operational() is False

    # Microsoft Graph mapping distinguishes unavailable auth headers from fail
    ms_msg = {
        "id": "AAMk_1",
        "conversationId": "AAQk_1",
        "receivedDateTime": "2026-12-01T10:00:00Z",
        "from": {"emailAddress": {"address": "sender@contoso.com"}},
        "toRecipients": [{"emailAddress": {"address": "user@outlook.com"}}],
        "ccRecipients": [],
        "replyTo": [],
        "isRead": False,
        "parentFolderId": "Inbox",
    }
    mapped = MicrosoftMailboxAdapter.map_graph_message_to_contract(
        ms_msg, user_id="u1", connection_id="c1", account_email="user@outlook.com", expires_at=time.time() + 1000
    )
    assert mapped.observed_auth.spf == "unavailable"
    assert mapped.observed_auth.trust_status == "unavailable"
    assert mapped.direction == "inbound"

    # IMAP UIDVALIDITY & folder isolation: same UID in different folders or after UIDVALIDITY reset -> distinct IDs
    id1 = build_imap_provider_message_id("INBOX", 1001, 42)
    id2 = build_imap_provider_message_id("Sent", 1001, 42)
    id3 = build_imap_provider_message_id("INBOX", 1002, 42)
    assert len({id1, id2, id3}) == 3

    # IMAP selective header parsing
    raw_hdr = (
        b"From: Alerts <alerts@bank.example>\r\n"
        b"To: user@example.com\r\n"
        b"Date: Tue, 01 Dec 2026 12:00:00 +0000\r\n"
        b"Authentication-Results: mx.example; spf=pass; dkim=pass; dmarc=pass\r\n\r\n"
    )
    parsed_imap = UniversalImapAdapter.parse_imap_header_bytes(
        raw_hdr,
        user_id="u1",
        connection_id="c1",
        account_email="user@example.com",
        folder_name="INBOX",
        uidvalidity=1001,
        uid=42,
        is_spam=False,
        is_trash=False,
        is_unread=True,
        expires_at=time.time() + 1000,
    )
    assert parsed_imap.provider_message_id == id1
    assert parsed_imap.sender == "alerts@bank.example"
    assert parsed_imap.observed_auth.spf == "pass"
    assert parsed_imap.observed_auth.trust_status == "header_observed"


def test_universal_api_routing_org_auth_multi_mailbox_isolation_and_ptg():
    """Verify universal endpoints, corporate org guard, multi-mailbox isolation, and source revision hash."""
    uid, headers = _make_auth_headers("user@gmail.com")

    # Corporate account without orgAuthorized=True must be rejected (403)
    with patch("app.mailbox_discovery.query_dns_records", return_value=[(1, "aspmx.l.google.com")]):
        res_corp = client.post(
            "/api/integrations/mailboxes/connect",
            json={"emailAddress": "emp@corp.example", "privacyConsentAccepted": True, "orgAuthorized": False},
            headers=headers,
        )
    assert res_corp.status_code == 403
    assert res_corp.json()["code"] == "organisation_authorization_required"

    # Disabled Microsoft provider returns 503 provider_not_configured
    res_ms = client.post(
        "/api/integrations/mailboxes/connect",
        json={"emailAddress": "user@outlook.com", "privacyConsentAccepted": True},
        headers=headers,
    )
    assert res_ms.status_code == 503
    assert res_ms.json()["code"] == "provider_not_configured"

    # Existing Gmail connection + universal IMAP connection coexist isolated per user
    g_conn = database.save_gmail_connection({
        "userId": uid,
        "gmailAddress": "user@gmail.com",
        "encryptedRefreshToken": gmail_service.encrypt_secret("1//g", user_id=uid, purpose="refresh_token"),
        "grantedScopes": [gmail_service.GMAIL_METADATA_SCOPE],
        "status": "connected",
    })
    mb_conn = mailbox_db.save_mailbox_connection({
        "userId": uid,
        "provider": "imap",
        "protocol": "imap",
        "authMethod": "app_password",
        "accountScope": "self_hosted",
        "emailAddress": "work@custom.example",
        "encryptedCredentials": gmail_service.encrypt_secret("app-pw-secret", user_id=uid, purpose="refresh_token"),
        "serverConfig": {"host": "imap.custom.example", "port": 993, "tls": True},
        "grantedScopes": ["imap:readonly_examine"],
    })

    # Listing returns both mailboxes and NEVER leaks encrypted credentials
    list_res = client.get("/api/integrations/mailboxes", headers=headers)
    assert list_res.status_code == 200
    body = list_res.json()
    assert len(body["mailboxes"]) == 2
    assert "app-pw-secret" not in json.dumps(body)
    assert "encryptedCredentials" not in json.dumps(body)

    # Universal source metadata reader works for IMAP mailbox_message_metadata
    consent = mailbox_db.upsert_mailbox_consent(
        user_id=uid, connection_id=mb_conn["id"], provider="imap", approved_scope="imap:header-metadata"
    )
    job = mailbox_db.create_mailbox_job(
        user_id=uid, connection_id=mb_conn["id"], consent_id=consent["id"], provider="imap"
    )
    enc = encrypt_metadata_json(
        json.dumps({"senderEmail": "boss@custom.example", "recipientEmails": ["work@custom.example"], "replyToEmails": []}),
        user_id=uid,
        connection_id=mb_conn["id"],
        record_id="imap_1",
        purpose="message_metadata",
    )
    mailbox_db.insert_universal_metadata_rows(
        user_id=uid,
        connection_id=mb_conn["id"],
        job_id=job["id"],
        provider="imap",
        records=[{
            "providerMessageId": "imap:abc:1:1",
            "providerThreadId": None,
            "folderKey": "INBOX",
            "uidvalidity": 1,
            "imapUid": 1,
            "internalTimestamp": time.time() - 60,
            "direction": "inbound",
            "isSpam": False,
            "isTrash": False,
            "isUnread": False,
            "spfResult": "pass",
            "dkimResult": "pass",
            "dmarcResult": "pass",
            "authTrustStatus": "header_observed",
            "recipientCount": 1,
            "encryptedMetadata": enc,
            "payloadBytes": len(enc),
            "expiresAt": time.time() + 86400,
        }],
    )
    cnt, _, _, rev = mailbox_db.count_universal_source_metadata(uid, mb_conn["id"])
    assert cnt == 1
    assert len(rev) == 32
    fetched = mailbox_db.fetch_universal_source_metadata_batch(uid, mb_conn["id"], None, None, 10)
    assert len(fetched) == 1 and fetched[0]["provider"] == "imap"

    # Disconnecting IMAP mailbox deletes only that mailbox & its data, keeping Gmail intact
    disc_res = client.post(f"/api/integrations/mailboxes/{mb_conn['id']}/disconnect", headers=headers)
    assert disc_res.status_code == 200
    assert database.get_gmail_connection(uid)["id"] == g_conn["id"]
    assert mailbox_db.count_universal_source_metadata(uid, mb_conn["id"])[0] == 0

