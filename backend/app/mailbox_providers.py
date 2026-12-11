"""
Universal Provider Adapter Architecture for Cyclops Mailbox Connector.

Implements:
- BaseMailboxAdapter interface
- GoogleMailboxAdapter (wraps existing gmail_service & gmail.metadata pipeline)
- MicrosoftMailboxAdapter (Microsoft Graph delegated Mail.ReadBasic, disabled by default)
- UniversalImapAdapter (TLS-verified, SSRF-pinned, read-only EXAMINE + BODY.PEEK headers, disabled by default)
- PLANNED_ADAPTERS registry (JMAP, local encrypted-mail, private enterprise — non-operational)
"""
import abc
import base64
import imaplib
import os
import re
import socket
import ssl
from email.parser import BytesHeaderParser
from email.utils import getaddresses, parsedate_to_datetime
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlencode

import httpx

from app import gmail_service
from app.gmail_metadata_parser import _parse_auth_results
from app.mailbox_contract import (
    ObservedAuthStatus,
    UniversalMessageMetadata,
    build_imap_provider_message_id,
)
from app.ptg_normalizer import normalize_email
from app.ssrf_guard import resolve_and_validate_host

MS_AUTH_URL = "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/authorize"
MS_TOKEN_URL = "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"
MS_GRAPH_BASE = "https://graph.microsoft.com/v1.0"
MS_DELEGATED_SCOPES = ["User.Read", "Mail.ReadBasic", "offline_access"]

IMAP_ALLOWED_HEADER_FIELDS = (
    "FROM TO CC BCC REPLY-TO DATE AUTHENTICATION-RESULTS RECEIVED-SPF LIST-ID LIST-UNSUBSCRIBE"
)
_UIDVALIDITY_RE = re.compile(r"\[UIDVALIDITY\s+(\d+)\]", re.IGNORECASE)

PLANNED_ADAPTERS: List[Dict[str, Any]] = [
    {
        "provider": "jmap",
        "name": "JMAP (RFC 8620 / 8621)",
        "operational": False,
        "status": "planned",
        "description": "Extension point for JMAP-compatible privacy-first mail servers (not yet implemented).",
    },
    {
        "provider": "local_encrypted_mail",
        "name": "Local Encrypted-Mail Connector",
        "operational": False,
        "status": "planned",
        "description": "Extension point for user-hosted local bridge connectors (not yet implemented).",
    },
    {
        "provider": "private_enterprise_connector",
        "name": "Organisation-Approved Private Server Connector",
        "operational": False,
        "status": "planned",
        "description": "Extension point for enterprise gateway integrations (not supported in cloud-to-private-network phase).",
    },
]


class _PinnedIMAP4SSL(imaplib.IMAP4_SSL):
    """
    IMAP4_SSL subclass that connects TCP to a pre-validated public IP (preventing DNS rebinding)
    while wrapping TLS with the original hostname for strict SNI & certificate verification.
    """

    def __init__(
        self,
        *,
        validated_ip: str,
        tls_hostname: str,
        port: int = 993,
        timeout: float = 8.0,
    ) -> None:
        self._validated_ip = validated_ip
        self._tls_hostname = tls_hostname
        ssl_ctx = ssl.create_default_context()
        ssl_ctx.check_hostname = True
        ssl_ctx.verify_mode = ssl.CERT_REQUIRED
        super().__init__(host=tls_hostname, port=port, ssl_context=ssl_ctx, timeout=timeout)

    def _create_socket(self, timeout):
        raw = socket.create_connection((self._validated_ip, self.port), timeout=timeout)
        return self.ssl_context.wrap_socket(raw, server_hostname=self._tls_hostname)


class BaseMailboxAdapter(abc.ABC):
    provider_id: str = ""

    @abc.abstractmethod
    def is_operational(self) -> bool:
        ...

    @abc.abstractmethod
    def get_capabilities(self) -> Dict[str, Any]:
        ...


class GoogleMailboxAdapter(BaseMailboxAdapter):
    """Wraps existing Gmail OAuth + gmail.metadata ingestion without modifying Gmail credentials."""

    provider_id = "google"

    def is_operational(self) -> bool:
        return bool(gmail_service.get_gmail_config_status().get("configured"))

    def get_capabilities(self) -> Dict[str, Any]:
        cfg = gmail_service.get_gmail_config_status()
        return {
            "provider": "google",
            "protocol": "gmail_api",
            "authMethod": "oauth2_pkce",
            "operational": bool(cfg.get("configured")),
            "configIssue": cfg.get("reason"),
            "scope": gmail_service.GMAIL_METADATA_SCOPE,
            "supportsAuthHeaders": True,
            "supportsThreads": True,
            "broadCredentialDisclosure": False,
        }


class MicrosoftMailboxAdapter(BaseMailboxAdapter):
    """
    Microsoft Graph delegated Mail.ReadBasic adapter for personal Outlook & Microsoft 365.
    Disabled by default until MICROSOFT_MAIL_ENABLED=true and app registration credentials are set.
    """

    provider_id = "microsoft"

    def get_config(self) -> Dict[str, str]:
        return {
            "enabled": os.getenv("MICROSOFT_MAIL_ENABLED", "false").strip().lower(),
            "client_id": os.getenv("MICROSOFT_CLIENT_ID", "").strip(),
            "client_secret": os.getenv("MICROSOFT_CLIENT_SECRET", "").strip(),
            "redirect_uri": os.getenv("MICROSOFT_REDIRECT_URI", "").strip(),
            "tenant": os.getenv("MICROSOFT_TENANT_ID", "common").strip() or "common",
        }

    def is_operational(self) -> bool:
        c = self.get_config()
        return (
            c["enabled"] in ("1", "true", "yes", "on")
            and bool(c["client_id"])
            and bool(c["client_secret"])
            and bool(c["redirect_uri"])
        )

    def get_capabilities(self) -> Dict[str, Any]:
        return {
            "provider": "microsoft",
            "protocol": "ms_graph",
            "authMethod": "oauth2_pkce",
            "operational": self.is_operational(),
            "scope": " ".join(MS_DELEGATED_SCOPES),
            "supportsAuthHeaders": False,  # Mail.ReadBasic omits internetMessageHeaders
            "supportsThreads": True,
            "broadCredentialDisclosure": False,
        }

    def build_authorize_url(self, *, state: str, code_challenge: str, tenant: Optional[str] = None) -> str:
        c = self.get_config()
        t = tenant or c["tenant"]
        params = {
            "client_id": c["client_id"],
            "response_type": "code",
            "redirect_uri": c["redirect_uri"],
            "response_mode": "query",
            "scope": " ".join(MS_DELEGATED_SCOPES),
            "state": state,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "prompt": "select_account",
        }
        return f"{MS_AUTH_URL.format(tenant=t)}?{urlencode(params)}"

    @staticmethod
    def map_graph_message_to_contract(
        msg: Dict[str, Any],
        *,
        user_id: str,
        connection_id: str,
        account_email: str,
        expires_at: float,
    ) -> UniversalMessageMetadata:
        from_obj = ((msg.get("from") or {}).get("emailAddress") or {})
        sender_raw = str(from_obj.get("address") or "").strip().lower()
        recips: List[str] = []
        for field_name in ("toRecipients", "ccRecipients"):
            for item in (msg.get(field_name) or []):
                addr = str(((item or {}).get("emailAddress") or {}).get("address") or "").strip().lower()
                if addr and addr not in recips:
                    recips.append(addr)
        reply_to = [
            str(((item or {}).get("emailAddress") or {}).get("address") or "").strip().lower()
            for item in (msg.get("replyTo") or [])
            if ((item or {}).get("emailAddress") or {}).get("address")
        ]

        dt_str = str(msg.get("receivedDateTime") or "")
        try:
            ts = datetime.fromisoformat(dt_str.replace("Z", "+00:00")).timestamp()
        except Exception:
            ts = 0.0

        acct_norm = normalize_email(account_email)
        acct_lower = acct_norm.email if acct_norm else account_email.strip().lower()
        direction = "outbound" if (sender_raw and sender_raw == acct_lower) else ("inbound" if sender_raw else "unknown")

        folder_id = str(msg.get("parentFolderId") or "inbox")
        return UniversalMessageMetadata(
            user_id=user_id,
            connection_id=connection_id,
            provider="microsoft",
            provider_message_id=str(msg.get("id") or ""),
            provider_thread_id=str(msg.get("conversationId") or "") or None,
            sender=sender_raw,
            recipients=recips,
            reply_to=reply_to,
            internal_timestamp=ts,
            direction=direction,
            folders_and_labels=[folder_id],
            # Mail.ReadBasic does NOT expose Authentication-Results -> explicitly 'unavailable'
            observed_auth=ObservedAuthStatus(
                spf="unavailable",
                dkim="unavailable",
                dmarc="unavailable",
                trust_status="unavailable",
            ),
            provenance={"protocol": "ms_graph", "scope": "Mail.ReadBasic", "folderId": folder_id},
            expires_at=expires_at,
            is_spam=False,
            is_trash=False,
            is_unread=not bool(msg.get("isRead", True)),
        )


class UniversalImapAdapter(BaseMailboxAdapter):
    """
    Reusable read-only TLS IMAP connector.
    - Enforces SSRF IP pinning + strict TLS hostname/cert verification.
    - Uses read-only EXAMINE + selective BODY.PEEK[HEADER.FIELDS (...)].
    - Disabled by default until IMAP_CONNECTOR_ENABLED=true.
    """

    provider_id = "imap"

    def is_operational(self) -> bool:
        return os.getenv("IMAP_CONNECTOR_ENABLED", "false").strip().lower() in ("1", "true", "yes", "on")

    def get_capabilities(self) -> Dict[str, Any]:
        return {
            "provider": "imap",
            "protocol": "imap",
            "authMethod": "app_password_or_xoauth2",
            "operational": self.is_operational(),
            "supportsAuthHeaders": True,
            "supportsThreads": False,
            "broadCredentialDisclosure": True,
            "disclosure": (
                "IMAP credentials may grant broader server-side mailbox access than Cyclops exercises; "
                "Cyclops opens folders strictly with read-only EXAMINE and fetches only selective header fields."
            ),
        }

    def connect_readonly(
        self,
        *,
        host: str,
        port: int,
        email_address: str,
        secret: str,
        auth_method: str = "app_password",
        timeout: float = 8.0,
    ) -> _PinnedIMAP4SSL:
        if int(port) != 993:
            raise ValueError("Only IMAPS over TLS port 993 is permitted.")
        endpoint = resolve_and_validate_host(host, int(port), allowed_ports={993})
        client = _PinnedIMAP4SSL(
            validated_ip=endpoint.validated_ip,
            tls_hostname=endpoint.hostname,
            port=endpoint.port,
            timeout=timeout,
        )
        try:
            if auth_method == "oauth2_pkce":
                auth_str = f"user={email_address}\x01auth=Bearer {secret}\x01\x01".encode("utf-8")
                client.authenticate("XOAUTH2", lambda _: auth_str)
            else:
                client.login(email_address, secret)
            return client
        except Exception:
            try:
                client.logout()
            except Exception:
                pass
            raise

    @staticmethod
    def parse_imap_header_bytes(
        raw_headers: bytes,
        *,
        user_id: str,
        connection_id: str,
        account_email: str,
        folder_name: str,
        uidvalidity: int,
        uid: int,
        is_spam: bool,
        is_trash: bool,
        is_unread: bool,
        expires_at: float,
    ) -> UniversalMessageMetadata:
        parser = BytesHeaderParser()
        msg = parser.parsebytes(raw_headers)

        from_addrs = [a.strip().lower() for _, a in getaddresses(msg.get_all("From", [])) if a and "@" in a]
        sender = from_addrs[0] if from_addrs else ""

        recips: List[str] = []
        for hdr in ("To", "Cc", "Bcc"):
            for _, a in getaddresses(msg.get_all(hdr, [])):
                c = (a or "").strip().lower()
                if c and "@" in c and c not in recips:
                    recips.append(c)

        reply_to = [
            a.strip().lower()
            for _, a in getaddresses(msg.get_all("Reply-To", []))
            if a and "@" in a
        ]

        date_raw = msg.get("Date")
        ts = 0.0
        if date_raw:
            try:
                dt = parsedate_to_datetime(date_raw)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                ts = dt.timestamp()
            except Exception:
                ts = 0.0

        spf, dkim, dmarc, trust_status = _parse_auth_results(
            msg.get_all("Authentication-Results", []),
            msg.get_all("Received-SPF", []),
        )

        acct_norm = normalize_email(account_email)
        acct_lower = acct_norm.email if acct_norm else account_email.strip().lower()
        has_list = bool(msg.get("List-Id") or msg.get("List-Unsubscribe"))
        if has_list:
            direction = "mailing_list"
        elif sender and sender == acct_lower:
            direction = "outbound"
        elif sender:
            direction = "inbound"
        else:
            direction = "unknown"

        return UniversalMessageMetadata(
            user_id=user_id,
            connection_id=connection_id,
            provider="imap",
            provider_message_id=build_imap_provider_message_id(folder_name, uidvalidity, uid),
            provider_thread_id=None,
            sender=sender,
            recipients=recips,
            reply_to=reply_to,
            internal_timestamp=ts,
            direction=direction,
            folders_and_labels=[folder_name],
            observed_auth=ObservedAuthStatus(
                spf=spf,
                dkim=dkim,
                dmarc=dmarc,
                trust_status=trust_status,
            ),
            provenance={
                "protocol": "imap",
                "folder": folder_name,
                "uidvalidity": int(uidvalidity),
                "uid": int(uid),
            },
            expires_at=expires_at,
            is_spam=is_spam,
            is_trash=is_trash,
            is_unread=is_unread,
        )


def get_provider_compatibility_matrix() -> Dict[str, Any]:
    g = GoogleMailboxAdapter()
    m = MicrosoftMailboxAdapter()
    i = UniversalImapAdapter()
    return {
        "implemented": [g.get_capabilities(), m.get_capabilities(), i.get_capabilities()],
        "planned": PLANNED_ADAPTERS,
    }
