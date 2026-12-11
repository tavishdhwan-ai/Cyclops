"""
Universal Mailbox Connection Service for Cyclops.

Orchestrates:
- Automatic provider discovery & routing
- Multi-mailbox listing (bridging existing gmail_connections seamlessly)
- Corporate/institutional authorisation enforcement
- Safe disconnection & credential isolation
"""
import hashlib
import os
import secrets
import time
import uuid
from typing import Any, Dict, List, Optional

from fastapi import status

from app import database
from app import gmail_service
from app import mailbox_db
from app import ptg_db
from app.gmail_crypto import encrypt_secret
from app.gmail_service import CyclopsSessionContext, GmailIntegrationError, _normalize_id_for_comparison
from app.mailbox_discovery import discover_email_provider
from app.mailbox_providers import (
    GoogleMailboxAdapter,
    MicrosoftMailboxAdapter,
    UniversalImapAdapter,
    get_provider_compatibility_matrix,
)
from app.ptg_normalizer import normalize_email
from app.ssrf_guard import SSRFBlockedError, resolve_and_validate_host


def list_user_mailboxes(user_ctx: CyclopsSessionContext) -> Dict[str, Any]:
    """Lists all connected mailboxes for `user_ctx` (existing Gmail + universal connections)."""
    mailboxes: List[Dict[str, Any]] = []

    g_status = gmail_service.get_gmail_connection_status(user_ctx)
    g_conn = database.get_gmail_connection(user_ctx.user_id)
    if g_conn:
        mailboxes.append({
            "id": str(g_conn["id"]),
            "provider": "google",
            "protocol": "gmail_api",
            "authMethod": "oauth2_pkce",
            "accountScope": "personal",
            "emailAddress": g_conn["gmailAddress"],
            "displayLabel": g_conn["gmailAddress"],
            "connected": g_status["connected"],
            "status": g_status["status"],
            "reauthRequired": g_status["reauthRequired"],
            "reauthReason": g_status["reauthReason"],
            "grantedScopes": g_status["grantedScopes"],
            "lastVerifiedAt": g_status["lastVerifiedAt"],
            "sourceTable": "gmail_connections",
            "orgAuthorized": True,
        })

    for mb in mailbox_db.list_mailbox_connections_raw(user_ctx.user_id):
        mailboxes.append({
            "id": mb["id"],
            "provider": mb["provider"],
            "protocol": mb["protocol"],
            "authMethod": mb["authMethod"],
            "accountScope": mb["accountScope"],
            "emailAddress": mb["emailAddress"],
            "displayLabel": mb["displayLabel"],
            "connected": mb["status"] == "connected" and not mb["reauthRequired"],
            "status": mb["status"],
            "reauthRequired": mb["reauthRequired"],
            "reauthReason": mb["reauthReason"],
            "grantedScopes": mb["grantedScopes"],
            "lastVerifiedAt": mb["lastVerifiedAt"],
            "sourceTable": "mailbox_connections",
            "orgAuthorized": mb["orgAuthorized"],
        })

    return {
        "mailboxes": mailboxes,
        "compatibilityMatrix": get_provider_compatibility_matrix(),
    }


def start_universal_connection(
    user_ctx: CyclopsSessionContext,
    *,
    email_address: str,
    provider: Optional[str] = None,
    action: str = "connect",
    privacy_consent_accepted: bool = False,
    org_authorized: bool = False,
    imap_host: Optional[str] = None,
    imap_port: int = 993,
    imap_secret: Optional[str] = None,
    auth_method: str = "app_password",
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
) -> Dict[str, Any]:
    if not privacy_consent_accepted:
        raise GmailIntegrationError(
            "consent_required",
            "Explicit privacy and read-only scope consent is required before connecting a mailbox.",
            http_status=status.HTTP_400_BAD_REQUEST,
        )

    norm = normalize_email(email_address)
    if not norm:
        raise GmailIntegrationError(
            "invalid_email",
            "Please enter a valid email address.",
            http_status=status.HTTP_400_BAD_REQUEST,
        )

    discovery = discover_email_provider(norm.email)
    selected_provider = (provider or discovery["detectedProvider"] or "").strip().lower()
    account_scope = discovery.get("accountScope", "personal")

    if account_scope in ("corporate", "educational") and not org_authorized:
        raise GmailIntegrationError(
            "organisation_authorization_required",
            "Corporate and educational mailboxes require explicit confirmation that your organisation authorises connecting this mailbox.",
            http_status=status.HTTP_403_FORBIDDEN,
        )

    if selected_provider == "google":
        return {
            "provider": "google",
            "flow": "oauth_redirect",
            **gmail_service.start_gmail_oauth(
                user_ctx,
                action=action,
                privacy_consent_accepted=True,
                ip_address=ip_address,
                user_agent=user_agent,
            ),
        }

    if selected_provider == "microsoft":
        ms = MicrosoftMailboxAdapter()
        if not ms.is_operational():
            raise GmailIntegrationError(
                "provider_not_configured",
                "Microsoft Graph integration is awaiting Microsoft application registration and MICROSOFT_MAIL_ENABLED=true configuration.",
                http_status=status.HTTP_503_SERVICE_UNAVAILABLE,
            )
        raw_state = f"ms_{secrets.token_urlsafe(32)}"
        code_verifier = secrets.token_urlsafe(64)
        import base64
        digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
        code_challenge = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
        auth_url = ms.build_authorize_url(state=raw_state, code_challenge=code_challenge)
        return {
            "provider": "microsoft",
            "flow": "oauth_redirect",
            "authUrl": auth_url,
        }

    if selected_provider == "imap":
        imap = UniversalImapAdapter()
        if not imap.is_operational():
            raise GmailIntegrationError(
                "provider_not_configured",
                "Universal IMAP connector is currently disabled until security validation and IMAP_CONNECTOR_ENABLED=true are configured.",
                http_status=status.HTTP_503_SERVICE_UNAVAILABLE,
            )
        if not imap_host or not imap_secret:
            raise GmailIntegrationError(
                "configuration_required",
                "IMAP server hostname and app-specific password (or OAuth token) are required.",
                http_status=status.HTTP_400_BAD_REQUEST,
            )
        try:
            resolve_and_validate_host(imap_host, int(imap_port), allowed_ports={993})
        except SSRFBlockedError as exc:
            raise GmailIntegrationError("ssrf_blocked", str(exc), http_status=status.HTTP_400_BAD_REQUEST)

        client = imap.connect_readonly(
            host=imap_host,
            port=int(imap_port),
            email_address=norm.email,
            secret=imap_secret,
            auth_method=auth_method,
        )
        try:
            client.logout()
        except Exception:
            pass

        norm_uid = _normalize_id_for_comparison(user_ctx.user_id) or user_ctx.user_id
        enc_cred = encrypt_secret(imap_secret, user_id=norm_uid, purpose="refresh_token")
        saved = mailbox_db.save_mailbox_connection({
            "userId": user_ctx.user_id,
            "provider": "imap",
            "protocol": "imap",
            "authMethod": auth_method,
            "accountScope": account_scope,
            "emailAddress": norm.email,
            "orgAuthorized": bool(org_authorized),
            "encryptedCredentials": enc_cred,
            "serverConfig": {"host": imap_host.strip().lower(), "port": int(imap_port), "tls": True},
            "grantedScopes": ["imap:readonly_examine"],
            "status": "connected",
        })
        return {"provider": "imap", "flow": "direct", "connection": saved}

    raise GmailIntegrationError(
        "unsupported_provider",
        f"Provider '{selected_provider}' is not currently supported for live connections.",
        http_status=status.HTTP_400_BAD_REQUEST,
    )


async def disconnect_universal_mailbox(
    user_ctx: CyclopsSessionContext,
    connection_id: str,
    *,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
) -> Dict[str, Any]:
    conn = mailbox_db.get_universal_connection(user_ctx.user_id, connection_id)
    if not conn:
        raise GmailIntegrationError(
            "not_connected",
            "Mailbox connection not found.",
            http_status=status.HTTP_404_NOT_FOUND,
        )
    if conn.get("sourceTable") == "gmail_connections":
        return await gmail_service.disconnect_gmail_connection(
            user_ctx, ip_address=ip_address, user_agent=user_agent
        )

    ptg_db.delete_graph_and_fence_workers(user_ctx.user_id, include_consents=False)
    mailbox_db.delete_universal_connection_data(user_ctx.user_id, connection_id)
    mailbox_db.delete_mailbox_connection(user_ctx.user_id, connection_id)
    return {"disconnected": True, "connectionId": connection_id, "provider": conn["provider"]}

