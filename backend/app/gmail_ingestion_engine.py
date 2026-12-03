"""
Resumable, Privacy-First Historical Gmail Metadata Ingestion Engine.

Implements:
- Explicit separate consent enforcement & withdrawal on every operation
- Developer allowlist & feature toggle (disabled by default)
- Atomic worker leases with monotonic fencing epochs (`lease_epoch`)
- Bounded execution steps (~10s budget, 20-message batches, max 3 concurrent HTTP calls)
- Strict metadata-only Gmail API requests (`format=metadata`, `includeSpamTrash=true`,
  explicit `metadataHeaders` allowlist; never Subject/Body/Snippet/Attachments)
- AES-256-GCM encrypted metadata storage with 30-day retention & storage budget caps
- Resilient handling of rate limits (429 / rate-limit 403), expired tokens (401),
  deleted messages (404), invalid pageTokens (400/410), and DB unavailability
"""
import os
import json
import time
import random
import asyncio
import logging
from typing import Any, Dict, List, Optional, Tuple

import httpx
from fastapi import status
from starlette.concurrency import run_in_threadpool

from app import database
from app import gmail_service
from app import gmail_ingestion_db
from app.gmail_service import (
    CyclopsSessionContext,
    GmailIntegrationError,
    get_valid_access_token_and_connection,
    invalidate_gmail_access_and_mark_reauth,
    _normalize_id_for_comparison,
    _record_gmail_audit,
)
from app.gmail_metadata_crypto import (
    GmailMetadataConfigurationError,
    encrypt_metadata_json,
    decrypt_metadata_json,
    compute_tenant_lookup_id,
    validate_metadata_encryption_configured,
)
from app.gmail_metadata_parser import extract_gmail_message_metadata

logger = logging.getLogger("sentinel.gmail.ingestion")

GMAIL_API_BASE = "https://gmail.googleapis.com/gmail/v1/users/me"
CONSENT_VERSION = "v1.0-metadata-only"
APPROVED_SCOPE = "gmail.metadata:metadata-only"

DISCOVERY_PAGE_SIZE = min(100, max(10, int(os.getenv("GMAIL_INGESTION_DISCOVERY_PAGE_SIZE", "100"))))
PROCESSING_BATCH_SIZE = min(50, max(1, int(os.getenv("GMAIL_INGESTION_BATCH_SIZE", "20"))))
MAX_CONCURRENT_REQUESTS = min(5, max(1, int(os.getenv("GMAIL_INGESTION_MAX_CONCURRENCY", "3"))))
STEP_TIME_BUDGET_SECONDS = min(15.0, max(2.0, float(os.getenv("GMAIL_INGESTION_STEP_BUDGET_SECONDS", "10.0"))))
PILOT_MESSAGE_LIMIT = min(100, max(1, int(os.getenv("GMAIL_INGESTION_PILOT_LIMIT", "100"))))
RETENTION_DAYS = min(30, max(1, int(os.getenv("GMAIL_INGESTION_RETENTION_DAYS", "30"))))
STORAGE_BUDGET_BYTES = max(1024 * 1024, int(os.getenv("GMAIL_INGESTION_STORAGE_BUDGET_BYTES", str(25 * 1024 * 1024))))
LEASE_SECONDS = 25.0
RETENTION_PURGE_INTERVAL_SECONDS = 900.0  # 15 minutes opportunistic cleanup cadence

_LAST_RETENTION_PURGE_AT = 0.0

METADATA_HEADERS_ALLOWLIST = (
    "From",
    "To",
    "Cc",
    "Reply-To",
    "Authentication-Results",
    "Received-SPF",
    "List-Id",
)

# Shared HTTP client factory / pool
_HTTP_CLIENT: Optional[httpx.AsyncClient] = None


def _get_http_client() -> httpx.AsyncClient:
    global _HTTP_CLIENT
    if _HTTP_CLIENT is None or _HTTP_CLIENT.is_closed:
        _HTTP_CLIENT = httpx.AsyncClient(
            timeout=httpx.Timeout(8.0, connect=4.0),
            limits=httpx.Limits(max_connections=8, max_keepalive_connections=4),
            follow_redirects=False,
        )
    return _HTTP_CLIENT


def is_ingestion_feature_enabled() -> bool:
    return os.getenv("GMAIL_INGESTION_ENABLED", "false").strip().lower() in ("1", "true", "yes", "on")


def get_allowed_pilot_emails() -> List[str]:
    raw = os.getenv("GMAIL_INGESTION_ALLOWLIST", "").strip()
    if not raw:
        return []
    return [item.strip().lower() for item in raw.split(",") if item.strip()]


def _check_allowlist(gmail_address: str) -> Tuple[bool, Optional[str]]:
    if not is_ingestion_feature_enabled():
        return False, "Mailbox ingestion is disabled in this environment (`GMAIL_INGESTION_ENABLED=false`)."
    allowlist = get_allowed_pilot_emails()
    if not allowlist:
        return False, "No developer pilot account is allowlisted (`GMAIL_INGESTION_ALLOWLIST` is empty)."
    if gmail_address.strip().lower() not in allowlist:
        return False, "This feature is currently restricted to the allowlisted developer pilot account."
    return True, None


def _format_job_payload(job: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if not job:
        return None
    effective_limit = None if job["fullMailboxApproved"] else job["pilotLimit"]
    return {
        "id": job["id"],
        "connectionId": job["connectionId"],
        "status": job["status"],
        "pilotLimit": job["pilotLimit"],
        "fullMailboxApproved": job["fullMailboxApproved"],
        "effectiveLimit": effective_limit,
        "estimatedMailboxTotal": job["estimatedMailboxTotal"],
        "latestHistoryId": job["latestHistoryId"],
        "discoveryCompleted": job["discoveryCompleted"],
        "uniqueDiscoveredCount": job["uniqueDiscoveredCount"],
        "processedCount": job["processedCount"],
        "skippedCount": job["skippedCount"],
        "failedCount": job["failedCount"],
        "storageBytesUsed": job["storageBytesUsed"],
        "retryAfterAt": job["retryAfterAt"],
        "lastCheckpointAt": job["lastCheckpointAt"],
        "lastErrorCode": job["lastErrorCode"],
        "lastErrorMessage": job["lastErrorMessage"],
        "startedAt": job["startedAt"],
        "completedAt": job["completedAt"],
        "cancelledAt": job["cancelledAt"],
        "updatedAt": job["updatedAt"],
    }


def _format_consent_payload(consent: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if not consent:
        return None
    return {
        "id": consent["id"],
        "consentVersion": consent["consentVersion"],
        "approvedScope": consent["approvedScope"],
        "pilotTier": consent["pilotTier"],
        "fullMailboxConfirmed": consent["fullMailboxConfirmed"],
        "retentionDays": consent["retentionDays"],
        "isActive": consent["isActive"],
        "grantedAt": consent["grantedAt"],
        "withdrawnAt": consent["withdrawnAt"],
    }


def maybe_run_opportunistic_retention_purge(force: bool = False) -> Optional[Dict[str, int]]:
    """
    Free-tier-compatible retention enforcement: purges expired metadata, expired
    checkpoints, and stale finished jobs at most once every 15 minutes (or on startup).
    """
    global _LAST_RETENTION_PURGE_AT
    now = time.time()
    if not force and (now - _LAST_RETENTION_PURGE_AT) < RETENTION_PURGE_INTERVAL_SECONDS:
        return None
    _LAST_RETENTION_PURGE_AT = now
    try:
        return gmail_ingestion_db.purge_expired_ingestion_data(now_ts=now)
    except Exception as exc:
        logger.warning("Opportunistic retention purge skipped due to error: err=%s", type(exc).__name__)
        return None


def get_ingestion_status(user_ctx: CyclopsSessionContext) -> Dict[str, Any]:
    """Returns sanitized ingestion configuration, consent, job status, and storage counters."""
    maybe_run_opportunistic_retention_purge()
    enc_ok, enc_err = validate_metadata_encryption_configured()
    feature_enabled = is_ingestion_feature_enabled()
    conn = database.get_gmail_connection(user_ctx.user_id)

    if not conn or not gmail_service.is_connection_scope_metadata_only(conn):
        return {
            "enabled": feature_enabled,
            "configured": enc_ok,
            "configIssue": enc_err,
            "allowlisted": False,
            "allowlistReason": (
                "Disconnect and reconnect Gmail with gmail.metadata permissions before starting mailbox analysis."
                if conn
                else "Connect a Gmail account first."
            ),
            "connected": False,
            "consent": None,
            "job": None,
            "storageBudgetBytes": STORAGE_BUDGET_BYTES,
            "retentionDays": RETENTION_DAYS,
            "pilotLimit": PILOT_MESSAGE_LIMIT,
        }

    allow_ok, allow_reason = _check_allowlist(conn["gmailAddress"])
    consent = gmail_ingestion_db.get_consent(user_ctx.user_id, conn["id"])
    job = gmail_ingestion_db.get_latest_job(user_ctx.user_id, conn["id"])

    return {
        "enabled": feature_enabled,
        "configured": enc_ok,
        "configIssue": enc_err,
        "allowlisted": allow_ok,
        "allowlistReason": allow_reason,
        "connected": True,
        "connectionId": conn["id"],
        "gmailAddress": conn["gmailAddress"],
        "consent": _format_consent_payload(consent),
        "job": _format_job_payload(job),
        "storageBudgetBytes": STORAGE_BUDGET_BYTES,
        "retentionDays": RETENTION_DAYS,
        "pilotLimit": PILOT_MESSAGE_LIMIT,
    }


def record_or_withdraw_consent(
    user_ctx: CyclopsSessionContext,
    *,
    accept: bool,
    withdraw: bool = False,
    delete_existing_data: bool = False,
    full_mailbox_confirmed: bool = False,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
) -> Dict[str, Any]:
    conn = database.get_gmail_connection(user_ctx.user_id)
    if not conn:
        raise GmailIntegrationError(
            "not_connected",
            "No Gmail account is connected to this Cyclops profile.",
            http_status=status.HTTP_404_NOT_FOUND,
        )

    if withdraw:
        gmail_ingestion_db.withdraw_consent(user_ctx.user_id, conn["id"])
        # Unconditionally fence active workers and purge all imported metadata & checkpoints on consent withdrawal
        counts = gmail_ingestion_db.delete_imported_data_and_fence_workers(user_ctx.user_id, include_consents=False)

        _record_gmail_audit(
            user_id=user_ctx.user_id,
            event_type="GMAIL_INGESTION_CONSENT_WITHDRAWN",
            audit_status="SUCCESS",
            details={"deleted_data": True, **counts},
            tx_id=user_ctx.transaction_id,
            ip_address=ip_address,
            user_agent=user_agent,
        )
        return get_ingestion_status(user_ctx)

    if not accept:
        raise GmailIntegrationError(
            "consent_required",
            "Explicit metadata analysis consent is required before enabling ingestion.",
            http_status=status.HTTP_400_BAD_REQUEST,
        )

    if not gmail_service.is_connection_scope_metadata_only(conn):
        gmail_service.invalidate_gmail_access_and_mark_reauth(
            user_ctx,
            reason="scope_upgrade_required",
            error_code="legacy_scope_rejected",
        )
        raise GmailIntegrationError(
            "reauth_required",
            "This Gmail connection uses legacy permissions. Please disconnect and reconnect with gmail.metadata.",
            http_status=status.HTTP_401_UNAUTHORIZED,
            reauth_required=True,
        )

    enc_ok, enc_err = validate_metadata_encryption_configured()
    if not enc_ok:
        raise GmailIntegrationError(
            "ingestion_unconfigured",
            enc_err or "Gmail metadata encryption is not configured.",
            http_status=status.HTTP_503_SERVICE_UNAVAILABLE,
        )

    allow_ok, allow_reason = _check_allowlist(conn["gmailAddress"])
    if not allow_ok:
        raise GmailIntegrationError(
            "pilot_restricted",
            allow_reason or "Mailbox ingestion is restricted to the allowlisted pilot account.",
            http_status=status.HTTP_403_FORBIDDEN,
        )

    pilot_tier = "full_mailbox_confirmed" if full_mailbox_confirmed else f"developer_pilot_{PILOT_MESSAGE_LIMIT}"
    gmail_ingestion_db.upsert_consent(
        user_id=user_ctx.user_id,
        connection_id=conn["id"],
        gmail_address=conn["gmailAddress"],
        consent_version=CONSENT_VERSION,
        approved_scope=APPROVED_SCOPE,
        pilot_tier=pilot_tier,
        full_mailbox_confirmed=full_mailbox_confirmed,
        retention_days=RETENTION_DAYS,
    )
    _record_gmail_audit(
        user_id=user_ctx.user_id,
        event_type="GMAIL_INGESTION_CONSENT_GRANTED",
        audit_status="SUCCESS",
        details={"consent_version": CONSENT_VERSION, "full_mailbox_confirmed": bool(full_mailbox_confirmed)},
        tx_id=user_ctx.transaction_id,
        ip_address=ip_address,
        user_agent=user_agent,
    )
    return get_ingestion_status(user_ctx)


def _require_ready_for_ingestion(user_ctx: CyclopsSessionContext) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    enc_ok, enc_err = validate_metadata_encryption_configured()
    if not enc_ok:
        raise GmailIntegrationError(
            "ingestion_unconfigured",
            enc_err or "Gmail metadata encryption key is not configured.",
            http_status=status.HTTP_503_SERVICE_UNAVAILABLE,
        )

    conn = database.get_gmail_connection(user_ctx.user_id)
    if not conn:
        raise GmailIntegrationError(
            "not_connected",
            "Connect your Gmail account before starting mailbox analysis.",
            http_status=status.HTTP_404_NOT_FOUND,
        )
    if conn.get("reauthRequired") or conn.get("status") == "reauth_required":
        raise GmailIntegrationError(
            "reauth_required",
            "Gmail authorisation has expired or been revoked. Please reconnect Gmail.",
            http_status=status.HTTP_401_UNAUTHORIZED,
            reauth_required=True,
        )
    if not gmail_service.is_connection_scope_metadata_only(conn):
        gmail_service.invalidate_gmail_access_and_mark_reauth(
            user_ctx,
            reason="scope_upgrade_required",
            error_code="legacy_scope_rejected",
        )
        raise GmailIntegrationError(
            "reauth_required",
            "This Gmail connection uses legacy permissions. Please disconnect and reconnect with gmail.metadata.",
            http_status=status.HTTP_401_UNAUTHORIZED,
            reauth_required=True,
        )

    allow_ok, allow_reason = _check_allowlist(conn["gmailAddress"])
    if not allow_ok:
        raise GmailIntegrationError(
            "pilot_restricted",
            allow_reason or "Mailbox ingestion is restricted to the allowlisted pilot account.",
            http_status=status.HTTP_403_FORBIDDEN,
        )

    consent = gmail_ingestion_db.get_consent(user_ctx.user_id, conn["id"])
    if (
        not consent
        or not consent.get("isActive")
        or consent.get("withdrawnAt") is not None
        or consent.get("approvedScope") != APPROVED_SCOPE
    ):
        raise GmailIntegrationError(
            "consent_required",
            "Explicit mailbox metadata analysis consent is required (or was withdrawn).",
            http_status=status.HTTP_403_FORBIDDEN,
        )

    return conn, consent


def start_ingestion_job(
    user_ctx: CyclopsSessionContext,
    *,
    full_mailbox_confirmed: bool = False,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
) -> Dict[str, Any]:
    conn, consent = _require_ready_for_ingestion(user_ctx)
    effective_full = bool(full_mailbox_confirmed and consent.get("fullMailboxConfirmed"))

    stored_count = gmail_ingestion_db.count_stored_metadata_for_connection(user_ctx.user_id, conn["id"])
    if not effective_full and stored_count >= PILOT_MESSAGE_LIMIT:
        raise GmailIntegrationError(
            "pilot_limit_reached",
            f"The {PILOT_MESSAGE_LIMIT}-message developer pilot limit has been reached. Explicit full-mailbox confirmation is required to ingest additional messages.",
            http_status=status.HTTP_403_FORBIDDEN,
        )

    existing = gmail_ingestion_db.get_latest_job(user_ctx.user_id, conn["id"])
    if existing and existing["status"] in ("queued", "running", "paused", "rate_limited", "interrupted", "reauth_required"):
        if existing["status"] in ("paused", "rate_limited", "interrupted", "reauth_required"):
            gmail_ingestion_db.transition_job_control(
                job_id=existing["id"],
                user_id=user_ctx.user_id,
                target_status="queued",
                allowed_from=("paused", "rate_limited", "interrupted", "reauth_required"),
            )
        return get_ingestion_status(user_ctx)

    gmail_ingestion_db.create_job(
        user_id=user_ctx.user_id,
        connection_id=conn["id"],
        consent_id=consent["id"],
        gmail_address=conn["gmailAddress"],
        pilot_limit=PILOT_MESSAGE_LIMIT,
        full_mailbox_approved=effective_full,
    )
    _record_gmail_audit(
        user_id=user_ctx.user_id,
        event_type="GMAIL_INGESTION_JOB_STARTED",
        audit_status="SUCCESS",
        details={"pilot_limit": PILOT_MESSAGE_LIMIT, "full_mailbox": effective_full},
        tx_id=user_ctx.transaction_id,
        ip_address=ip_address,
        user_agent=user_agent,
    )
    return get_ingestion_status(user_ctx)


def pause_ingestion_job(user_ctx: CyclopsSessionContext) -> Dict[str, Any]:
    conn = database.get_gmail_connection(user_ctx.user_id)
    if not conn:
        raise GmailIntegrationError("not_connected", "No Gmail connection found.", http_status=404)
    latest = gmail_ingestion_db.get_latest_job(user_ctx.user_id, conn["id"])
    if latest and latest["status"] in ("queued", "running", "rate_limited", "interrupted"):
        gmail_ingestion_db.transition_job_control(
            job_id=latest["id"],
            user_id=user_ctx.user_id,
            target_status="paused",
            allowed_from=("queued", "running", "rate_limited", "interrupted"),
        )
    return get_ingestion_status(user_ctx)


def resume_ingestion_job(user_ctx: CyclopsSessionContext) -> Dict[str, Any]:
    conn, _consent = _require_ready_for_ingestion(user_ctx)
    latest = gmail_ingestion_db.get_latest_job(user_ctx.user_id, conn["id"])
    if not latest:
        raise GmailIntegrationError("no_job", "No mailbox analysis job exists to resume.", http_status=404)
    if latest["status"] in ("paused", "rate_limited", "interrupted", "reauth_required"):
        gmail_ingestion_db.transition_job_control(
            job_id=latest["id"],
            user_id=user_ctx.user_id,
            target_status="queued",
            allowed_from=("paused", "rate_limited", "interrupted", "reauth_required"),
        )
    return get_ingestion_status(user_ctx)


def cancel_ingestion_job(user_ctx: CyclopsSessionContext) -> Dict[str, Any]:
    conn = database.get_gmail_connection(user_ctx.user_id)
    if not conn:
        raise GmailIntegrationError("not_connected", "No Gmail connection found.", http_status=404)
    latest = gmail_ingestion_db.get_latest_job(user_ctx.user_id, conn["id"])
    if latest and latest["status"] in ("not_started", "queued", "running", "paused", "rate_limited", "interrupted", "reauth_required"):
        gmail_ingestion_db.transition_job_control(
            job_id=latest["id"],
            user_id=user_ctx.user_id,
            target_status="cancelled",
            allowed_from=("not_started", "queued", "running", "paused", "rate_limited", "interrupted", "reauth_required"),
        )
    return get_ingestion_status(user_ctx)


def delete_imported_gmail_data(
    user_ctx: CyclopsSessionContext,
    *,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
) -> Dict[str, Any]:
    """Deletes all imported metadata & checkpoints while preserving Gmail OAuth connection."""
    counts = gmail_ingestion_db.delete_imported_data_and_fence_workers(user_ctx.user_id, include_consents=False)
    _record_gmail_audit(
        user_id=user_ctx.user_id,
        event_type="GMAIL_IMPORTED_DATA_DELETED",
        audit_status="SUCCESS",
        details=counts,
        tx_id=user_ctx.transaction_id,
        ip_address=ip_address,
        user_agent=user_agent,
    )
    status_payload = get_ingestion_status(user_ctx)
    status_payload["deletionSummary"] = counts
    return status_payload


def _parse_google_error_reason(res: httpx.Response) -> Tuple[str, str]:
    try:
        payload = res.json()
        err_obj = payload.get("error") or {}
        if isinstance(err_obj, dict):
            errors = err_obj.get("errors") or []
            reason = str(errors[0].get("reason") or "") if errors and isinstance(errors[0], dict) else ""
            msg = str(err_obj.get("message") or "")
            return reason.lower(), msg
    except Exception:
        pass
    return "", ""


def _compute_backoff_seconds(res: Optional[httpx.Response], attempt: int = 1) -> float:
    if res is not None:
        ra = res.headers.get("Retry-After")
        if ra and ra.isdigit():
            return min(120.0, max(1.0, float(int(ra))))
    base = min(60.0, 2.0 ** min(attempt, 5))
    jitter = random.uniform(0.2, 1.5)
    return base + jitter


async def _gmail_get(
    client: httpx.AsyncClient,
    user_ctx: CyclopsSessionContext,
    access_token: str,
    path: str,
    params: Any = None,
) -> Tuple[httpx.Response, str]:
    url = f"{GMAIL_API_BASE}{path}"
    res = await client.get(url, headers={"Authorization": f"Bearer {access_token}"}, params=params)
    if res.status_code == 401:
        new_token, _conn = await get_valid_access_token_and_connection(user_ctx, force_refresh=True)
        res = await client.get(url, headers={"Authorization": f"Bearer {new_token}"}, params=params)
        return res, new_token
    return res, access_token


async def run_bounded_ingestion_step(
    user_ctx: CyclopsSessionContext,
    *,
    client: Optional[httpx.AsyncClient] = None,
) -> Dict[str, Any]:
    """
    Executes ONE bounded, resumable ingestion unit (<=10s, <=20 messages, <=3 concurrent
    Gmail API calls) under an atomic worker lease with monotonic fencing epoch.
    Never holds database transactions open while waiting on Google HTTP requests.
    """
    conn, consent = await run_in_threadpool(_require_ready_for_ingestion, user_ctx)
    job = await run_in_threadpool(gmail_ingestion_db.get_latest_job, user_ctx.user_id, conn["id"])
    if not job:
        raise GmailIntegrationError("no_job", "No active mailbox analysis job. Click Start Analysis first.", http_status=404)

    if job["status"] in ("completed", "cancelled", "paused", "failed"):
        return await run_in_threadpool(get_ingestion_status, user_ctx)

    if job["status"] == "rate_limited" and job.get("retryAfterAt") and job["retryAfterAt"] > time.time():
        return await run_in_threadpool(get_ingestion_status, user_ctx)

    claimed = await run_in_threadpool(gmail_ingestion_db.claim_job_lease, job["id"], user_ctx.user_id, LEASE_SECONDS)
    if not claimed:
        # Another tab/worker holds an active lease or job state changed concurrently
        return await run_in_threadpool(get_ingestion_status, user_ctx)

    lease_token = claimed["leaseToken"]
    lease_epoch = claimed["leaseEpoch"]
    step_deadline = time.monotonic() + STEP_TIME_BUDGET_SECONDS
    http_client = client or _get_http_client()
    norm_uid = _normalize_id_for_comparison(user_ctx.user_id) or user_ctx.user_id

    try:
        access_token, latest_conn = await get_valid_access_token_and_connection(user_ctx)

        # 1. Verify profile identity & fetch approximate count / history cursor on first step
        if claimed.get("estimatedMailboxTotal") is None or not claimed.get("latestHistoryId"):
            prof_res, access_token = await _gmail_get(
                http_client,
                user_ctx,
                access_token,
                "/profile",
                params={"fields": "emailAddress,messagesTotal,historyId"},
            )
            if prof_res.status_code == 401:
                invalidate_gmail_access_and_mark_reauth(user_ctx, "gmail_unauthorized", "unauthorized")
                await run_in_threadpool(
                    gmail_ingestion_db.update_job_after_step,
                    job_id=claimed["id"],
                    user_id=user_ctx.user_id,
                    lease_token=lease_token,
                    lease_epoch=lease_epoch,
                    new_status="reauth_required",
                    last_error_code="reauth_required",
                    last_error_message="Gmail authorisation expired. Please reconnect Gmail.",
                )
                return await run_in_threadpool(get_ingestion_status, user_ctx)

            if prof_res.status_code == 200:
                prof_json = prof_res.json()
                live_addr = str(prof_json.get("emailAddress") or "").strip().lower()
                if live_addr and live_addr != latest_conn["gmailAddress"].strip().lower():
                    invalidate_gmail_access_and_mark_reauth(user_ctx, "account_mismatch", "account_mismatch")
                    await run_in_threadpool(
                        gmail_ingestion_db.update_job_after_step,
                        job_id=claimed["id"],
                        user_id=user_ctx.user_id,
                        lease_token=lease_token,
                        lease_epoch=lease_epoch,
                        new_status="reauth_required",
                        last_error_code="account_mismatch",
                        last_error_message="Connected Gmail address does not match original connection.",
                    )
                    return await run_in_threadpool(get_ingestion_status, user_ctx)
                est_total = prof_json.get("messagesTotal")
                hist_id = str(prof_json.get("historyId") or "") or None
            else:
                est_total = None
                hist_id = None
        else:
            est_total = claimed.get("estimatedMailboxTotal")
            hist_id = claimed.get("latestHistoryId")

        # 2. Check pilot/full limit against true persisted metadata count (prevents multi-job/restart bypass)
        effective_limit = None if (claimed["fullMailboxApproved"] and consent.get("fullMailboxConfirmed")) else claimed["pilotLimit"]
        if effective_limit is not None:
            stored_count = await run_in_threadpool(
                gmail_ingestion_db.count_stored_metadata_for_connection,
                user_ctx.user_id,
                conn["id"],
            )
            remaining_quota = max(0, effective_limit - stored_count)
        else:
            remaining_quota = PROCESSING_BATCH_SIZE

        if effective_limit is not None and remaining_quota <= 0:
            await run_in_threadpool(
                gmail_ingestion_db.update_job_after_step,
                job_id=claimed["id"],
                user_id=user_ctx.user_id,
                lease_token=lease_token,
                lease_epoch=lease_epoch,
                new_status="completed",
                completed=True,
            )
            return await run_in_threadpool(get_ingestion_status, user_ctx)

        # 3. Discovery page (if pending queue is smaller than batch & discovery not yet done)
        pending_ids = await run_in_threadpool(
            gmail_ingestion_db.fetch_pending_checkpoint_batch,
            claimed["id"],
            user_ctx.user_id,
            min(PROCESSING_BATCH_SIZE, remaining_quota if effective_limit is not None else PROCESSING_BATCH_SIZE),
        )

        if not pending_ids and not claimed["discoveryCompleted"] and time.monotonic() < step_deadline:
            raw_page_token: Optional[str] = None
            if claimed.get("nextPageTokenEncrypted"):
                raw_page_token = decrypt_metadata_json(
                    claimed["nextPageTokenEncrypted"],
                    user_id=norm_uid,
                    connection_id=conn["id"],
                    record_id=claimed["id"],
                    purpose="page_token",
                )

            list_params: Dict[str, Any] = {
                "includeSpamTrash": "true",
                "maxResults": DISCOVERY_PAGE_SIZE,
                "fields": "messages(id,threadId),nextPageToken",
            }
            if raw_page_token:
                list_params["pageToken"] = raw_page_token

            list_res, access_token = await _gmail_get(
                http_client, user_ctx, access_token, "/messages", params=list_params
            )

            if list_res.status_code in (400, 410) and raw_page_token:
                # Expired or invalid Gmail pagination token -> reset page token safely & deduplicate
                await run_in_threadpool(
                    gmail_ingestion_db.reset_discovery_pagination,
                    job_id=claimed["id"],
                    user_id=user_ctx.user_id,
                    lease_token=lease_token,
                    lease_epoch=lease_epoch,
                )
                await run_in_threadpool(
                    gmail_ingestion_db.update_job_after_step,
                    job_id=claimed["id"],
                    user_id=user_ctx.user_id,
                    lease_token=lease_token,
                    lease_epoch=lease_epoch,
                    new_status="queued",
                    last_error_code="page_token_reset",
                )
                return await run_in_threadpool(get_ingestion_status, user_ctx)

            if list_res.status_code == 429 or (
                list_res.status_code == 403 and "ratelimit" in _parse_google_error_reason(list_res)[0]
            ):
                delay = _compute_backoff_seconds(list_res)
                await run_in_threadpool(
                    gmail_ingestion_db.update_job_after_step,
                    job_id=claimed["id"],
                    user_id=user_ctx.user_id,
                    lease_token=lease_token,
                    lease_epoch=lease_epoch,
                    new_status="rate_limited",
                    retry_after_at=time.time() + delay,
                    last_error_code="rate_limited",
                    last_error_message="Gmail API rate limit reached; paused briefly before retrying.",
                )
                return await run_in_threadpool(get_ingestion_status, user_ctx)

            if list_res.status_code in (401, 403):
                invalidate_gmail_access_and_mark_reauth(user_ctx, "insufficient_permissions", "reauth_required")
                await run_in_threadpool(
                    gmail_ingestion_db.update_job_after_step,
                    job_id=claimed["id"],
                    user_id=user_ctx.user_id,
                    lease_token=lease_token,
                    lease_epoch=lease_epoch,
                    new_status="reauth_required",
                    last_error_code="reauth_required",
                    last_error_message="Gmail authorisation failed or insufficient permissions.",
                )
                return await run_in_threadpool(get_ingestion_status, user_ctx)

            if list_res.status_code >= 500:
                delay = _compute_backoff_seconds(list_res)
                await run_in_threadpool(
                    gmail_ingestion_db.update_job_after_step,
                    job_id=claimed["id"],
                    user_id=user_ctx.user_id,
                    lease_token=lease_token,
                    lease_epoch=lease_epoch,
                    new_status="interrupted",
                    retry_after_at=time.time() + delay,
                    last_error_code=f"upstream_{list_res.status_code}",
                    last_error_message="Temporary Google service error; progress checkpointed.",
                )
                return await run_in_threadpool(get_ingestion_status, user_ctx)

            list_json = list_res.json()
            discovered_msgs = list_json.get("messages") or []
            next_tok = list_json.get("nextPageToken")
            enc_next_tok = (
                encrypt_metadata_json(
                    str(next_tok),
                    user_id=norm_uid,
                    connection_id=conn["id"],
                    record_id=claimed["id"],
                    purpose="page_token",
                )
                if next_tok
                else None
            )
            disc_done = next_tok is None

            await run_in_threadpool(
                gmail_ingestion_db.record_discovered_messages,
                job_id=claimed["id"],
                user_id=user_ctx.user_id,
                connection_id=conn["id"],
                lease_token=lease_token,
                lease_epoch=lease_epoch,
                messages=discovered_msgs,
                next_page_token_encrypted=enc_next_tok,
                discovery_completed=disc_done,
                estimated_total=est_total,
                latest_history_id=hist_id,
                retention_days=int(consent.get("retentionDays") or RETENTION_DAYS),
            )

            pending_ids = await run_in_threadpool(
                gmail_ingestion_db.fetch_pending_checkpoint_batch,
                claimed["id"],
                user_ctx.user_id,
                min(PROCESSING_BATCH_SIZE, remaining_quota if effective_limit is not None else PROCESSING_BATCH_SIZE),
            )
            claimed["discoveryCompleted"] = disc_done

        # 4. If nothing pending and discovery completed -> job is done!
        if not pending_ids and claimed["discoveryCompleted"]:
            await run_in_threadpool(
                gmail_ingestion_db.update_job_after_step,
                job_id=claimed["id"],
                user_id=user_ctx.user_id,
                lease_token=lease_token,
                lease_epoch=lease_epoch,
                new_status="completed",
                completed=True,
            )
            return await run_in_threadpool(get_ingestion_status, user_ctx)

        # 5. Fetch metadata for pending batch with max 3 concurrent Gmail API requests
        semaphore = asyncio.Semaphore(MAX_CONCURRENT_REQUESTS)
        meta_params: List[Tuple[str, str]] = [
            ("format", "metadata"),
            ("fields", "id,threadId,internalDate,labelIds,payload(headers)"),
        ] + [("metadataHeaders", h) for h in METADATA_HEADERS_ALLOWLIST]

        async def _fetch_one(msg_id: str) -> Tuple[str, Optional[httpx.Response], Optional[Exception]]:
            if time.monotonic() >= step_deadline:
                return msg_id, None, TimeoutError("step_budget_reached")
            async with semaphore:
                try:
                    r, _ = await _gmail_get(
                        http_client, user_ctx, access_token, f"/messages/{msg_id}", params=meta_params
                    )
                    return msg_id, r, None
                except Exception as exc:
                    return msg_id, None, exc

        results = await asyncio.gather(*(_fetch_one(mid) for mid in pending_ids))

        processed_records: List[Dict[str, Any]] = []
        skipped_ids: List[Tuple[str, str]] = []
        failed_items: List[Tuple[str, str]] = []
        hit_rate_limit_res: Optional[httpx.Response] = None
        hit_auth_failure = False

        expires_at = time.time() + (min(30, int(consent.get("retentionDays") or RETENTION_DAYS)) * 86400)

        for msg_id, res, err in results:
            if err is not None:
                if isinstance(err, TimeoutError):
                    continue  # leave pending for next step
                failed_items.append((msg_id, type(err).__name__))
                continue
            if res is None:
                continue

            if res.status_code in (404, 410):
                skipped_ids.append((msg_id, "deleted_upstream"))
                continue

            if res.status_code == 429 or (
                res.status_code == 403 and "ratelimit" in _parse_google_error_reason(res)[0]
            ):
                hit_rate_limit_res = res
                continue  # leave pending

            if res.status_code in (401, 403):
                hit_auth_failure = True
                break

            if res.status_code >= 500:
                failed_items.append((msg_id, f"http_{res.status_code}"))
                continue

            if res.status_code != 200:
                failed_items.append((msg_id, f"http_{res.status_code}"))
                continue

            try:
                parsed = extract_gmail_message_metadata(res.json(), account_email=latest_conn["gmailAddress"])
                if parsed["isDraft"]:
                    skipped_ids.append((msg_id, "skipped"))
                    continue

                sensitive_payload = {
                    "senderEmail": parsed["senderEmail"],
                    "senderDomain": parsed["senderDomain"],
                    "toEmails": parsed["toEmails"],
                    "ccEmails": parsed["ccEmails"],
                    "recipientEmails": parsed["recipientEmails"],
                    "replyToEmails": parsed["replyToEmails"],
                    "systemLabels": parsed["systemLabels"],
                    "customLabels": parsed["customLabels"],
                    "addressedToAlias": parsed["addressedToAlias"],
                }
                serialized = json.dumps(sensitive_payload, separators=(",", ":"), sort_keys=True)
                encrypted_blob = encrypt_metadata_json(
                    serialized,
                    user_id=norm_uid,
                    connection_id=conn["id"],
                    record_id=parsed["gmailMessageId"],
                    purpose="message_metadata",
                )
                sender_key_id = (
                    compute_tenant_lookup_id(
                        parsed["senderEmail"],
                        user_id=norm_uid,
                        connection_id=conn["id"],
                        namespace="sender_email",
                    )
                    if parsed["senderEmail"]
                    else ""
                )
                domain_key_id = (
                    compute_tenant_lookup_id(
                        parsed["senderDomain"],
                        user_id=norm_uid,
                        connection_id=conn["id"],
                        namespace="sender_domain",
                    )
                    if parsed["senderDomain"]
                    else ""
                )

                processed_records.append({
                    "gmailMessageId": parsed["gmailMessageId"],
                    "gmailThreadId": parsed["gmailThreadId"],
                    "internalTimestamp": parsed["internalTimestamp"],
                    "direction": parsed["direction"],
                    "isSpam": parsed["isSpam"],
                    "isTrash": parsed["isTrash"],
                    "isUnread": parsed["isUnread"],
                    "spfResult": parsed["spfResult"],
                    "dkimResult": parsed["dkimResult"],
                    "dmarcResult": parsed["dmarcResult"],
                    "authTrustStatus": parsed["authTrustStatus"],
                    "recipientCount": parsed["recipientCount"],
                    "senderKeyId": sender_key_id,
                    "senderDomainKeyId": domain_key_id,
                    "encryptedMetadata": encrypted_blob,
                    "payloadBytes": len(encrypted_blob.encode("utf-8")),
                    "expiresAt": expires_at,
                })
            except Exception as parse_exc:
                logger.warning("Metadata extraction failed for message: err=%s", type(parse_exc).__name__)
                failed_items.append((msg_id, "parse_error"))

        if hit_auth_failure:
            invalidate_gmail_access_and_mark_reauth(user_ctx, "gmail_unauthorized", "reauth_required")
            await run_in_threadpool(
                gmail_ingestion_db.update_job_after_step,
                job_id=claimed["id"],
                user_id=user_ctx.user_id,
                lease_token=lease_token,
                lease_epoch=lease_epoch,
                new_status="reauth_required",
                last_error_code="reauth_required",
                last_error_message="Gmail authorisation expired or was revoked. Please reconnect Gmail.",
            )
            return await run_in_threadpool(get_ingestion_status, user_ctx)

        # 6. Persist committed batch atomically under lease & consent check
        if processed_records or skipped_ids or failed_items:
            try:
                deltas = await run_in_threadpool(
                    gmail_ingestion_db.commit_processed_batch,
                    job_id=claimed["id"],
                    user_id=user_ctx.user_id,
                    connection_id=conn["id"],
                    lease_token=lease_token,
                    lease_epoch=lease_epoch,
                    processed_records=processed_records,
                    skipped_ids=skipped_ids,
                    failed_items=failed_items,
                    storage_budget_bytes=STORAGE_BUDGET_BYTES,
                )
            except ValueError as budget_exc:
                await run_in_threadpool(
                    gmail_ingestion_db.update_job_after_step,
                    job_id=claimed["id"],
                    user_id=user_ctx.user_id,
                    lease_token=lease_token,
                    lease_epoch=lease_epoch,
                    new_status="failed",
                    last_error_code="storage_budget_exceeded",
                    last_error_message=str(budget_exc),
                )
                return await run_in_threadpool(get_ingestion_status, user_ctx)
        else:
            deltas = {"processed": 0, "skipped": 0, "failed": 0}

        if hit_rate_limit_res is not None:
            delay = _compute_backoff_seconds(hit_rate_limit_res)
            await run_in_threadpool(
                gmail_ingestion_db.update_job_after_step,
                job_id=claimed["id"],
                user_id=user_ctx.user_id,
                lease_token=lease_token,
                lease_epoch=lease_epoch,
                new_status="rate_limited",
                retry_after_at=time.time() + delay,
                last_error_code="rate_limited",
                last_error_message="Gmail API rate limit reached; paused briefly before retrying.",
            )
            return await run_in_threadpool(get_ingestion_status, user_ctx)

        if effective_limit is not None:
            post_stored_count = await run_in_threadpool(
                gmail_ingestion_db.count_stored_metadata_for_connection,
                user_ctx.user_id,
                conn["id"],
            )
            reached_pilot_cap = post_stored_count >= effective_limit
        else:
            reached_pilot_cap = False
        still_pending = await run_in_threadpool(
            gmail_ingestion_db.fetch_pending_checkpoint_batch, claimed["id"], user_ctx.user_id, 1
        )
        done = reached_pilot_cap or (claimed["discoveryCompleted"] and len(still_pending) == 0)

        await run_in_threadpool(
            gmail_ingestion_db.update_job_after_step,
            job_id=claimed["id"],
            user_id=user_ctx.user_id,
            lease_token=lease_token,
            lease_epoch=lease_epoch,
            new_status="completed" if done else "queued",
            completed=done,
        )
        return await run_in_threadpool(get_ingestion_status, user_ctx)

    except PermissionError:
        # Lease was fenced (cancelled/paused/deleted/withdrawn mid-flight) -> exit cleanly without overwriting
        return await run_in_threadpool(get_ingestion_status, user_ctx)
    except GmailIntegrationError as exc:
        new_st = "reauth_required" if exc.reauth_required else "interrupted"
        await run_in_threadpool(
            gmail_ingestion_db.update_job_after_step,
            job_id=claimed["id"],
            user_id=user_ctx.user_id,
            lease_token=lease_token,
            lease_epoch=lease_epoch,
            new_status=new_st,
            last_error_code=exc.code,
            last_error_message=exc.message,
        )
        raise
    except (httpx.TimeoutException, httpx.TransportError):
        await run_in_threadpool(
            gmail_ingestion_db.update_job_after_step,
            job_id=claimed["id"],
            user_id=user_ctx.user_id,
            lease_token=lease_token,
            lease_epoch=lease_epoch,
            new_status="interrupted",
            retry_after_at=time.time() + 3.0,
            last_error_code="network_timeout",
            last_error_message="Network error reaching Gmail API; checkpoint saved for resume.",
        )
        return await run_in_threadpool(get_ingestion_status, user_ctx)
    except Exception as exc:
        logger.error("Unexpected ingestion step failure: err=%s", type(exc).__name__, exc_info=True)
        await run_in_threadpool(
            gmail_ingestion_db.update_job_after_step,
            job_id=claimed["id"],
            user_id=user_ctx.user_id,
            lease_token=lease_token,
            lease_epoch=lease_epoch,
            new_status="interrupted",
            retry_after_at=time.time() + 5.0,
            last_error_code="unexpected_error",
            last_error_message="Ingestion step interrupted; checkpoint preserved.",
        )
        return await run_in_threadpool(get_ingestion_status, user_ctx)
