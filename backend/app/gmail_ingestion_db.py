"""
Database Persistence Adapter for Resumable Gmail Metadata Ingestion.

Supports both PostgreSQL (Supabase production/staging via pooled connections)
and SQLite (local development and unit testing) with identical semantics:
- Explicit consent tracking & withdrawal enforcement
- Atomic worker leases with expiration & monotonic fencing epochs
- Deduplicated discovery checkpoints (`UNIQUE (connection_id, gmail_message_id)`)
- Idempotent encrypted metadata upserts with 30-day retention expiration
- Storage budget checks and lease-fenced batch commits preventing late writes
  after cancellation, consent withdrawal, deletion, or disconnection
"""
import time
import uuid
import secrets
from typing import Any, Dict, List, Optional

from app import database
from app import postgres_database


def _pg_uid(user_id: str) -> str:
    return str(postgres_database.normalize_uuid(user_id) or user_id)


def _row_to_consent_pg(r: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "id": str(r["id"]),
        "userId": str(r["user_id"]),
        "connectionId": str(r["connection_id"]),
        "gmailAddress": r["gmail_address"],
        "consentVersion": r["consent_version"],
        "approvedScope": r["approved_scope"],
        "pilotTier": r["pilot_tier"],
        "fullMailboxConfirmed": bool(r["full_mailbox_confirmed"]),
        "retentionDays": int(r["retention_days"]),
        "isActive": bool(r["is_active"]),
        "grantedAt": postgres_database._dt_to_ts(r.get("granted_at")),
        "withdrawnAt": postgres_database._dt_to_ts(r.get("withdrawn_at")),
        "createdAt": postgres_database._dt_to_ts(r.get("created_at")),
        "updatedAt": postgres_database._dt_to_ts(r.get("updated_at")),
    }


def _row_to_consent_sqlite(r: Any) -> Dict[str, Any]:
    return {
        "id": r["id"],
        "userId": r["user_id"],
        "connectionId": r["connection_id"],
        "gmailAddress": r["gmail_address"],
        "consentVersion": r["consent_version"],
        "approvedScope": r["approved_scope"],
        "pilotTier": r["pilot_tier"],
        "fullMailboxConfirmed": bool(r["full_mailbox_confirmed"]),
        "retentionDays": int(r["retention_days"]),
        "isActive": bool(r["is_active"]),
        "grantedAt": r["granted_at"],
        "withdrawnAt": r["withdrawn_at"],
        "createdAt": r["created_at"],
        "updatedAt": r["updated_at"],
    }


def _row_to_job_pg(r: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "id": str(r["id"]),
        "userId": str(r["user_id"]),
        "connectionId": str(r["connection_id"]),
        "consentId": str(r["consent_id"]),
        "gmailAddress": r["gmail_address"],
        "status": r["status"],
        "pilotLimit": int(r["pilot_limit"]),
        "fullMailboxApproved": bool(r["full_mailbox_approved"]),
        "estimatedMailboxTotal": r.get("estimated_mailbox_total"),
        "latestHistoryId": r.get("latest_history_id"),
        "nextPageTokenEncrypted": r.get("next_page_token_encrypted"),
        "discoveryCompleted": bool(r["discovery_completed"]),
        "uniqueDiscoveredCount": int(r["unique_discovered_count"]),
        "processedCount": int(r["processed_count"]),
        "skippedCount": int(r["skipped_count"]),
        "failedCount": int(r["failed_count"]),
        "storageBytesUsed": int(r["storage_bytes_used"]),
        "retryAfterAt": postgres_database._dt_to_ts(r.get("retry_after_at")),
        "lastCheckpointAt": postgres_database._dt_to_ts(r.get("last_checkpoint_at")),
        "leaseToken": r.get("lease_token"),
        "leaseExpiresAt": postgres_database._dt_to_ts(r.get("lease_expires_at")),
        "leaseEpoch": int(r["lease_epoch"]),
        "lastErrorCode": r.get("last_error_code"),
        "lastErrorMessage": r.get("last_error_message"),
        "startedAt": postgres_database._dt_to_ts(r.get("started_at")),
        "completedAt": postgres_database._dt_to_ts(r.get("completed_at")),
        "cancelledAt": postgres_database._dt_to_ts(r.get("cancelled_at")),
        "createdAt": postgres_database._dt_to_ts(r.get("created_at")),
        "updatedAt": postgres_database._dt_to_ts(r.get("updated_at")),
    }


def _row_to_job_sqlite(r: Any) -> Dict[str, Any]:
    return {
        "id": r["id"],
        "userId": r["user_id"],
        "connectionId": r["connection_id"],
        "consentId": r["consent_id"],
        "gmailAddress": r["gmail_address"],
        "status": r["status"],
        "pilotLimit": int(r["pilot_limit"]),
        "fullMailboxApproved": bool(r["full_mailbox_approved"]),
        "estimatedMailboxTotal": r["estimated_mailbox_total"],
        "latestHistoryId": r["latest_history_id"],
        "nextPageTokenEncrypted": r["next_page_token_encrypted"],
        "discoveryCompleted": bool(r["discovery_completed"]),
        "uniqueDiscoveredCount": int(r["unique_discovered_count"]),
        "processedCount": int(r["processed_count"]),
        "skippedCount": int(r["skipped_count"]),
        "failedCount": int(r["failed_count"]),
        "storageBytesUsed": int(r["storage_bytes_used"]),
        "retryAfterAt": r["retry_after_at"],
        "lastCheckpointAt": r["last_checkpoint_at"],
        "leaseToken": r["lease_token"],
        "leaseExpiresAt": r["lease_expires_at"],
        "leaseEpoch": int(r["lease_epoch"]),
        "lastErrorCode": r["last_error_code"],
        "lastErrorMessage": r["last_error_message"],
        "startedAt": r["started_at"],
        "completedAt": r["completed_at"],
        "cancelledAt": r["cancelled_at"],
        "createdAt": r["created_at"],
        "updatedAt": r["updated_at"],
    }


def get_consent(user_id: str, connection_id: str) -> Optional[Dict[str, Any]]:
    if database.use_postgres():
        uid = _pg_uid(user_id)
        with postgres_database.get_pg_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT * FROM public.gmail_ingestion_consents
                    WHERE user_id = %s AND connection_id = %s LIMIT 1;
                    """,
                    (uid, connection_id),
                )
                row = cur.fetchone()
                return _row_to_consent_pg(row) if row else None
    with database._db_lock:
        with database.get_db_connection() as conn:
            row = conn.execute(
                """
                SELECT * FROM gmail_ingestion_consents
                WHERE user_id = ? AND connection_id = ? LIMIT 1
                """,
                (user_id, connection_id),
            ).fetchone()
            return _row_to_consent_sqlite(row) if row else None


def upsert_consent(
    *,
    user_id: str,
    connection_id: str,
    gmail_address: str,
    consent_version: str,
    approved_scope: str,
    pilot_tier: str,
    full_mailbox_confirmed: bool,
    retention_days: int,
) -> Dict[str, Any]:
    now = time.time()
    cid = str(uuid.uuid4())
    if database.use_postgres():
        uid = _pg_uid(user_id)
        now_dt = postgres_database._ts_to_dt(now)
        with postgres_database.get_pg_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO public.gmail_ingestion_consents (
                        id, user_id, connection_id, gmail_address, consent_version,
                        approved_scope, pilot_tier, full_mailbox_confirmed,
                        retention_days, is_active, granted_at, withdrawn_at,
                        created_at, updated_at
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, TRUE, %s, NULL, %s, %s)
                    ON CONFLICT (user_id, connection_id) DO UPDATE SET
                        gmail_address = EXCLUDED.gmail_address,
                        consent_version = EXCLUDED.consent_version,
                        approved_scope = EXCLUDED.approved_scope,
                        pilot_tier = EXCLUDED.pilot_tier,
                        full_mailbox_confirmed = EXCLUDED.full_mailbox_confirmed,
                        retention_days = EXCLUDED.retention_days,
                        is_active = TRUE,
                        granted_at = EXCLUDED.granted_at,
                        withdrawn_at = NULL,
                        updated_at = EXCLUDED.updated_at
                    RETURNING *;
                    """,
                    (
                        cid, uid, connection_id, gmail_address, consent_version,
                        approved_scope, pilot_tier, bool(full_mailbox_confirmed),
                        int(retention_days), now_dt, now_dt, now_dt,
                    ),
                )
                row = cur.fetchone()
            conn.commit()
        return _row_to_consent_pg(row)

    with database._db_lock:
        with database.get_db_connection() as conn:
            conn.execute(
                """
                INSERT INTO gmail_ingestion_consents (
                    id, user_id, connection_id, gmail_address, consent_version,
                    approved_scope, pilot_tier, full_mailbox_confirmed,
                    retention_days, is_active, granted_at, withdrawn_at,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, NULL, ?, ?)
                ON CONFLICT(user_id, connection_id) DO UPDATE SET
                    gmail_address = excluded.gmail_address,
                    consent_version = excluded.consent_version,
                    approved_scope = excluded.approved_scope,
                    pilot_tier = excluded.pilot_tier,
                    full_mailbox_confirmed = excluded.full_mailbox_confirmed,
                    retention_days = excluded.retention_days,
                    is_active = 1,
                    granted_at = excluded.granted_at,
                    withdrawn_at = NULL,
                    updated_at = excluded.updated_at
                """,
                (
                    cid, user_id, connection_id, gmail_address, consent_version,
                    approved_scope, pilot_tier, int(bool(full_mailbox_confirmed)),
                    int(retention_days), now, now, now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM gmail_ingestion_consents WHERE user_id = ? AND connection_id = ?",
                (user_id, connection_id),
            ).fetchone()
            return _row_to_consent_sqlite(row)


def withdraw_consent(user_id: str, connection_id: str) -> bool:
    now = time.time()
    if database.use_postgres():
        uid = _pg_uid(user_id)
        now_dt = postgres_database._ts_to_dt(now)
        with postgres_database.get_pg_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE public.gmail_ingestion_consents
                    SET is_active = FALSE, withdrawn_at = %s, updated_at = %s
                    WHERE user_id = %s AND connection_id = %s;
                    """,
                    (now_dt, now_dt, uid, connection_id),
                )
                affected = cur.rowcount
            conn.commit()
        return affected > 0

    with database._db_lock:
        with database.get_db_connection() as conn:
            cur = conn.execute(
                """
                UPDATE gmail_ingestion_consents
                SET is_active = 0, withdrawn_at = ?, updated_at = ?
                WHERE user_id = ? AND connection_id = ?
                """,
                (now, now, user_id, connection_id),
            )
            return cur.rowcount > 0


def get_latest_job(user_id: str, connection_id: str) -> Optional[Dict[str, Any]]:
    if database.use_postgres():
        uid = _pg_uid(user_id)
        with postgres_database.get_pg_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT * FROM public.gmail_ingestion_jobs
                    WHERE user_id = %s AND connection_id = %s
                    ORDER BY created_at DESC LIMIT 1;
                    """,
                    (uid, connection_id),
                )
                row = cur.fetchone()
                return _row_to_job_pg(row) if row else None

    with database._db_lock:
        with database.get_db_connection() as conn:
            row = conn.execute(
                """
                SELECT * FROM gmail_ingestion_jobs
                WHERE user_id = ? AND connection_id = ?
                ORDER BY created_at DESC LIMIT 1
                """,
                (user_id, connection_id),
            ).fetchone()
            return _row_to_job_sqlite(row) if row else None


def get_job(job_id: str, user_id: str) -> Optional[Dict[str, Any]]:
    if database.use_postgres():
        uid = _pg_uid(user_id)
        with postgres_database.get_pg_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT * FROM public.gmail_ingestion_jobs WHERE id = %s AND user_id = %s LIMIT 1;",
                    (job_id, uid),
                )
                row = cur.fetchone()
                return _row_to_job_pg(row) if row else None

    with database._db_lock:
        with database.get_db_connection() as conn:
            row = conn.execute(
                "SELECT * FROM gmail_ingestion_jobs WHERE id = ? AND user_id = ? LIMIT 1",
                (job_id, user_id),
            ).fetchone()
            return _row_to_job_sqlite(row) if row else None


def create_job(
    *,
    user_id: str,
    connection_id: str,
    consent_id: str,
    gmail_address: str,
    pilot_limit: int,
    full_mailbox_approved: bool,
) -> Dict[str, Any]:
    now = time.time()
    job_id = str(uuid.uuid4())
    if database.use_postgres():
        uid = _pg_uid(user_id)
        now_dt = postgres_database._ts_to_dt(now)
        with postgres_database.get_pg_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO public.gmail_ingestion_jobs (
                        id, user_id, connection_id, consent_id, gmail_address,
                        status, pilot_limit, full_mailbox_approved,
                        started_at, created_at, updated_at
                    ) VALUES (%s, %s, %s, %s, %s, 'queued', %s, %s, %s, %s, %s)
                    RETURNING *;
                    """,
                    (
                        job_id, uid, connection_id, consent_id, gmail_address,
                        int(pilot_limit), bool(full_mailbox_approved), now_dt, now_dt, now_dt,
                    ),
                )
                row = cur.fetchone()
            conn.commit()
        return _row_to_job_pg(row)

    with database._db_lock:
        with database.get_db_connection() as conn:
            conn.execute(
                """
                INSERT INTO gmail_ingestion_jobs (
                    id, user_id, connection_id, consent_id, gmail_address,
                    status, pilot_limit, full_mailbox_approved,
                    started_at, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, 'queued', ?, ?, ?, ?, ?)
                """,
                (
                    job_id, user_id, connection_id, consent_id, gmail_address,
                    int(pilot_limit), int(bool(full_mailbox_approved)), now, now, now,
                ),
            )
            row = conn.execute("SELECT * FROM gmail_ingestion_jobs WHERE id = ?", (job_id,)).fetchone()
            return _row_to_job_sqlite(row)


def claim_job_lease(job_id: str, user_id: str, lease_seconds: float = 25.0) -> Optional[Dict[str, Any]]:
    """
    Atomically claims an execution lease on a claimable job if no active non-expired
    lease is held and the user's consent remains active.
    Increments `lease_epoch` as a monotonic fencing token.
    """
    now = time.time()
    lease_expires = now + lease_seconds
    lease_token = f"lease_{secrets.token_urlsafe(24)}"

    if database.use_postgres():
        uid = _pg_uid(user_id)
        now_dt = postgres_database._ts_to_dt(now)
        exp_dt = postgres_database._ts_to_dt(lease_expires)
        with postgres_database.get_pg_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE public.gmail_ingestion_jobs j
                    SET status = 'running',
                        lease_token = %s,
                        lease_expires_at = %s,
                        lease_epoch = j.lease_epoch + 1,
                        updated_at = %s
                    FROM public.gmail_ingestion_consents c
                    WHERE j.id = %s
                      AND j.user_id = %s
                      AND j.consent_id = c.id
                      AND c.is_active = TRUE
                      AND c.withdrawn_at IS NULL
                      AND j.status IN ('queued', 'running', 'rate_limited', 'interrupted')
                      AND (j.lease_expires_at IS NULL OR j.lease_expires_at < NOW())
                    RETURNING j.*;
                    """,
                    (lease_token, exp_dt, now_dt, job_id, uid),
                )
                row = cur.fetchone()
            conn.commit()
        return _row_to_job_pg(row) if row else None

    with database._db_lock:
        with database.get_db_connection() as conn:
            cur = conn.execute(
                """
                UPDATE gmail_ingestion_jobs
                SET status = 'running',
                    lease_token = ?,
                    lease_expires_at = ?,
                    lease_epoch = lease_epoch + 1,
                    updated_at = ?
                WHERE id = ?
                  AND user_id = ?
                  AND status IN ('queued', 'running', 'rate_limited', 'interrupted')
                  AND (lease_expires_at IS NULL OR lease_expires_at < ?)
                  AND EXISTS (
                      SELECT 1 FROM gmail_ingestion_consents c
                      WHERE c.id = gmail_ingestion_jobs.consent_id
                        AND c.is_active = 1
                        AND c.withdrawn_at IS NULL
                  )
                """,
                (lease_token, lease_expires, now, job_id, user_id, now),
            )
            if cur.rowcount == 0:
                return None
            row = conn.execute("SELECT * FROM gmail_ingestion_jobs WHERE id = ?", (job_id,)).fetchone()
            return _row_to_job_sqlite(row) if row else None


def verify_active_lease(job_id: str, user_id: str, lease_token: str, lease_epoch: int) -> bool:
    """Checks that the caller still holds the current valid lease and consent is active."""
    now = time.time()
    if database.use_postgres():
        uid = _pg_uid(user_id)
        with postgres_database.get_pg_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT 1 FROM public.gmail_ingestion_jobs j
                    JOIN public.gmail_ingestion_consents c ON j.consent_id = c.id
                    WHERE j.id = %s
                      AND j.user_id = %s
                      AND j.lease_token = %s
                      AND j.lease_epoch = %s
                      AND j.status = 'running'
                      AND j.lease_expires_at >= NOW()
                      AND c.is_active = TRUE
                      AND c.withdrawn_at IS NULL
                    LIMIT 1;
                    """,
                    (job_id, uid, lease_token, int(lease_epoch)),
                )
                return cur.fetchone() is not None

    with database._db_lock:
        with database.get_db_connection() as conn:
            row = conn.execute(
                """
                SELECT 1 FROM gmail_ingestion_jobs j
                JOIN gmail_ingestion_consents c ON j.consent_id = c.id
                WHERE j.id = ?
                  AND j.user_id = ?
                  AND j.lease_token = ?
                  AND j.lease_epoch = ?
                  AND j.status = 'running'
                  AND j.lease_expires_at >= ?
                  AND c.is_active = 1
                  AND c.withdrawn_at IS NULL
                LIMIT 1
                """,
                (job_id, user_id, lease_token, int(lease_epoch), now),
            ).fetchone()
            return row is not None


def record_discovered_messages(
    *,
    job_id: str,
    user_id: str,
    connection_id: str,
    lease_token: str,
    lease_epoch: int,
    messages: List[Dict[str, Any]],
    next_page_token_encrypted: Optional[str],
    discovery_completed: bool,
    estimated_total: Optional[int],
    latest_history_id: Optional[str],
    retention_days: int = 30,
) -> int:
    """
    Records newly discovered Gmail message IDs into `gmail_ingestion_checkpoints`
    (deduplicated by `UNIQUE (connection_id, gmail_message_id)`), then advances
    the discovery cursor ONLY if the lease and consent remain valid.
    Returns count of newly inserted unique messages.
    """
    now = time.time()
    cp_expires = now + (min(30, max(1, int(retention_days))) * 86400)
    inserted_count = 0

    if database.use_postgres():
        uid = _pg_uid(user_id)
        now_dt = postgres_database._ts_to_dt(now)
        cp_exp_dt = postgres_database._ts_to_dt(cp_expires)
        with postgres_database.get_pg_connection() as conn:
            with conn.cursor() as cur:
                # Re-verify lease & active consent inside the atomic write transaction
                cur.execute(
                    """
                    SELECT 1 FROM public.gmail_ingestion_jobs j
                    JOIN public.gmail_ingestion_consents c ON j.consent_id = c.id
                    WHERE j.id = %s AND j.user_id = %s AND j.connection_id = %s
                      AND j.lease_token = %s AND j.lease_epoch = %s
                      AND j.status = 'running' AND j.lease_expires_at >= NOW()
                      AND c.is_active = TRUE AND c.withdrawn_at IS NULL
                    FOR UPDATE OF j;
                    """,
                    (job_id, uid, connection_id, lease_token, int(lease_epoch)),
                )
                if cur.fetchone() is None:
                    conn.rollback()
                    raise PermissionError("Ingestion lease invalidated or consent withdrawn.")

                for msg in messages:
                    msg_id = str(msg.get("id") or "").strip()
                    thread_id = str(msg.get("threadId") or msg_id).strip()
                    if not msg_id:
                        continue
                    cur.execute(
                        """
                        INSERT INTO public.gmail_ingestion_checkpoints (
                            id, job_id, user_id, connection_id, gmail_message_id,
                            gmail_thread_id, status, attempts, discovered_at, expires_at
                        ) VALUES (%s, %s, %s, %s, %s, %s, 'pending', 0, %s, %s)
                        ON CONFLICT (connection_id, gmail_message_id) DO NOTHING;
                        """,
                        (str(uuid.uuid4()), job_id, uid, connection_id, msg_id, thread_id, now_dt, cp_exp_dt),
                    )
                    if cur.rowcount > 0:
                        inserted_count += 1

                cur.execute(
                    """
                    UPDATE public.gmail_ingestion_jobs
                    SET next_page_token_encrypted = %s,
                        discovery_completed = %s,
                        estimated_mailbox_total = COALESCE(%s, estimated_mailbox_total),
                        latest_history_id = COALESCE(%s, latest_history_id),
                        unique_discovered_count = unique_discovered_count + %s,
                        last_checkpoint_at = %s,
                        updated_at = %s
                    WHERE id = %s AND lease_token = %s AND lease_epoch = %s;
                    """,
                    (
                        next_page_token_encrypted,
                        bool(discovery_completed),
                        estimated_total,
                        latest_history_id,
                        inserted_count,
                        now_dt,
                        now_dt,
                        job_id,
                        lease_token,
                        int(lease_epoch),
                    ),
                )
            conn.commit()
        return inserted_count

    with database._db_lock:
        with database.get_db_connection() as conn:
            ok = conn.execute(
                """
                SELECT 1 FROM gmail_ingestion_jobs j
                JOIN gmail_ingestion_consents c ON j.consent_id = c.id
                WHERE j.id = ? AND j.user_id = ? AND j.connection_id = ?
                  AND j.lease_token = ? AND j.lease_epoch = ?
                  AND j.status = 'running' AND j.lease_expires_at >= ?
                  AND c.is_active = 1 AND c.withdrawn_at IS NULL
                """,
                (job_id, user_id, connection_id, lease_token, int(lease_epoch), now),
            ).fetchone()
            if not ok:
                raise PermissionError("Ingestion lease invalidated or consent withdrawn.")

            for msg in messages:
                msg_id = str(msg.get("id") or "").strip()
                thread_id = str(msg.get("threadId") or msg_id).strip()
                if not msg_id:
                    continue
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO gmail_ingestion_checkpoints (
                        id, job_id, user_id, connection_id, gmail_message_id,
                        gmail_thread_id, status, attempts, discovered_at, expires_at
                    ) VALUES (?, ?, ?, ?, ?, ?, 'pending', 0, ?, ?)
                    """,
                    (str(uuid.uuid4()), job_id, user_id, connection_id, msg_id, thread_id, now, cp_expires),
                )
                if cur.rowcount > 0:
                    inserted_count += 1

            conn.execute(
                """
                UPDATE gmail_ingestion_jobs
                SET next_page_token_encrypted = ?,
                    discovery_completed = ?,
                    estimated_mailbox_total = COALESCE(?, estimated_mailbox_total),
                    latest_history_id = COALESCE(?, latest_history_id),
                    unique_discovered_count = unique_discovered_count + ?,
                    last_checkpoint_at = ?,
                    updated_at = ?
                WHERE id = ? AND lease_token = ? AND lease_epoch = ?
                """,
                (
                    next_page_token_encrypted,
                    int(bool(discovery_completed)),
                    estimated_total,
                    latest_history_id,
                    inserted_count,
                    now,
                    now,
                    job_id,
                    lease_token,
                    int(lease_epoch),
                ),
            )
    return inserted_count


def reset_discovery_pagination(
    *,
    job_id: str,
    user_id: str,
    lease_token: str,
    lease_epoch: int,
) -> None:
    """Safely resets expired/invalid Gmail pageToken so discovery can restart and deduplicate."""
    now = time.time()
    if database.use_postgres():
        uid = _pg_uid(user_id)
        now_dt = postgres_database._ts_to_dt(now)
        with postgres_database.get_pg_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE public.gmail_ingestion_jobs
                    SET next_page_token_encrypted = NULL, discovery_completed = FALSE, updated_at = %s
                    WHERE id = %s AND user_id = %s AND lease_token = %s AND lease_epoch = %s;
                    """,
                    (now_dt, job_id, uid, lease_token, int(lease_epoch)),
                )
            conn.commit()
        return

    with database._db_lock:
        with database.get_db_connection() as conn:
            conn.execute(
                """
                UPDATE gmail_ingestion_jobs
                SET next_page_token_encrypted = NULL, discovery_completed = 0, updated_at = ?
                WHERE id = ? AND user_id = ? AND lease_token = ? AND lease_epoch = ?
                """,
                (now, job_id, user_id, lease_token, int(lease_epoch)),
            )


def fetch_pending_checkpoint_batch(job_id: str, user_id: str, batch_size: int) -> List[str]:
    if database.use_postgres():
        uid = _pg_uid(user_id)
        with postgres_database.get_pg_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT gmail_message_id FROM public.gmail_ingestion_checkpoints
                    WHERE job_id = %s AND user_id = %s AND status = 'pending'
                    ORDER BY discovered_at ASC
                    LIMIT %s;
                    """,
                    (job_id, uid, int(batch_size)),
                )
                return [str(r["gmail_message_id"]) for r in cur.fetchall()]

    with database._db_lock:
        with database.get_db_connection() as conn:
            rows = conn.execute(
                """
                SELECT gmail_message_id FROM gmail_ingestion_checkpoints
                WHERE job_id = ? AND user_id = ? AND status = 'pending'
                ORDER BY discovered_at ASC
                LIMIT ?
                """,
                (job_id, user_id, int(batch_size)),
            ).fetchall()
            return [str(r["gmail_message_id"]) for r in rows]


def count_stored_metadata_for_connection(user_id: str, connection_id: str) -> int:
    """Returns exact count of non-deleted metadata rows stored for (user_id, connection_id)."""
    if database.use_postgres():
        uid = _pg_uid(user_id)
        with postgres_database.get_pg_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT COUNT(*) AS cnt FROM public.gmail_message_metadata
                    WHERE user_id = %s AND connection_id = %s;
                    """,
                    (uid, connection_id),
                )
                row = cur.fetchone()
                return int(row["cnt"]) if row else 0

    with database._db_lock:
        with database.get_db_connection() as conn:
            row = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM gmail_message_metadata
                WHERE user_id = ? AND connection_id = ?
                """,
                (user_id, connection_id),
            ).fetchone()
            return int(row["cnt"]) if row else 0


def get_user_storage_bytes(user_id: str) -> int:
    if database.use_postgres():
        uid = _pg_uid(user_id)
        with postgres_database.get_pg_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT COALESCE(SUM(payload_bytes), 0) AS total_bytes FROM public.gmail_message_metadata WHERE user_id = %s;",
                    (uid,),
                )
                row = cur.fetchone()
                return int(row["total_bytes"]) if row else 0

    with database._db_lock:
        with database.get_db_connection() as conn:
            row = conn.execute(
                "SELECT COALESCE(SUM(payload_bytes), 0) AS total_bytes FROM gmail_message_metadata WHERE user_id = ?",
                (user_id,),
            ).fetchone()
            return int(row["total_bytes"]) if row else 0


ALLOWED_DIRECTIONS = frozenset({"inbound", "outbound", "self", "mailing_list", "unknown"})
ALLOWED_AUTH_TRUST_STATUSES = frozenset({"header_observed", "unverified", "unknown"})


def commit_processed_batch(
    *,
    job_id: str,
    user_id: str,
    connection_id: str,
    lease_token: str,
    lease_epoch: int,
    processed_records: List[Dict[str, Any]],
    skipped_ids: List[Tuple[str, str]],
    failed_items: List[Tuple[str, str]],
    storage_budget_bytes: int,
) -> Dict[str, int]:
    """
    Atomically verifies the lease + active consent + storage budget, upserts encrypted
    `gmail_message_metadata` idempotently (`UNIQUE (connection_id, gmail_message_id)`),
    updates checkpoints, and increments job counters ONLY for newly completed items.
    """
    for rec in processed_records:
        if rec.get("direction") not in ALLOWED_DIRECTIONS:
            raise ValueError(f"Unsupported message direction: {rec.get('direction')!r}")
        if rec.get("authTrustStatus") not in ALLOWED_AUTH_TRUST_STATUSES:
            raise ValueError(f"Unsupported auth_trust_status: {rec.get('authTrustStatus')!r}")
    now = time.time()
    batch_bytes = sum(int(r.get("payloadBytes") or 0) for r in processed_records)
    newly_processed = 0
    newly_skipped = 0
    newly_failed = 0

    if database.use_postgres():
        uid = _pg_uid(user_id)
        now_dt = postgres_database._ts_to_dt(now)
        with postgres_database.get_pg_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT j.storage_bytes_used, j.pilot_limit, j.full_mailbox_approved, c.full_mailbox_confirmed
                    FROM public.gmail_ingestion_jobs j
                    JOIN public.gmail_ingestion_consents c ON j.consent_id = c.id
                    WHERE j.id = %s AND j.user_id = %s AND j.connection_id = %s
                      AND j.lease_token = %s AND j.lease_epoch = %s
                      AND j.status = 'running' AND j.lease_expires_at >= NOW()
                      AND c.is_active = TRUE AND c.withdrawn_at IS NULL
                    FOR UPDATE OF j;
                    """,
                    (job_id, uid, connection_id, lease_token, int(lease_epoch)),
                )
                job_row = cur.fetchone()
                if job_row is None:
                    conn.rollback()
                    raise PermissionError("Ingestion lease invalidated or consent withdrawn.")

                if not (bool(job_row["full_mailbox_approved"]) and bool(job_row["full_mailbox_confirmed"])):
                    unique_batch_ids = list({rec["gmailMessageId"] for rec in processed_records})
                    if unique_batch_ids:
                        cur.execute(
                            "SELECT id FROM public.gmail_connections WHERE id = %s AND user_id = %s FOR UPDATE;",
                            (connection_id, uid),
                        )
                        cur.execute(
                            "SELECT COUNT(*) AS cnt FROM public.gmail_message_metadata WHERE user_id = %s AND connection_id = %s;",
                            (uid, connection_id),
                        )
                        existing_cnt = int(cur.fetchone()["cnt"])
                        cur.execute(
                            """
                            SELECT COUNT(*) AS cnt FROM public.gmail_message_metadata
                            WHERE user_id = %s AND connection_id = %s AND gmail_message_id = ANY(%s);
                            """,
                            (uid, connection_id, unique_batch_ids),
                        )
                        already_stored_cnt = int(cur.fetchone()["cnt"])
                        net_new_cnt = len(unique_batch_ids) - already_stored_cnt
                        if existing_cnt + net_new_cnt > int(job_row["pilot_limit"]):
                            conn.rollback()
                            raise ValueError("100-message developer pilot limit reached; explicit full-mailbox approval is required.")

                cur.execute(
                    "SELECT COALESCE(SUM(payload_bytes), 0) AS total_bytes FROM public.gmail_message_metadata WHERE user_id = %s;",
                    (uid,),
                )
                used_bytes = int(cur.fetchone()["total_bytes"])
                if used_bytes + batch_bytes > int(storage_budget_bytes):
                    conn.rollback()
                    raise ValueError("Storage budget exceeded for imported Gmail metadata.")

                for rec in processed_records:
                    msg_id = rec["gmailMessageId"]
                    cur.execute(
                        """
                        INSERT INTO public.gmail_message_metadata (
                            id, user_id, connection_id, job_id, gmail_message_id, gmail_thread_id,
                            internal_timestamp, direction, is_spam, is_trash, is_unread,
                            spf_result, dkim_result, dmarc_result, auth_trust_status,
                            recipient_count, sender_key_id, sender_domain_key_id,
                            encrypted_metadata, payload_bytes, expires_at, created_at, updated_at
                        ) VALUES (
                            %s, %s, %s, %s, %s, %s,
                            %s, %s, %s, %s, %s,
                            %s, %s, %s, %s,
                            %s, %s, %s,
                            %s, %s, %s, %s, %s
                        )
                        ON CONFLICT (connection_id, gmail_message_id) DO UPDATE SET
                            direction = EXCLUDED.direction,
                            is_spam = EXCLUDED.is_spam,
                            is_trash = EXCLUDED.is_trash,
                            is_unread = EXCLUDED.is_unread,
                            spf_result = EXCLUDED.spf_result,
                            dkim_result = EXCLUDED.dkim_result,
                            dmarc_result = EXCLUDED.dmarc_result,
                            auth_trust_status = EXCLUDED.auth_trust_status,
                            recipient_count = EXCLUDED.recipient_count,
                            encrypted_metadata = EXCLUDED.encrypted_metadata,
                            payload_bytes = EXCLUDED.payload_bytes,
                            expires_at = EXCLUDED.expires_at,
                            updated_at = EXCLUDED.updated_at;
                        """,
                        (
                            str(uuid.uuid4()), uid, connection_id, job_id, msg_id, rec["gmailThreadId"],
                            postgres_database._ts_to_dt(rec["internalTimestamp"]),
                            rec["direction"], bool(rec["isSpam"]), bool(rec["isTrash"]), bool(rec["isUnread"]),
                            rec["spfResult"], rec["dkimResult"], rec["dmarcResult"], rec["authTrustStatus"],
                            int(rec["recipientCount"]), rec["senderKeyId"], rec["senderDomainKeyId"],
                            rec["encryptedMetadata"], int(rec["payloadBytes"]),
                            postgres_database._ts_to_dt(rec["expiresAt"]), now_dt, now_dt,
                        ),
                    )
                    cur.execute(
                        """
                        UPDATE public.gmail_ingestion_checkpoints
                        SET status = 'processed', attempts = attempts + 1, processed_at = %s
                        WHERE job_id = %s AND gmail_message_id = %s AND status = 'pending';
                        """,
                        (now_dt, job_id, msg_id),
                    )
                    if cur.rowcount > 0:
                        newly_processed += 1

                for msg_id, cp_status in skipped_ids:
                    cur.execute(
                        """
                        UPDATE public.gmail_ingestion_checkpoints
                        SET status = %s, attempts = attempts + 1, processed_at = %s
                        WHERE job_id = %s AND gmail_message_id = %s AND status = 'pending';
                        """,
                        (cp_status, now_dt, job_id, msg_id),
                    )
                    if cur.rowcount > 0:
                        newly_skipped += 1

                for msg_id, err_code in failed_items:
                    cur.execute(
                        """
                        UPDATE public.gmail_ingestion_checkpoints
                        SET status = 'failed', attempts = attempts + 1, last_error_code = %s, processed_at = %s
                        WHERE job_id = %s AND gmail_message_id = %s AND status = 'pending';
                        """,
                        (err_code[:64], now_dt, job_id, msg_id),
                    )
                    if cur.rowcount > 0:
                        newly_failed += 1

                cur.execute(
                    """
                    UPDATE public.gmail_ingestion_jobs
                    SET processed_count = processed_count + %s,
                        skipped_count = skipped_count + %s,
                        failed_count = failed_count + %s,
                        storage_bytes_used = (
                            SELECT COALESCE(SUM(payload_bytes), 0) FROM public.gmail_message_metadata WHERE user_id = %s
                        ),
                        last_checkpoint_at = %s,
                        updated_at = %s
                    WHERE id = %s AND lease_token = %s AND lease_epoch = %s;
                    """,
                    (newly_processed, newly_skipped, newly_failed, uid, now_dt, now_dt, job_id, lease_token, int(lease_epoch)),
                )
            conn.commit()
        return {"processed": newly_processed, "skipped": newly_skipped, "failed": newly_failed}

    with database._db_lock:
        with database.get_db_connection() as conn:
            job_row = conn.execute(
                """
                SELECT j.pilot_limit, j.full_mailbox_approved, c.full_mailbox_confirmed
                FROM gmail_ingestion_jobs j
                JOIN gmail_ingestion_consents c ON j.consent_id = c.id
                WHERE j.id = ? AND j.user_id = ? AND j.connection_id = ?
                  AND j.lease_token = ? AND j.lease_epoch = ?
                  AND j.status = 'running' AND j.lease_expires_at >= ?
                  AND c.is_active = 1 AND c.withdrawn_at IS NULL
                """,
                (job_id, user_id, connection_id, lease_token, int(lease_epoch), now),
            ).fetchone()
            if not job_row:
                raise PermissionError("Ingestion lease invalidated or consent withdrawn.")

            if not (bool(job_row["full_mailbox_approved"]) and bool(job_row["full_mailbox_confirmed"])):
                unique_batch_ids = list({rec["gmailMessageId"] for rec in processed_records})
                if unique_batch_ids:
                    cnt_row = conn.execute(
                        "SELECT COUNT(*) AS cnt FROM gmail_message_metadata WHERE user_id = ? AND connection_id = ?",
                        (user_id, connection_id),
                    ).fetchone()
                    existing_cnt = int(cnt_row["cnt"]) if cnt_row else 0
                    placeholders = ",".join("?" for _ in unique_batch_ids)
                    dup_row = conn.execute(
                        f"SELECT COUNT(*) AS cnt FROM gmail_message_metadata WHERE user_id = ? AND connection_id = ? AND gmail_message_id IN ({placeholders})",
                        [user_id, connection_id, *unique_batch_ids],
                    ).fetchone()
                    already_stored_cnt = int(dup_row["cnt"]) if dup_row else 0
                    net_new_cnt = len(unique_batch_ids) - already_stored_cnt
                    if existing_cnt + net_new_cnt > int(job_row["pilot_limit"]):
                        raise ValueError("100-message developer pilot limit reached; explicit full-mailbox approval is required.")

            used_row = conn.execute(
                "SELECT COALESCE(SUM(payload_bytes), 0) AS total_bytes FROM gmail_message_metadata WHERE user_id = ?",
                (user_id,),
            ).fetchone()
            used_bytes = int(used_row["total_bytes"]) if used_row else 0
            if used_bytes + batch_bytes > int(storage_budget_bytes):
                raise ValueError("Storage budget exceeded for imported Gmail metadata.")

            for rec in processed_records:
                msg_id = rec["gmailMessageId"]
                conn.execute(
                    """
                    INSERT INTO gmail_message_metadata (
                        id, user_id, connection_id, job_id, gmail_message_id, gmail_thread_id,
                        internal_timestamp, direction, is_spam, is_trash, is_unread,
                        spf_result, dkim_result, dmarc_result, auth_trust_status,
                        recipient_count, sender_key_id, sender_domain_key_id,
                        encrypted_metadata, payload_bytes, expires_at, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(connection_id, gmail_message_id) DO UPDATE SET
                        direction = excluded.direction,
                        is_spam = excluded.is_spam,
                        is_trash = excluded.is_trash,
                        is_unread = excluded.is_unread,
                        spf_result = excluded.spf_result,
                        dkim_result = excluded.dkim_result,
                        dmarc_result = excluded.dmarc_result,
                        auth_trust_status = excluded.auth_trust_status,
                        recipient_count = excluded.recipient_count,
                        encrypted_metadata = excluded.encrypted_metadata,
                        payload_bytes = excluded.payload_bytes,
                        expires_at = excluded.expires_at,
                        updated_at = excluded.updated_at
                    """,
                    (
                        str(uuid.uuid4()), user_id, connection_id, job_id, msg_id, rec["gmailThreadId"],
                        rec["internalTimestamp"], rec["direction"],
                        int(bool(rec["isSpam"])), int(bool(rec["isTrash"])), int(bool(rec["isUnread"])),
                        rec["spfResult"], rec["dkimResult"], rec["dmarcResult"], rec["authTrustStatus"],
                        int(rec["recipientCount"]), rec["senderKeyId"], rec["senderDomainKeyId"],
                        rec["encryptedMetadata"], int(rec["payloadBytes"]), rec["expiresAt"], now, now,
                    ),
                )
                cur = conn.execute(
                    """
                    UPDATE gmail_ingestion_checkpoints
                    SET status = 'processed', attempts = attempts + 1, processed_at = ?
                    WHERE job_id = ? AND gmail_message_id = ? AND status = 'pending'
                    """,
                    (now, job_id, msg_id),
                )
                if cur.rowcount > 0:
                    newly_processed += 1

            for msg_id, cp_status in skipped_ids:
                cur = conn.execute(
                    """
                    UPDATE gmail_ingestion_checkpoints
                    SET status = ?, attempts = attempts + 1, processed_at = ?
                    WHERE job_id = ? AND gmail_message_id = ? AND status = 'pending'
                    """,
                    (cp_status, now, job_id, msg_id),
                )
                if cur.rowcount > 0:
                    newly_skipped += 1

            for msg_id, err_code in failed_items:
                cur = conn.execute(
                    """
                    UPDATE gmail_ingestion_checkpoints
                    SET status = 'failed', attempts = attempts + 1, last_error_code = ?, processed_at = ?
                    WHERE job_id = ? AND gmail_message_id = ? AND status = 'pending'
                    """,
                    (err_code[:64], now, job_id, msg_id),
                )
                if cur.rowcount > 0:
                    newly_failed += 1

            total_row = conn.execute(
                "SELECT COALESCE(SUM(payload_bytes), 0) AS total_bytes FROM gmail_message_metadata WHERE user_id = ?",
                (user_id,),
            ).fetchone()
            new_storage = int(total_row["total_bytes"]) if total_row else 0
            conn.execute(
                """
                UPDATE gmail_ingestion_jobs
                SET processed_count = processed_count + ?,
                    skipped_count = skipped_count + ?,
                    failed_count = failed_count + ?,
                    storage_bytes_used = ?,
                    last_checkpoint_at = ?,
                    updated_at = ?
                WHERE id = ? AND lease_token = ? AND lease_epoch = ?
                """,
                (newly_processed, newly_skipped, newly_failed, new_storage, now, now, job_id, lease_token, int(lease_epoch)),
            )
    return {"processed": newly_processed, "skipped": newly_skipped, "failed": newly_failed}


def update_job_after_step(
    *,
    job_id: str,
    user_id: str,
    lease_token: str,
    lease_epoch: int,
    new_status: str,
    retry_after_at: Optional[float] = None,
    last_error_code: Optional[str] = None,
    last_error_message: Optional[str] = None,
    completed: bool = False,
) -> Optional[Dict[str, Any]]:
    now = time.time()
    if database.use_postgres():
        uid = _pg_uid(user_id)
        now_dt = postgres_database._ts_to_dt(now)
        retry_dt = postgres_database._ts_to_dt(retry_after_at)
        comp_dt = now_dt if completed else None
        with postgres_database.get_pg_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE public.gmail_ingestion_jobs
                    SET status = %s,
                        retry_after_at = %s,
                        last_error_code = %s,
                        last_error_message = %s,
                        completed_at = COALESCE(%s, completed_at),
                        lease_token = NULL,
                        lease_expires_at = NULL,
                        updated_at = %s
                    WHERE id = %s AND user_id = %s AND lease_token = %s AND lease_epoch = %s
                    RETURNING *;
                    """,
                    (
                        new_status, retry_dt, last_error_code, last_error_message,
                        comp_dt, now_dt, job_id, uid, lease_token, int(lease_epoch),
                    ),
                )
                row = cur.fetchone()
            conn.commit()
        return _row_to_job_pg(row) if row else None

    with database._db_lock:
        with database.get_db_connection() as conn:
            conn.execute(
                """
                UPDATE gmail_ingestion_jobs
                SET status = ?,
                    retry_after_at = ?,
                    last_error_code = ?,
                    last_error_message = ?,
                    completed_at = COALESCE(?, completed_at),
                    lease_token = NULL,
                    lease_expires_at = NULL,
                    updated_at = ?
                WHERE id = ? AND user_id = ? AND lease_token = ? AND lease_epoch = ?
                """,
                (
                    new_status, retry_after_at, last_error_code, last_error_message,
                    now if completed else None, now, job_id, user_id, lease_token, int(lease_epoch),
                ),
            )
            row = conn.execute("SELECT * FROM gmail_ingestion_jobs WHERE id = ? AND user_id = ?", (job_id, user_id)).fetchone()
            return _row_to_job_sqlite(row) if row else None


def transition_job_control(
    *,
    job_id: str,
    user_id: str,
    target_status: str,
    allowed_from: tuple[str, ...],
) -> Optional[Dict[str, Any]]:
    """
    Transitions a job (pause, resume, cancel) while bumping `lease_epoch` and clearing
    `lease_token` on pause/cancel so any in-flight worker is immediately fenced out.
    """
    now = time.time()
    cancelled_at = now if target_status == "cancelled" else None

    if database.use_postgres():
        uid = _pg_uid(user_id)
        now_dt = postgres_database._ts_to_dt(now)
        canc_dt = postgres_database._ts_to_dt(cancelled_at)
        with postgres_database.get_pg_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE public.gmail_ingestion_jobs
                    SET status = %s,
                        lease_token = NULL,
                        lease_expires_at = NULL,
                        lease_epoch = lease_epoch + 1,
                        retry_after_at = CASE WHEN %s = 'queued' THEN NULL ELSE retry_after_at END,
                        cancelled_at = COALESCE(%s, cancelled_at),
                        updated_at = %s
                    WHERE id = %s AND user_id = %s AND status = ANY(%s)
                    RETURNING *;
                    """,
                    (target_status, target_status, canc_dt, now_dt, job_id, uid, list(allowed_from)),
                )
                row = cur.fetchone()
            conn.commit()
        return _row_to_job_pg(row) if row else None

    placeholders = ",".join("?" for _ in allowed_from)
    with database._db_lock:
        with database.get_db_connection() as conn:
            cur = conn.execute(
                f"""
                UPDATE gmail_ingestion_jobs
                SET status = ?,
                    lease_token = NULL,
                    lease_expires_at = NULL,
                    lease_epoch = lease_epoch + 1,
                    retry_after_at = CASE WHEN ? = 'queued' THEN NULL ELSE retry_after_at END,
                    cancelled_at = COALESCE(?, cancelled_at),
                    updated_at = ?
                WHERE id = ? AND user_id = ? AND status IN ({placeholders})
                """,
                (target_status, target_status, cancelled_at, now, job_id, user_id, *allowed_from),
            )
            if cur.rowcount == 0:
                return None
            row = conn.execute("SELECT * FROM gmail_ingestion_jobs WHERE id = ? AND user_id = ?", (job_id, user_id)).fetchone()
            return _row_to_job_sqlite(row) if row else None


def delete_imported_data_and_fence_workers(user_id: str, include_consents: bool = False) -> Dict[str, int]:
    """
    Immediately fences any active workers (`lease_token = NULL, lease_epoch = lease_epoch + 1,
    status = 'cancelled'`), then deletes all imported Gmail metadata, checkpoints, and jobs
    for `user_id` while keeping the Gmail OAuth connection intact unless `include_consents` or
    connection deletion is requested separately.
    """
    now = time.time()
    deleted_meta = 0
    deleted_cp = 0
    deleted_jobs = 0

    if database.use_postgres():
        uid = _pg_uid(user_id)
        now_dt = postgres_database._ts_to_dt(now)
        with postgres_database.get_pg_connection() as conn:
            with conn.cursor() as cur:
                # 1. Fence any in-flight workers first
                cur.execute(
                    """
                    UPDATE public.gmail_ingestion_jobs
                    SET status = 'cancelled', lease_token = NULL, lease_expires_at = NULL,
                        lease_epoch = lease_epoch + 1, cancelled_at = COALESCE(cancelled_at, %s),
                        updated_at = %s
                    WHERE user_id = %s;
                    """,
                    (now_dt, now_dt, uid),
                )
                cur.execute("DELETE FROM public.gmail_message_metadata WHERE user_id = %s;", (uid,))
                deleted_meta = cur.rowcount
                cur.execute("DELETE FROM public.gmail_ingestion_checkpoints WHERE user_id = %s;", (uid,))
                deleted_cp = cur.rowcount
                cur.execute("DELETE FROM public.gmail_ingestion_jobs WHERE user_id = %s;", (uid,))
                deleted_jobs = cur.rowcount
                if include_consents:
                    cur.execute("DELETE FROM public.gmail_ingestion_consents WHERE user_id = %s;", (uid,))
            conn.commit()
        try:
            from app import ptg_db
            ptg_db.delete_graph_and_fence_workers(user_id, include_consents=include_consents)
        except Exception:
            pass
        return {"metadataDeleted": deleted_meta, "checkpointsDeleted": deleted_cp, "jobsDeleted": deleted_jobs}

    with database._db_lock:
        with database.get_db_connection() as conn:
            conn.execute(
                """
                UPDATE gmail_ingestion_jobs
                SET status = 'cancelled', lease_token = NULL, lease_expires_at = NULL,
                    lease_epoch = lease_epoch + 1, cancelled_at = COALESCE(cancelled_at, ?),
                    updated_at = ?
                WHERE user_id = ?
                """,
                (now, now, user_id),
            )
            deleted_meta = conn.execute("DELETE FROM gmail_message_metadata WHERE user_id = ?", (user_id,)).rowcount
            deleted_cp = conn.execute("DELETE FROM gmail_ingestion_checkpoints WHERE user_id = ?", (user_id,)).rowcount
            deleted_jobs = conn.execute("DELETE FROM gmail_ingestion_jobs WHERE user_id = ?", (user_id,)).rowcount
            if include_consents:
                conn.execute("DELETE FROM gmail_ingestion_consents WHERE user_id = ?", (user_id,))
    try:
        from app import ptg_db
        ptg_db.delete_graph_and_fence_workers(user_id, include_consents=include_consents)
    except Exception:
        pass
    return {"metadataDeleted": deleted_meta, "checkpointsDeleted": deleted_cp, "jobsDeleted": deleted_jobs}


def purge_expired_ingestion_data(now_ts: Optional[float] = None) -> Dict[str, int]:
    """
    Deletes all metadata rows AND checkpoints past their configured retention deadline
    (`expires_at <= now`), plus aged finished/cancelled/failed jobs (>30 days old)
    with no remaining data.
    """
    now = now_ts if now_ts is not None else time.time()
    job_cutoff = now - (30 * 86400)
    if database.use_postgres():
        now_dt = postgres_database._ts_to_dt(now)
        cutoff_dt = postgres_database._ts_to_dt(job_cutoff)
        with postgres_database.get_pg_connection() as conn:
            with conn.cursor() as cur:
                # Fence non-terminal jobs whose checkpoints all expired before deleting them
                cur.execute(
                    """
                    UPDATE public.gmail_ingestion_jobs j
                    SET status = 'cancelled',
                        lease_token = NULL,
                        lease_expires_at = NULL,
                        lease_epoch = j.lease_epoch + 1,
                        cancelled_at = COALESCE(j.cancelled_at, %s),
                        last_error_code = COALESCE(j.last_error_code, 'retention_checkpoints_expired'),
                        updated_at = %s
                    WHERE j.status IN (
                        'not_started', 'queued', 'running', 'paused',
                        'rate_limited', 'reauth_required', 'interrupted'
                    )
                      AND EXISTS (
                          SELECT 1 FROM public.gmail_ingestion_checkpoints c
                          WHERE c.job_id = j.id AND c.expires_at <= %s
                      )
                      AND NOT EXISTS (
                          SELECT 1 FROM public.gmail_ingestion_checkpoints c
                          WHERE c.job_id = j.id AND c.expires_at > %s
                      );
                    """,
                    (now_dt, now_dt, now_dt, now_dt),
                )
                cur.execute("DELETE FROM public.gmail_message_metadata WHERE expires_at <= %s;", (now_dt,))
                meta_removed = cur.rowcount
                cur.execute(
                    "DELETE FROM public.gmail_ingestion_checkpoints WHERE expires_at <= %s;",
                    (now_dt,),
                )
                cp_removed = cur.rowcount
                cur.execute(
                    """
                    DELETE FROM public.gmail_ingestion_jobs j
                    WHERE j.status IN ('completed', 'cancelled', 'failed')
                      AND j.updated_at <= %s
                      AND NOT EXISTS (SELECT 1 FROM public.gmail_message_metadata m WHERE m.job_id = j.id)
                      AND NOT EXISTS (SELECT 1 FROM public.gmail_ingestion_checkpoints c WHERE c.job_id = j.id);
                    """,
                    (cutoff_dt,),
                )
                jobs_removed = cur.rowcount
            conn.commit()
        try:
            from app import mailbox_db, ptg_db
            mailbox_db.purge_expired_universal_ingestion_data(now_ts=now)
            ptg_db.purge_expired_ptg_data(now_ts=now)
        except Exception:
            pass
        return {"metadataDeleted": meta_removed, "checkpointsDeleted": cp_removed, "jobsDeleted": jobs_removed}

    with database._db_lock:
        with database.get_db_connection() as conn:
            conn.execute(
                """
                UPDATE gmail_ingestion_jobs
                SET status = 'cancelled',
                    lease_token = NULL,
                    lease_expires_at = NULL,
                    lease_epoch = lease_epoch + 1,
                    cancelled_at = COALESCE(cancelled_at, ?),
                    last_error_code = COALESCE(last_error_code, 'retention_checkpoints_expired'),
                    updated_at = ?
                WHERE status IN (
                    'not_started', 'queued', 'running', 'paused',
                    'rate_limited', 'reauth_required', 'interrupted'
                )
                  AND EXISTS (
                      SELECT 1 FROM gmail_ingestion_checkpoints c
                      WHERE c.job_id = gmail_ingestion_jobs.id AND c.expires_at > 0 AND c.expires_at <= ?
                  )
                  AND NOT EXISTS (
                      SELECT 1 FROM gmail_ingestion_checkpoints c
                      WHERE c.job_id = gmail_ingestion_jobs.id AND (c.expires_at <= 0 OR c.expires_at > ?)
                  )
                """,
                (now, now, now, now),
            )
            meta_removed = conn.execute("DELETE FROM gmail_message_metadata WHERE expires_at <= ?", (now,)).rowcount
            cp_removed = conn.execute(
                "DELETE FROM gmail_ingestion_checkpoints WHERE expires_at > 0 AND expires_at <= ?",
                (now,),
            ).rowcount
            jobs_removed = conn.execute(
                """
                DELETE FROM gmail_ingestion_jobs
                WHERE status IN ('completed', 'cancelled', 'failed')
                  AND updated_at <= ?
                  AND NOT EXISTS (SELECT 1 FROM gmail_message_metadata m WHERE m.job_id = gmail_ingestion_jobs.id)
                  AND NOT EXISTS (SELECT 1 FROM gmail_ingestion_checkpoints c WHERE c.job_id = gmail_ingestion_jobs.id)
                """,
                (job_cutoff,),
            ).rowcount
    try:
        from app import mailbox_db, ptg_db
        mailbox_db.purge_expired_universal_ingestion_data(now_ts=now)
        ptg_db.purge_expired_ptg_data(now_ts=now)
    except Exception:
        pass
    return {"metadataDeleted": meta_removed, "checkpointsDeleted": cp_removed, "jobsDeleted": jobs_removed}


def purge_expired_metadata(now_ts: Optional[float] = None) -> int:
    """Deletes expired metadata & checkpoints and returns count of expired metadata rows removed."""
    return purge_expired_ingestion_data(now_ts=now_ts)["metadataDeleted"]


def list_metadata_rows_for_user(user_id: str, connection_id: str) -> List[Dict[str, Any]]:
    """Internal helper for verification and retention auditing (never exposed raw to browser)."""
    if database.use_postgres():
        uid = _pg_uid(user_id)
        with postgres_database.get_pg_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT * FROM public.gmail_message_metadata
                    WHERE user_id = %s AND connection_id = %s
                    ORDER BY internal_timestamp DESC;
                    """,
                    (uid, connection_id),
                )
                return [dict(r) for r in cur.fetchall()]

    with database._db_lock:
        with database.get_db_connection() as conn:
            rows = conn.execute(
                """
                SELECT * FROM gmail_message_metadata
                WHERE user_id = ? AND connection_id = ?
                ORDER BY internal_timestamp DESC
                """,
                (user_id, connection_id),
            ).fetchall()
            return [dict(r) for r in rows]
