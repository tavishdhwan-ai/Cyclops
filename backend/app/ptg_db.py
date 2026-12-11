"""
PostgreSQL + SQLite Persistence Adapter for Cyclops Personal Trust Graph (Phase 2).

Enforces:
- Composite tenant/connection/generation ownership.
- Monotonic worker lease fencing (`lease_token` + `lease_epoch`).
- Atomic batched node/edge/marker upserts via keyset pagination.
- Generation consistency and automatic invalidation/purging on source expiry or deletion.
"""
import time
import uuid
import secrets
from typing import Any, Dict, List, Optional, Tuple

from app import database
from app import postgres_database


def _pg_uid(user_id: str) -> str:
    return str(postgres_database.normalize_uuid(user_id) or user_id)


def _dt_to_ts(val: Any) -> Optional[float]:
    return postgres_database._dt_to_ts(val)


def _row_to_consent(r: Any, pg: bool) -> Dict[str, Any]:
    return {
        "id": str(r["id"]),
        "userId": str(r["user_id"]),
        "connectionId": str(r["connection_id"]),
        "consentVersion": r["consent_version"],
        "isActive": bool(r["is_active"]),
        "grantedAt": _dt_to_ts(r["granted_at"]) if pg else r["granted_at"],
        "withdrawnAt": _dt_to_ts(r["withdrawn_at"]) if pg else r["withdrawn_at"],
        "updatedAt": _dt_to_ts(r["updated_at"]) if pg else r["updated_at"],
    }


def _row_to_generation(r: Any, pg: bool) -> Dict[str, Any]:
    keys = r.keys() if hasattr(r, "keys") else ()
    return {
        "id": str(r["id"]),
        "userId": str(r["user_id"]),
        "connectionId": str(r["connection_id"]),
        "provider": r["provider"] if "provider" in keys else "google",
        "status": r["status"],
        "sourceMessageCount": int(r["source_message_count"] or 0),
        "sourceRevisionHash": r["source_revision_hash"] if "source_revision_hash" in keys else None,
        "nodeCount": int(r["node_count"] or 0),
        "edgeCount": int(r["edge_count"] or 0),
        "minSourceExpiresAt": _dt_to_ts(r["min_source_expires_at"]) if pg else r["min_source_expires_at"],
        "maxSourceExpiresAt": _dt_to_ts(r["max_source_expires_at"]) if pg else r["max_source_expires_at"],
        "expiresAt": _dt_to_ts(r["expires_at"]) if pg else r["expires_at"],
        "builtAt": _dt_to_ts(r["built_at"]) if pg else r["built_at"],
        "invalidatedAt": _dt_to_ts(r["invalidated_at"]) if pg else r["invalidated_at"],
        "updatedAt": _dt_to_ts(r["updated_at"]) if pg else r["updated_at"],
    }


def _row_to_job(r: Any, pg: bool) -> Dict[str, Any]:
    return {
        "id": str(r["id"]),
        "userId": str(r["user_id"]),
        "connectionId": str(r["connection_id"]),
        "consentId": str(r["consent_id"]),
        "generationId": str(r["generation_id"]),
        "status": r["status"],
        "lastCursorTs": _dt_to_ts(r["last_cursor_ts"]) if pg else r["last_cursor_ts"],
        "lastCursorId": str(r["last_cursor_id"]) if r["last_cursor_id"] else None,
        "processedMessages": int(r["processed_messages"] or 0),
        "totalSourceMessages": int(r["total_source_messages"] or 0),
        "errorCount": int(r["error_count"] or 0),
        "leaseToken": r["lease_token"],
        "leaseExpiresAt": _dt_to_ts(r["lease_expires_at"]) if pg else r["lease_expires_at"],
        "leaseEpoch": int(r["lease_epoch"] or 0),
        "lastErrorCode": r["last_error_code"],
        "lastErrorMessage": r["last_error_message"],
        "startedAt": _dt_to_ts(r["started_at"]) if pg else r["started_at"],
        "completedAt": _dt_to_ts(r["completed_at"]) if pg else r["completed_at"],
        "cancelledAt": _dt_to_ts(r["cancelled_at"]) if pg else r["cancelled_at"],
        "updatedAt": _dt_to_ts(r["updated_at"]) if pg else r["updated_at"],
    }


def get_consent(user_id: str, connection_id: str) -> Optional[Dict[str, Any]]:
    if database.use_postgres():
        uid = _pg_uid(user_id)
        with postgres_database.get_pg_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT * FROM public.ptg_consents WHERE user_id = %s AND connection_id = %s;",
                    (uid, connection_id),
                )
                row = cur.fetchone()
        return _row_to_consent(row, True) if row else None

    with database._db_lock:
        with database.get_db_connection() as conn:
            row = conn.execute(
                "SELECT * FROM ptg_consents WHERE user_id = ? AND connection_id = ?",
                (user_id, connection_id),
            ).fetchone()
            return _row_to_consent(row, False) if row else None


def upsert_consent(
    user_id: str,
    connection_id: str,
    consent_version: str,
    provider: str = "google",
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
                    INSERT INTO public.ptg_consents (
                        id, user_id, connection_id, provider, consent_version, is_active,
                        granted_at, withdrawn_at, created_at, updated_at
                    ) VALUES (%s, %s, %s, %s, %s, TRUE, %s, NULL, %s, %s)
                    ON CONFLICT (user_id, connection_id) DO UPDATE SET
                        provider = EXCLUDED.provider,
                        consent_version = EXCLUDED.consent_version,
                        is_active = TRUE,
                        granted_at = EXCLUDED.granted_at,
                        withdrawn_at = NULL,
                        updated_at = EXCLUDED.updated_at
                    RETURNING *;
                    """,
                    (cid, uid, connection_id, provider, consent_version, now_dt, now_dt, now_dt),
                )
                row = cur.fetchone()
            conn.commit()
        return _row_to_consent(row, True)

    with database._db_lock:
        with database.get_db_connection() as conn:
            conn.execute(
                """
                INSERT INTO ptg_consents (
                    id, user_id, connection_id, provider, consent_version, is_active,
                    granted_at, withdrawn_at, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, 1, ?, NULL, ?, ?)
                ON CONFLICT(user_id, connection_id) DO UPDATE SET
                    provider = excluded.provider,
                    consent_version = excluded.consent_version,
                    is_active = 1,
                    granted_at = excluded.granted_at,
                    withdrawn_at = NULL,
                    updated_at = excluded.updated_at
                """,
                (cid, user_id, connection_id, provider, consent_version, now, now, now),
            )
            row = conn.execute(
                "SELECT * FROM ptg_consents WHERE user_id = ? AND connection_id = ?",
                (user_id, connection_id),
            ).fetchone()
            return _row_to_consent(row, False)


def withdraw_consent(user_id: str, connection_id: str) -> bool:
    now = time.time()
    if database.use_postgres():
        uid = _pg_uid(user_id)
        now_dt = postgres_database._ts_to_dt(now)
        with postgres_database.get_pg_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE public.ptg_consents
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
                UPDATE ptg_consents
                SET is_active = 0, withdrawn_at = ?, updated_at = ?
                WHERE user_id = ? AND connection_id = ?
                """,
                (now, now, user_id, connection_id),
            )
            return cur.rowcount > 0


def count_valid_source_metadata(user_id: str, connection_id: str) -> Tuple[int, Optional[float], Optional[float]]:
    now = time.time()
    if database.use_postgres():
        uid = _pg_uid(user_id)
        now_dt = postgres_database._ts_to_dt(now)
        with postgres_database.get_pg_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT COUNT(*) AS cnt,
                           MIN(expires_at) AS min_exp,
                           MAX(expires_at) AS max_exp
                    FROM public.gmail_message_metadata
                    WHERE user_id = %s AND connection_id = %s AND expires_at > %s;
                    """,
                    (uid, connection_id, now_dt),
                )
                row = cur.fetchone()
        if not row:
            return 0, None, None
        return int(row["cnt"] or 0), _dt_to_ts(row["min_exp"]), _dt_to_ts(row["max_exp"])

    with database._db_lock:
        with database.get_db_connection() as conn:
            row = conn.execute(
                """
                SELECT COUNT(*) AS cnt,
                       MIN(expires_at) AS min_exp,
                       MAX(expires_at) AS max_exp
                FROM gmail_message_metadata
                WHERE user_id = ? AND connection_id = ? AND expires_at > ?
                """,
                (user_id, connection_id, now),
            ).fetchone()
            if not row:
                return 0, None, None
            return int(row["cnt"] or 0), row["min_exp"], row["max_exp"]


def fetch_source_metadata_batch(
    user_id: str,
    connection_id: str,
    cursor_ts: Optional[float],
    cursor_id: Optional[str],
    batch_size: int,
) -> List[Dict[str, Any]]:
    now = time.time()
    if database.use_postgres():
        uid = _pg_uid(user_id)
        now_dt = postgres_database._ts_to_dt(now)
        with postgres_database.get_pg_connection() as conn:
            with conn.cursor() as cur:
                if cursor_ts is not None and cursor_id is not None:
                    cur.execute(
                        """
                        SELECT id, gmail_message_id, gmail_thread_id, internal_timestamp,
                               direction, is_spam, is_trash, is_unread,
                               spf_result, dkim_result, dmarc_result, auth_trust_status,
                               recipient_count, encrypted_metadata, expires_at
                        FROM public.gmail_message_metadata
                        WHERE user_id = %s AND connection_id = %s AND expires_at > %s
                          AND (internal_timestamp, id) > (%s, %s)
                        ORDER BY internal_timestamp ASC, id ASC
                        LIMIT %s;
                        """,
                        (uid, connection_id, now_dt, postgres_database._ts_to_dt(cursor_ts), cursor_id, int(batch_size)),
                    )
                else:
                    cur.execute(
                        """
                        SELECT id, gmail_message_id, gmail_thread_id, internal_timestamp,
                               direction, is_spam, is_trash, is_unread,
                               spf_result, dkim_result, dmarc_result, auth_trust_status,
                               recipient_count, encrypted_metadata, expires_at
                        FROM public.gmail_message_metadata
                        WHERE user_id = %s AND connection_id = %s AND expires_at > %s
                        ORDER BY internal_timestamp ASC, id ASC
                        LIMIT %s;
                        """,
                        (uid, connection_id, now_dt, int(batch_size)),
                    )
                rows = cur.fetchall()
        return [
            {
                "id": str(r["id"]),
                "gmailMessageId": r["gmail_message_id"],
                "gmailThreadId": r["gmail_thread_id"],
                "internalTimestamp": _dt_to_ts(r["internal_timestamp"]),
                "direction": r["direction"],
                "isSpam": bool(r["is_spam"]),
                "isTrash": bool(r["is_trash"]),
                "isUnread": bool(r["is_unread"]),
                "spfResult": r["spf_result"],
                "dkimResult": r["dkim_result"],
                "dmarcResult": r["dmarc_result"],
                "authTrustStatus": r["auth_trust_status"],
                "recipientCount": int(r["recipient_count"] or 0),
                "encryptedMetadata": r["encrypted_metadata"],
                "expiresAt": _dt_to_ts(r["expires_at"]),
            }
            for r in rows
        ]

    with database._db_lock:
        with database.get_db_connection() as conn:
            if cursor_ts is not None and cursor_id is not None:
                rows = conn.execute(
                    """
                    SELECT id, gmail_message_id, gmail_thread_id, internal_timestamp,
                           direction, is_spam, is_trash, is_unread,
                           spf_result, dkim_result, dmarc_result, auth_trust_status,
                           recipient_count, encrypted_metadata, expires_at
                    FROM gmail_message_metadata
                    WHERE user_id = ? AND connection_id = ? AND expires_at > ?
                      AND (internal_timestamp > ? OR (internal_timestamp = ? AND id > ?))
                    ORDER BY internal_timestamp ASC, id ASC
                    LIMIT ?
                    """,
                    (user_id, connection_id, now, cursor_ts, cursor_ts, cursor_id, int(batch_size)),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT id, gmail_message_id, gmail_thread_id, internal_timestamp,
                           direction, is_spam, is_trash, is_unread,
                           spf_result, dkim_result, dmarc_result, auth_trust_status,
                           recipient_count, encrypted_metadata, expires_at
                    FROM gmail_message_metadata
                    WHERE user_id = ? AND connection_id = ? AND expires_at > ?
                    ORDER BY internal_timestamp ASC, id ASC
                    LIMIT ?
                    """,
                    (user_id, connection_id, now, int(batch_size)),
                ).fetchall()
            return [
                {
                    "id": str(r["id"]),
                    "gmailMessageId": r["gmail_message_id"],
                    "gmailThreadId": r["gmail_thread_id"],
                    "internalTimestamp": float(r["internal_timestamp"]),
                    "direction": r["direction"],
                    "isSpam": bool(r["is_spam"]),
                    "isTrash": bool(r["is_trash"]),
                    "isUnread": bool(r["is_unread"]),
                    "spfResult": r["spf_result"],
                    "dkimResult": r["dkim_result"],
                    "dmarcResult": r["dmarc_result"],
                    "authTrustStatus": r["auth_trust_status"],
                    "recipientCount": int(r["recipient_count"] or 0),
                    "encryptedMetadata": r["encrypted_metadata"],
                    "expiresAt": float(r["expires_at"]),
                }
                for r in rows
            ]


def get_ready_generation(user_id: str, connection_id: str) -> Optional[Dict[str, Any]]:
    now = time.time()
    if database.use_postgres():
        uid = _pg_uid(user_id)
        now_dt = postgres_database._ts_to_dt(now)
        with postgres_database.get_pg_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT * FROM public.ptg_generations
                    WHERE user_id = %s AND connection_id = %s
                      AND status = 'ready'
                      AND (expires_at IS NULL OR expires_at > %s)
                    ORDER BY built_at DESC NULLS LAST, created_at DESC
                    LIMIT 1;
                    """,
                    (uid, connection_id, now_dt),
                )
                row = cur.fetchone()
        return _row_to_generation(row, True) if row else None

    with database._db_lock:
        with database.get_db_connection() as conn:
            row = conn.execute(
                """
                SELECT * FROM ptg_generations
                WHERE user_id = ? AND connection_id = ?
                  AND status = 'ready'
                  AND (expires_at IS NULL OR expires_at > ?)
                ORDER BY built_at DESC, created_at DESC
                LIMIT 1
                """,
                (user_id, connection_id, now),
            ).fetchone()
            return _row_to_generation(row, False) if row else None


def get_latest_job(user_id: str, connection_id: str) -> Optional[Dict[str, Any]]:
    if database.use_postgres():
        uid = _pg_uid(user_id)
        with postgres_database.get_pg_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT * FROM public.ptg_jobs
                    WHERE user_id = %s AND connection_id = %s
                    ORDER BY created_at DESC LIMIT 1;
                    """,
                    (uid, connection_id),
                )
                row = cur.fetchone()
        return _row_to_job(row, True) if row else None

    with database._db_lock:
        with database.get_db_connection() as conn:
            row = conn.execute(
                """
                SELECT * FROM ptg_jobs
                WHERE user_id = ? AND connection_id = ?
                ORDER BY created_at DESC LIMIT 1
                """,
                (user_id, connection_id),
            ).fetchone()
            return _row_to_job(row, False) if row else None


def create_generation_and_job(
    *,
    user_id: str,
    connection_id: str,
    consent_id: str,
    total_source_messages: int,
    min_source_expires_at: float,
    max_source_expires_at: float,
    provider: str = "google",
    source_revision_hash: Optional[str] = None,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    now = time.time()
    gen_id = str(uuid.uuid4())
    job_id = str(uuid.uuid4())
    # Generation expires no later than the earliest source expiration so no stale derived data outlives its source.
    gen_expires_at = min_source_expires_at

    if database.use_postgres():
        uid = _pg_uid(user_id)
        now_dt = postgres_database._ts_to_dt(now)
        min_dt = postgres_database._ts_to_dt(min_source_expires_at)
        max_dt = postgres_database._ts_to_dt(max_source_expires_at)
        exp_dt = postgres_database._ts_to_dt(gen_expires_at)
        with postgres_database.get_pg_connection() as conn:
            with conn.cursor() as cur:
                # Cancel any stale in-progress jobs/building generations
                cur.execute(
                    """
                    UPDATE public.ptg_jobs
                    SET status = 'cancelled', lease_token = NULL, lease_expires_at = NULL,
                        lease_epoch = lease_epoch + 1, cancelled_at = COALESCE(cancelled_at, %s),
                        updated_at = %s
                    WHERE user_id = %s AND connection_id = %s AND status IN ('queued', 'running', 'paused');
                    """,
                    (now_dt, now_dt, uid, connection_id),
                )
                cur.execute(
                    """
                    UPDATE public.ptg_generations
                    SET status = 'invalidated', invalidated_at = %s, updated_at = %s
                    WHERE user_id = %s AND connection_id = %s AND status = 'building';
                    """,
                    (now_dt, now_dt, uid, connection_id),
                )
                cur.execute(
                    """
                    INSERT INTO public.ptg_generations (
                        id, user_id, connection_id, consent_id, provider, status, source_message_count,
                        source_revision_hash, min_source_expires_at, max_source_expires_at, expires_at,
                        created_at, updated_at
                    ) VALUES (%s, %s, %s, %s, %s, 'building', %s, %s, %s, %s, %s, %s, %s)
                    RETURNING *;
                    """,
                    (gen_id, uid, connection_id, consent_id, provider, int(total_source_messages), source_revision_hash, min_dt, max_dt, exp_dt, now_dt, now_dt),
                )
                gen_row = cur.fetchone()
                cur.execute(
                    """
                    INSERT INTO public.ptg_jobs (
                        id, user_id, connection_id, consent_id, generation_id, provider,
                        status, total_source_messages, started_at, created_at, updated_at
                    ) VALUES (%s, %s, %s, %s, %s, %s, 'queued', %s, %s, %s, %s)
                    RETURNING *;
                    """,
                    (job_id, uid, connection_id, consent_id, gen_id, provider, int(total_source_messages), now_dt, now_dt, now_dt),
                )
                job_row = cur.fetchone()
            conn.commit()
        return _row_to_generation(gen_row, True), _row_to_job(job_row, True)

    with database._db_lock:
        with database.get_db_connection() as conn:
            conn.execute(
                """
                UPDATE ptg_jobs
                SET status = 'cancelled', lease_token = NULL, lease_expires_at = NULL,
                    lease_epoch = lease_epoch + 1, cancelled_at = COALESCE(cancelled_at, ?),
                    updated_at = ?
                WHERE user_id = ? AND connection_id = ? AND status IN ('queued', 'running', 'paused')
                """,
                (now, now, user_id, connection_id),
            )
            conn.execute(
                """
                UPDATE ptg_generations
                SET status = 'invalidated', invalidated_at = ?, updated_at = ?
                WHERE user_id = ? AND connection_id = ? AND status = 'building'
                """,
                (now, now, user_id, connection_id),
            )
            conn.execute(
                """
                INSERT INTO ptg_generations (
                    id, user_id, connection_id, consent_id, provider, status, source_message_count,
                    source_revision_hash, min_source_expires_at, max_source_expires_at, expires_at,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, 'building', ?, ?, ?, ?, ?, ?, ?)
                """,
                (gen_id, user_id, connection_id, consent_id, provider, int(total_source_messages), source_revision_hash, min_source_expires_at, max_source_expires_at, gen_expires_at, now, now),
            )
            conn.execute(
                """
                INSERT INTO ptg_jobs (
                    id, user_id, connection_id, consent_id, generation_id, provider,
                    status, total_source_messages, started_at, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'queued', ?, ?, ?, ?)
                """,
                (job_id, user_id, connection_id, consent_id, gen_id, provider, int(total_source_messages), now, now, now),
            )
            gen_row = conn.execute("SELECT * FROM ptg_generations WHERE id = ?", (gen_id,)).fetchone()
            job_row = conn.execute("SELECT * FROM ptg_jobs WHERE id = ?", (job_id,)).fetchone()
            return _row_to_generation(gen_row, False), _row_to_job(job_row, False)


def claim_job_lease(job_id: str, user_id: str, lease_seconds: float = 25.0) -> Optional[Dict[str, Any]]:
    now = time.time()
    lease_expires_at = now + lease_seconds
    lease_token = f"ptglease_{secrets.token_urlsafe(24)}"

    if database.use_postgres():
        uid = _pg_uid(user_id)
        now_dt = postgres_database._ts_to_dt(now)
        exp_dt = postgres_database._ts_to_dt(lease_expires_at)
        with postgres_database.get_pg_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE public.ptg_jobs j
                    SET status = 'running',
                        lease_token = %s,
                        lease_expires_at = %s,
                        lease_epoch = j.lease_epoch + 1,
                        updated_at = %s
                    FROM public.ptg_consents c, public.ptg_generations g
                    WHERE j.id = %s
                      AND j.user_id = %s
                      AND j.consent_id = c.id
                      AND j.generation_id = g.id
                      AND c.is_active = TRUE
                      AND c.withdrawn_at IS NULL
                      AND g.status = 'building'
                      AND (
                          j.status = 'queued'
                          OR (j.status = 'running' AND (j.lease_expires_at IS NULL OR j.lease_expires_at < %s))
                      )
                    RETURNING j.*;
                    """,
                    (lease_token, exp_dt, now_dt, job_id, uid, now_dt),
                )
                row = cur.fetchone()
            conn.commit()
        return _row_to_job(row, True) if row else None

    with database._db_lock:
        with database.get_db_connection() as conn:
            cur = conn.execute(
                """
                UPDATE ptg_jobs
                SET status = 'running',
                    lease_token = ?,
                    lease_expires_at = ?,
                    lease_epoch = lease_epoch + 1,
                    updated_at = ?
                WHERE id = ?
                  AND user_id = ?
                  AND EXISTS (
                      SELECT 1 FROM ptg_consents c
                      WHERE c.id = ptg_jobs.consent_id AND c.is_active = 1 AND c.withdrawn_at IS NULL
                  )
                  AND EXISTS (
                      SELECT 1 FROM ptg_generations g
                      WHERE g.id = ptg_jobs.generation_id AND g.status = 'building'
                  )
                  AND (
                      status = 'queued'
                      OR (status = 'running' AND (lease_expires_at IS NULL OR lease_expires_at < ?))
                  )
                """,
                (lease_token, lease_expires_at, now, job_id, user_id, now),
            )
            if cur.rowcount == 0:
                return None
            row = conn.execute("SELECT * FROM ptg_jobs WHERE id = ?", (job_id,)).fetchone()
            return _row_to_job(row, False) if row else None


def release_job_lease_to_queued(
    job_id: str,
    user_id: str,
    lease_token: str,
    lease_epoch: int,
) -> None:
    """Releases a worker lease cleanly at the end of a bounded time slice so the next step can resume immediately."""
    now = time.time()
    if database.use_postgres():
        uid = _pg_uid(user_id)
        now_dt = postgres_database._ts_to_dt(now)
        with postgres_database.get_pg_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE public.ptg_jobs
                    SET status = 'queued',
                        lease_token = NULL,
                        lease_expires_at = NULL,
                        updated_at = %s
                    WHERE id = %s AND user_id = %s AND lease_token = %s AND lease_epoch = %s AND status = 'running';
                    """,
                    (now_dt, job_id, uid, lease_token, int(lease_epoch)),
                )
            conn.commit()
        return

    with database._db_lock:
        with database.get_db_connection() as conn:
            conn.execute(
                """
                UPDATE ptg_jobs
                SET status = 'queued',
                    lease_token = NULL,
                    lease_expires_at = NULL,
                    updated_at = ?
                WHERE id = ? AND user_id = ? AND lease_token = ? AND lease_epoch = ? AND status = 'running'
                """,
                (now, job_id, user_id, lease_token, int(lease_epoch)),
            )


def transition_job_control(job_id: str, user_id: str, action: str) -> Optional[Dict[str, Any]]:
    now = time.time()
    if action == "pause":
        allowed_from = ("queued", "running")
        target_status = "paused"
        cancelled_at = None
    elif action == "resume":
        allowed_from = ("paused",)
        target_status = "queued"
        cancelled_at = None
    elif action == "cancel":
        allowed_from = ("queued", "running", "paused")
        target_status = "cancelled"
        cancelled_at = now
    else:
        raise ValueError(f"Unsupported PTG action: {action}")

    if database.use_postgres():
        uid = _pg_uid(user_id)
        now_dt = postgres_database._ts_to_dt(now)
        canc_dt = postgres_database._ts_to_dt(cancelled_at)
        with postgres_database.get_pg_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE public.ptg_jobs
                    SET status = %s,
                        lease_token = NULL,
                        lease_expires_at = NULL,
                        lease_epoch = lease_epoch + 1,
                        cancelled_at = COALESCE(%s, cancelled_at),
                        updated_at = %s
                    WHERE id = %s AND user_id = %s AND status = ANY(%s)
                    RETURNING *;
                    """,
                    (target_status, canc_dt, now_dt, job_id, uid, list(allowed_from)),
                )
                row = cur.fetchone()
                if row and target_status == "cancelled":
                    cur.execute(
                        """
                        UPDATE public.ptg_generations
                        SET status = 'invalidated', invalidated_at = %s, updated_at = %s
                        WHERE id = %s AND user_id = %s AND status = 'building';
                        """,
                        (now_dt, now_dt, str(row["generation_id"]), uid),
                    )
            conn.commit()
        return _row_to_job(row, True) if row else None

    placeholders = ",".join("?" for _ in allowed_from)
    with database._db_lock:
        with database.get_db_connection() as conn:
            cur = conn.execute(
                f"""
                UPDATE ptg_jobs
                SET status = ?,
                    lease_token = NULL,
                    lease_expires_at = NULL,
                    lease_epoch = lease_epoch + 1,
                    cancelled_at = COALESCE(?, cancelled_at),
                    updated_at = ?
                WHERE id = ? AND user_id = ? AND status IN ({placeholders})
                """,
                (target_status, cancelled_at, now, job_id, user_id, *allowed_from),
            )
            if cur.rowcount == 0:
                return None
            row = conn.execute("SELECT * FROM ptg_jobs WHERE id = ? AND user_id = ?", (job_id, user_id)).fetchone()
            if row and target_status == "cancelled":
                conn.execute(
                    """
                    UPDATE ptg_generations
                    SET status = 'invalidated', invalidated_at = ?, updated_at = ?
                    WHERE id = ? AND user_id = ? AND status = 'building'
                    """,
                    (now, now, str(row["generation_id"]), user_id),
                )
            return _row_to_job(row, False) if row else None


def commit_graph_batch(
    *,
    job_id: str,
    user_id: str,
    connection_id: str,
    generation_id: str,
    lease_token: str,
    lease_epoch: int,
    msg_markers: List[str],
    node_deltas: List[Dict[str, Any]],
    edge_deltas: List[Dict[str, Any]],
    seen_markers: List[Tuple[str, str, str, str, float]],
    cursor_ts: Optional[float],
    cursor_id: Optional[str],
    newly_processed_count: int,
    error_count_delta: int,
) -> int:
    """
    Atomically verifies worker lease + active consents + building generation,
    deduplicates source messages/threads/days via `ptg_seen_markers`,
    batch-upserts `ptg_nodes` & `ptg_edges`, and advances the job keyset cursor.
    """
    now = time.time()
    if database.use_postgres():
        uid = _pg_uid(user_id)
        now_dt = postgres_database._ts_to_dt(now)
        with postgres_database.get_pg_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT j.id
                    FROM public.ptg_jobs j
                    JOIN public.ptg_consents pc ON j.consent_id = pc.id
                    JOIN public.ptg_generations g ON j.generation_id = g.id
                    JOIN public.gmail_ingestion_consents ic ON ic.user_id = j.user_id AND ic.connection_id = j.connection_id
                    WHERE j.id = %s AND j.user_id = %s AND j.connection_id = %s
                      AND j.generation_id = %s
                      AND j.lease_token = %s AND j.lease_epoch = %s
                      AND j.status = 'running' AND j.lease_expires_at >= NOW()
                      AND pc.is_active = TRUE AND pc.withdrawn_at IS NULL
                      AND ic.is_active = TRUE AND ic.withdrawn_at IS NULL
                      AND g.status = 'building'
                      AND (g.expires_at IS NULL OR g.expires_at > NOW())
                    FOR UPDATE OF j;
                    """,
                    (job_id, uid, connection_id, generation_id, lease_token, int(lease_epoch)),
                )
                if cur.fetchone() is None:
                    conn.rollback()
                    raise PermissionError("PTG lease invalidated, consent withdrawn, or generation cancelled.")

                # Record message-level dedup markers in batch
                new_msgs = len(msg_markers)
                if msg_markers:
                    cur.executemany(
                        """
                        INSERT INTO public.ptg_seen_markers (
                            generation_id, user_id, connection_id, scope_type, owner_key, marker_type, marker_hash, expires_at
                        ) VALUES (%s, %s, %s, 'node', 'gen', 'msg', %s, %s)
                        ON CONFLICT DO NOTHING;
                        """,
                        [
                            (generation_id, uid, connection_id, msg_hash, postgres_database._ts_to_dt(exp_ts))
                            for msg_hash, exp_ts in msg_markers
                        ],
                    )

                # Track newly seen thread/day markers per node/edge in one query + batch insert
                new_marker_counts: Dict[Tuple[str, str, str], int] = {}
                if seen_markers:
                    marker_hashes = list({m[3] for m in seen_markers})
                    cur.execute(
                        """
                        SELECT scope_type, owner_key, marker_type, marker_hash
                        FROM public.ptg_seen_markers
                        WHERE generation_id = %s AND marker_hash = ANY(%s);
                        """,
                        (generation_id, marker_hashes),
                    )
                    existing_markers = {
                        (r["scope_type"], r["owner_key"], r["marker_type"], r["marker_hash"])
                        for r in cur.fetchall()
                    }
                    to_insert = []
                    for scope_type, owner_key, marker_type, marker_hash, exp_ts in seen_markers:
                        if (scope_type, owner_key, marker_type, marker_hash) not in existing_markers:
                            existing_markers.add((scope_type, owner_key, marker_type, marker_hash))
                            k = (scope_type, owner_key, marker_type)
                            new_marker_counts[k] = new_marker_counts.get(k, 0) + 1
                            to_insert.append(
                                (generation_id, uid, connection_id, scope_type, owner_key, marker_type, marker_hash, postgres_database._ts_to_dt(exp_ts))
                            )
                    if to_insert:
                        cur.executemany(
                            """
                            INSERT INTO public.ptg_seen_markers (
                                generation_id, user_id, connection_id, scope_type, owner_key, marker_type, marker_hash, expires_at
                            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                            ON CONFLICT DO NOTHING;
                            """,
                            to_insert,
                        )

                # Upsert nodes and map (node_type, entity_key_id) -> node_id
                node_id_map: Dict[Tuple[str, str], str] = {}
                for nd in node_deltas:
                    owner_key = f"{nd['nodeType']}:{nd['entityKeyId']}"
                    new_threads = new_marker_counts.get(("node", owner_key, "thread"), 0)
                    new_days = new_marker_counts.get(("node", owner_key, "day"), 0)
                    cur.execute(
                        """
                        INSERT INTO public.ptg_nodes (
                            id, user_id, connection_id, generation_id, node_type, entity_key_id,
                            encrypted_label, domain_key_id, registrable_domain_key_id,
                            resolution_method, resolution_evidence, uncertainty_level,
                            is_public_provider, is_mailing_list,
                            first_seen_at, last_seen_at,
                            incoming_count, outgoing_count, unique_thread_count, active_days_count,
                            spam_count, trash_count,
                            spf_pass_count, spf_fail_count, spf_unknown_count,
                            dkim_pass_count, dkim_fail_count, dkim_unknown_count,
                            dmarc_pass_count, dmarc_fail_count, dmarc_unknown_count,
                            reply_to_mismatch_count, bidirectional, expires_at, created_at, updated_at
                        ) VALUES (
                            %s, %s, %s, %s, %s, %s,
                            %s, %s, %s,
                            %s, %s, %s,
                            %s, %s,
                            %s, %s,
                            %s, %s, %s, %s,
                            %s, %s,
                            %s, %s, %s,
                            %s, %s, %s,
                            %s, %s, %s,
                            %s, %s, %s, %s, %s
                        )
                        ON CONFLICT (generation_id, node_type, entity_key_id) DO UPDATE SET
                            is_mailing_list = public.ptg_nodes.is_mailing_list OR EXCLUDED.is_mailing_list,
                            first_seen_at = LEAST(public.ptg_nodes.first_seen_at, EXCLUDED.first_seen_at),
                            last_seen_at = GREATEST(public.ptg_nodes.last_seen_at, EXCLUDED.last_seen_at),
                            incoming_count = public.ptg_nodes.incoming_count + EXCLUDED.incoming_count,
                            outgoing_count = public.ptg_nodes.outgoing_count + EXCLUDED.outgoing_count,
                            unique_thread_count = public.ptg_nodes.unique_thread_count + EXCLUDED.unique_thread_count,
                            active_days_count = public.ptg_nodes.active_days_count + EXCLUDED.active_days_count,
                            spam_count = public.ptg_nodes.spam_count + EXCLUDED.spam_count,
                            trash_count = public.ptg_nodes.trash_count + EXCLUDED.trash_count,
                            spf_pass_count = public.ptg_nodes.spf_pass_count + EXCLUDED.spf_pass_count,
                            spf_fail_count = public.ptg_nodes.spf_fail_count + EXCLUDED.spf_fail_count,
                            spf_unknown_count = public.ptg_nodes.spf_unknown_count + EXCLUDED.spf_unknown_count,
                            dkim_pass_count = public.ptg_nodes.dkim_pass_count + EXCLUDED.dkim_pass_count,
                            dkim_fail_count = public.ptg_nodes.dkim_fail_count + EXCLUDED.dkim_fail_count,
                            dkim_unknown_count = public.ptg_nodes.dkim_unknown_count + EXCLUDED.dkim_unknown_count,
                            dmarc_pass_count = public.ptg_nodes.dmarc_pass_count + EXCLUDED.dmarc_pass_count,
                            dmarc_fail_count = public.ptg_nodes.dmarc_fail_count + EXCLUDED.dmarc_fail_count,
                            dmarc_unknown_count = public.ptg_nodes.dmarc_unknown_count + EXCLUDED.dmarc_unknown_count,
                            reply_to_mismatch_count = public.ptg_nodes.reply_to_mismatch_count + EXCLUDED.reply_to_mismatch_count,
                            bidirectional = (
                                (public.ptg_nodes.incoming_count + EXCLUDED.incoming_count) > 0
                                AND (public.ptg_nodes.outgoing_count + EXCLUDED.outgoing_count) > 0
                            ),
                            expires_at = LEAST(public.ptg_nodes.expires_at, EXCLUDED.expires_at),
                            updated_at = EXCLUDED.updated_at
                        RETURNING id;
                        """,
                        (
                            str(uuid.uuid4()), uid, connection_id, generation_id,
                            nd["nodeType"], nd["entityKeyId"],
                            nd["encryptedLabel"], nd["domainKeyId"], nd["registrableDomainKeyId"],
                            nd["resolutionMethod"], nd["resolutionEvidence"], nd["uncertaintyLevel"],
                            bool(nd["isPublicProvider"]), bool(nd["isMailingList"]),
                            postgres_database._ts_to_dt(nd["firstSeenAt"]),
                            postgres_database._ts_to_dt(nd["lastSeenAt"]),
                            int(nd["incomingCount"]), int(nd["outgoingCount"]), int(new_threads), int(new_days),
                            int(nd["spamCount"]), int(nd["trashCount"]),
                            int(nd["spfPassCount"]), int(nd["spfFailCount"]), int(nd["spfUnknownCount"]),
                            int(nd["dkimPassCount"]), int(nd["dkimFailCount"]), int(nd["dkimUnknownCount"]),
                            int(nd["dmarcPassCount"]), int(nd["dmarcFailCount"]), int(nd["dmarcUnknownCount"]),
                            int(nd["replyToMismatchCount"]),
                            bool(nd["incomingCount"] > 0 and nd["outgoingCount"] > 0),
                            postgres_database._ts_to_dt(nd["expiresAt"]),
                            now_dt, now_dt,
                        ),
                    )
                    node_id_map[(nd["nodeType"], nd["entityKeyId"])] = str(cur.fetchone()["id"])

                # Upsert edges
                for ed in edge_deltas:
                    src_id = node_id_map[(ed["sourceNodeType"], ed["sourceEntityKeyId"])]
                    tgt_id = node_id_map[(ed["targetNodeType"], ed["targetEntityKeyId"])]
                    edge_owner = f"{ed['edgeType']}:{ed['sourceEntityKeyId']}:{ed['targetEntityKeyId']}"
                    new_threads = new_marker_counts.get(("edge", edge_owner, "thread"), 0)
                    new_days = new_marker_counts.get(("edge", edge_owner, "day"), 0)
                    cur.execute(
                        """
                        INSERT INTO public.ptg_edges (
                            id, user_id, connection_id, generation_id, source_node_id, target_node_id,
                            edge_type, resolution_method, resolution_evidence, uncertainty_level,
                            first_seen_at, last_seen_at,
                            message_count, incoming_count, outgoing_count, unique_thread_count, active_days_count,
                            spam_count, trash_count,
                            spf_pass_count, spf_fail_count, spf_unknown_count,
                            dkim_pass_count, dkim_fail_count, dkim_unknown_count,
                            dmarc_pass_count, dmarc_fail_count, dmarc_unknown_count,
                            reply_to_mismatch_count, bidirectional, provenance_encrypted,
                            expires_at, created_at, updated_at
                        ) VALUES (
                            %s, %s, %s, %s, %s, %s,
                            %s, %s, %s, %s,
                            %s, %s,
                            %s, %s, %s, %s, %s,
                            %s, %s,
                            %s, %s, %s,
                            %s, %s, %s,
                            %s, %s, %s,
                            %s, %s, %s,
                            %s, %s, %s
                        )
                        ON CONFLICT (generation_id, source_node_id, target_node_id, edge_type) DO UPDATE SET
                            first_seen_at = LEAST(public.ptg_edges.first_seen_at, EXCLUDED.first_seen_at),
                            last_seen_at = GREATEST(public.ptg_edges.last_seen_at, EXCLUDED.last_seen_at),
                            message_count = public.ptg_edges.message_count + EXCLUDED.message_count,
                            incoming_count = public.ptg_edges.incoming_count + EXCLUDED.incoming_count,
                            outgoing_count = public.ptg_edges.outgoing_count + EXCLUDED.outgoing_count,
                            unique_thread_count = public.ptg_edges.unique_thread_count + EXCLUDED.unique_thread_count,
                            active_days_count = public.ptg_edges.active_days_count + EXCLUDED.active_days_count,
                            spam_count = public.ptg_edges.spam_count + EXCLUDED.spam_count,
                            trash_count = public.ptg_edges.trash_count + EXCLUDED.trash_count,
                            spf_pass_count = public.ptg_edges.spf_pass_count + EXCLUDED.spf_pass_count,
                            spf_fail_count = public.ptg_edges.spf_fail_count + EXCLUDED.spf_fail_count,
                            spf_unknown_count = public.ptg_edges.spf_unknown_count + EXCLUDED.spf_unknown_count,
                            dkim_pass_count = public.ptg_edges.dkim_pass_count + EXCLUDED.dkim_pass_count,
                            dkim_fail_count = public.ptg_edges.dkim_fail_count + EXCLUDED.dkim_fail_count,
                            dkim_unknown_count = public.ptg_edges.dkim_unknown_count + EXCLUDED.dkim_unknown_count,
                            dmarc_pass_count = public.ptg_edges.dmarc_pass_count + EXCLUDED.dmarc_pass_count,
                            dmarc_fail_count = public.ptg_edges.dmarc_fail_count + EXCLUDED.dmarc_fail_count,
                            dmarc_unknown_count = public.ptg_edges.dmarc_unknown_count + EXCLUDED.dmarc_unknown_count,
                            reply_to_mismatch_count = public.ptg_edges.reply_to_mismatch_count + EXCLUDED.reply_to_mismatch_count,
                            bidirectional = (
                                (public.ptg_edges.incoming_count + EXCLUDED.incoming_count) > 0
                                AND (public.ptg_edges.outgoing_count + EXCLUDED.outgoing_count) > 0
                            ),
                            expires_at = LEAST(public.ptg_edges.expires_at, EXCLUDED.expires_at),
                            updated_at = EXCLUDED.updated_at;
                        """,
                        (
                            str(uuid.uuid4()), uid, connection_id, generation_id, src_id, tgt_id,
                            ed["edgeType"], ed["resolutionMethod"], ed["resolutionEvidence"], ed["uncertaintyLevel"],
                            postgres_database._ts_to_dt(ed["firstSeenAt"]),
                            postgres_database._ts_to_dt(ed["lastSeenAt"]),
                            int(ed["messageCount"]), int(ed["incomingCount"]), int(ed["outgoingCount"]),
                            int(new_threads), int(new_days),
                            int(ed["spamCount"]), int(ed["trashCount"]),
                            int(ed["spfPassCount"]), int(ed["spfFailCount"]), int(ed["spfUnknownCount"]),
                            int(ed["dkimPassCount"]), int(ed["dkimFailCount"]), int(ed["dkimUnknownCount"]),
                            int(ed["dmarcPassCount"]), int(ed["dmarcFailCount"]), int(ed["dmarcUnknownCount"]),
                            int(ed["replyToMismatchCount"]),
                            bool(ed["incomingCount"] > 0 and ed["outgoingCount"] > 0),
                            ed["provenanceEncrypted"],
                            postgres_database._ts_to_dt(ed["expiresAt"]),
                            now_dt, now_dt,
                        ),
                    )

                cur.execute(
                    """
                    UPDATE public.ptg_jobs
                    SET last_cursor_ts = COALESCE(%s, last_cursor_ts),
                        last_cursor_id = COALESCE(%s, last_cursor_id),
                        processed_messages = processed_messages + %s,
                        error_count = error_count + %s,
                        updated_at = %s
                    WHERE id = %s AND lease_token = %s AND lease_epoch = %s;
                    """,
                    (
                        postgres_database._ts_to_dt(cursor_ts) if cursor_ts is not None else None,
                        cursor_id,
                        int(newly_processed_count),
                        int(error_count_delta),
                        now_dt,
                        job_id,
                        lease_token,
                        int(lease_epoch),
                    ),
                )
            conn.commit()
        return new_msgs

    with database._db_lock:
        with database.get_db_connection() as conn:
            job_row = conn.execute(
                """
                SELECT j.id
                FROM ptg_jobs j
                JOIN ptg_consents pc ON j.consent_id = pc.id
                JOIN ptg_generations g ON j.generation_id = g.id
                JOIN gmail_ingestion_consents ic ON ic.user_id = j.user_id AND ic.connection_id = j.connection_id
                WHERE j.id = ? AND j.user_id = ? AND j.connection_id = ?
                  AND j.generation_id = ?
                  AND j.lease_token = ? AND j.lease_epoch = ?
                  AND j.status = 'running' AND j.lease_expires_at >= ?
                  AND pc.is_active = 1 AND pc.withdrawn_at IS NULL
                  AND ic.is_active = 1 AND ic.withdrawn_at IS NULL
                  AND g.status = 'building'
                  AND (g.expires_at IS NULL OR g.expires_at > ?)
                """,
                (job_id, user_id, connection_id, generation_id, lease_token, int(lease_epoch), now, now),
            ).fetchone()
            if not job_row:
                raise PermissionError("PTG lease invalidated, consent withdrawn, or generation cancelled.")

            new_msgs = len(msg_markers)
            if msg_markers:
                conn.executemany(
                    """
                    INSERT INTO ptg_seen_markers (
                        generation_id, user_id, connection_id, scope_type, owner_key, marker_type, marker_hash, expires_at
                    ) VALUES (?, ?, ?, 'node', 'gen', 'msg', ?, ?)
                    ON CONFLICT DO NOTHING
                    """,
                    [(generation_id, user_id, connection_id, msg_hash, exp_ts) for msg_hash, exp_ts in msg_markers],
                )

            new_marker_counts: Dict[Tuple[str, str, str], int] = {}
            if seen_markers:
                existing_rows = conn.execute(
                    "SELECT scope_type, owner_key, marker_type, marker_hash FROM ptg_seen_markers WHERE generation_id = ?",
                    (generation_id,),
                ).fetchall()
                existing_markers = {
                    (r["scope_type"], r["owner_key"], r["marker_type"], r["marker_hash"])
                    for r in existing_rows
                }
                to_insert = []
                for scope_type, owner_key, marker_type, marker_hash, exp_ts in seen_markers:
                    if (scope_type, owner_key, marker_type, marker_hash) not in existing_markers:
                        existing_markers.add((scope_type, owner_key, marker_type, marker_hash))
                        k = (scope_type, owner_key, marker_type)
                        new_marker_counts[k] = new_marker_counts.get(k, 0) + 1
                        to_insert.append((generation_id, user_id, connection_id, scope_type, owner_key, marker_type, marker_hash, exp_ts))
                if to_insert:
                    conn.executemany(
                        """
                        INSERT INTO ptg_seen_markers (
                            generation_id, user_id, connection_id, scope_type, owner_key, marker_type, marker_hash, expires_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT DO NOTHING
                        """,
                        to_insert,
                    )

            node_id_map: Dict[Tuple[str, str], str] = {}
            for nd in node_deltas:
                owner_key = f"{nd['nodeType']}:{nd['entityKeyId']}"
                new_threads = new_marker_counts.get(("node", owner_key, "thread"), 0)
                new_days = new_marker_counts.get(("node", owner_key, "day"), 0)
                nid = str(uuid.uuid4())
                conn.execute(
                    """
                    INSERT INTO ptg_nodes (
                        id, user_id, connection_id, generation_id, node_type, entity_key_id,
                        encrypted_label, domain_key_id, registrable_domain_key_id,
                        resolution_method, resolution_evidence, uncertainty_level,
                        is_public_provider, is_mailing_list,
                        first_seen_at, last_seen_at,
                        incoming_count, outgoing_count, unique_thread_count, active_days_count,
                        spam_count, trash_count,
                        spf_pass_count, spf_fail_count, spf_unknown_count,
                        dkim_pass_count, dkim_fail_count, dkim_unknown_count,
                        dmarc_pass_count, dmarc_fail_count, dmarc_unknown_count,
                        reply_to_mismatch_count, bidirectional, expires_at, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(generation_id, node_type, entity_key_id) DO UPDATE SET
                        is_mailing_list = ptg_nodes.is_mailing_list OR excluded.is_mailing_list,
                        first_seen_at = MIN(ptg_nodes.first_seen_at, excluded.first_seen_at),
                        last_seen_at = MAX(ptg_nodes.last_seen_at, excluded.last_seen_at),
                        incoming_count = ptg_nodes.incoming_count + excluded.incoming_count,
                        outgoing_count = ptg_nodes.outgoing_count + excluded.outgoing_count,
                        unique_thread_count = ptg_nodes.unique_thread_count + excluded.unique_thread_count,
                        active_days_count = ptg_nodes.active_days_count + excluded.active_days_count,
                        spam_count = ptg_nodes.spam_count + excluded.spam_count,
                        trash_count = ptg_nodes.trash_count + excluded.trash_count,
                        spf_pass_count = ptg_nodes.spf_pass_count + excluded.spf_pass_count,
                        spf_fail_count = ptg_nodes.spf_fail_count + excluded.spf_fail_count,
                        spf_unknown_count = ptg_nodes.spf_unknown_count + excluded.spf_unknown_count,
                        dkim_pass_count = ptg_nodes.dkim_pass_count + excluded.dkim_pass_count,
                        dkim_fail_count = ptg_nodes.dkim_fail_count + excluded.dkim_fail_count,
                        dkim_unknown_count = ptg_nodes.dkim_unknown_count + excluded.dkim_unknown_count,
                        dmarc_pass_count = ptg_nodes.dmarc_pass_count + excluded.dmarc_pass_count,
                        dmarc_fail_count = ptg_nodes.dmarc_fail_count + excluded.dmarc_fail_count,
                        dmarc_unknown_count = ptg_nodes.dmarc_unknown_count + excluded.dmarc_unknown_count,
                        reply_to_mismatch_count = ptg_nodes.reply_to_mismatch_count + excluded.reply_to_mismatch_count,
                        bidirectional = CASE WHEN (ptg_nodes.incoming_count + excluded.incoming_count) > 0 AND (ptg_nodes.outgoing_count + excluded.outgoing_count) > 0 THEN 1 ELSE 0 END,
                        expires_at = MIN(ptg_nodes.expires_at, excluded.expires_at),
                        updated_at = excluded.updated_at
                    """,
                    (
                        nid, user_id, connection_id, generation_id,
                        nd["nodeType"], nd["entityKeyId"],
                        nd["encryptedLabel"], nd["domainKeyId"], nd["registrableDomainKeyId"],
                        nd["resolutionMethod"], nd["resolutionEvidence"], nd["uncertaintyLevel"],
                        int(bool(nd["isPublicProvider"])), int(bool(nd["isMailingList"])),
                        nd["firstSeenAt"], nd["lastSeenAt"],
                        int(nd["incomingCount"]), int(nd["outgoingCount"]), int(new_threads), int(new_days),
                        int(nd["spamCount"]), int(nd["trashCount"]),
                        int(nd["spfPassCount"]), int(nd["spfFailCount"]), int(nd["spfUnknownCount"]),
                        int(nd["dkimPassCount"]), int(nd["dkimFailCount"]), int(nd["dkimUnknownCount"]),
                        int(nd["dmarcPassCount"]), int(nd["dmarcFailCount"]), int(nd["dmarcUnknownCount"]),
                        int(nd["replyToMismatchCount"]),
                        int(nd["incomingCount"] > 0 and nd["outgoingCount"] > 0),
                        nd["expiresAt"],
                        now, now,
                    ),
                )
                fetched = conn.execute(
                    "SELECT id FROM ptg_nodes WHERE generation_id = ? AND node_type = ? AND entity_key_id = ?",
                    (generation_id, nd["nodeType"], nd["entityKeyId"]),
                ).fetchone()
                node_id_map[(nd["nodeType"], nd["entityKeyId"])] = str(fetched["id"])

            for ed in edge_deltas:
                src_id = node_id_map[(ed["sourceNodeType"], ed["sourceEntityKeyId"])]
                tgt_id = node_id_map[(ed["targetNodeType"], ed["targetEntityKeyId"])]
                edge_owner = f"{ed['edgeType']}:{ed['sourceEntityKeyId']}:{ed['targetEntityKeyId']}"
                new_threads = new_marker_counts.get(("edge", edge_owner, "thread"), 0)
                new_days = new_marker_counts.get(("edge", edge_owner, "day"), 0)
                conn.execute(
                    """
                    INSERT INTO ptg_edges (
                        id, user_id, connection_id, generation_id, source_node_id, target_node_id,
                        edge_type, resolution_method, resolution_evidence, uncertainty_level,
                        first_seen_at, last_seen_at,
                        message_count, incoming_count, outgoing_count, unique_thread_count, active_days_count,
                        spam_count, trash_count,
                        spf_pass_count, spf_fail_count, spf_unknown_count,
                        dkim_pass_count, dkim_fail_count, dkim_unknown_count,
                        dmarc_pass_count, dmarc_fail_count, dmarc_unknown_count,
                        reply_to_mismatch_count, bidirectional, provenance_encrypted,
                        expires_at, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(generation_id, source_node_id, target_node_id, edge_type) DO UPDATE SET
                        first_seen_at = MIN(ptg_edges.first_seen_at, excluded.first_seen_at),
                        last_seen_at = MAX(ptg_edges.last_seen_at, excluded.last_seen_at),
                        message_count = ptg_edges.message_count + excluded.message_count,
                        incoming_count = ptg_edges.incoming_count + excluded.incoming_count,
                        outgoing_count = ptg_edges.outgoing_count + excluded.outgoing_count,
                        unique_thread_count = ptg_edges.unique_thread_count + excluded.unique_thread_count,
                        active_days_count = ptg_edges.active_days_count + excluded.active_days_count,
                        spam_count = ptg_edges.spam_count + excluded.spam_count,
                        trash_count = ptg_edges.trash_count + excluded.trash_count,
                        spf_pass_count = ptg_edges.spf_pass_count + excluded.spf_pass_count,
                        spf_fail_count = ptg_edges.spf_fail_count + excluded.spf_fail_count,
                        spf_unknown_count = ptg_edges.spf_unknown_count + excluded.spf_unknown_count,
                        dkim_pass_count = ptg_edges.dkim_pass_count + excluded.dkim_pass_count,
                        dkim_fail_count = ptg_edges.dkim_fail_count + excluded.dkim_fail_count,
                        dkim_unknown_count = ptg_edges.dkim_unknown_count + excluded.dkim_unknown_count,
                        dmarc_pass_count = ptg_edges.dmarc_pass_count + excluded.dmarc_pass_count,
                        dmarc_fail_count = ptg_edges.dmarc_fail_count + excluded.dmarc_fail_count,
                        dmarc_unknown_count = ptg_edges.dmarc_unknown_count + excluded.dmarc_unknown_count,
                        reply_to_mismatch_count = ptg_edges.reply_to_mismatch_count + excluded.reply_to_mismatch_count,
                        bidirectional = CASE WHEN (ptg_edges.incoming_count + excluded.incoming_count) > 0 AND (ptg_edges.outgoing_count + excluded.outgoing_count) > 0 THEN 1 ELSE 0 END,
                        expires_at = MIN(ptg_edges.expires_at, excluded.expires_at),
                        updated_at = excluded.updated_at
                    """,
                    (
                        str(uuid.uuid4()), user_id, connection_id, generation_id, src_id, tgt_id,
                        ed["edgeType"], ed["resolutionMethod"], ed["resolutionEvidence"], ed["uncertaintyLevel"],
                        ed["firstSeenAt"], ed["lastSeenAt"],
                        int(ed["messageCount"]), int(ed["incomingCount"]), int(ed["outgoingCount"]),
                        int(new_threads), int(new_days),
                        int(ed["spamCount"]), int(ed["trashCount"]),
                        int(ed["spfPassCount"]), int(ed["spfFailCount"]), int(ed["spfUnknownCount"]),
                        int(ed["dkimPassCount"]), int(ed["dkimFailCount"]), int(ed["dkimUnknownCount"]),
                        int(ed["dmarcPassCount"]), int(ed["dmarcFailCount"]), int(ed["dmarcUnknownCount"]),
                        int(ed["replyToMismatchCount"]),
                        int(ed["incomingCount"] > 0 and ed["outgoingCount"] > 0),
                        ed["provenanceEncrypted"],
                        ed["expiresAt"],
                        now, now,
                    ),
                )

            conn.execute(
                """
                UPDATE ptg_jobs
                SET last_cursor_ts = COALESCE(?, last_cursor_ts),
                    last_cursor_id = COALESCE(?, last_cursor_id),
                    processed_messages = processed_messages + ?,
                    error_count = error_count + ?,
                    updated_at = ?
                WHERE id = ? AND lease_token = ? AND lease_epoch = ?
                """,
                (cursor_ts, cursor_id, int(newly_processed_count), int(error_count_delta), now, job_id, lease_token, int(lease_epoch)),
            )
            return new_msgs


def finalize_generation_and_cleanup_markers(
    *,
    job_id: str,
    user_id: str,
    connection_id: str,
    generation_id: str,
    lease_token: str,
    lease_epoch: int,
) -> Optional[Dict[str, Any]]:
    """
    Atomically verifies source consistency and active consent before swapping
    generation to 'ready', purging older generations/markers, and completing job.
    Refuses publication and invalidates the generation if source data changed or
    consent was withdrawn during build.
    """
    from app import mailbox_db

    live_cnt, _, _, live_rev = mailbox_db.count_universal_source_metadata(user_id, connection_id)
    now = time.time()
    if database.use_postgres():
        uid = _pg_uid(user_id)
        now_dt = postgres_database._ts_to_dt(now)
        with postgres_database.get_pg_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT j.id, g.source_revision_hash, g.expires_at AS gen_expires_at,
                           c.is_active, c.withdrawn_at
                    FROM public.ptg_jobs j
                    JOIN public.ptg_generations g ON g.id = j.generation_id
                    LEFT JOIN public.ptg_consents c ON c.id = g.consent_id
                    WHERE j.id = %s AND j.user_id = %s AND j.generation_id = %s
                      AND j.lease_token = %s AND j.lease_epoch = %s AND j.status = 'running'
                      AND g.status = 'building'
                    FOR UPDATE OF j;
                    """,
                    (job_id, uid, generation_id, lease_token, int(lease_epoch)),
                )
                chk_row = cur.fetchone()
                if chk_row is None:
                    conn.rollback()
                    return None

                expected_rev = chk_row["source_revision_hash"]
                gen_exp_ts = postgres_database._dt_to_ts(chk_row["gen_expires_at"]) if chk_row["gen_expires_at"] is not None else None
                not_expired = gen_exp_ts is None or gen_exp_ts > now
                consent_active = bool(chk_row["is_active"]) and chk_row["withdrawn_at"] is None
                source_consistent = live_cnt > 0 and (not expected_rev or expected_rev == live_rev)
                if not not_expired or not consent_active or not source_consistent:
                    cur.execute(
                        """
                        UPDATE public.ptg_generations
                        SET status = 'invalidated', invalidated_at = %s, updated_at = %s
                        WHERE id = %s AND user_id = %s AND status = 'building';
                        """,
                        (now_dt, now_dt, generation_id, uid),
                    )
                    cur.execute("DELETE FROM public.ptg_seen_markers WHERE generation_id = %s;", (generation_id,))
                    cur.execute(
                        """
                        UPDATE public.ptg_jobs
                        SET status = 'cancelled', lease_token = NULL, lease_expires_at = NULL,
                            cancelled_at = COALESCE(cancelled_at, %s),
                            last_error_code = 'source_changed_or_consent_withdrawn',
                            last_error_message = 'source_changed_or_consent_withdrawn_during_build',
                            updated_at = %s
                        WHERE id = %s AND lease_token = %s AND lease_epoch = %s;
                        """,
                        (now_dt, now_dt, job_id, lease_token, int(lease_epoch)),
                    )
                    conn.commit()
                    return None

                cur.execute("SELECT COUNT(*) AS cnt FROM public.ptg_nodes WHERE generation_id = %s;", (generation_id,))
                node_cnt = int(cur.fetchone()["cnt"])
                cur.execute("SELECT COUNT(*) AS cnt FROM public.ptg_edges WHERE generation_id = %s;", (generation_id,))
                edge_cnt = int(cur.fetchone()["cnt"])

                # Invalidate previous ready generations and delete their rows
                cur.execute(
                    """
                    DELETE FROM public.ptg_generations
                    WHERE user_id = %s AND connection_id = %s AND id <> %s AND status IN ('ready', 'invalidated');
                    """,
                    (uid, connection_id, generation_id),
                )
                cur.execute(
                    """
                    UPDATE public.ptg_generations
                    SET status = 'ready', node_count = %s, edge_count = %s,
                        built_at = %s, updated_at = %s
                    WHERE id = %s AND user_id = %s AND status = 'building'
                    RETURNING *;
                    """,
                    (node_cnt, edge_cnt, now_dt, now_dt, generation_id, uid),
                )
                gen_row = cur.fetchone()
                cur.execute("DELETE FROM public.ptg_seen_markers WHERE generation_id = %s;", (generation_id,))
                cur.execute(
                    """
                    UPDATE public.ptg_jobs
                    SET status = 'completed', lease_token = NULL, lease_expires_at = NULL,
                        completed_at = %s, updated_at = %s
                    WHERE id = %s AND lease_token = %s AND lease_epoch = %s;
                    """,
                    (now_dt, now_dt, job_id, lease_token, int(lease_epoch)),
                )
            conn.commit()
        return _row_to_generation(gen_row, True) if gen_row else None

    with database._db_lock:
        with database.get_db_connection() as conn:
            chk = conn.execute(
                """
                SELECT j.id, g.source_revision_hash, g.expires_at AS gen_expires_at,
                       c.is_active, c.withdrawn_at
                FROM ptg_jobs j
                JOIN ptg_generations g ON g.id = j.generation_id
                LEFT JOIN ptg_consents c ON c.id = g.consent_id
                WHERE j.id = ? AND j.user_id = ? AND j.generation_id = ?
                  AND j.lease_token = ? AND j.lease_epoch = ? AND j.status = 'running'
                  AND g.status = 'building'
                """,
                (job_id, user_id, generation_id, lease_token, int(lease_epoch)),
            ).fetchone()
            if not chk:
                return None

            expected_rev = chk["source_revision_hash"]
            gen_exp_ts = float(chk["gen_expires_at"]) if chk["gen_expires_at"] is not None else None
            not_expired = gen_exp_ts is None or gen_exp_ts > now
            consent_active = bool(chk["is_active"]) and chk["withdrawn_at"] is None
            source_consistent = live_cnt > 0 and (not expected_rev or expected_rev == live_rev)
            if not not_expired or not consent_active or not source_consistent:
                conn.execute(
                    """
                    UPDATE ptg_generations
                    SET status = 'invalidated', invalidated_at = ?, updated_at = ?
                    WHERE id = ? AND user_id = ? AND status = 'building'
                    """,
                    (now, now, generation_id, user_id),
                )
                conn.execute("DELETE FROM ptg_seen_markers WHERE generation_id = ?", (generation_id,))
                conn.execute(
                    """
                    UPDATE ptg_jobs
                    SET status = 'cancelled', lease_token = NULL, lease_expires_at = NULL,
                        cancelled_at = COALESCE(cancelled_at, ?),
                        last_error_code = 'source_changed_or_consent_withdrawn',
                        last_error_message = 'source_changed_or_consent_withdrawn_during_build',
                        updated_at = ?
                    WHERE id = ? AND lease_token = ? AND lease_epoch = ?
                    """,
                    (now, now, job_id, lease_token, int(lease_epoch)),
                )
                return None
            node_cnt = int(conn.execute("SELECT COUNT(*) FROM ptg_nodes WHERE generation_id = ?", (generation_id,)).fetchone()[0])
            edge_cnt = int(conn.execute("SELECT COUNT(*) FROM ptg_edges WHERE generation_id = ?", (generation_id,)).fetchone()[0])
            conn.execute(
                """
                DELETE FROM ptg_generations
                WHERE user_id = ? AND connection_id = ? AND id <> ? AND status IN ('ready', 'invalidated')
                """,
                (user_id, connection_id, generation_id),
            )
            conn.execute(
                """
                UPDATE ptg_generations
                SET status = 'ready', node_count = ?, edge_count = ?, built_at = ?, updated_at = ?
                WHERE id = ? AND user_id = ? AND status = 'building'
                """,
                (node_cnt, edge_cnt, now, now, generation_id, user_id),
            )
            conn.execute("DELETE FROM ptg_seen_markers WHERE generation_id = ?", (generation_id,))
            conn.execute(
                """
                UPDATE ptg_jobs
                SET status = 'completed', lease_token = NULL, lease_expires_at = NULL,
                    completed_at = ?, updated_at = ?
                WHERE id = ? AND lease_token = ? AND lease_epoch = ?
                """,
                (now, now, job_id, lease_token, int(lease_epoch)),
            )
            gen_row = conn.execute("SELECT * FROM ptg_generations WHERE id = ?", (generation_id,)).fetchone()
            return _row_to_generation(gen_row, False) if gen_row else None


def delete_graph_and_fence_workers(user_id: str, include_consents: bool = False) -> Dict[str, int]:
    """Fences active PTG workers and deletes all derived graph data for `user_id`."""
    now = time.time()
    if database.use_postgres():
        uid = _pg_uid(user_id)
        now_dt = postgres_database._ts_to_dt(now)
        with postgres_database.get_pg_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE public.ptg_jobs
                    SET status = 'cancelled', lease_token = NULL, lease_expires_at = NULL,
                        lease_epoch = lease_epoch + 1, cancelled_at = COALESCE(cancelled_at, %s),
                        updated_at = %s
                    WHERE user_id = %s;
                    """,
                    (now_dt, now_dt, uid),
                )
                cur.execute("DELETE FROM public.ptg_seen_markers WHERE user_id = %s;", (uid,))
                cur.execute("DELETE FROM public.ptg_edges WHERE user_id = %s;", (uid,))
                edges_del = cur.rowcount
                cur.execute("DELETE FROM public.ptg_nodes WHERE user_id = %s;", (uid,))
                nodes_del = cur.rowcount
                cur.execute("DELETE FROM public.ptg_jobs WHERE user_id = %s;", (uid,))
                cur.execute("DELETE FROM public.ptg_generations WHERE user_id = %s;", (uid,))
                gens_del = cur.rowcount
                if include_consents:
                    cur.execute("DELETE FROM public.ptg_consents WHERE user_id = %s;", (uid,))
            conn.commit()
        return {"nodesDeleted": nodes_del, "edgesDeleted": edges_del, "generationsDeleted": gens_del}

    with database._db_lock:
        with database.get_db_connection() as conn:
            conn.execute(
                """
                UPDATE ptg_jobs
                SET status = 'cancelled', lease_token = NULL, lease_expires_at = NULL,
                    lease_epoch = lease_epoch + 1, cancelled_at = COALESCE(cancelled_at, ?),
                    updated_at = ?
                WHERE user_id = ?
                """,
                (now, now, user_id),
            )
            conn.execute("DELETE FROM ptg_seen_markers WHERE user_id = ?", (user_id,))
            edges_del = conn.execute("DELETE FROM ptg_edges WHERE user_id = ?", (user_id,)).rowcount
            nodes_del = conn.execute("DELETE FROM ptg_nodes WHERE user_id = ?", (user_id,)).rowcount
            conn.execute("DELETE FROM ptg_jobs WHERE user_id = ?", (user_id,))
            gens_del = conn.execute("DELETE FROM ptg_generations WHERE user_id = ?", (user_id,)).rowcount
            if include_consents:
                conn.execute("DELETE FROM ptg_consents WHERE user_id = ?", (user_id,))
            return {"nodesDeleted": nodes_del, "edgesDeleted": edges_del, "generationsDeleted": gens_del}


def purge_expired_ptg_data(now_ts: Optional[float] = None) -> Dict[str, int]:
    """
    Fences active PTG workers on generations slated for purge, deletes expired/invalidated
    or source-divergent generations (cascading safely to nodes/edges/markers without touching
    source mailbox metadata), and cleans expired leaf rows and 30-day obsolete jobs.
    """
    now = now_ts if now_ts is not None else time.time()
    job_cutoff = now - (30 * 86400)
    if database.use_postgres():
        now_dt = postgres_database._ts_to_dt(now)
        cutoff_dt = postgres_database._ts_to_dt(job_cutoff)
        gen_purge_pred = """
            (g.expires_at IS NOT NULL AND g.expires_at <= %s)
            OR g.status IN ('invalidated', 'deleted')
            OR EXISTS (SELECT 1 FROM public.ptg_nodes n WHERE n.generation_id = g.id AND n.expires_at <= %s)
            OR EXISTS (SELECT 1 FROM public.ptg_edges e WHERE e.generation_id = g.id AND e.expires_at <= %s)
            OR (
                g.status = 'ready'
                AND g.provider = 'google'
                AND NOT EXISTS (
                    SELECT 1 FROM public.mailbox_registry r
                    WHERE r.connection_id = g.connection_id AND r.source_table = 'mailbox_connections'
                )
                AND g.source_message_count <> (
                    SELECT COUNT(*) FROM public.gmail_message_metadata m
                    WHERE m.user_id = g.user_id AND m.connection_id = g.connection_id AND m.expires_at > %s
                )
            )
            OR (
                g.status = 'ready'
                AND (
                    g.provider <> 'google'
                    OR EXISTS (
                        SELECT 1 FROM public.mailbox_registry r
                        WHERE r.connection_id = g.connection_id AND r.source_table = 'mailbox_connections'
                    )
                )
                AND g.source_message_count <> (
                    SELECT COUNT(*) FROM public.mailbox_message_metadata m
                    WHERE m.user_id = g.user_id AND m.connection_id = g.connection_id AND m.expires_at > %s
                )
            )
        """
        with postgres_database.get_pg_connection() as conn:
            with conn.cursor() as cur:
                # 1. Fence active PTG workers before removing generations/markers
                cur.execute(
                    f"""
                    UPDATE public.ptg_jobs j
                    SET status = 'cancelled',
                        lease_token = NULL,
                        lease_expires_at = NULL,
                        lease_epoch = j.lease_epoch + 1,
                        cancelled_at = COALESCE(j.cancelled_at, %s),
                        last_error_code = COALESCE(j.last_error_code, 'retention_expired_or_invalidated'),
                        updated_at = %s
                    FROM public.ptg_generations g
                    WHERE j.generation_id = g.id
                      AND j.status IN ('queued', 'running', 'paused')
                      AND ({gen_purge_pred});
                    """,
                    (now_dt, now_dt, now_dt, now_dt, now_dt, now_dt, now_dt),
                )
                # 2. Delete expired/invalidated/divergent generations (cascades cleanly downward)
                cur.execute(
                    f"DELETE FROM public.ptg_generations g WHERE {gen_purge_pred};",
                    (now_dt, now_dt, now_dt, now_dt, now_dt),
                )
                gens_del = cur.rowcount
                cur.execute(
                    """
                    DELETE FROM public.ptg_seen_markers sm
                    WHERE sm.expires_at <= %s
                       OR EXISTS (
                           SELECT 1 FROM public.ptg_generations g
                           WHERE g.id = sm.generation_id AND g.status <> 'building'
                       );
                    """,
                    (now_dt,),
                )
                cur.execute("DELETE FROM public.ptg_edges WHERE expires_at <= %s;", (now_dt,))
                edges_del = cur.rowcount
                cur.execute("DELETE FROM public.ptg_nodes WHERE expires_at <= %s;", (now_dt,))
                nodes_del = cur.rowcount
                cur.execute(
                    """
                    DELETE FROM public.ptg_jobs
                    WHERE status IN ('completed', 'failed', 'cancelled')
                      AND updated_at <= %s;
                    """,
                    (cutoff_dt,),
                )
            conn.commit()
        return {"nodesDeleted": nodes_del, "edgesDeleted": edges_del, "generationsDeleted": gens_del}

    sqlite_gen_pred = """
        (expires_at IS NOT NULL AND expires_at <= ?)
        OR status IN ('invalidated', 'deleted')
        OR EXISTS (SELECT 1 FROM ptg_nodes n WHERE n.generation_id = ptg_generations.id AND n.expires_at <= ?)
        OR EXISTS (SELECT 1 FROM ptg_edges e WHERE e.generation_id = ptg_generations.id AND e.expires_at <= ?)
        OR (
            status = 'ready'
            AND provider = 'google'
            AND NOT EXISTS (
                SELECT 1 FROM mailbox_registry r
                WHERE r.connection_id = ptg_generations.connection_id AND r.source_table = 'mailbox_connections'
            )
            AND source_message_count <> (
                SELECT COUNT(*) FROM gmail_message_metadata m
                WHERE m.user_id = ptg_generations.user_id
                  AND m.connection_id = ptg_generations.connection_id
                  AND m.expires_at > ?
            )
        )
        OR (
            status = 'ready'
            AND (
                provider <> 'google'
                OR EXISTS (
                    SELECT 1 FROM mailbox_registry r
                    WHERE r.connection_id = ptg_generations.connection_id AND r.source_table = 'mailbox_connections'
                )
            )
            AND source_message_count <> (
                SELECT COUNT(*) FROM mailbox_message_metadata m
                WHERE m.user_id = ptg_generations.user_id
                  AND m.connection_id = ptg_generations.connection_id
                  AND m.expires_at > ?
            )
        )
    """
    with database._db_lock:
        with database.get_db_connection() as conn:
            conn.execute(
                f"""
                UPDATE ptg_jobs
                SET status = 'cancelled',
                    lease_token = NULL,
                    lease_expires_at = NULL,
                    lease_epoch = lease_epoch + 1,
                    cancelled_at = COALESCE(cancelled_at, ?),
                    last_error_code = COALESCE(last_error_code, 'retention_expired_or_invalidated'),
                    updated_at = ?
                WHERE status IN ('queued', 'running', 'paused')
                  AND generation_id IN (
                      SELECT id FROM ptg_generations WHERE {sqlite_gen_pred}
                  )
                """,
                (now, now, now, now, now, now, now),
            )
            gens_del = conn.execute(
                f"DELETE FROM ptg_generations WHERE {sqlite_gen_pred}",
                (now, now, now, now, now),
            ).rowcount
            conn.execute(
                """
                DELETE FROM ptg_seen_markers
                WHERE expires_at <= ?
                   OR EXISTS (
                       SELECT 1 FROM ptg_generations g
                       WHERE g.id = ptg_seen_markers.generation_id AND g.status <> 'building'
                   )
                """,
                (now,),
            )
            edges_del = conn.execute("DELETE FROM ptg_edges WHERE expires_at <= ?", (now,)).rowcount
            nodes_del = conn.execute("DELETE FROM ptg_nodes WHERE expires_at <= ?", (now,)).rowcount
            conn.execute(
                """
                DELETE FROM ptg_jobs
                WHERE status IN ('completed', 'failed', 'cancelled')
                  AND updated_at <= ?
                """,
                (job_cutoff,),
            )
            return {"nodesDeleted": nodes_del, "edgesDeleted": edges_del, "generationsDeleted": gens_del}


def list_generation_nodes(
    generation_id: str,
    user_id: str,
    *,
    node_type: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
) -> List[Dict[str, Any]]:
    if database.use_postgres():
        uid = _pg_uid(user_id)
        with postgres_database.get_pg_connection() as conn:
            with conn.cursor() as cur:
                if node_type:
                    cur.execute(
                        """
                        SELECT * FROM public.ptg_nodes
                        WHERE generation_id = %s AND user_id = %s AND node_type = %s
                        ORDER BY (incoming_count + outgoing_count) DESC, last_seen_at DESC NULLS LAST
                        LIMIT %s OFFSET %s;
                        """,
                        (generation_id, uid, node_type, int(limit), int(offset)),
                    )
                else:
                    cur.execute(
                        """
                        SELECT * FROM public.ptg_nodes
                        WHERE generation_id = %s AND user_id = %s
                        ORDER BY (incoming_count + outgoing_count) DESC, last_seen_at DESC NULLS LAST
                        LIMIT %s OFFSET %s;
                        """,
                        (generation_id, uid, int(limit), int(offset)),
                    )
                rows = cur.fetchall()
        return [_format_node_row(r, True) for r in rows]

    with database._db_lock:
        with database.get_db_connection() as conn:
            if node_type:
                rows = conn.execute(
                    """
                    SELECT * FROM ptg_nodes
                    WHERE generation_id = ? AND user_id = ? AND node_type = ?
                    ORDER BY (incoming_count + outgoing_count) DESC, last_seen_at DESC
                    LIMIT ? OFFSET ?
                    """,
                    (generation_id, user_id, node_type, int(limit), int(offset)),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM ptg_nodes
                    WHERE generation_id = ? AND user_id = ?
                    ORDER BY (incoming_count + outgoing_count) DESC, last_seen_at DESC
                    LIMIT ? OFFSET ?
                    """,
                    (generation_id, user_id, int(limit), int(offset)),
                ).fetchall()
            return [_format_node_row(r, False) for r in rows]


def list_generation_edges(
    generation_id: str,
    user_id: str,
    *,
    node_id: Optional[str] = None,
    limit: int = 200,
) -> List[Dict[str, Any]]:
    if database.use_postgres():
        uid = _pg_uid(user_id)
        with postgres_database.get_pg_connection() as conn:
            with conn.cursor() as cur:
                if node_id:
                    cur.execute(
                        """
                        SELECT * FROM public.ptg_edges
                        WHERE generation_id = %s AND user_id = %s
                          AND (source_node_id = %s OR target_node_id = %s)
                        ORDER BY message_count DESC
                        LIMIT %s;
                        """,
                        (generation_id, uid, node_id, node_id, int(limit)),
                    )
                else:
                    cur.execute(
                        """
                        SELECT * FROM public.ptg_edges
                        WHERE generation_id = %s AND user_id = %s
                        ORDER BY message_count DESC
                        LIMIT %s;
                        """,
                        (generation_id, uid, int(limit)),
                    )
                rows = cur.fetchall()
        return [_format_edge_row(r, True) for r in rows]

    with database._db_lock:
        with database.get_db_connection() as conn:
            if node_id:
                rows = conn.execute(
                    """
                    SELECT * FROM ptg_edges
                    WHERE generation_id = ? AND user_id = ?
                      AND (source_node_id = ? OR target_node_id = ?)
                    ORDER BY message_count DESC
                    LIMIT ?
                    """,
                    (generation_id, user_id, node_id, node_id, int(limit)),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM ptg_edges
                    WHERE generation_id = ? AND user_id = ?
                    ORDER BY message_count DESC
                    LIMIT ?
                    """,
                    (generation_id, user_id, int(limit)),
                ).fetchall()
            return [_format_edge_row(r, False) for r in rows]


def get_node_by_id(generation_id: str, user_id: str, node_id: str) -> Optional[Dict[str, Any]]:
    if database.use_postgres():
        uid = _pg_uid(user_id)
        with postgres_database.get_pg_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT * FROM public.ptg_nodes WHERE id = %s AND generation_id = %s AND user_id = %s;",
                    (node_id, generation_id, uid),
                )
                row = cur.fetchone()
        return _format_node_row(row, True) if row else None

    with database._db_lock:
        with database.get_db_connection() as conn:
            row = conn.execute(
                "SELECT * FROM ptg_nodes WHERE id = ? AND generation_id = ? AND user_id = ?",
                (node_id, generation_id, user_id),
            ).fetchone()
            return _format_node_row(row, False) if row else None


def _format_node_row(r: Any, pg: bool) -> Dict[str, Any]:
    return {
        "id": str(r["id"]),
        "userId": str(r["user_id"]),
        "connectionId": str(r["connection_id"]),
        "generationId": str(r["generation_id"]),
        "nodeType": r["node_type"],
        "entityKeyId": r["entity_key_id"],
        "encryptedLabel": r["encrypted_label"],
        "domainKeyId": r["domain_key_id"],
        "registrableDomainKeyId": r["registrable_domain_key_id"],
        "resolutionMethod": r["resolution_method"],
        "resolutionEvidence": r["resolution_evidence"],
        "uncertaintyLevel": r["uncertainty_level"],
        "isPublicProvider": bool(r["is_public_provider"]),
        "isMailingList": bool(r["is_mailing_list"]),
        "firstSeenAt": _dt_to_ts(r["first_seen_at"]) if pg else r["first_seen_at"],
        "lastSeenAt": _dt_to_ts(r["last_seen_at"]) if pg else r["last_seen_at"],
        "incomingCount": int(r["incoming_count"] or 0),
        "outgoingCount": int(r["outgoing_count"] or 0),
        "uniqueThreadCount": int(r["unique_thread_count"] or 0),
        "activeDaysCount": int(r["active_days_count"] or 0),
        "spamCount": int(r["spam_count"] or 0),
        "trashCount": int(r["trash_count"] or 0),
        "spfPassCount": int(r["spf_pass_count"] or 0),
        "spfFailCount": int(r["spf_fail_count"] or 0),
        "spfUnknownCount": int(r["spf_unknown_count"] or 0),
        "dkimPassCount": int(r["dkim_pass_count"] or 0),
        "dkimFailCount": int(r["dkim_fail_count"] or 0),
        "dkimUnknownCount": int(r["dkim_unknown_count"] or 0),
        "dmarcPassCount": int(r["dmarc_pass_count"] or 0),
        "dmarcFailCount": int(r["dmarc_fail_count"] or 0),
        "dmarcUnknownCount": int(r["dmarc_unknown_count"] or 0),
        "replyToMismatchCount": int(r["reply_to_mismatch_count"] or 0),
        "bidirectional": bool(r["bidirectional"]),
        "expiresAt": _dt_to_ts(r["expires_at"]) if pg else r["expires_at"],
    }


def _format_edge_row(r: Any, pg: bool) -> Dict[str, Any]:
    return {
        "id": str(r["id"]),
        "sourceNodeId": str(r["source_node_id"]),
        "targetNodeId": str(r["target_node_id"]),
        "edgeType": r["edge_type"],
        "resolutionMethod": r["resolution_method"],
        "resolutionEvidence": r["resolution_evidence"],
        "uncertaintyLevel": r["uncertainty_level"],
        "firstSeenAt": _dt_to_ts(r["first_seen_at"]) if pg else r["first_seen_at"],
        "lastSeenAt": _dt_to_ts(r["last_seen_at"]) if pg else r["last_seen_at"],
        "messageCount": int(r["message_count"] or 0),
        "incomingCount": int(r["incoming_count"] or 0),
        "outgoingCount": int(r["outgoing_count"] or 0),
        "uniqueThreadCount": int(r["unique_thread_count"] or 0),
        "activeDaysCount": int(r["active_days_count"] or 0),
        "spamCount": int(r["spam_count"] or 0),
        "trashCount": int(r["trash_count"] or 0),
        "spfPassCount": int(r["spf_pass_count"] or 0),
        "spfFailCount": int(r["spf_fail_count"] or 0),
        "spfUnknownCount": int(r["spf_unknown_count"] or 0),
        "dkimPassCount": int(r["dkim_pass_count"] or 0),
        "dkimFailCount": int(r["dkim_fail_count"] or 0),
        "dkimUnknownCount": int(r["dkim_unknown_count"] or 0),
        "dmarcPassCount": int(r["dmarc_pass_count"] or 0),
        "dmarcFailCount": int(r["dmarc_fail_count"] or 0),
        "dmarcUnknownCount": int(r["dmarc_unknown_count"] or 0),
        "replyToMismatchCount": int(r["reply_to_mismatch_count"] or 0),
        "bidirectional": bool(r["bidirectional"]),
        "provenanceEncrypted": r["provenance_encrypted"],
        "expiresAt": _dt_to_ts(r["expires_at"]) if pg else r["expires_at"],
    }
