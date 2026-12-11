"""
Universal Mailbox Connection & Metadata Persistence Abstraction (PostgreSQL + SQLite).

Bridges existing `gmail_connections` / `gmail_message_metadata` seamlessly alongside
Migration 008 `mailbox_connections` / `mailbox_message_metadata` so:
- Existing 7,434+ Gmail metadata records & OAuth connections work without re-ingestion or reauth.
- Multiple isolated mailbox connections per Cyclops user are supported.
- Personal Trust Graph consumes one universal metadata contract regardless of provider.
"""
import hashlib
import json
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

from app import database
from app import postgres_database
from app.mailbox_contract import compute_source_revision_hash


def _pg_uid(user_id: str) -> str:
    return str(postgres_database.normalize_uuid(user_id) or user_id)


def _dt_to_ts(val: Any) -> Optional[float]:
    return postgres_database._dt_to_ts(val)


def _row_to_mb_conn(r: Any, pg: bool) -> Dict[str, Any]:
    scopes = r["granted_scopes"]
    if not pg and isinstance(scopes, str):
        try:
            scopes = json.loads(scopes)
        except Exception:
            scopes = []
    srv = r["server_config_json"]
    if not pg and isinstance(srv, str):
        try:
            srv = json.loads(srv)
        except Exception:
            srv = {}
    return {
        "id": str(r["id"]),
        "userId": str(r["user_id"]),
        "provider": r["provider"],
        "protocol": r["protocol"],
        "authMethod": r["auth_method"],
        "accountScope": r["account_scope"],
        "emailAddress": r["email_address"],
        "displayLabel": r["display_label"] or r["email_address"],
        "orgAuthorized": bool(r["org_authorized"]),
        "tenantId": r["tenant_id"],
        "encryptedCredentials": r["encrypted_credentials"],
        "serverConfig": srv or {},
        "grantedScopes": list(scopes or []),
        "status": r["status"],
        "reauthRequired": bool(r["reauth_required"]),
        "reauthReason": r["reauth_reason"],
        "lastVerifiedAt": _dt_to_ts(r["last_verified_at"]) if pg else r["last_verified_at"],
        "lastErrorCode": r["last_error_code"],
        "sourceTable": "mailbox_connections",
    }


def save_mailbox_connection(data: Dict[str, Any]) -> Dict[str, Any]:
    now = time.time()
    cid = data.get("id") or str(uuid.uuid4())
    email_addr = str(data["emailAddress"]).strip().lower()
    scopes = list(data.get("grantedScopes") or [])
    srv = dict(data.get("serverConfig") or {})

    if database.use_postgres():
        uid = _pg_uid(data["userId"])
        now_dt = postgres_database._ts_to_dt(now)
        with postgres_database.get_pg_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO public.mailbox_connections (
                        id, user_id, provider, protocol, auth_method, account_scope,
                        email_address, display_label, org_authorized, tenant_id,
                        encrypted_credentials, server_config_json, granted_scopes,
                        status, reauth_required, reauth_reason, last_verified_at,
                        created_at, updated_at
                    ) VALUES (
                        %s, %s, %s, %s, %s, %s,
                        %s, %s, %s, %s,
                        %s, %s::jsonb, %s,
                        %s, %s, %s, %s,
                        %s, %s
                    )
                    ON CONFLICT (user_id, email_address, provider) DO UPDATE SET
                        protocol = EXCLUDED.protocol,
                        auth_method = EXCLUDED.auth_method,
                        account_scope = EXCLUDED.account_scope,
                        display_label = EXCLUDED.display_label,
                        org_authorized = EXCLUDED.org_authorized,
                        tenant_id = EXCLUDED.tenant_id,
                        encrypted_credentials = EXCLUDED.encrypted_credentials,
                        server_config_json = EXCLUDED.server_config_json,
                        granted_scopes = EXCLUDED.granted_scopes,
                        status = EXCLUDED.status,
                        reauth_required = EXCLUDED.reauth_required,
                        reauth_reason = EXCLUDED.reauth_reason,
                        last_verified_at = EXCLUDED.last_verified_at,
                        updated_at = EXCLUDED.updated_at
                    RETURNING *;
                    """,
                    (
                        cid, uid, data["provider"], data["protocol"], data["authMethod"],
                        data.get("accountScope", "personal"), email_addr,
                        data.get("displayLabel") or email_addr, bool(data.get("orgAuthorized", False)),
                        data.get("tenantId"), data["encryptedCredentials"],
                        json.dumps(srv), scopes,
                        data.get("status", "connected"), bool(data.get("reauthRequired", False)),
                        data.get("reauthReason"), now_dt, now_dt, now_dt,
                    ),
                )
                row = cur.fetchone()
            conn.commit()
        return _row_to_mb_conn(row, True)

    with database._db_lock:
        with database.get_db_connection() as conn:
            conn.execute(
                """
                INSERT INTO mailbox_connections (
                    id, user_id, provider, protocol, auth_method, account_scope,
                    email_address, display_label, org_authorized, tenant_id,
                    encrypted_credentials, server_config_json, granted_scopes,
                    status, reauth_required, reauth_reason, last_verified_at,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(user_id, email_address, provider) DO UPDATE SET
                    protocol = excluded.protocol,
                    auth_method = excluded.auth_method,
                    account_scope = excluded.account_scope,
                    display_label = excluded.display_label,
                    org_authorized = excluded.org_authorized,
                    tenant_id = excluded.tenant_id,
                    encrypted_credentials = excluded.encrypted_credentials,
                    server_config_json = excluded.server_config_json,
                    granted_scopes = excluded.granted_scopes,
                    status = excluded.status,
                    reauth_required = excluded.reauth_required,
                    reauth_reason = excluded.reauth_reason,
                    last_verified_at = excluded.last_verified_at,
                    updated_at = excluded.updated_at
                """,
                (
                    cid, data["userId"], data["provider"], data["protocol"], data["authMethod"],
                    data.get("accountScope", "personal"), email_addr,
                    data.get("displayLabel") or email_addr, int(bool(data.get("orgAuthorized", False))),
                    data.get("tenantId"), data["encryptedCredentials"],
                    json.dumps(srv), json.dumps(scopes),
                    data.get("status", "connected"), int(bool(data.get("reauthRequired", False))),
                    data.get("reauthReason"), now, now, now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM mailbox_connections WHERE user_id = ? AND email_address = ? AND provider = ?",
                (data["userId"], email_addr, data["provider"]),
            ).fetchone()
            return _row_to_mb_conn(row, False)


def list_mailbox_connections_raw(user_id: str) -> List[Dict[str, Any]]:
    if database.use_postgres():
        uid = _pg_uid(user_id)
        try:
            with postgres_database.get_pg_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT * FROM public.mailbox_connections WHERE user_id = %s ORDER BY created_at ASC;",
                        (uid,),
                    )
                    rows = cur.fetchall()
            return [_row_to_mb_conn(r, True) for r in rows]
        except Exception:
            return []

    with database._db_lock:
        with database.get_db_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM mailbox_connections WHERE user_id = ? ORDER BY created_at ASC",
                (user_id,),
            ).fetchall()
            return [_row_to_mb_conn(r, False) for r in rows]


def get_universal_connection(user_id: str, connection_id: str) -> Optional[Dict[str, Any]]:
    """Resolves a connection from either legacy `gmail_connections` or `mailbox_connections`."""
    g_conn = database.get_gmail_connection(user_id)
    if g_conn and str(g_conn["id"]) == str(connection_id):
        from app import gmail_service
        scope_ok = gmail_service.is_connection_scope_metadata_only(g_conn)
        return {
            "id": str(g_conn["id"]),
            "userId": str(g_conn["userId"]),
            "provider": "google",
            "protocol": "gmail_api",
            "authMethod": "oauth2_pkce",
            "accountScope": "personal",
            "emailAddress": g_conn["gmailAddress"],
            "displayLabel": g_conn["gmailAddress"],
            "orgAuthorized": True,
            "grantedScopes": g_conn["grantedScopes"],
            "status": g_conn["status"] if scope_ok else "reauth_required",
            "reauthRequired": bool(g_conn["reauthRequired"]) or not scope_ok,
            "reauthReason": g_conn["reauthReason"] if scope_ok else "scope_upgrade_required",
            "lastVerifiedAt": g_conn["lastVerifiedAt"],
            "sourceTable": "gmail_connections",
            "rawGmailConn": g_conn,
        }

    for mb in list_mailbox_connections_raw(user_id):
        if mb["id"] == str(connection_id):
            return mb
    return None


def delete_mailbox_connection(user_id: str, connection_id: str) -> bool:
    if database.use_postgres():
        uid = _pg_uid(user_id)
        with postgres_database.get_pg_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "DELETE FROM public.mailbox_connections WHERE id = %s AND user_id = %s;",
                    (connection_id, uid),
                )
                deleted = cur.rowcount
            conn.commit()
        return deleted > 0

    with database._db_lock:
        with database.get_db_connection() as conn:
            cur = conn.execute(
                "DELETE FROM mailbox_connections WHERE id = ? AND user_id = ?",
                (connection_id, user_id),
            )
            return cur.rowcount > 0


def upsert_mailbox_consent(
    *,
    user_id: str,
    connection_id: str,
    provider: str,
    approved_scope: str,
    retention_days: int = 30,
    org_authorized: bool = False,
) -> Dict[str, Any]:
    now = time.time()
    cid = str(uuid.uuid4())
    safe_ret = min(30, max(1, int(retention_days)))
    if database.use_postgres():
        uid = _pg_uid(user_id)
        now_dt = postgres_database._ts_to_dt(now)
        with postgres_database.get_pg_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO public.mailbox_ingestion_consents (
                        id, user_id, connection_id, provider, consent_version, approved_scope,
                        retention_days, org_authorized, is_active, granted_at, withdrawn_at,
                        created_at, updated_at
                    ) VALUES (%s, %s, %s, %s, 'v1.0-universal', %s, %s, %s, TRUE, %s, NULL, %s, %s)
                    ON CONFLICT (user_id, connection_id) DO UPDATE SET
                        approved_scope = EXCLUDED.approved_scope,
                        retention_days = EXCLUDED.retention_days,
                        org_authorized = EXCLUDED.org_authorized,
                        is_active = TRUE,
                        granted_at = EXCLUDED.granted_at,
                        withdrawn_at = NULL,
                        updated_at = EXCLUDED.updated_at
                    RETURNING *;
                    """,
                    (cid, uid, connection_id, provider, approved_scope, safe_ret, bool(org_authorized), now_dt, now_dt, now_dt),
                )
                row = cur.fetchone()
            conn.commit()
        return {"id": str(row["id"]), "isActive": bool(row["is_active"]), "approvedScope": row["approved_scope"]}

    with database._db_lock:
        with database.get_db_connection() as conn:
            conn.execute(
                """
                INSERT INTO mailbox_ingestion_consents (
                    id, user_id, connection_id, provider, consent_version, approved_scope,
                    retention_days, org_authorized, is_active, granted_at, withdrawn_at,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, 'v1.0-universal', ?, ?, ?, 1, ?, NULL, ?, ?)
                ON CONFLICT(user_id, connection_id) DO UPDATE SET
                    approved_scope = excluded.approved_scope,
                    retention_days = excluded.retention_days,
                    org_authorized = excluded.org_authorized,
                    is_active = 1,
                    granted_at = excluded.granted_at,
                    withdrawn_at = NULL,
                    updated_at = excluded.updated_at
                """,
                (cid, user_id, connection_id, provider, approved_scope, safe_ret, int(bool(org_authorized)), now, now, now),
            )
            row = conn.execute(
                "SELECT * FROM mailbox_ingestion_consents WHERE user_id = ? AND connection_id = ?",
                (user_id, connection_id),
            ).fetchone()
            return {"id": str(row["id"]), "isActive": bool(row["is_active"]), "approvedScope": row["approved_scope"]}


def create_mailbox_job(
    *,
    user_id: str,
    connection_id: str,
    consent_id: str,
    provider: str,
) -> Dict[str, Any]:
    now = time.time()
    jid = str(uuid.uuid4())
    if database.use_postgres():
        uid = _pg_uid(user_id)
        now_dt = postgres_database._ts_to_dt(now)
        with postgres_database.get_pg_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO public.mailbox_ingestion_jobs (
                        id, user_id, connection_id, consent_id, provider, status,
                        started_at, created_at, updated_at
                    ) VALUES (%s, %s, %s, %s, %s, 'queued', %s, %s, %s)
                    RETURNING *;
                    """,
                    (jid, uid, connection_id, consent_id, provider, now_dt, now_dt, now_dt),
                )
                row = cur.fetchone()
            conn.commit()
        return {"id": str(row["id"]), "status": row["status"]}

    with database._db_lock:
        with database.get_db_connection() as conn:
            conn.execute(
                """
                INSERT INTO mailbox_ingestion_jobs (
                    id, user_id, connection_id, consent_id, provider, status,
                    started_at, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, 'queued', ?, ?, ?)
                """,
                (jid, user_id, connection_id, consent_id, provider, now, now, now),
            )
            return {"id": jid, "status": "queued"}


def insert_universal_metadata_rows(
    *,
    user_id: str,
    connection_id: str,
    job_id: str,
    provider: str,
    records: List[Dict[str, Any]],
) -> int:
    now = time.time()
    if database.use_postgres():
        uid = _pg_uid(user_id)
        now_dt = postgres_database._ts_to_dt(now)
        inserted = 0
        with postgres_database.get_pg_connection() as conn:
            with conn.cursor() as cur:
                for rec in records:
                    cur.execute(
                        """
                        INSERT INTO public.mailbox_message_metadata (
                            id, user_id, connection_id, job_id, provider, provider_message_id,
                            provider_thread_id, folder_key, uidvalidity, imap_uid,
                            internal_timestamp, direction, is_spam, is_trash, is_unread,
                            spf_result, dkim_result, dmarc_result, auth_trust_status,
                            recipient_count, sender_key_id, sender_domain_key_id,
                            encrypted_metadata, payload_bytes, expires_at, created_at, updated_at
                        ) VALUES (
                            %s, %s, %s, %s, %s, %s,
                            %s, %s, %s, %s,
                            %s, %s, %s, %s, %s,
                            %s, %s, %s, %s,
                            %s, %s, %s,
                            %s, %s, %s, %s, %s
                        )
                        ON CONFLICT (connection_id, provider_message_id) DO NOTHING;
                        """,
                        (
                            str(uuid.uuid4()), uid, connection_id, job_id, provider, rec["providerMessageId"],
                            rec.get("providerThreadId"), rec.get("folderKey"), rec.get("uidvalidity"), rec.get("imapUid"),
                            postgres_database._ts_to_dt(rec["internalTimestamp"]),
                            rec["direction"], bool(rec["isSpam"]), bool(rec["isTrash"]), bool(rec["isUnread"]),
                            rec["spfResult"], rec["dkimResult"], rec["dmarcResult"], rec["authTrustStatus"],
                            int(rec["recipientCount"]), rec.get("senderKeyId"), rec.get("senderDomainKeyId"),
                            rec["encryptedMetadata"], int(rec["payloadBytes"]),
                            postgres_database._ts_to_dt(rec["expiresAt"]), now_dt, now_dt,
                        ),
                    )
                    if cur.rowcount > 0:
                        inserted += 1
            conn.commit()
        return inserted

    with database._db_lock:
        with database.get_db_connection() as conn:
            inserted = 0
            for rec in records:
                cur = conn.execute(
                    """
                    INSERT INTO mailbox_message_metadata (
                        id, user_id, connection_id, job_id, provider, provider_message_id,
                        provider_thread_id, folder_key, uidvalidity, imap_uid,
                        internal_timestamp, direction, is_spam, is_trash, is_unread,
                        spf_result, dkim_result, dmarc_result, auth_trust_status,
                        recipient_count, sender_key_id, sender_domain_key_id,
                        encrypted_metadata, payload_bytes, expires_at, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(connection_id, provider_message_id) DO NOTHING
                    """,
                    (
                        str(uuid.uuid4()), user_id, connection_id, job_id, provider, rec["providerMessageId"],
                        rec.get("providerThreadId"), rec.get("folderKey"), rec.get("uidvalidity"), rec.get("imapUid"),
                        rec["internalTimestamp"], rec["direction"], int(bool(rec["isSpam"])),
                        int(bool(rec["isTrash"])), int(bool(rec["isUnread"])),
                        rec["spfResult"], rec["dkimResult"], rec["dmarcResult"], rec["authTrustStatus"],
                        int(rec["recipientCount"]), rec.get("senderKeyId"), rec.get("senderDomainKeyId"),
                        rec["encryptedMetadata"], int(rec["payloadBytes"]),
                        rec["expiresAt"], now, now,
                    ),
                )
                if cur.rowcount > 0:
                    inserted += 1
            return inserted


def delete_universal_connection_data(user_id: str, connection_id: str) -> int:
    if database.use_postgres():
        uid = _pg_uid(user_id)
        with postgres_database.get_pg_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "DELETE FROM public.mailbox_message_metadata WHERE user_id = %s AND connection_id = %s;",
                    (uid, connection_id),
                )
                deleted = cur.rowcount
                cur.execute(
                    "DELETE FROM public.mailbox_ingestion_jobs WHERE user_id = %s AND connection_id = %s;",
                    (uid, connection_id),
                )
            conn.commit()
        return deleted

    with database._db_lock:
        with database.get_db_connection() as conn:
            deleted = conn.execute(
                "DELETE FROM mailbox_message_metadata WHERE user_id = ? AND connection_id = ?",
                (user_id, connection_id),
            ).rowcount
            conn.execute(
                "DELETE FROM mailbox_ingestion_jobs WHERE user_id = ? AND connection_id = ?",
                (user_id, connection_id),
            )
            return deleted


def purge_expired_universal_ingestion_data(now_ts: Optional[float] = None) -> Dict[str, int]:
    """
    Deletes expired universal OAuth transactions and expired `mailbox_message_metadata`,
    and removes obsolete terminal `mailbox_ingestion_jobs` (>= 30 days old) ONLY when
    zero associated metadata rows remain.
    """
    now = now_ts if now_ts is not None else time.time()
    job_cutoff = now - (30 * 86400)
    if database.use_postgres():
        now_dt = postgres_database._ts_to_dt(now)
        cutoff_dt = postgres_database._ts_to_dt(job_cutoff)
        with postgres_database.get_pg_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM public.mailbox_oauth_transactions WHERE expires_at <= %s;", (now_dt,))
                cur.execute("DELETE FROM public.mailbox_message_metadata WHERE expires_at <= %s;", (now_dt,))
                meta_del = cur.rowcount
                cur.execute(
                    """
                    DELETE FROM public.mailbox_ingestion_jobs j
                    WHERE j.status IN ('completed', 'failed', 'cancelled')
                      AND j.updated_at <= %s
                      AND NOT EXISTS (
                          SELECT 1 FROM public.mailbox_message_metadata m WHERE m.job_id = j.id
                      );
                    """,
                    (cutoff_dt,),
                )
                jobs_del = cur.rowcount
            conn.commit()
        return {"metadataDeleted": meta_del, "jobsDeleted": jobs_del}

    with database._db_lock:
        with database.get_db_connection() as conn:
            conn.execute("DELETE FROM mailbox_oauth_transactions WHERE expires_at <= ?", (now,))
            meta_del = conn.execute("DELETE FROM mailbox_message_metadata WHERE expires_at <= ?", (now,)).rowcount
            jobs_del = conn.execute(
                """
                DELETE FROM mailbox_ingestion_jobs
                WHERE status IN ('completed', 'failed', 'cancelled')
                  AND updated_at <= ?
                  AND NOT EXISTS (
                      SELECT 1 FROM mailbox_message_metadata m WHERE m.job_id = mailbox_ingestion_jobs.id
                  )
                """,
                (job_cutoff,),
            ).rowcount
            return {"metadataDeleted": meta_del, "jobsDeleted": jobs_del}


def count_universal_source_metadata(
    user_id: str,
    connection_id: str,
) -> Tuple[int, Optional[float], Optional[float], str]:
    """
    Universal source metadata stats + deterministic source_revision_hash.
    Reads `gmail_message_metadata` for legacy Gmail connections or `mailbox_message_metadata`
    for universal connections.
    """
    conn_obj = get_universal_connection(user_id, connection_id)
    use_gmail_table = not conn_obj or conn_obj.get("sourceTable") == "gmail_connections"
    now = time.time()

    if database.use_postgres():
        uid = _pg_uid(user_id)
        now_dt = postgres_database._ts_to_dt(now)
        tbl = "public.gmail_message_metadata" if use_gmail_table else "public.mailbox_message_metadata"
        with postgres_database.get_pg_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"""
                    SELECT COUNT(*) AS cnt,
                           MIN(internal_timestamp) AS min_ts,
                           MAX(internal_timestamp) AS max_ts,
                           MIN(expires_at) AS min_exp,
                           MAX(expires_at) AS max_exp,
                           COALESCE(
                               SUM(
                                   hashtextextended(
                                       id::text || ':' ||
                                       COALESCE(EXTRACT(EPOCH FROM updated_at)::text, '0') || ':' ||
                                       EXTRACT(EPOCH FROM expires_at)::text || ':' ||
                                       MD5(encrypted_metadata),
                                       0::bigint
                                   )
                               ),
                               0
                           ) AS digest_sum
                    FROM {tbl}
                    WHERE user_id = %s AND connection_id = %s AND expires_at > %s;
                    """,
                    (uid, connection_id, now_dt),
                )
                row = cur.fetchone()
        cnt = int(row["cnt"] or 0) if row else 0
        min_exp = _dt_to_ts(row["min_exp"]) if row else None
        max_exp = _dt_to_ts(row["max_exp"]) if row else None
        content_digest = str(row["digest_sum"] or 0) if row else "0"
        rev = compute_source_revision_hash(
            count=cnt,
            min_ts=_dt_to_ts(row["min_ts"]) if row else None,
            max_ts=_dt_to_ts(row["max_ts"]) if row else None,
            min_exp=min_exp,
            max_exp=max_exp,
            content_digest=content_digest,
        )
        return cnt, min_exp, max_exp, rev

    tbl = "gmail_message_metadata" if use_gmail_table else "mailbox_message_metadata"
    with database._db_lock:
        with database.get_db_connection() as conn:
            row = conn.execute(
                f"""
                SELECT COUNT(*) AS cnt,
                       MIN(internal_timestamp) AS min_ts,
                       MAX(internal_timestamp) AS max_ts,
                       MIN(expires_at) AS min_exp,
                       MAX(expires_at) AS max_exp
                FROM {tbl}
                WHERE user_id = ? AND connection_id = ? AND expires_at > ?
                """,
                (user_id, connection_id, now),
            ).fetchone()
            cnt = int(row["cnt"] or 0) if row else 0
            min_exp = row["min_exp"] if row else None
            max_exp = row["max_exp"] if row else None
            content_digest = "0"
            if cnt > 0:
                h = hashlib.sha256()
                item_rows = conn.execute(
                    f"""
                    SELECT id, updated_at, expires_at, encrypted_metadata
                    FROM {tbl}
                    WHERE user_id = ? AND connection_id = ? AND expires_at > ?
                    ORDER BY id ASC
                    """,
                    (user_id, connection_id, now),
                ).fetchall()
                for ir in item_rows:
                    enc_h = hashlib.sha256((ir["encrypted_metadata"] or "").encode("utf-8")).hexdigest()
                    h.update(f"{ir['id']}:{ir['updated_at']}:{ir['expires_at']}:{enc_h}\n".encode("utf-8"))
                content_digest = h.hexdigest()[:32]
            rev = compute_source_revision_hash(
                count=cnt,
                min_ts=row["min_ts"] if row else None,
                max_ts=row["max_ts"] if row else None,
                min_exp=min_exp,
                max_exp=max_exp,
                content_digest=content_digest,
            )
            return cnt, min_exp, max_exp, rev


def fetch_universal_source_metadata_batch(
    user_id: str,
    connection_id: str,
    cursor_ts: Optional[float],
    cursor_id: Optional[str],
    batch_size: int,
) -> List[Dict[str, Any]]:
    """
    Universal keyset-paginated reader for Personal Trust Graph.
    Normalises both `gmail_message_metadata` and `mailbox_message_metadata` rows
    to one uniform structure.
    """
    conn_obj = get_universal_connection(user_id, connection_id)
    use_gmail_table = not conn_obj or conn_obj.get("sourceTable") == "gmail_connections"
    if use_gmail_table:
        from app import ptg_db
        rows = ptg_db.fetch_source_metadata_batch(user_id, connection_id, cursor_ts, cursor_id, batch_size)
        for r in rows:
            r["provider"] = "google"
        return rows

    now = time.time()
    if database.use_postgres():
        uid = _pg_uid(user_id)
        now_dt = postgres_database._ts_to_dt(now)
        with postgres_database.get_pg_connection() as conn:
            with conn.cursor() as cur:
                if cursor_ts is not None and cursor_id is not None:
                    cur.execute(
                        """
                        SELECT id, provider, provider_message_id, provider_thread_id, internal_timestamp,
                               direction, is_spam, is_trash, is_unread,
                               spf_result, dkim_result, dmarc_result, auth_trust_status,
                               recipient_count, encrypted_metadata, expires_at
                        FROM public.mailbox_message_metadata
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
                        SELECT id, provider, provider_message_id, provider_thread_id, internal_timestamp,
                               direction, is_spam, is_trash, is_unread,
                               spf_result, dkim_result, dmarc_result, auth_trust_status,
                               recipient_count, encrypted_metadata, expires_at
                        FROM public.mailbox_message_metadata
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
                "provider": r["provider"],
                "gmailMessageId": r["provider_message_id"],
                "gmailThreadId": r["provider_thread_id"] or "",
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
                    SELECT id, provider, provider_message_id, provider_thread_id, internal_timestamp,
                           direction, is_spam, is_trash, is_unread,
                           spf_result, dkim_result, dmarc_result, auth_trust_status,
                           recipient_count, encrypted_metadata, expires_at
                    FROM mailbox_message_metadata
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
                    SELECT id, provider, provider_message_id, provider_thread_id, internal_timestamp,
                           direction, is_spam, is_trash, is_unread,
                           spf_result, dkim_result, dmarc_result, auth_trust_status,
                           recipient_count, encrypted_metadata, expires_at
                    FROM mailbox_message_metadata
                    WHERE user_id = ? AND connection_id = ? AND expires_at > ?
                    ORDER BY internal_timestamp ASC, id ASC
                    LIMIT ?
                    """,
                    (user_id, connection_id, now, int(batch_size)),
                ).fetchall()
            return [
                {
                    "id": str(r["id"]),
                    "provider": r["provider"],
                    "gmailMessageId": r["provider_message_id"],
                    "gmailThreadId": r["provider_thread_id"] or "",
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

