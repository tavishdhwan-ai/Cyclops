"""
Cyclops Personal Trust Graph Construction & Exploration Engine (Phase 2).

Pipeline:
Existing encrypted metadata
  -> Authorisation, allowlist, feature-flag & retention checks
  -> Keyset-paginated bounded metadata decryption (in memory only)
  -> Entity extraction (ACCOUNT, EMAIL_IDENTITY, DOMAIN, verified ORGANISATION)
  -> Deterministic normalisation & conservative entity resolution
  -> Relationship construction & deduplicated factual communication statistics
  -> Batched atomic graph persistence (generation-versioned)
  -> Bounded user-facing exploration (top 30-50 entities, search, detail)
"""
import os
import json
import time
import hashlib
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from fastapi import status
from starlette.concurrency import run_in_threadpool

from app import database
from app import gmail_service
from app import gmail_ingestion_db
from app import gmail_ingestion_engine
from app import mailbox_db
from app import ptg_db
from app.gmail_metadata_crypto import (
    GmailMetadataCryptoError,
    compute_tenant_lookup_id,
    decrypt_metadata_json,
    encrypt_metadata_json,
    validate_metadata_encryption_configured,
)
from app.gmail_service import (
    CyclopsSessionContext,
    GmailIntegrationError,
    _normalize_id_for_comparison,
    _record_gmail_audit,
)
from app.ptg_normalizer import (
    is_established_account_alias,
    normalize_domain,
    normalize_email,
    resolve_verified_organisation,
)

logger = logging.getLogger("sentinel.ptg")

PTG_CONSENT_VERSION = "v1.0-ptg"
PTG_STEP_BATCH_SIZE = min(500, max(50, int(os.getenv("PTG_STEP_BATCH_SIZE", "200"))))
PTG_STEP_BUDGET_SECONDS = min(15.0, max(2.0, float(os.getenv("PTG_STEP_BUDGET_SECONDS", "8.0"))))
PTG_LEASE_SECONDS = 25.0


def is_ptg_enabled() -> bool:
    return os.getenv("PERSONAL_TRUST_GRAPH_ENABLED", "false").strip().lower() in ("1", "true", "yes", "on")


def _hash_marker(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:32]


def _classify_auth_result(val: Optional[str]) -> str:
    v = str(val or "").strip().lower()
    if v in ("pass", "bestguesspass"):
        return "pass"
    if v in ("fail", "softfail", "hardfail", "permerror", "temperror", "conflicting"):
        return "fail"
    return "unknown"


def _utc_day_str(ts: float) -> str:
    return datetime.fromtimestamp(float(ts), tz=timezone.utc).strftime("%Y-%m-%d")


def _require_ptg_prereqs(
    user_ctx: CyclopsSessionContext,
    *,
    require_consent: bool = False,
) -> Tuple[Dict[str, Any], Optional[Dict[str, Any]]]:
    if not is_ptg_enabled():
        raise GmailIntegrationError(
            "ptg_disabled",
            "Personal Trust Graph is currently disabled by configuration.",
            http_status=status.HTTP_403_FORBIDDEN,
        )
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
            "Connect your Gmail account before using Personal Trust Graph.",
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

    allow_ok, allow_reason = gmail_ingestion_engine._check_allowlist(conn["gmailAddress"])
    if not allow_ok:
        raise GmailIntegrationError(
            "pilot_restricted",
            allow_reason or "Personal Trust Graph is restricted to the allowlisted pilot account.",
            http_status=status.HTTP_403_FORBIDDEN,
        )

    ing_consent = gmail_ingestion_db.get_consent(user_ctx.user_id, conn["id"])
    if (
        not ing_consent
        or not ing_consent.get("isActive")
        or ing_consent.get("withdrawnAt") is not None
        or ing_consent.get("approvedScope") != gmail_ingestion_engine.APPROVED_SCOPE
    ):
        raise GmailIntegrationError(
            "consent_required",
            "Active Gmail metadata ingestion consent is required before building a Personal Trust Graph.",
            http_status=status.HTTP_403_FORBIDDEN,
        )

    ptg_consent = ptg_db.get_consent(user_ctx.user_id, conn["id"])
    if require_consent and (not ptg_consent or not ptg_consent.get("isActive") or ptg_consent.get("withdrawnAt") is not None):
        raise GmailIntegrationError(
            "ptg_consent_required",
            "Explicit Personal Trust Graph consent is required before constructing your graph.",
            http_status=status.HTTP_403_FORBIDDEN,
        )
    return conn, ptg_consent


def get_ptg_status(user_ctx: CyclopsSessionContext) -> Dict[str, Any]:
    ptg_db.purge_expired_ptg_data()
    enabled = is_ptg_enabled()
    enc_ok, enc_err = validate_metadata_encryption_configured()
    conn = database.get_gmail_connection(user_ctx.user_id)
    if not conn or not gmail_service.is_connection_scope_metadata_only(conn):
        return {
            "enabled": enabled,
            "configured": enc_ok,
            "configIssue": enc_err,
            "connected": False,
            "allowlisted": False,
            "consent": None,
            "generation": None,
            "job": None,
            "sourceMetadataCount": 0,
        }

    allow_ok, allow_reason = gmail_ingestion_engine._check_allowlist(conn["gmailAddress"])
    ing_consent = gmail_ingestion_db.get_consent(user_ctx.user_id, conn["id"])
    ptg_consent = ptg_db.get_consent(user_ctx.user_id, conn["id"])
    gen = ptg_db.get_ready_generation(user_ctx.user_id, conn["id"])
    job = ptg_db.get_latest_job(user_ctx.user_id, conn["id"])
    src_cnt, _, _, rev_hash = mailbox_db.count_universal_source_metadata(user_ctx.user_id, conn["id"])
    if gen and gen.get("sourceRevisionHash") and gen["sourceRevisionHash"] != rev_hash:
        ptg_db.delete_graph_and_fence_workers(user_ctx.user_id, include_consents=False)
        gen = None

    return {
        "enabled": enabled,
        "configured": enc_ok,
        "configIssue": enc_err,
        "connected": True,
        "allowlisted": allow_ok,
        "allowlistReason": allow_reason,
        "ingestionConsentActive": bool(ing_consent and ing_consent.get("isActive") and ing_consent.get("withdrawnAt") is None),
        "consent": ptg_consent,
        "generation": gen,
        "job": job,
        "sourceMetadataCount": src_cnt,
    }


def record_or_withdraw_ptg_consent(
    user_ctx: CyclopsSessionContext,
    *,
    accept: bool,
    withdraw: bool = False,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
) -> Dict[str, Any]:
    conn, _ = _require_ptg_prereqs(user_ctx, require_consent=False)
    if withdraw:
        ptg_db.withdraw_consent(user_ctx.user_id, conn["id"])
        ptg_db.delete_graph_and_fence_workers(user_ctx.user_id, include_consents=False)
        _record_gmail_audit(
            user_id=user_ctx.user_id,
            event_type="PTG_CONSENT_WITHDRAWN",
            audit_status="SUCCESS",
            details={"deleted_graph": True},
            tx_id=user_ctx.transaction_id,
            ip_address=ip_address,
            user_agent=user_agent,
        )
        return get_ptg_status(user_ctx)

    if not accept:
        raise GmailIntegrationError(
            "ptg_consent_required",
            "Explicit confirmation is required to build the Personal Trust Graph.",
            http_status=status.HTTP_400_BAD_REQUEST,
        )

    ptg_db.upsert_consent(
        user_ctx.user_id,
        conn["id"],
        PTG_CONSENT_VERSION,
        provider=conn.get("provider", "google"),
    )
    _record_gmail_audit(
        user_id=user_ctx.user_id,
        event_type="PTG_CONSENT_GRANTED",
        audit_status="SUCCESS",
        details={"consent_version": PTG_CONSENT_VERSION},
        tx_id=user_ctx.transaction_id,
        ip_address=ip_address,
        user_agent=user_agent,
    )
    return get_ptg_status(user_ctx)


def start_ptg_build(
    user_ctx: CyclopsSessionContext,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
) -> Dict[str, Any]:
    ptg_db.purge_expired_ptg_data()
    conn, consent = _require_ptg_prereqs(user_ctx, require_consent=True)
    src_count, min_exp, max_exp, rev_hash = mailbox_db.count_universal_source_metadata(user_ctx.user_id, conn["id"])
    if src_count <= 0 or min_exp is None or max_exp is None:
        raise GmailIntegrationError(
            "no_source_metadata",
            "No unexpired imported Gmail metadata is available to build the Personal Trust Graph.",
            http_status=status.HTTP_400_BAD_REQUEST,
        )

    gen, job = ptg_db.create_generation_and_job(
        user_id=user_ctx.user_id,
        connection_id=conn["id"],
        consent_id=consent["id"],
        total_source_messages=src_count,
        min_source_expires_at=min_exp,
        max_source_expires_at=max_exp,
        provider=conn.get("provider", "google"),
        source_revision_hash=rev_hash,
    )
    _record_gmail_audit(
        user_id=user_ctx.user_id,
        event_type="PTG_BUILD_STARTED",
        audit_status="SUCCESS",
        details={"generation_id": gen["id"], "job_id": job["id"], "source_count": src_count},
        tx_id=user_ctx.transaction_id,
        ip_address=ip_address,
        user_agent=user_agent,
    )
    return get_ptg_status(user_ctx)


def control_ptg_job(
    user_ctx: CyclopsSessionContext,
    *,
    action: str,
) -> Dict[str, Any]:
    conn, _ = _require_ptg_prereqs(user_ctx, require_consent=False)
    job = ptg_db.get_latest_job(user_ctx.user_id, conn["id"])
    if not job:
        raise GmailIntegrationError("job_not_found", "No Personal Trust Graph job found.", http_status=status.HTTP_404_NOT_FOUND)
    updated = ptg_db.transition_job_control(job["id"], user_ctx.user_id, action)
    if not updated:
        raise GmailIntegrationError(
            "invalid_job_transition",
            f"Cannot {action} Personal Trust Graph job in status '{job['status']}'.",
            http_status=status.HTTP_409_CONFLICT,
        )
    return get_ptg_status(user_ctx)


def delete_ptg_data(user_ctx: CyclopsSessionContext) -> Dict[str, Any]:
    _require_ptg_prereqs(user_ctx, require_consent=False)
    counts = ptg_db.delete_graph_and_fence_workers(user_ctx.user_id, include_consents=False)
    _record_gmail_audit(
        user_id=user_ctx.user_id,
        event_type="PTG_DATA_DELETED",
        audit_status="SUCCESS",
        details=counts,
        tx_id=user_ctx.transaction_id,
    )
    return {"deleted": True, **counts, **get_ptg_status(user_ctx)}


def _build_batch_graph_deltas(
    *,
    norm_uid: str,
    connection_id: str,
    generation_id: str,
    account_email_raw: str,
    rows: List[Dict[str, Any]],
) -> Tuple[
    List[Tuple[str, float]],
    List[Dict[str, Any]],
    List[Dict[str, Any]],
    List[Tuple[str, str, str, str, float]],
    int,
]:
    """
    Pure in-memory entity extraction, normalisation, resolution, and aggregation
    for one bounded batch of `gmail_message_metadata` rows.
    """
    acct_norm = normalize_email(account_email_raw)
    acct_email = acct_norm.email if acct_norm else account_email_raw.strip().lower()

    node_acc: Dict[Tuple[str, str], Dict[str, Any]] = {}
    edge_acc: Dict[Tuple[str, str, str, str, str], Dict[str, Any]] = {}
    seen_markers_set: Set[Tuple[str, str, str, str, float]] = set()
    msg_markers: List[Tuple[str, float]] = []
    error_count = 0

    def _entity_key(ns: str, val: str) -> str:
        return compute_tenant_lookup_id(val, user_id=norm_uid, connection_id=connection_id, namespace=ns)

    def _ensure_node(
        *,
        node_type: str,
        raw_val: str,
        display_label: str,
        domain_key_id: Optional[str],
        reg_domain_key_id: Optional[str],
        resolution_method: str,
        resolution_evidence: str,
        uncertainty_level: str,
        is_public_provider: bool,
        is_mailing_list: bool,
        ts: float,
        exp_ts: float,
    ) -> str:
        ekey = _entity_key(f"ptg_{node_type.lower()}", raw_val)
        k = (node_type, ekey)
        if k not in node_acc:
            enc_lbl = encrypt_metadata_json(
                json.dumps({"label": display_label, "value": raw_val}, separators=(",", ":"), sort_keys=True),
                user_id=norm_uid,
                connection_id=connection_id,
                record_id=f"{generation_id}:{node_type}:{ekey}",
                purpose="ptg_node_label",
            )
            node_acc[k] = {
                "nodeType": node_type,
                "entityKeyId": ekey,
                "encryptedLabel": enc_lbl,
                "domainKeyId": domain_key_id,
                "registrableDomainKeyId": reg_domain_key_id,
                "resolutionMethod": resolution_method,
                "resolutionEvidence": resolution_evidence,
                "uncertaintyLevel": uncertainty_level,
                "isPublicProvider": is_public_provider,
                "isMailingList": is_mailing_list,
                "firstSeenAt": ts,
                "lastSeenAt": ts,
                "incomingCount": 0,
                "outgoingCount": 0,
                "spamCount": 0,
                "trashCount": 0,
                "spfPassCount": 0,
                "spfFailCount": 0,
                "spfUnknownCount": 0,
                "dkimPassCount": 0,
                "dkimFailCount": 0,
                "dkimUnknownCount": 0,
                "dmarcPassCount": 0,
                "dmarcFailCount": 0,
                "dmarcUnknownCount": 0,
                "replyToMismatchCount": 0,
                "expiresAt": exp_ts,
            }
        else:
            n = node_acc[k]
            n["firstSeenAt"] = min(n["firstSeenAt"], ts)
            n["lastSeenAt"] = max(n["lastSeenAt"], ts)
            n["expiresAt"] = min(n["expiresAt"], exp_ts)
            if is_mailing_list:
                n["isMailingList"] = True
        return ekey

    def _add_node_stats(
        node_type: str,
        ekey: str,
        *,
        inc: int,
        out: int,
        is_spam: bool,
        is_trash: bool,
        spf_cat: str,
        dkim_cat: str,
        dmarc_cat: str,
        reply_mismatch: bool,
        thread_id: str,
        day_str: str,
        exp_ts: float,
    ) -> None:
        n = node_acc[(node_type, ekey)]
        n["incomingCount"] += inc
        n["outgoingCount"] += out
        if is_spam:
            n["spamCount"] += 1
        if is_trash:
            n["trashCount"] += 1
        n[f"spf{spf_cat.capitalize()}Count"] += 1
        n[f"dkim{dkim_cat.capitalize()}Count"] += 1
        n[f"dmarc{dmarc_cat.capitalize()}Count"] += 1
        if reply_mismatch:
            n["replyToMismatchCount"] += 1
        owner = f"{node_type}:{ekey}"
        if thread_id:
            seen_markers_set.add(("node", owner, "thread", _hash_marker(thread_id), exp_ts))
        seen_markers_set.add(("node", owner, "day", _hash_marker(day_str), exp_ts))

    def _add_edge(
        *,
        src_type: str,
        src_key: str,
        tgt_type: str,
        tgt_key: str,
        edge_type: str,
        resolution_method: str,
        resolution_evidence: str,
        uncertainty_level: str,
        ts: float,
        exp_ts: float,
        inc: int,
        out: int,
        is_spam: bool,
        is_trash: bool,
        spf_cat: str,
        dkim_cat: str,
        dmarc_cat: str,
        reply_mismatch: bool,
        thread_id: str,
        msg_id: str,
        day_str: str,
    ) -> None:
        ek = (src_type, src_key, tgt_type, tgt_key, edge_type)
        if ek not in edge_acc:
            edge_acc[ek] = {
                "sourceNodeType": src_type,
                "sourceEntityKeyId": src_key,
                "targetNodeType": tgt_type,
                "targetEntityKeyId": tgt_key,
                "edgeType": edge_type,
                "resolutionMethod": resolution_method,
                "resolutionEvidence": resolution_evidence,
                "uncertaintyLevel": uncertainty_level,
                "firstSeenAt": ts,
                "lastSeenAt": ts,
                "messageCount": 0,
                "incomingCount": 0,
                "outgoingCount": 0,
                "spamCount": 0,
                "trashCount": 0,
                "spfPassCount": 0,
                "spfFailCount": 0,
                "spfUnknownCount": 0,
                "dkimPassCount": 0,
                "dkimFailCount": 0,
                "dkimUnknownCount": 0,
                "dmarcPassCount": 0,
                "dmarcFailCount": 0,
                "dmarcUnknownCount": 0,
                "replyToMismatchCount": 0,
                "sampleProvenance": [],
                "expiresAt": exp_ts,
            }
        e = edge_acc[ek]
        e["firstSeenAt"] = min(e["firstSeenAt"], ts)
        e["lastSeenAt"] = max(e["lastSeenAt"], ts)
        e["expiresAt"] = min(e["expiresAt"], exp_ts)
        e["messageCount"] += 1
        e["incomingCount"] += inc
        e["outgoingCount"] += out
        if is_spam:
            e["spamCount"] += 1
        if is_trash:
            e["trashCount"] += 1
        e[f"spf{spf_cat.capitalize()}Count"] += 1
        e[f"dkim{dkim_cat.capitalize()}Count"] += 1
        e[f"dmarc{dmarc_cat.capitalize()}Count"] += 1
        if reply_mismatch:
            e["replyToMismatchCount"] += 1
        if len(e["sampleProvenance"]) < 20 and msg_id:
            e["sampleProvenance"].append({"m": msg_id, "t": thread_id})
        owner = f"{edge_type}:{src_key}:{tgt_key}"
        if thread_id:
            seen_markers_set.add(("edge", owner, "thread", _hash_marker(thread_id), exp_ts))
        seen_markers_set.add(("edge", owner, "day", _hash_marker(day_str), exp_ts))

    def _register_domain_and_org(domain_raw: str, ts: float, exp_ts: float) -> Tuple[Optional[str], Optional[str]]:
        d_info = normalize_domain(domain_raw)
        if not d_info:
            return None, None
        reg_key = _entity_key("ptg_domain", d_info.registrable_domain)
        dom_key = _ensure_node(
            node_type="DOMAIN",
            raw_val=d_info.domain,
            display_label=d_info.display_domain,
            domain_key_id=None,
            reg_domain_key_id=reg_key,
            resolution_method="exact_normalized_domain",
            resolution_evidence="observed",
            uncertainty_level="low",
            is_public_provider=d_info.is_public_provider,
            is_mailing_list=False,
            ts=ts,
            exp_ts=exp_ts,
        )
        if d_info.is_subdomain:
            _ensure_node(
                node_type="DOMAIN",
                raw_val=d_info.registrable_domain,
                display_label=d_info.registrable_domain,
                domain_key_id=None,
                reg_domain_key_id=reg_key,
                resolution_method="offline_psl_registrable_domain",
                resolution_evidence="inferred",
                uncertainty_level="low",
                is_public_provider=d_info.is_public_provider,
                is_mailing_list=False,
                ts=ts,
                exp_ts=exp_ts,
            )
            _add_edge(
                src_type="DOMAIN",
                src_key=dom_key,
                tgt_type="DOMAIN",
                tgt_key=reg_key,
                edge_type="DOMAIN_ASSOCIATED_WITH",
                resolution_method="offline_psl_registrable_domain",
                resolution_evidence="inferred",
                uncertainty_level="low",
                ts=ts,
                exp_ts=exp_ts,
                inc=0,
                out=0,
                is_spam=False,
                is_trash=False,
                spf_cat="unknown",
                dkim_cat="unknown",
                dmarc_cat="unknown",
                reply_mismatch=False,
                thread_id="",
                msg_id="",
                day_str=_utc_day_str(ts),
            )
        org_name = resolve_verified_organisation(d_info)
        if org_name:
            org_key = _ensure_node(
                node_type="ORGANISATION",
                raw_val=org_name.lower(),
                display_label=org_name,
                domain_key_id=dom_key,
                reg_domain_key_id=reg_key,
                resolution_method="verified_domain_registry",
                resolution_evidence="verified",
                uncertainty_level="low",
                is_public_provider=False,
                is_mailing_list=False,
                ts=ts,
                exp_ts=exp_ts,
            )
            _add_edge(
                src_type="DOMAIN",
                src_key=dom_key,
                tgt_type="ORGANISATION",
                tgt_key=org_key,
                edge_type="DOMAIN_ASSOCIATED_WITH",
                resolution_method="verified_domain_registry",
                resolution_evidence="verified",
                uncertainty_level="low",
                ts=ts,
                exp_ts=exp_ts,
                inc=0,
                out=0,
                is_spam=False,
                is_trash=False,
                spf_cat="unknown",
                dkim_cat="unknown",
                dmarc_cat="unknown",
                reply_mismatch=False,
                thread_id="",
                msg_id="",
                day_str=_utc_day_str(ts),
            )
        return dom_key, reg_key

    for row in rows:
        msg_id = row["gmailMessageId"]
        thread_id = row["gmailThreadId"] or ""
        ts = float(row["internalTimestamp"])
        exp_ts = float(row["expiresAt"])
        day_str = _utc_day_str(ts)

        try:
            plain_json = decrypt_metadata_json(
                row["encryptedMetadata"],
                user_id=norm_uid,
                connection_id=connection_id,
                record_id=msg_id,
                purpose="message_metadata",
            )
            payload = json.loads(plain_json)
            if not isinstance(payload, dict):
                raise ValueError("Invalid metadata payload")
        except (GmailMetadataCryptoError, ValueError, TypeError):
            error_count += 1
            continue

        msg_markers.append((_hash_marker(msg_id), exp_ts))
        direction = row["direction"]
        is_spam = bool(row["isSpam"])
        is_trash = bool(row["isTrash"])
        spf_cat = _classify_auth_result(row["spfResult"])
        dkim_cat = _classify_auth_result(row["dkimResult"])
        dmarc_cat = _classify_auth_result(row["dmarcResult"])

        sender_norm = normalize_email(payload.get("senderEmail"))
        reply_to_list = [normalize_email(r) for r in (payload.get("replyToEmails") or [])]
        reply_to_norms = [r for r in reply_to_list if r is not None]
        reply_mismatch = bool(
            sender_norm and any(rt.email != sender_norm.email for rt in reply_to_norms)
        )

        # Connected ACCOUNT node (mailbox-level stats counted once per message)
        acct_dom_key, acct_reg_key = _register_domain_and_org(
            acct_norm.domain_info.domain if acct_norm else "", ts, exp_ts
        )
        acct_key = _ensure_node(
            node_type="ACCOUNT",
            raw_val=acct_email,
            display_label=acct_email,
            domain_key_id=acct_dom_key,
            reg_domain_key_id=acct_reg_key,
            resolution_method="connected_oauth_account",
            resolution_evidence="verified",
            uncertainty_level="low",
            is_public_provider=bool(acct_norm and acct_norm.is_public_provider),
            is_mailing_list=False,
            ts=ts,
            exp_ts=exp_ts,
        )
        inc_msg = 1 if direction in ("inbound", "mailing_list", "self") else 0
        out_msg = 1 if direction in ("outbound", "self") else 0
        _add_node_stats(
            "ACCOUNT",
            acct_key,
            inc=inc_msg,
            out=out_msg,
            is_spam=is_spam,
            is_trash=is_trash,
            spf_cat=spf_cat,
            dkim_cat=dkim_cat,
            dmarc_cat=dmarc_cat,
            reply_mismatch=reply_mismatch,
            thread_id=thread_id,
            day_str=day_str,
            exp_ts=exp_ts,
        )

        # Sender Email Identity
        addressed_alias = payload.get("addressedToAlias")
        if sender_norm:
            s_dom_key, s_reg_key = _register_domain_and_org(sender_norm.domain_info.domain, ts, exp_ts)
            s_key = _ensure_node(
                node_type="EMAIL_IDENTITY",
                raw_val=sender_norm.email,
                display_label=sender_norm.email,
                domain_key_id=s_dom_key,
                reg_domain_key_id=s_reg_key,
                resolution_method="exact_normalized_email",
                resolution_evidence="observed",
                uncertainty_level="medium" if direction == "inbound" else "low",
                is_public_provider=sender_norm.is_public_provider,
                is_mailing_list=(direction == "mailing_list"),
                ts=ts,
                exp_ts=exp_ts,
            )
            _add_node_stats(
                "EMAIL_IDENTITY",
                s_key,
                inc=inc_msg,
                out=out_msg,
                is_spam=is_spam,
                is_trash=is_trash,
                spf_cat=spf_cat,
                dkim_cat=dkim_cat,
                dmarc_cat=dmarc_cat,
                reply_mismatch=reply_mismatch,
                thread_id=thread_id,
                day_str=day_str,
                exp_ts=exp_ts,
            )
            if s_dom_key:
                _add_node_stats(
                    "DOMAIN",
                    s_dom_key,
                    inc=inc_msg,
                    out=out_msg,
                    is_spam=is_spam,
                    is_trash=is_trash,
                    spf_cat=spf_cat,
                    dkim_cat=dkim_cat,
                    dmarc_cat=dmarc_cat,
                    reply_mismatch=reply_mismatch,
                    thread_id=thread_id,
                    day_str=day_str,
                    exp_ts=exp_ts,
                )
                _add_edge(
                    src_type="EMAIL_IDENTITY",
                    src_key=s_key,
                    tgt_type="DOMAIN",
                    tgt_key=s_dom_key,
                    edge_type="BELONGS_TO_DOMAIN",
                    resolution_method="exact_normalized_domain",
                    resolution_evidence="observed",
                    uncertainty_level="low",
                    ts=ts,
                    exp_ts=exp_ts,
                    inc=inc_msg,
                    out=out_msg,
                    is_spam=is_spam,
                    is_trash=is_trash,
                    spf_cat=spf_cat,
                    dkim_cat=dkim_cat,
                    dmarc_cat=dmarc_cat,
                    reply_mismatch=reply_mismatch,
                    thread_id=thread_id,
                    msg_id=msg_id,
                    day_str=day_str,
                )

            if sender_norm.email != acct_email:
                rel_type = "RECEIVED_FROM" if direction in ("inbound", "mailing_list") else "COMMUNICATED_WITH"
                _add_edge(
                    src_type="ACCOUNT",
                    src_key=acct_key,
                    tgt_type="EMAIL_IDENTITY",
                    tgt_key=s_key,
                    edge_type=rel_type,
                    resolution_method="observed_sender_header",
                    resolution_evidence="observed",
                    uncertainty_level="medium",
                    ts=ts,
                    exp_ts=exp_ts,
                    inc=inc_msg,
                    out=out_msg,
                    is_spam=is_spam,
                    is_trash=is_trash,
                    spf_cat=spf_cat,
                    dkim_cat=dkim_cat,
                    dmarc_cat=dmarc_cat,
                    reply_mismatch=reply_mismatch,
                    thread_id=thread_id,
                    msg_id=msg_id,
                    day_str=day_str,
                )
                if is_established_account_alias(sender_norm.email, acct_email, addressed_alias):
                    is_googlemail_equiv = (
                        sender_norm.local_part == (acct_norm.local_part if acct_norm else "")
                        and {sender_norm.domain_info.domain, acct_norm.domain_info.domain if acct_norm else ""} == {"gmail.com", "googlemail.com"}
                    )
                    _add_edge(
                        src_type="EMAIL_IDENTITY",
                        src_key=s_key,
                        tgt_type="ACCOUNT",
                        tgt_key=acct_key,
                        edge_type="VERIFIED_ALIAS_OF" if is_googlemail_equiv else "OBSERVED_ALIAS",
                        resolution_method="googlemail_equivalence" if is_googlemail_equiv else "observed_alias_header",
                        resolution_evidence="verified" if is_googlemail_equiv else "observed",
                        uncertainty_level="low" if is_googlemail_equiv else "medium",
                        ts=ts,
                        exp_ts=exp_ts,
                        inc=0,
                        out=out_msg,
                        is_spam=is_spam,
                        is_trash=is_trash,
                        spf_cat=spf_cat,
                        dkim_cat=dkim_cat,
                        dmarc_cat=dmarc_cat,
                        reply_mismatch=False,
                        thread_id=thread_id,
                        msg_id=msg_id,
                        day_str=day_str,
                    )

            # Reply-To observations
            for rt in reply_to_norms:
                if rt.email != sender_norm.email:
                    rt_dom_key, rt_reg_key = _register_domain_and_org(rt.domain_info.domain, ts, exp_ts)
                    rt_key = _ensure_node(
                        node_type="EMAIL_IDENTITY",
                        raw_val=rt.email,
                        display_label=rt.email,
                        domain_key_id=rt_dom_key,
                        reg_domain_key_id=rt_reg_key,
                        resolution_method="observed_reply_to_header",
                        resolution_evidence="observed",
                        uncertainty_level="high",
                        is_public_provider=rt.is_public_provider,
                        is_mailing_list=False,
                        ts=ts,
                        exp_ts=exp_ts,
                    )
                    _add_edge(
                        src_type="EMAIL_IDENTITY",
                        src_key=s_key,
                        tgt_type="EMAIL_IDENTITY",
                        tgt_key=rt_key,
                        edge_type="OBSERVED_REPLY_TO",
                        resolution_method="observed_reply_to_header",
                        resolution_evidence="observed",
                        uncertainty_level="high",
                        ts=ts,
                        exp_ts=exp_ts,
                        inc=inc_msg,
                        out=out_msg,
                        is_spam=is_spam,
                        is_trash=is_trash,
                        spf_cat=spf_cat,
                        dkim_cat=dkim_cat,
                        dmarc_cat=dmarc_cat,
                        reply_mismatch=True,
                        thread_id=thread_id,
                        msg_id=msg_id,
                        day_str=day_str,
                    )

        # Recipient Email Identities (connected ONLY to ACCOUNT, NEVER between third parties)
        seen_recips: Set[str] = set()
        for raw_r in (payload.get("recipientEmails") or []):
            r_norm = normalize_email(raw_r)
            if not r_norm or r_norm.email in seen_recips or r_norm.email == acct_email:
                continue
            seen_recips.add(r_norm.email)
            r_dom_key, r_reg_key = _register_domain_and_org(r_norm.domain_info.domain, ts, exp_ts)
            r_key = _ensure_node(
                node_type="EMAIL_IDENTITY",
                raw_val=r_norm.email,
                display_label=r_norm.email,
                domain_key_id=r_dom_key,
                reg_domain_key_id=r_reg_key,
                resolution_method="exact_normalized_email",
                resolution_evidence="observed",
                uncertainty_level="low",
                is_public_provider=r_norm.is_public_provider,
                is_mailing_list=False,
                ts=ts,
                exp_ts=exp_ts,
            )
            if direction == "outbound" and r_norm.email != acct_email:
                _add_node_stats(
                    "EMAIL_IDENTITY",
                    r_key,
                    inc=0,
                    out=1,
                    is_spam=is_spam,
                    is_trash=is_trash,
                    spf_cat=spf_cat,
                    dkim_cat=dkim_cat,
                    dmarc_cat=dmarc_cat,
                    reply_mismatch=reply_mismatch,
                    thread_id=thread_id,
                    day_str=day_str,
                    exp_ts=exp_ts,
                )
                _add_edge(
                    src_type="ACCOUNT",
                    src_key=acct_key,
                    tgt_type="EMAIL_IDENTITY",
                    tgt_key=r_key,
                    edge_type="SENT_TO",
                    resolution_method="observed_recipient_header",
                    resolution_evidence="observed",
                    uncertainty_level="low",
                    ts=ts,
                    exp_ts=exp_ts,
                    inc=0,
                    out=1,
                    is_spam=is_spam,
                    is_trash=is_trash,
                    spf_cat=spf_cat,
                    dkim_cat=dkim_cat,
                    dmarc_cat=dmarc_cat,
                    reply_mismatch=reply_mismatch,
                    thread_id=thread_id,
                    msg_id=msg_id,
                    day_str=day_str,
                )
                if r_dom_key:
                    _add_edge(
                        src_type="EMAIL_IDENTITY",
                        src_key=r_key,
                        tgt_type="DOMAIN",
                        tgt_key=r_dom_key,
                        edge_type="BELONGS_TO_DOMAIN",
                        resolution_method="exact_normalized_domain",
                        resolution_evidence="observed",
                        uncertainty_level="low",
                        ts=ts,
                        exp_ts=exp_ts,
                        inc=0,
                        out=1,
                        is_spam=is_spam,
                        is_trash=is_trash,
                        spf_cat=spf_cat,
                        dkim_cat=dkim_cat,
                        dmarc_cat=dmarc_cat,
                        reply_mismatch=reply_mismatch,
                        thread_id=thread_id,
                        msg_id=msg_id,
                        day_str=day_str,
                    )

    edge_list: List[Dict[str, Any]] = []
    for ed in edge_acc.values():
        prov_json = json.dumps(ed.pop("sampleProvenance"), separators=(",", ":"))
        ed["provenanceEncrypted"] = encrypt_metadata_json(
            prov_json,
            user_id=norm_uid,
            connection_id=connection_id,
            record_id=f"{generation_id}:{ed['edgeType']}:{ed['sourceEntityKeyId']}:{ed['targetEntityKeyId']}",
            purpose="ptg_edge_provenance",
        )
        edge_list.append(ed)

    return msg_markers, list(node_acc.values()), edge_list, list(seen_markers_set), error_count


async def run_bounded_ptg_step(user_ctx: CyclopsSessionContext) -> Dict[str, Any]:
    """
    Executes ONE bounded, resumable Personal Trust Graph construction step
    (batches of PTG_STEP_BATCH_SIZE up to PTG_STEP_BUDGET_SECONDS) offloaded to threadpool.
    """
    await run_in_threadpool(ptg_db.purge_expired_ptg_data)
    conn, _ = await run_in_threadpool(_require_ptg_prereqs, user_ctx, require_consent=True)
    job = await run_in_threadpool(ptg_db.get_latest_job, user_ctx.user_id, conn["id"])
    if not job:
        raise GmailIntegrationError("job_not_found", "Start Personal Trust Graph construction first.", http_status=status.HTTP_404_NOT_FOUND)
    if job["status"] in ("completed", "cancelled", "paused", "failed"):
        return await run_in_threadpool(get_ptg_status, user_ctx)

    claimed = await run_in_threadpool(ptg_db.claim_job_lease, job["id"], user_ctx.user_id, PTG_LEASE_SECONDS)
    if not claimed:
        return await run_in_threadpool(get_ptg_status, user_ctx)

    norm_uid = _normalize_id_for_comparison(user_ctx.user_id) or user_ctx.user_id
    step_deadline = time.monotonic() + PTG_STEP_BUDGET_SECONDS
    cursor_ts = claimed["lastCursorTs"]
    cursor_id = claimed["lastCursorId"]
    lease_token = claimed["leaseToken"]
    lease_epoch = claimed["leaseEpoch"]
    generation_id = claimed["generationId"]

    completed_all = False
    while time.monotonic() < step_deadline:
        rows = await run_in_threadpool(
            mailbox_db.fetch_universal_source_metadata_batch,
            user_ctx.user_id,
            conn["id"],
            cursor_ts,
            cursor_id,
            PTG_STEP_BATCH_SIZE,
        )
        if not rows:
            await run_in_threadpool(
                ptg_db.finalize_generation_and_cleanup_markers,
                job_id=claimed["id"],
                user_id=user_ctx.user_id,
                connection_id=conn["id"],
                generation_id=generation_id,
                lease_token=lease_token,
                lease_epoch=lease_epoch,
            )
            completed_all = True
            break

        msg_markers, node_deltas, edge_deltas, seen_markers, err_cnt = await run_in_threadpool(
            _build_batch_graph_deltas,
            norm_uid=norm_uid,
            connection_id=conn["id"],
            generation_id=generation_id,
            account_email_raw=conn["gmailAddress"],
            rows=rows,
        )
        cursor_ts = rows[-1]["internalTimestamp"]
        cursor_id = rows[-1]["id"]
        await run_in_threadpool(
            ptg_db.commit_graph_batch,
            job_id=claimed["id"],
            user_id=user_ctx.user_id,
            connection_id=conn["id"],
            generation_id=generation_id,
            lease_token=lease_token,
            lease_epoch=lease_epoch,
            msg_markers=msg_markers,
            node_deltas=node_deltas,
            edge_deltas=edge_deltas,
            seen_markers=seen_markers,
            cursor_ts=cursor_ts,
            cursor_id=cursor_id,
            newly_processed_count=len(rows),
            error_count_delta=err_cnt,
        )

    if not completed_all:
        await run_in_threadpool(
            ptg_db.release_job_lease_to_queued,
            claimed["id"],
            user_ctx.user_id,
            lease_token,
            lease_epoch,
        )

    return await run_in_threadpool(get_ptg_status, user_ctx)


def _decrypt_node_for_user(norm_uid: str, conn_id: str, gen_id: str, node: Dict[str, Any]) -> Dict[str, Any]:
    label = node["entityKeyId"]
    value = ""
    try:
        plain = decrypt_metadata_json(
            node["encryptedLabel"],
            user_id=norm_uid,
            connection_id=conn_id,
            record_id=f"{gen_id}:{node['nodeType']}:{node['entityKeyId']}",
            purpose="ptg_node_label",
        )
        obj = json.loads(plain)
        label = obj.get("label") or label
        value = obj.get("value") or label
    except Exception:
        pass
    out = dict(node)
    out.pop("encryptedLabel", None)
    out["label"] = label
    out["value"] = value
    return out


def get_ptg_graph_view(
    user_ctx: CyclopsSessionContext,
    *,
    search: Optional[str] = None,
    node_type: Optional[str] = None,
    limit: int = 40,
) -> Dict[str, Any]:
    ptg_db.purge_expired_ptg_data()
    conn, _ = _require_ptg_prereqs(user_ctx, require_consent=False)
    gen = ptg_db.get_ready_generation(user_ctx.user_id, conn["id"])
    if gen and gen.get("sourceRevisionHash"):
        _, _, _, rev_hash = mailbox_db.count_universal_source_metadata(user_ctx.user_id, conn["id"])
        if gen["sourceRevisionHash"] != rev_hash:
            ptg_db.delete_graph_and_fence_workers(user_ctx.user_id, include_consents=False)
            gen = None
    if not gen:
        return {"ready": False, "generation": None, "nodes": [], "edges": []}

    norm_uid = _normalize_id_for_comparison(user_ctx.user_id) or user_ctx.user_id
    safe_limit = min(50, max(1, int(limit)))
    raw_nodes = ptg_db.list_generation_nodes(
        gen["id"], user_ctx.user_id, node_type=node_type, limit=250 if search else safe_limit
    )
    decrypted = [_decrypt_node_for_user(norm_uid, conn["id"], gen["id"], n) for n in raw_nodes]
    if search:
        q = search.strip().lower()
        decrypted = [n for n in decrypted if q in n["label"].lower() or q in n["value"].lower()][:safe_limit]

    node_ids = {n["id"] for n in decrypted}
    all_edges = ptg_db.list_generation_edges(gen["id"], user_ctx.user_id, limit=250)
    visible_edges = [
        {k: v for k, v in e.items() if k != "provenanceEncrypted"}
        for e in all_edges
        if e["sourceNodeId"] in node_ids and e["targetNodeId"] in node_ids
    ]

    return {
        "ready": True,
        "generation": gen,
        "nodes": decrypted,
        "edges": visible_edges,
    }


def get_ptg_node_detail(user_ctx: CyclopsSessionContext, node_id: str) -> Dict[str, Any]:
    ptg_db.purge_expired_ptg_data()
    conn, _ = _require_ptg_prereqs(user_ctx, require_consent=False)
    gen = ptg_db.get_ready_generation(user_ctx.user_id, conn["id"])
    if gen and gen.get("sourceRevisionHash"):
        _, _, _, rev_hash = mailbox_db.count_universal_source_metadata(user_ctx.user_id, conn["id"])
        if gen["sourceRevisionHash"] != rev_hash:
            ptg_db.delete_graph_and_fence_workers(user_ctx.user_id, include_consents=False)
            gen = None
    if not gen:
        raise GmailIntegrationError("graph_not_ready", "No completed Personal Trust Graph is available.", http_status=status.HTTP_404_NOT_FOUND)
    node = ptg_db.get_node_by_id(gen["id"], user_ctx.user_id, node_id)
    if not node:
        raise GmailIntegrationError("node_not_found", "Entity not found in current graph generation.", http_status=status.HTTP_404_NOT_FOUND)

    norm_uid = _normalize_id_for_comparison(user_ctx.user_id) or user_ctx.user_id
    dec_node = _decrypt_node_for_user(norm_uid, conn["id"], gen["id"], node)
    edges = ptg_db.list_generation_edges(gen["id"], user_ctx.user_id, node_id=node_id, limit=100)
    neighbor_ids = {e["sourceNodeId"] if e["targetNodeId"] == node_id else e["targetNodeId"] for e in edges}
    neighbors = {}
    for nid in neighbor_ids:
        nb = ptg_db.get_node_by_id(gen["id"], user_ctx.user_id, nid)
        if nb:
            neighbors[nid] = _decrypt_node_for_user(norm_uid, conn["id"], gen["id"], nb)

    clean_edges = [{k: v for k, v in e.items() if k != "provenanceEncrypted"} for e in edges]
    return {"node": dec_node, "edges": clean_edges, "neighbors": list(neighbors.values())}
