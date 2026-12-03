"""
Deterministic, Untrusted-Input-Safe Gmail Message Metadata Parser.

Extracts and normalizes ONLY approved privacy-minimal metadata from Gmail API
`format=metadata` responses:
- Message ID, Thread ID, UTC internal timestamp
- Label IDs (system & custom), spam/trash/unread/draft flags
- Sender email & normalized IDNA domain
- Deduplicated To, Cc, and Reply-To recipient email addresses
- Determinable communication direction (inbound, outbound, self, mailing_list, unknown)
- Observed SPF, DKIM, and DMARC results with explicit unverified/header_observed distinction

NEVER requests, parses, or retains Subject lines, message bodies, snippets,
raw MIME payloads, attachments, or embedded links.
"""
import re
from datetime import datetime, timezone
from email.utils import getaddresses
from typing import Any, Dict, List, Optional, Tuple


MAX_HEADER_LENGTH = 4096
MAX_ADDRESSES_PER_FIELD = 100
SYSTEM_LABELS = frozenset({
    "INBOX",
    "SENT",
    "TRASH",
    "SPAM",
    "DRAFT",
    "UNREAD",
    "STARRED",
    "IMPORTANT",
    "CHAT",
    "CATEGORY_PERSONAL",
    "CATEGORY_SOCIAL",
    "CATEGORY_PROMOTIONS",
    "CATEGORY_UPDATES",
    "CATEGORY_FORUMS",
})

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_SPF_RESULT_RE = re.compile(r"\bspf=(pass|fail|softfail|neutral|none|temperror|permerror)\b", re.I)
_DKIM_RESULT_RE = re.compile(r"\bdkim=(pass|fail|neutral|none|policy|temperror|permerror)\b", re.I)
_DMARC_RESULT_RE = re.compile(r"\bdmarc=(pass|fail|bestguesspass|none|temperror|permerror)\b", re.I)
_RECEIVED_SPF_RE = re.compile(r"^\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b", re.I)


def _sanitize_header_text(val: Any) -> str:
    if not val or not isinstance(val, str):
        return ""
    cleaned = _CONTROL_CHAR_RE.sub(" ", val).strip()
    return cleaned[:MAX_HEADER_LENGTH]


def normalize_domain(domain: str) -> str:
    """Normalizes ASCII and internationalized domains via IDNA safely."""
    d = (domain or "").strip().lower().rstrip(".")
    if not d or len(d) > 253:
        return ""
    try:
        ascii_domain = d.encode("idna").decode("ascii").lower()
        return ascii_domain
    except Exception:
        # Fallback for malformed IDNA labels; strip control/whitespace
        return re.sub(r"[^a-z0-9.\-_]", "", d)


def canonicalize_gmail_identity(email_addr: str) -> str:
    """
    Canonicalizes an email address for self/alias comparison:
    - Lowercases local and domain
    - For gmail.com / googlemail.com, strips `+alias` tags and dots in local part
    - For other domains, strips `+alias` tag in local part
    """
    if "@" not in email_addr:
        return email_addr.lower()
    local, domain = email_addr.rsplit("@", 1)
    local_base = local.split("+", 1)[0].lower()
    norm_dom = normalize_domain(domain)
    if norm_dom in ("gmail.com", "googlemail.com"):
        local_base = local_base.replace(".", "")
        norm_dom = "gmail.com"
    return f"{local_base}@{norm_dom}"


def parse_address_list(raw_values: List[str]) -> List[Dict[str, str]]:
    """
    Parses untrusted RFC-5322 address headers into deduplicated normalized addresses.
    Handles display names, quoted strings, malformed entries, and internationalized domains.
    """
    if not raw_values:
        return []
    safe_values = [_sanitize_header_text(v) for v in raw_values if _sanitize_header_text(v)]
    if not safe_values:
        return []

    parsed = getaddresses(safe_values)
    results: List[Dict[str, str]] = []
    seen = set()

    for _display, addr in parsed:
        if len(results) >= MAX_ADDRESSES_PER_FIELD:
            break
        candidate = _sanitize_header_text(addr).strip("<>\"' ")
        if not candidate or "@" not in candidate or " " in candidate:
            continue
        local, domain = candidate.rsplit("@", 1)
        local = local.strip()
        norm_domain = normalize_domain(domain)
        if not local or not norm_domain or "." not in norm_domain:
            continue
        normalized_email = f"{local.lower()}@{norm_domain}"
        if normalized_email in seen:
            continue
        seen.add(normalized_email)
        results.append({"email": normalized_email, "domain": norm_domain})

    return results


def _parse_auth_results(
    auth_headers: List[str],
    received_spf_headers: List[str],
) -> Tuple[str, str, str, str]:
    """
    Deterministically extracts SPF, DKIM, and DMARC header results without
    blindly trusting attacker-supplied headers.
    Returns (spf_result, dkim_result, dmarc_result, auth_trust_status).
    """
    spf_vals: List[str] = []
    dkim_vals: List[str] = []
    dmarc_vals: List[str] = []

    for h in auth_headers:
        txt = _sanitize_header_text(h)
        if not txt:
            continue
        spf_vals.extend(m.lower() for m in _SPF_RESULT_RE.findall(txt))
        dkim_vals.extend(m.lower() for m in _DKIM_RESULT_RE.findall(txt))
        dmarc_vals.extend(m.lower() for m in _DMARC_RESULT_RE.findall(txt))

    for h in received_spf_headers:
        txt = _sanitize_header_text(h)
        if not txt:
            continue
        m = _RECEIVED_SPF_RE.match(txt)
        if m:
            spf_vals.append(m.group(1).lower())

    def _collapse(vals: List[str]) -> Tuple[str, bool]:
        if not vals:
            return "unknown", False
        unique = set(vals)
        if len(unique) > 1:
            # Conflicting multiple headers (possible forwarding or spoofed injection)
            return "conflicting", True
        return vals[0], False

    spf_res, spf_conflict = _collapse(spf_vals)
    dkim_res, dkim_conflict = _collapse(dkim_vals)
    dmarc_res, dmarc_conflict = _collapse(dmarc_vals)

    if spf_res == "unknown" and dkim_res == "unknown" and dmarc_res == "unknown":
        trust_status = "unknown"
    elif spf_conflict or dkim_conflict or dmarc_conflict or len(auth_headers) > 2:
        trust_status = "unverified"
    else:
        # Even when Google Authentication-Results is present, Cyclops records it strictly as
        # observed header state rather than verified safety/trust.
        trust_status = "header_observed"

    return spf_res, dkim_res, dmarc_res, trust_status


def _determine_direction(
    *,
    account_email: str,
    sender_email: str,
    recipient_emails: List[str],
    label_ids: List[str],
    has_list_header: bool,
) -> str:
    if has_list_header:
        return "mailing_list"

    acct_canon = canonicalize_gmail_identity(account_email) if account_email else ""
    sender_canon = canonicalize_gmail_identity(sender_email) if sender_email else ""
    recip_canons = {canonicalize_gmail_identity(r) for r in recipient_emails if r}

    is_sent = "SENT" in label_ids
    sender_is_self = bool(acct_canon and sender_canon and acct_canon == sender_canon)
    recip_has_self = bool(acct_canon and acct_canon in recip_canons)

    if sender_is_self and recip_has_self and len(recip_canons) == 1:
        return "self"
    if sender_is_self or is_sent:
        return "outbound"
    if sender_email and (recip_has_self or "INBOX" in label_ids or "SPAM" in label_ids or "TRASH" in label_ids):
        return "inbound"
    return "unknown"


def extract_gmail_message_metadata(
    raw_message: Dict[str, Any],
    *,
    account_email: str,
) -> Dict[str, Any]:
    """
    Extracts and normalizes metadata from a single Gmail `users.messages.get(format=metadata)` JSON payload.
    Returns normalized metadata dict (including `isDraft` flag if message must be skipped).
    """
    msg_id = str(raw_message.get("id") or "").strip()
    thread_id = str(raw_message.get("threadId") or msg_id).strip()
    if not msg_id:
        raise ValueError("Gmail message payload missing id.")

    raw_labels = raw_message.get("labelIds") or []
    label_ids = sorted({str(lbl).strip() for lbl in raw_labels if isinstance(lbl, str) and lbl.strip()})
    system_labels = [lbl for lbl in label_ids if lbl in SYSTEM_LABELS]
    custom_labels = [lbl for lbl in label_ids if lbl not in SYSTEM_LABELS]

    is_draft = "DRAFT" in label_ids
    is_spam = "SPAM" in label_ids
    is_trash = "TRASH" in label_ids
    is_unread = "UNREAD" in label_ids

    # Parse internalDate (ms since epoch) -> UTC timestamp float & ISO-8601
    internal_ms_raw = raw_message.get("internalDate")
    try:
        internal_ts = float(internal_ms_raw) / 1000.0 if internal_ms_raw is not None else 0.0
    except (TypeError, ValueError):
        internal_ts = 0.0
    internal_iso = (
        datetime.fromtimestamp(internal_ts, tz=timezone.utc).isoformat()
        if internal_ts > 0
        else datetime.now(timezone.utc).isoformat()
    )

    payload = raw_message.get("payload") or {}
    headers_list = payload.get("headers") or []
    header_map: Dict[str, List[str]] = {}
    for hdr in headers_list:
        if not isinstance(hdr, dict):
            continue
        name = str(hdr.get("name") or "").strip().lower()
        val = hdr.get("value")
        # Strictly allowlist metadata headers; ignore any unexpected Subject/Snippet/etc.
        if name in ("from", "to", "cc", "reply-to", "authentication-results", "received-spf", "list-id"):
            header_map.setdefault(name, []).append(_sanitize_header_text(val))

    from_addrs = parse_address_list(header_map.get("from", []))
    to_addrs = parse_address_list(header_map.get("to", []))
    cc_addrs = parse_address_list(header_map.get("cc", []))
    reply_to_addrs = parse_address_list(header_map.get("reply-to", []))

    sender_email = from_addrs[0]["email"] if from_addrs else ""
    sender_domain = from_addrs[0]["domain"] if from_addrs else ""

    all_recipients = sorted({item["email"] for item in (to_addrs + cc_addrs)})
    reply_to_emails = sorted({item["email"] for item in reply_to_addrs})

    spf_res, dkim_res, dmarc_res, trust_status = _parse_auth_results(
        header_map.get("authentication-results", []),
        header_map.get("received-spf", []),
    )

    direction = _determine_direction(
        account_email=account_email,
        sender_email=sender_email,
        recipient_emails=all_recipients,
        label_ids=label_ids,
        has_list_header=bool(header_map.get("list-id")),
    )

    acct_canon = canonicalize_gmail_identity(account_email) if account_email else ""
    addressed_to_alias = any(
        r.lower() != account_email.lower() and canonicalize_gmail_identity(r) == acct_canon
        for r in all_recipients
        if acct_canon
    )

    return {
        "gmailMessageId": msg_id,
        "gmailThreadId": thread_id,
        "internalTimestamp": internal_ts,
        "internalTimestampIso": internal_iso,
        "isDraft": is_draft,
        "isSpam": is_spam,
        "isTrash": is_trash,
        "isUnread": is_unread,
        "systemLabels": system_labels,
        "customLabels": custom_labels,
        "senderEmail": sender_email,
        "senderDomain": sender_domain,
        "toEmails": [item["email"] for item in to_addrs],
        "ccEmails": [item["email"] for item in cc_addrs],
        "recipientEmails": all_recipients,
        "recipientCount": len(all_recipients),
        "replyToEmails": reply_to_emails,
        "direction": direction,
        "addressedToAlias": addressed_to_alias,
        "spfResult": spf_res,
        "dkimResult": dkim_res,
        "dmarcResult": dmarc_res,
        "authTrustStatus": trust_status,
    }
