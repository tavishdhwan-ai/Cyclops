"""
Universal Email Metadata Contract & Provider-Specific Identity Rules.

Normalises Gmail API, Microsoft Graph (Mail.ReadBasic), and IMAP (BODY.PEEK headers)
metadata into a single provider-independent contract consumed by ingestion and
Personal Trust Graph.
"""
import hashlib
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass(frozen=True)
class ObservedAuthStatus:
    spf: str = "unavailable"          # pass | fail | conflicting | unknown | unavailable
    dkim: str = "unavailable"         # pass | fail | conflicting | unknown | unavailable
    dmarc: str = "unavailable"        # pass | fail | conflicting | unknown | unavailable
    trust_status: str = "unknown"     # header_observed | unverified | unavailable | unknown


@dataclass(frozen=True)
class UniversalMessageMetadata:
    user_id: str
    connection_id: str
    provider: str                     # google | microsoft | imap
    provider_message_id: str
    provider_thread_id: Optional[str]
    sender: str
    recipients: List[str]
    reply_to: List[str]
    internal_timestamp: float
    direction: str                    # inbound | outbound | self | mailing_list | unknown
    folders_and_labels: List[str]
    observed_auth: ObservedAuthStatus
    provenance: Dict[str, Any] = field(default_factory=dict)
    expires_at: float = 0.0
    is_spam: bool = False
    is_trash: bool = False
    is_unread: bool = False
    addressed_to_alias: Optional[str] = None


def build_imap_provider_message_id(folder_name: str, uidvalidity: int, uid: int) -> str:
    """
    Deterministic IMAP message identity bound to (folder, UIDVALIDITY, UID).
    Never trusts Message-ID headers as globally unique and never merges across folders
    or UIDVALIDITY resets.
    """
    folder_hash = hashlib.sha256((folder_name or "").encode("utf-8")).hexdigest()[:16]
    return f"imap:{folder_hash}:{int(uidvalidity)}:{int(uid)}"


def compute_source_revision_hash(
    *,
    count: int,
    min_ts: Optional[float],
    max_ts: Optional[float],
    min_exp: Optional[float],
    max_exp: Optional[float],
    content_digest: str = "",
) -> str:
    """Deterministic source dataset revision hash for Personal Trust Graph consistency."""
    raw = (
        f"cnt={int(count)}|"
        f"mints={min_ts if min_ts is not None else 'none'}|"
        f"maxts={max_ts if max_ts is not None else 'none'}|"
        f"minexp={min_exp if min_exp is not None else 'none'}|"
        f"maxexp={max_exp if max_exp is not None else 'none'}|"
        f"digest={content_digest or 'none'}"
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]

