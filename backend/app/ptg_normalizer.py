"""
Deterministic Email & Domain Normalisation, Offline Public Suffix List (PSL),
and Conservative Entity Resolution for Cyclops Personal Trust Graph (Phase 2).

Strict privacy & safety guarantees:
- Zero runtime external network calls (offline PSL + built-in IDNA).
- Preserves local-part distinctions (plus tags, dots) unless equivalence is
  explicitly established for the connected mailbox account.
- Never merges distinct identities merely because they share a domain or display name.
- Never infers organisation ownership from domain spelling or frequency.
"""
import re
from dataclasses import dataclass
from typing import Optional

# Curated offline Public Suffix List (multi-part ccTLDs, common gTLDs, ccTLDs, and hosting suffixes).
# Longest-match suffix lookup runs in O(labels) with zero network access.
MULTI_PART_PUBLIC_SUFFIXES = frozenset({
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "ltd.uk", "plc.uk",
    "co.in", "org.in", "net.in", "gov.in", "ac.in", "edu.in", "res.in", "firm.in", "gen.in", "ind.in",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au", "id.au",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "ad.jp", "ed.jp", "go.jp", "gr.jp",
    "com.br", "net.br", "org.br", "gov.br", "edu.br",
    "com.sg", "org.sg", "net.sg", "edu.sg", "gov.sg",
    "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz",
    "co.za", "org.za", "net.za", "gov.za", "ac.za",
    "co.kr", "or.kr", "ne.kr", "go.kr", "ac.kr",
    "com.mx", "org.mx", "gob.mx", "edu.mx",
    "com.hk", "org.hk", "edu.hk", "gov.hk",
    "com.tw", "org.tw", "edu.tw", "gov.tw",
    "gc.ca", "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
    "com.ar", "com.co", "com.tr", "com.ua", "co.il", "org.il", "ac.il", "gov.il",
    "com.my", "com.ph", "com.pk", "com.ng", "co.ke", "com.eg", "com.sa", "ae",
    "eu.org", "github.io", "gitlab.io", "vercel.app", "onrender.com", "herokuapp.com",
    "appspot.com", "cloudfront.net", "s3.amazonaws.com",
})

SINGLE_TLDS = frozenset({
    "com", "org", "net", "edu", "gov", "mil", "int", "io", "co", "ai", "dev", "app",
    "me", "info", "biz", "xyz", "cloud", "tech", "online", "site", "store", "pro",
    "security", "email", "mail", "bank", "finance", "pay", "news", "media", "tv",
    "uk", "in", "us", "ca", "au", "de", "fr", "jp", "nl", "ch", "se", "no", "dk",
    "fi", "es", "it", "pt", "pl", "be", "at", "ie", "nz", "sg", "hk", "tw", "kr",
    "br", "mx", "ar", "cl", "co", "za", "il", "ae", "sa", "tr", "ru", "ua", "eu",
    "example", "test", "localhost",
})

PUBLIC_EMAIL_PROVIDERS = frozenset({
    "gmail.com", "googlemail.com",
    "outlook.com", "hotmail.com", "live.com", "msn.com",
    "yahoo.com", "yahoo.co.uk", "yahoo.co.in", "ymail.com", "rocketmail.com",
    "icloud.com", "me.com", "mac.com",
    "proton.me", "protonmail.com", "pm.me",
    "aol.com", "zoho.com", "yandex.com", "yandex.ru",
    "gmx.com", "gmx.net", "mail.com", "fastmail.com", "tutanota.com", "tuta.io",
    "rediffmail.com",
})

# Strictly verified domain -> official organisation mapping.
# Only domains with unambiguous public cryptographic/corporate ownership are listed;
# arbitrary domains are NEVER guessed from spelling or display names.
VERIFIED_ORGANISATION_DOMAINS = {
    "google.com": "Google LLC",
    "accounts.google.com": "Google LLC",
    "github.com": "GitHub, Inc.",
    "microsoft.com": "Microsoft Corporation",
    "apple.com": "Apple Inc.",
    "amazon.com": "Amazon.com, Inc.",
    "vercel.com": "Vercel Inc.",
    "render.com": "Render Services, Inc.",
    "supabase.com": "Supabase, Inc.",
}

_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_ANGLE_ADDR_RE = re.compile(r"<([^<>@\s]+@[^<>@\s]+)>")


@dataclass(frozen=True)
class NormalizedDomain:
    domain: str               # ASCII punycode lowercased (e.g. xn--mnchen-3ya.de)
    display_domain: str       # Unicode display form if IDNA decoded cleanly, else domain
    registrable_domain: str   # eTLD+1 via offline PSL
    public_suffix: str
    is_subdomain: bool
    is_public_provider: bool
    is_idna: bool


@dataclass(frozen=True)
class NormalizedEmail:
    email: str                # normalised_local@normalised_domain
    local_part: str
    domain_info: NormalizedDomain
    is_public_provider: bool


def normalize_domain(raw_domain: Optional[str]) -> Optional[NormalizedDomain]:
    """Deterministically normalises a domain name with offline IDNA and offline PSL."""
    if not raw_domain or not isinstance(raw_domain, str):
        return None
    cleaned = raw_domain.strip().strip(".").strip("<>[]()\"'").lower()
    if not cleaned or len(cleaned) > 253 or " " in cleaned or "/" in cleaned or ":" in cleaned:
        return None
    if _IPV4_RE.match(cleaned):
        return None

    # IDNA conversion (Unicode -> ASCII punycode) offline via Python stdlib encodings.idna
    try:
        ascii_domain = cleaned.encode("idna").decode("ascii").lower().strip(".")
    except (UnicodeError, UnicodeDecodeError):
        return None

    if not ascii_domain or len(ascii_domain) > 253:
        return None
    labels = ascii_domain.split(".")
    if len(labels) < 2 or any(not _DOMAIN_LABEL_RE.match(lbl) for lbl in labels):
        return None

    is_idna = any(lbl.startswith("xn--") for lbl in labels)
    display_domain = ascii_domain
    if is_idna:
        try:
            display_domain = ascii_domain.encode("ascii").decode("idna").lower()
        except (UnicodeError, UnicodeDecodeError):
            display_domain = ascii_domain

    # Longest-match offline PSL lookup
    public_suffix = labels[-1]
    if len(labels) >= 3:
        candidate_3 = ".".join(labels[-3:])
        candidate_2 = ".".join(labels[-2:])
        if candidate_3 in MULTI_PART_PUBLIC_SUFFIXES:
            public_suffix = candidate_3
        elif candidate_2 in MULTI_PART_PUBLIC_SUFFIXES:
            public_suffix = candidate_2
    elif len(labels) == 2:
        candidate_2 = ".".join(labels)
        if candidate_2 in MULTI_PART_PUBLIC_SUFFIXES:
            public_suffix = candidate_2

    suffix_labels = public_suffix.split(".")
    if len(labels) > len(suffix_labels):
        registrable_domain = ".".join(labels[-(len(suffix_labels) + 1):])
    else:
        registrable_domain = ascii_domain

    is_subdomain = ascii_domain != registrable_domain
    is_public = (
        ascii_domain in PUBLIC_EMAIL_PROVIDERS
        or registrable_domain in PUBLIC_EMAIL_PROVIDERS
    )

    return NormalizedDomain(
        domain=ascii_domain,
        display_domain=display_domain,
        registrable_domain=registrable_domain,
        public_suffix=public_suffix,
        is_subdomain=is_subdomain,
        is_public_provider=is_public,
        is_idna=is_idna,
    )


def normalize_email(raw_email: Optional[str]) -> Optional[NormalizedEmail]:
    """
    Deterministically normalises an email address without stripping plus-tags or dots.
    Preserves local-part distinctions across arbitrary providers.
    """
    if not raw_email or not isinstance(raw_email, str):
        return None
    text = raw_email.strip()
    if not text or len(text) > 320:
        return None

    m = _ANGLE_ADDR_RE.search(text)
    if m:
        text = m.group(1).strip()

    if text.count("@") != 1:
        return None

    local_raw, domain_raw = text.split("@", 1)
    local = local_raw.strip().strip("\"'")
    if not local or len(local) > 64 or any(c.isspace() for c in local):
        return None

    # Lowercase ASCII local-part safely while preserving dots and +tags
    local_norm = local.lower()
    domain_info = normalize_domain(domain_raw)
    if not domain_info:
        return None

    return NormalizedEmail(
        email=f"{local_norm}@{domain_info.domain}",
        local_part=local_norm,
        domain_info=domain_info,
        is_public_provider=domain_info.is_public_provider,
    )


def resolve_verified_organisation(domain_info: NormalizedDomain) -> Optional[str]:
    """
    Returns an organisation name ONLY when backed by explicit verified evidence.
    Never infers organisation ownership from domain spelling or display names.
    """
    if domain_info.is_public_provider:
        return None
    return VERIFIED_ORGANISATION_DOMAINS.get(domain_info.domain) or VERIFIED_ORGANISATION_DOMAINS.get(
        domain_info.registrable_domain
    )


def is_established_account_alias(
    candidate_email: str,
    account_email: str,
    addressed_to_alias: Optional[str] = None,
) -> bool:
    """
    Conservative alias check strictly for the connected mailbox owner:
    - Exact match to account_email is the primary account (not an alias).
    - googlemail.com <-> gmail.com with identical local-part for the connected account.
    - Explicit addressed_to_alias observed on the connected account's own mailbox metadata.
    Never merges third-party addresses.
    """
    if not candidate_email or not account_email:
        return False
    if candidate_email == account_email:
        return False

    c_norm = normalize_email(candidate_email)
    a_norm = normalize_email(account_email)
    if not c_norm or not a_norm:
        return False

    if (
        c_norm.local_part == a_norm.local_part
        and {c_norm.domain_info.domain, a_norm.domain_info.domain} == {"gmail.com", "googlemail.com"}
    ):
        return True

    if addressed_to_alias:
        alias_norm = normalize_email(addressed_to_alias)
        if alias_norm and alias_norm.email == c_norm.email and c_norm.email != a_norm.email:
            return True

    return False
