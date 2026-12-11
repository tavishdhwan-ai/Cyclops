"""
Automatic Email Provider Discovery Engine for Cyclops Universal Mailbox Connector.

Discovery order:
1. Email syntax & domain normalisation (via ptg_normalizer).
2. Trusted provider-domain registry (personal Gmail, Outlook, iCloud, Yahoo, etc.).
3. DNS MX + SRV (_imaps._tcp) lookups (pure-stdlib RFC 1035 wire-format resolver,
   sending ONLY the domain—never passwords, tokens, or full email addresses).
4. Optional SSRF-validated domain autoconfig XML probe (when DNS MX is inconclusive).
5. Classification into supported / configuration_required / organisation_restricted / unsupported
   + accountScope (personal / corporate / educational / self_hosted) + manual IMAP fallback.

MX records are explicitly marked as discovery hints, not conclusive proof.
"""
import os
import re
import socket
import struct
import random
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional, Tuple

from app import gmail_service
from app.ptg_normalizer import normalize_email
from app.ssrf_guard import SSRFBlockedError, resolve_and_validate_host, safe_https_get_bounded

_DNS_SERVER = os.getenv("CYCLOPS_DNS_RESOLVER", "1.1.1.1").strip() or "1.1.1.1"
_DNS_TIMEOUT_SECONDS = 2.5

PERSONAL_PROVIDER_DOMAINS: Dict[str, Dict[str, Any]] = {
    "gmail.com": {"provider": "google", "protocol": "gmail_api", "auth_method": "oauth2_pkce"},
    "googlemail.com": {"provider": "google", "protocol": "gmail_api", "auth_method": "oauth2_pkce"},
    "outlook.com": {"provider": "microsoft", "protocol": "ms_graph", "auth_method": "oauth2_pkce"},
    "hotmail.com": {"provider": "microsoft", "protocol": "ms_graph", "auth_method": "oauth2_pkce"},
    "live.com": {"provider": "microsoft", "protocol": "ms_graph", "auth_method": "oauth2_pkce"},
    "msn.com": {"provider": "microsoft", "protocol": "ms_graph", "auth_method": "oauth2_pkce"},
    "icloud.com": {"provider": "imap", "protocol": "imap", "auth_method": "app_password", "imap_host": "imap.mail.me.com", "imap_port": 993},
    "me.com": {"provider": "imap", "protocol": "imap", "auth_method": "app_password", "imap_host": "imap.mail.me.com", "imap_port": 993},
    "mac.com": {"provider": "imap", "protocol": "imap", "auth_method": "app_password", "imap_host": "imap.mail.me.com", "imap_port": 993},
    "yahoo.com": {"provider": "imap", "protocol": "imap", "auth_method": "app_password", "imap_host": "imap.mail.yahoo.com", "imap_port": 993},
    "yahoo.co.uk": {"provider": "imap", "protocol": "imap", "auth_method": "app_password", "imap_host": "imap.mail.yahoo.com", "imap_port": 993},
    "yahoo.co.in": {"provider": "imap", "protocol": "imap", "auth_method": "app_password", "imap_host": "imap.mail.yahoo.com", "imap_port": 993},
    "fastmail.com": {"provider": "imap", "protocol": "imap", "auth_method": "app_password", "imap_host": "imap.fastmail.com", "imap_port": 993},
    "zoho.com": {"provider": "imap", "protocol": "imap", "auth_method": "app_password", "imap_host": "imap.zoho.com", "imap_port": 993},
    "proton.me": {"provider": "unsupported", "protocol": "none", "auth_method": "none", "reason": "Proton Mail requires local Proton Bridge; direct cloud IMAP/OAuth is not available."},
    "protonmail.com": {"provider": "unsupported", "protocol": "none", "auth_method": "none", "reason": "Proton Mail requires local Proton Bridge; direct cloud IMAP/OAuth is not available."},
}

_EDUCATIONAL_SUFFIX_RE = re.compile(r"(?:^|\.)(?:edu|ac\.[a-z]{2}|edu\.[a-z]{2})$")


def _is_microsoft_enabled() -> bool:
    return (
        os.getenv("MICROSOFT_MAIL_ENABLED", "false").strip().lower() in ("1", "true", "yes", "on")
        and bool(os.getenv("MICROSOFT_CLIENT_ID", "").strip())
        and bool(os.getenv("MICROSOFT_CLIENT_SECRET", "").strip())
        and bool(os.getenv("MICROSOFT_REDIRECT_URI", "").strip())
    )


def _is_imap_enabled() -> bool:
    return os.getenv("IMAP_CONNECTOR_ENABLED", "false").strip().lower() in ("1", "true", "yes", "on")


def _encode_dns_name(domain: str) -> bytes:
    parts = [p.encode("ascii") for p in domain.strip(".").split(".") if p]
    return b"".join(bytes([len(p)]) + p for p in parts) + b"\x00"


def _decode_dns_name(packet: bytes, offset: int) -> Tuple[str, int]:
    labels: List[str] = []
    jumped = False
    orig_offset = offset
    seen_offsets = set()
    while offset < len(packet):
        if offset in seen_offsets:
            break
        seen_offsets.add(offset)
        length = packet[offset]
        if length == 0:
            offset += 1
            break
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= len(packet):
                break
            ptr = ((length & 0x3F) << 8) | packet[offset + 1]
            if not jumped:
                orig_offset = offset + 2
            jumped = True
            offset = ptr
            continue
        offset += 1
        labels.append(packet[offset:offset + length].decode("ascii", errors="ignore"))
        offset += length
    return ".".join(labels).lower(), (orig_offset if jumped else offset)


def query_dns_records(domain: str, qtype: int) -> List[Tuple[int, str]]:
    """
    Pure-stdlib RFC 1035 DNS UDP query for MX (qtype=15) or SRV (qtype=33).
    Sends ONLY the domain name; never transmits email addresses or secrets.
    """
    tx_id = random.randint(0, 65535)
    header = struct.pack("!HHHHHH", tx_id, 0x0100, 1, 0, 0, 0)
    question = _encode_dns_name(domain) + struct.pack("!HH", qtype, 1)
    query = header + question

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(_DNS_TIMEOUT_SECONDS)
    try:
        sock.sendto(query, (_DNS_SERVER, 53))
        data, _ = sock.recvfrom(2048)
    except Exception:
        return []
    finally:
        sock.close()

    if len(data) < 12:
        return []
    resp_id, _, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", data[:12])
    if resp_id != tx_id or ancount == 0:
        return []

    pos = 12
    for _ in range(qdcount):
        _, pos = _decode_dns_name(data, pos)
        pos += 4

    results: List[Tuple[int, str]] = []
    for _ in range(ancount):
        if pos >= len(data):
            break
        _, pos = _decode_dns_name(data, pos)
        if pos + 10 > len(data):
            break
        rtype, _, _, rdlength = struct.unpack("!HHIH", data[pos:pos + 10])
        pos += 10
        rdata_end = pos + rdlength
        if rdata_end > len(data):
            break
        if rtype == 15 and rdlength >= 3:  # MX
            pref = struct.unpack("!H", data[pos:pos + 2])[0]
            exch, _ = _decode_dns_name(data, pos + 2)
            if exch:
                results.append((pref, exch))
        elif rtype == 33 and rdlength >= 7:  # SRV
            prio, _, port = struct.unpack("!HHH", data[pos:pos + 6])
            target, _ = _decode_dns_name(data, pos + 6)
            if target and target != ".":
                results.append((port, target))
        pos = rdata_end
    return sorted(results, key=lambda x: x[0])


def _fetch_autoconfig_imap(domain: str) -> Optional[Tuple[str, int]]:
    """Probes domain-hosted Thunderbird autoconfig XML safely via ssrf_guard."""
    candidates = [
        f"https://autoconfig.{domain}/mail/config-v1.1.xml",
        f"https://{domain}/.well-known/autoconfig/mail/config-v1.1.xml",
    ]
    for url in candidates:
        try:
            raw = safe_https_get_bounded(url)
            text = raw.decode("utf-8", errors="ignore")
            if "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
                continue
            root = ET.fromstring(text)
            for inc in root.findall(".//incomingServer[@type='imap']"):
                host_el = inc.find("hostname")
                port_el = inc.find("port")
                sock_el = inc.find("socketType")
                if host_el is not None and host_el.text and sock_el is not None and sock_el.text == "SSL":
                    host = host_el.text.strip().lower()
                    port = int(port_el.text.strip()) if (port_el is not None and port_el.text) else 993
                    resolve_and_validate_host(host, port, allowed_ports={993})
                    return host, port
        except (SSRFBlockedError, Exception):
            continue
    return None


def _classify_mx_hint(mx_hosts: List[str]) -> Optional[Tuple[str, str]]:
    for mx in mx_hosts:
        h = mx.lower().strip(".")
        if h.endswith(".google.com") or h.endswith(".googlemail.com") or h == "aspmx.l.google.com":
            return "google", "Google Workspace MX hint"
        if h.endswith(".mail.protection.outlook.com") or h.endswith(".olc.protection.outlook.com"):
            return "microsoft", "Microsoft 365 / Exchange Online MX hint"
        if h.endswith(".messagingengine.com"):
            return "imap", "Fastmail MX hint"
        if h.endswith(".zoho.com") or h.endswith(".zoho.eu") or h.endswith(".zoho.in"):
            return "imap", "Zoho Mail MX hint"
        if h.endswith(".yahoodns.net"):
            return "imap", "Yahoo Mail MX hint"
        if h.endswith(".protonmail.ch"):
            return "unsupported", "Proton Mail MX hint (direct cloud IMAP unavailable)"
    return None


def discover_email_provider(raw_email: str) -> Dict[str, Any]:
    """
    Deterministically discovers likely provider, protocol, auth method, and operational
    availability for an email address without leaking credentials or full email addresses.
    """
    norm = normalize_email(raw_email)
    if not norm:
        raise ValueError("Please enter a valid email address.")

    domain = norm.domain_info.domain
    reg_domain = norm.domain_info.registrable_domain
    is_edu = bool(_EDUCATIONAL_SUFFIX_RE.search(domain))
    gmail_ok = bool(gmail_service.get_gmail_config_status().get("configured"))
    ms_ok = _is_microsoft_enabled()
    imap_ok = _is_imap_enabled()

    # 1. Known personal provider domain
    if domain in PERSONAL_PROVIDER_DOMAINS:
        spec = PERSONAL_PROVIDER_DOMAINS[domain]
        prov = spec["provider"]
        if prov == "google":
            return {
                "email": norm.email,
                "domain": domain,
                "registrableDomain": reg_domain,
                "accountScope": "personal",
                "detectedProvider": "google",
                "protocol": "gmail_api",
                "authMethod": "oauth2_pkce",
                "confidence": "high",
                "mxHintOnly": False,
                "availabilityStatus": "supported" if gmail_ok else "configuration_required",
                "operational": gmail_ok,
                "manualFallbackAllowed": False,
                "requiredConfig": [] if gmail_ok else ["GOOGLE_GMAIL_CLIENT_ID", "GOOGLE_GMAIL_CLIENT_SECRET"],
                "capabilities": {"metadataIngestion": gmail_ok, "personalTrustGraph": True, "authHeaders": True},
                "discoveryReason": "Matched verified personal Google / Gmail domain.",
            }
        if prov == "microsoft":
            return {
                "email": norm.email,
                "domain": domain,
                "registrableDomain": reg_domain,
                "accountScope": "personal",
                "detectedProvider": "microsoft",
                "protocol": "ms_graph",
                "authMethod": "oauth2_pkce",
                "confidence": "high",
                "mxHintOnly": False,
                "availabilityStatus": "supported" if ms_ok else "configuration_required",
                "operational": ms_ok,
                "manualFallbackAllowed": imap_ok,
                "requiredConfig": [] if ms_ok else ["MICROSOFT_MAIL_ENABLED", "MICROSOFT_CLIENT_ID", "MICROSOFT_CLIENT_SECRET"],
                "capabilities": {"metadataIngestion": ms_ok, "personalTrustGraph": True, "authHeaders": False},
                "discoveryReason": "Matched personal Microsoft Outlook/Live domain (delegated Mail.ReadBasic).",
            }
        if prov == "unsupported":
            return {
                "email": norm.email,
                "domain": domain,
                "registrableDomain": reg_domain,
                "accountScope": "personal",
                "detectedProvider": "unsupported",
                "protocol": "none",
                "authMethod": "none",
                "confidence": "high",
                "mxHintOnly": False,
                "availabilityStatus": "unsupported",
                "operational": False,
                "manualFallbackAllowed": False,
                "requiredConfig": [],
                "capabilities": {"metadataIngestion": False, "personalTrustGraph": False, "authHeaders": False},
                "discoveryReason": spec["reason"],
            }
        # Known IMAP provider
        return {
            "email": norm.email,
            "domain": domain,
            "registrableDomain": reg_domain,
            "accountScope": "personal",
            "detectedProvider": "imap",
            "protocol": "imap",
            "authMethod": spec["auth_method"],
            "confidence": "high",
            "mxHintOnly": False,
            "availabilityStatus": "supported" if imap_ok else "configuration_required",
            "operational": imap_ok,
            "manualFallbackAllowed": True,
            "suggestedServer": {"host": spec["imap_host"], "port": spec["imap_port"], "tls": True},
            "requiredConfig": ["IMAP_CONNECTOR_ENABLED", "app_password"] if not imap_ok else ["app_password"],
            "capabilities": {"metadataIngestion": imap_ok, "personalTrustGraph": True, "authHeaders": True},
            "discoveryReason": "Matched known IMAP provider with TLS and app-specific password support.",
        }

    # 2. Custom / Corporate / Educational domain -> DNS MX + SRV discovery
    account_scope = "educational" if is_edu else "corporate"
    mx_records = query_dns_records(domain, 15)
    mx_hosts = [host for _, host in mx_records]
    mx_hint = _classify_mx_hint(mx_hosts)

    if mx_hint:
        prov, hint_note = mx_hint
        if prov == "google":
            return {
                "email": norm.email,
                "domain": domain,
                "registrableDomain": reg_domain,
                "accountScope": account_scope,
                "detectedProvider": "google",
                "protocol": "gmail_api",
                "authMethod": "oauth2_pkce",
                "confidence": "medium",
                "mxHintOnly": True,
                "mxHosts": mx_hosts[:5],
                "availabilityStatus": "organisation_restricted" if not gmail_ok else "supported",
                "operational": gmail_ok,
                "manualFallbackAllowed": True,
                "requiredConfig": ["organisation_admin_approval"] if account_scope in ("corporate", "educational") else [],
                "capabilities": {"metadataIngestion": gmail_ok, "personalTrustGraph": True, "authHeaders": True},
                "discoveryReason": f"{hint_note} (MX is a discovery hint; Google Workspace admin approval may be required).",
            }
        if prov == "microsoft":
            return {
                "email": norm.email,
                "domain": domain,
                "registrableDomain": reg_domain,
                "accountScope": account_scope,
                "detectedProvider": "microsoft",
                "protocol": "ms_graph",
                "authMethod": "oauth2_pkce",
                "confidence": "medium",
                "mxHintOnly": True,
                "mxHosts": mx_hosts[:5],
                "availabilityStatus": "configuration_required" if not ms_ok else "organisation_restricted",
                "operational": ms_ok,
                "manualFallbackAllowed": True,
                "requiredConfig": (["MICROSOFT_MAIL_ENABLED", "MICROSOFT_CLIENT_ID"] if not ms_ok else []) + ["organisation_admin_approval"],
                "capabilities": {"metadataIngestion": ms_ok, "personalTrustGraph": True, "authHeaders": False},
                "discoveryReason": f"{hint_note} (MX is a discovery hint; tenant admin consent may be required).",
            }
        if prov == "unsupported":
            return {
                "email": norm.email,
                "domain": domain,
                "registrableDomain": reg_domain,
                "accountScope": account_scope,
                "detectedProvider": "unsupported",
                "protocol": "none",
                "authMethod": "none",
                "confidence": "medium",
                "mxHintOnly": True,
                "mxHosts": mx_hosts[:5],
                "availabilityStatus": "unsupported",
                "operational": False,
                "manualFallbackAllowed": False,
                "requiredConfig": [],
                "capabilities": {"metadataIngestion": False, "personalTrustGraph": False, "authHeaders": False},
                "discoveryReason": hint_note,
            }

    # 3. SRV (_imaps._tcp) and safe domain autoconfig fallback
    srv_records = query_dns_records(f"_imaps._tcp.{domain}", 33)
    suggested_srv: Optional[Dict[str, Any]] = None
    if srv_records:
        srv_port, srv_host = srv_records[0]
        if srv_port == 993:
            suggested_srv = {"host": srv_host, "port": 993, "tls": True}
    if not suggested_srv:
        ac = _fetch_autoconfig_imap(domain)
        if ac:
            suggested_srv = {"host": ac[0], "port": ac[1], "tls": True}

    return {
        "email": norm.email,
        "domain": domain,
        "registrableDomain": reg_domain,
        "accountScope": "self_hosted" if suggested_srv else account_scope,
        "detectedProvider": "imap",
        "protocol": "imap",
        "authMethod": "app_password",
        "confidence": "medium" if suggested_srv else "low",
        "mxHintOnly": bool(mx_hosts and not suggested_srv),
        "mxHosts": mx_hosts[:5],
        "availabilityStatus": "configuration_required",
        "operational": imap_ok and suggested_srv is not None,
        "manualFallbackAllowed": True,
        "suggestedServer": suggested_srv,
        "requiredConfig": (["IMAP_CONNECTOR_ENABLED"] if not imap_ok else []) + (["imap_host", "imap_port", "app_password"] if not suggested_srv else ["app_password"]),
        "capabilities": {"metadataIngestion": imap_ok, "personalTrustGraph": True, "authHeaders": True},
        "discoveryReason": (
            "Discovered IMAPS server via domain SRV/autoconfig."
            if suggested_srv
            else "Automatic provider discovery was inconclusive; use manual TLS IMAP configuration."
        ),
    }

