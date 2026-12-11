"""
Strict Outbound SSRF, DNS Rebinding, and TLS Verification Guard
for Cyclops Universal Mailbox Discovery & Cloud Connectors.

Security guarantees:
- Validates every resolved IPv4 & IPv6 address (blocks loopback, private, link-local,
  cloud metadata 169.254.169.254, CGNAT 100.64.0.0/10, multicast, reserved, unspecified,
  and IPv4-mapped IPv6 addresses).
- Pins the validated IP for the actual socket/TLS connection so DNS rebinding cannot
  bypass validation, while preserving TLS SNI & hostname certificate verification.
- Never disables certificate verification.
- Disables HTTP redirects and bounds response sizes & timeouts on untrusted endpoints.
"""
import ipaddress
import socket
import ssl
import http.client
from dataclasses import dataclass
from typing import List, Optional, Set
from urllib.parse import urlparse

MAX_DISCOVERY_RESPONSE_BYTES = 256 * 1024  # 256 KiB
DEFAULT_CONNECT_TIMEOUT_SECONDS = 4.0

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_METADATA_IPS = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("fd00:ec2::254"),
}


class SSRFBlockedError(ValueError):
    """Raised when a destination hostname, port, scheme, or resolved IP fails SSRF validation."""


@dataclass(frozen=True)
class ValidatedEndpoint:
    hostname: str
    port: int
    validated_ip: str
    all_ips: List[str]


def is_public_ip(ip_str: str) -> bool:
    """Returns True strictly if `ip_str` is a globally routable public IPv4 or IPv6 address."""
    try:
        addr = ipaddress.ip_address(ip_str.split("%")[0])
    except ValueError:
        return False

    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    if addr in _METADATA_IPS:
        return False
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        or not addr.is_global
    ):
        return False
    if isinstance(addr, ipaddress.IPv4Address) and addr in _CGNAT_NET:
        return False
    return True


def resolve_and_validate_host(
    hostname: str,
    port: int,
    *,
    allowed_ports: Optional[Set[int]] = None,
) -> ValidatedEndpoint:
    """
    Resolves `hostname` via OS DNS, validates EVERY returned IPv4/IPv6 address,
    and returns a pinned public IP alongside the original hostname for TLS SNI.
    """
    clean_host = (hostname or "").strip().strip(".").lower()
    if not clean_host or len(clean_host) > 253 or any(c.isspace() for c in clean_host):
        raise SSRFBlockedError("Invalid destination hostname.")
    if clean_host in ("localhost", "localhost.localdomain", "metadata.google.internal"):
        raise SSRFBlockedError(f"Blocked internal hostname: {clean_host}")
    if allowed_ports is not None and int(port) not in allowed_ports:
        raise SSRFBlockedError(f"Port {port} is not permitted.")

    # Reject raw IP literals to enforce domain-based TLS hostname verification
    try:
        ipaddress.ip_address(clean_host.strip("[]"))
        raise SSRFBlockedError("Raw IP literal destinations are not permitted for cloud connectors.")
    except ValueError:
        pass

    try:
        addr_infos = socket.getaddrinfo(clean_host, int(port), type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SSRFBlockedError(f"Could not resolve hostname {clean_host}: {exc}") from exc

    if not addr_infos:
        raise SSRFBlockedError(f"No IP addresses resolved for {clean_host}.")

    ips: List[str] = []
    for info in addr_infos:
        ip_raw = info[4][0]
        if not is_public_ip(ip_raw):
            raise SSRFBlockedError(f"Destination {clean_host} resolved to disallowed non-public IP.")
        if ip_raw not in ips:
            ips.append(ip_raw)

    return ValidatedEndpoint(
        hostname=clean_host,
        port=int(port),
        validated_ip=ips[0],
        all_ips=ips,
    )


def safe_https_get_bounded(
    url: str,
    *,
    timeout: float = DEFAULT_CONNECT_TIMEOUT_SECONDS,
    max_bytes: int = MAX_DISCOVERY_RESPONSE_BYTES,
) -> bytes:
    """
    Fetches an untrusted HTTPS discovery URL using IP-pinned TLS with full certificate
    verification, zero redirects, and a strict maximum body size.
    """
    parsed = urlparse(url)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise SSRFBlockedError("Only HTTPS URLs with a valid hostname are allowed.")
    if parsed.username or parsed.password:
        raise SSRFBlockedError("Credentials in discovery URLs are prohibited.")

    port = parsed.port or 443
    endpoint = resolve_and_validate_host(parsed.hostname, port, allowed_ports={443})

    ssl_ctx = ssl.create_default_context()
    ssl_ctx.check_hostname = True
    ssl_ctx.verify_mode = ssl.CERT_REQUIRED

    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    raw_sock: Optional[socket.socket] = None
    tls_sock: Optional[ssl.SSLSocket] = None
    try:
        af = socket.AF_INET6 if ":" in endpoint.validated_ip else socket.AF_INET
        raw_sock = socket.create_connection((endpoint.validated_ip, endpoint.port), timeout=timeout)
        tls_sock = ssl_ctx.wrap_socket(raw_sock, server_hostname=endpoint.hostname)

        conn = http.client.HTTPSConnection(endpoint.hostname, endpoint.port, timeout=timeout, context=ssl_ctx)
        conn.sock = tls_sock
        conn.request("GET", path, headers={"Host": endpoint.hostname, "User-Agent": "Cyclops-Discovery/1.0", "Connection": "close"})
        resp = conn.getresponse()
        if 300 <= resp.status < 400:
            raise SSRFBlockedError("HTTP redirects are blocked during untrusted discovery.")
        if resp.status != 200:
            raise ValueError(f"Discovery endpoint returned HTTP {resp.status}")

        chunks: List[bytes] = []
        total = 0
        while True:
            chunk = resp.read(16384)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError("Discovery response exceeded maximum allowed size.")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        for s in (tls_sock, raw_sock):
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass

