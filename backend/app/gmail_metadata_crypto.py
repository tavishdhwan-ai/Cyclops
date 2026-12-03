"""
Authenticated Encryption & Tenant-Scoped Keyed Lookup for Cyclops Gmail Metadata.

Uses AES-256-GCM (AEAD) with a dedicated server-side `GMAIL_METADATA_ENCRYPTION_KEY`,
distinct from:
- `CYCLOPS_SESSION_SIGNING_KEY`
- `GOOGLE_GMAIL_CLIENT_SECRET`
- `GMAIL_TOKEN_ENCRYPTION_KEY`

Supports zero-downtime key rotation via `v1:` ciphertext prefixes and optional
comma-separated previous decryption keys in `GMAIL_METADATA_ENCRYPTION_PREVIOUS_KEYS`.
Provides HKDF-SHA256 + HMAC-SHA256 tenant-specific keyed identifiers for future
deterministic entity matching without ever storing unsalted email hashes.
"""
import os
import hmac
import base64
import binascii
import hashlib
import secrets
from typing import List, Tuple
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.exceptions import InvalidTag


METADATA_KEY_ENV_VAR = "GMAIL_METADATA_ENCRYPTION_KEY"
METADATA_PREVIOUS_KEYS_ENV_VAR = "GMAIL_METADATA_ENCRYPTION_PREVIOUS_KEYS"
DISALLOWED_REUSED_KEY_ENV_VARS = (
    "CYCLOPS_SESSION_SIGNING_KEY",
    "GOOGLE_GMAIL_CLIENT_SECRET",
    "GMAIL_TOKEN_ENCRYPTION_KEY",
)
CIPHERTEXT_PREFIX = "v1:"
NONCE_BYTES = 12
KEY_BYTES = 32


class GmailMetadataCryptoError(Exception):
    """Base error for Gmail metadata cryptography."""


class GmailMetadataConfigurationError(GmailMetadataCryptoError):
    """Raised when Gmail metadata encryption configuration is missing, weak, or invalid."""


class GmailMetadataDecryptionError(GmailMetadataCryptoError):
    """Raised when ciphertext fails AEAD authentication tag verification or decoding."""


def _decode_aes256_key(raw_key: str, var_name: str = METADATA_KEY_ENV_VAR) -> bytes:
    if not raw_key or not isinstance(raw_key, str):
        raise GmailMetadataConfigurationError(f"{var_name} is missing.")

    cleaned = raw_key.strip()
    if not cleaned:
        raise GmailMetadataConfigurationError(f"{var_name} is empty.")

    for other_var in DISALLOWED_REUSED_KEY_ENV_VARS:
        other_val = os.getenv(other_var, "").strip()
        if other_val and secrets.compare_digest(cleaned, other_val):
            raise GmailMetadataConfigurationError(
                f"{var_name} must be an independent cryptographic key, never reused from {other_var}."
            )

    decoded: bytes | None = None
    if len(cleaned) == 64:
        try:
            decoded = bytes.fromhex(cleaned)
        except ValueError:
            decoded = None

    if decoded is None:
        padded = cleaned + "=" * ((4 - len(cleaned) % 4) % 4)
        try:
            decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
        except (ValueError, binascii.Error, UnicodeEncodeError):
            try:
                decoded = base64.b64decode(padded.encode("ascii"), validate=True)
            except (ValueError, binascii.Error, UnicodeEncodeError):
                decoded = None

    if decoded is None or len(decoded) != KEY_BYTES:
        raise GmailMetadataConfigurationError(
            f"{var_name} is invalid: must decode to exactly {KEY_BYTES} bytes (256 bits)."
        )

    return decoded


def get_primary_metadata_key() -> bytes:
    raw = os.getenv(METADATA_KEY_ENV_VAR, "").strip()
    if not raw:
        raise GmailMetadataConfigurationError(f"{METADATA_KEY_ENV_VAR} is not configured.")
    return _decode_aes256_key(raw, METADATA_KEY_ENV_VAR)


def get_all_metadata_decryption_keys() -> List[bytes]:
    keys = [get_primary_metadata_key()]
    prev_raw = os.getenv(METADATA_PREVIOUS_KEYS_ENV_VAR, "").strip()
    if prev_raw:
        for item in prev_raw.split(","):
            candidate = item.strip()
            if candidate:
                keys.append(_decode_aes256_key(candidate, METADATA_PREVIOUS_KEYS_ENV_VAR))
    return keys


def validate_metadata_encryption_configured() -> Tuple[bool, str | None]:
    try:
        get_all_metadata_decryption_keys()
        return True, None
    except GmailMetadataConfigurationError as exc:
        return False, str(exc)


def _build_metadata_aad(user_id: str, connection_id: str, record_id: str, purpose: str) -> bytes:
    if not user_id or not connection_id or not record_id or not purpose:
        raise GmailMetadataCryptoError("user_id, connection_id, record_id, and purpose are required for AAD.")
    return f"cyclops:gmail_meta:{purpose}:{user_id}:{connection_id}:{record_id}".encode("utf-8")


def encrypt_metadata_json(
    plaintext_json: str,
    *,
    user_id: str,
    connection_id: str,
    record_id: str,
    purpose: str = "message_metadata",
) -> str:
    """Encrypts serialized metadata JSON with AES-256-GCM bound to user, connection, and message/record ID."""
    if not plaintext_json or not isinstance(plaintext_json, str):
        raise GmailMetadataCryptoError("Metadata plaintext must be a non-empty string.")

    key = get_primary_metadata_key()
    aesgcm = AESGCM(key)
    nonce = os.urandom(NONCE_BYTES)
    aad = _build_metadata_aad(user_id, connection_id, record_id, purpose)
    ct = aesgcm.encrypt(nonce, plaintext_json.encode("utf-8"), aad)
    return CIPHERTEXT_PREFIX + base64.urlsafe_b64encode(nonce + ct).decode("ascii")


def decrypt_metadata_json(
    ciphertext_token: str,
    *,
    user_id: str,
    connection_id: str,
    record_id: str,
    purpose: str = "message_metadata",
) -> str:
    """Decrypts metadata JSON using primary or rotated previous keys, verifying AAD and GCM tag."""
    if not ciphertext_token or not isinstance(ciphertext_token, str):
        raise GmailMetadataDecryptionError("Ciphertext token must be a non-empty string.")
    if not ciphertext_token.startswith(CIPHERTEXT_PREFIX):
        raise GmailMetadataDecryptionError("Unsupported metadata ciphertext version.")

    b64_part = ciphertext_token[len(CIPHERTEXT_PREFIX) :]
    try:
        raw = base64.urlsafe_b64decode(b64_part.encode("ascii"))
    except (ValueError, binascii.Error, UnicodeEncodeError) as exc:
        raise GmailMetadataDecryptionError("Malformed base64 metadata ciphertext.") from exc

    if len(raw) <= NONCE_BYTES + 16:
        raise GmailMetadataDecryptionError("Truncated metadata ciphertext.")

    nonce = raw[:NONCE_BYTES]
    ct = raw[NONCE_BYTES:]
    aad = _build_metadata_aad(user_id, connection_id, record_id, purpose)
    keys = get_all_metadata_decryption_keys()

    for key in keys:
        try:
            pt = AESGCM(key).decrypt(nonce, ct, aad)
            return pt.decode("utf-8")
        except (InvalidTag, UnicodeDecodeError):
            continue

    raise GmailMetadataDecryptionError("Metadata ciphertext failed authentication tag verification.")


def compute_tenant_lookup_id(
    normalized_value: str,
    *,
    user_id: str,
    connection_id: str,
    namespace: str,
) -> str:
    """
    Computes a tenant-isolated keyed HMAC-SHA256 identifier using a per-tenant subkey
    derived via HKDF-SHA256 from `GMAIL_METADATA_ENCRYPTION_KEY`.
    Prevents cross-user correlation and dictionary attacks against unsalted hashes.
    """
    val = (normalized_value or "").strip().lower()
    if not val:
        return ""
    master_key = get_primary_metadata_key()
    info = f"cyclops:lookup:{namespace}:{user_id}:{connection_id}".encode("utf-8")
    subkey = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=info,
    ).derive(master_key)
    digest = hmac.new(subkey, val.encode("utf-8"), hashlib.sha256).hexdigest()
    return digest[:32]
