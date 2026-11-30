"""
Authentication & Authorization Dependencies for Cyclops Backend.

Provides strict, fail-closed cryptographic JWT issuance and verification:
1. Cyclops Two-Channel Session Tokens (`CYCLOPS_SESSION_SIGNING_KEY`, HS256):
   Issued exclusively by Cyclops after Gate 1 + Gate 2 mobile WebAuthn pass.
   Enforces `iss`, `aud`, `purpose`, `sub`, `jti`/`session_id`, `transaction_id`,
   `security_tier >= 2`, expiration, and persistent DB `auth_sessions` checks.
2. Official Supabase Gate-1 Token Verification (separate from Cyclops sessions):
   Supports Supabase HS256 (`SUPABASE_JWT_SECRET`) or asymmetric ES256/RS256
   via Supabase JWKS (`{SUPABASE_URL}/auth/v1/.well-known/jwks.json`).
   Supabase Gate-1 tokens are NEVER accepted as full Cyclops sessions.
"""
import os
import re
import time
import secrets
import logging
from dataclasses import dataclass
from typing import Optional, Dict, Any, List
from fastapi import Header, HTTPException, status
from starlette.concurrency import run_in_threadpool
from pydantic import BaseModel, Field
import jwt
from jwt import PyJWKClient

from app import database

logger = logging.getLogger("sentinel.auth")

CYCLOPS_SIGNING_KEY_ENV = "CYCLOPS_SESSION_SIGNING_KEY"
CYCLOPS_JWT_ISSUER = "cyclops-auth"
CYCLOPS_JWT_AUDIENCE = "cyclops-app"
CYCLOPS_JWT_PURPOSE = "cyclops_two_channel_session"
CYCLOPS_JWT_ALGORITHM = "HS256"
MIN_HMAC_KEY_BYTES = 32

SUPABASE_ALLOWED_ALGS = ("HS256", "ES256", "RS256")
_JWK_CLIENTS: Dict[str, PyJWKClient] = {}

# In-memory profile cache isolated by user_id
_USER_PROFILES: Dict[str, Dict[str, Any]] = {}


class AuthConfigurationError(HTTPException):
    """Raised when required cryptographic authentication configuration is missing or invalid."""

    def __init__(self, detail: str = "Authentication signing configuration is unavailable."):
        super().__init__(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=detail,
            headers={SESSION_REASON_HEADER: "missing_signing_config"},
        )


@dataclass(frozen=True)
class TwoChannelSessionContext:
    user_id: str
    email: str
    session_id: str
    transaction_id: str


class UserContext(BaseModel):
    user_id: str
    email: str
    display_name: Optional[str] = None
    role: str = "authenticated"


class UserProfileUpdate(BaseModel):
    userId: Optional[str] = None
    displayName: Optional[str] = Field(None, max_length=50)
    fullName: Optional[str] = Field(None, max_length=100)
    username: Optional[str] = Field(None, max_length=30)
    country: Optional[str] = Field(None, max_length=100)
    profilePictureUrl: Optional[str] = None
    dateOfBirth: Optional[str] = None
    preferredLanguage: Optional[str] = Field(None, max_length=20)
    timeZone: Optional[str] = Field(None, max_length=50)
    goal: Optional[str] = None
    concerns: Optional[List[str]] = None
    experience: Optional[str] = None
    onboardingCompleted: Optional[bool] = None


class AccountDeleteRequest(BaseModel):
    userId: Optional[str] = None


# ==============================================================================
# Key Management & Cryptographic Domain Separation
# ==============================================================================

def get_cyclops_signing_key() -> str:
    """
    Loads and strictly validates `CYCLOPS_SESSION_SIGNING_KEY` from environment.
    Never falls back to hardcoded secrets or unrelated keys.
    Fails securely with HTTP 503 if missing, weak (< 32 bytes), or reused.
    """
    raw_key = os.getenv(CYCLOPS_SIGNING_KEY_ENV, "").strip()
    if not raw_key:
        logger.error("Session auth blocked: reason=cyclops_signing_key_missing")
        raise AuthConfigurationError(
            "Cyclops session signing configuration is missing on the server."
        )

    if len(raw_key.encode("utf-8")) < MIN_HMAC_KEY_BYTES:
        logger.error("Session auth blocked: reason=cyclops_signing_key_too_short")
        raise AuthConfigurationError(
            "Cyclops session signing configuration is invalid."
        )

    # Enforce strict cryptographic separation from Supabase, Gmail encryption, and Google OAuth secrets
    disallowed_env_vars = (
        "SUPABASE_JWT_SECRET",
        "GMAIL_TOKEN_ENCRYPTION_KEY",
        "GMAIL_TOKEN_ENCRYPTION_PREVIOUS_KEYS",
        "GOOGLE_GMAIL_CLIENT_SECRET",
    )
    for other_var in disallowed_env_vars:
        other_val = os.getenv(other_var, "").strip()
        if other_val and secrets.compare_digest(raw_key, other_val):
            logger.error(
                "Session auth blocked: reason=cyclops_signing_key_reused other_var=%s",
                other_var,
            )
            raise AuthConfigurationError(
                "Cyclops session signing key must be independent from other service credentials."
            )

    return raw_key


def issue_cyclops_session_jwt(
    *,
    user_id: str,
    session_id: str,
    transaction_id: str,
    email: str,
    phone_number: str,
    security_tier: int = 2,
    ttl_seconds: int = 86400 * 7,
) -> str:
    """
    Issues an authoritative, domain-separated Cyclops two-channel session JWT
    signed with `CYCLOPS_SESSION_SIGNING_KEY` (HS256).
    """
    signing_key = get_cyclops_signing_key()
    now = int(time.time())
    payload = {
        "iss": CYCLOPS_JWT_ISSUER,
        "aud": CYCLOPS_JWT_AUDIENCE,
        "purpose": CYCLOPS_JWT_PURPOSE,
        "sub": str(user_id),
        "jti": str(session_id),
        "session_id": str(session_id),
        "transaction_id": str(transaction_id),
        "email": email,
        "phone_number": phone_number,
        "role": "authenticated",
        "security_tier": int(security_tier),
        "iat": now,
        "exp": now + int(ttl_seconds),
    }
    return jwt.encode(payload, signing_key, algorithm=CYCLOPS_JWT_ALGORITHM)


SESSION_REASON_HEADER = "X-Cyclops-Auth-Reason"


def _auth_401(detail: str, reason: str) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={
            "WWW-Authenticate": "Bearer",
            SESSION_REASON_HEADER: reason,
        },
    )


def _extract_bearer_token(authorization: Optional[str]) -> str:
    if not authorization or not isinstance(authorization, str):
        logger.warning("Session check failed: reason=missing_authorization_header")
        raise _auth_401(
            "Full two-channel Cyclops authentication is required.",
            "missing_session_token",
        )

    raw_token = authorization.strip()
    if raw_token.lower().startswith("bearer "):
        raw_token = raw_token[7:].strip()

    if not raw_token:
        logger.warning("Session check failed: reason=empty_bearer_token")
        raise _auth_401(
            "Missing Cyclops session bearer token.",
            "missing_session_token",
        )
    return raw_token


def decode_cyclops_two_channel_token(
    raw_token: str,
    *,
    allow_expired: bool = False,
) -> Dict[str, Any]:
    """
    Cryptographically verifies a Cyclops two-channel session JWT (`sentinel_session`).
    Enforces:
    - Algorithm strictly HS256 (rejects `none` and asymmetric key confusion)
    - Dedicated `CYCLOPS_SESSION_SIGNING_KEY` signature verification
    - Issuer (`cyclops-auth`), Audience (`cyclops-app`), Purpose (`cyclops_two_channel_session`)
    - Required identity & expiry claims
    """
    signing_key = get_cyclops_signing_key()

    try:
        header = jwt.get_unverified_header(raw_token)
    except jwt.InvalidTokenError:
        logger.warning("Two-channel session check failed: reason=malformed_jwt_header")
        raise _auth_401("Invalid Cyclops session token.", "incorrect_jwt_claims")

    alg = str(header.get("alg") or "").upper()
    if alg != CYCLOPS_JWT_ALGORITHM:
        logger.warning("Two-channel session check failed: reason=disallowed_jwt_alg alg=%s", alg or "missing")
        raise _auth_401("Invalid Cyclops session token.", "incorrect_jwt_claims")

    required_claims = [
        "sub",
        "exp",
        "iat",
        "iss",
        "aud",
        "jti",
        "session_id",
        "transaction_id",
        "purpose",
        "security_tier",
    ]
    try:
        claims = jwt.decode(
            raw_token,
            signing_key,
            algorithms=[CYCLOPS_JWT_ALGORITHM],
            issuer=CYCLOPS_JWT_ISSUER,
            audience=CYCLOPS_JWT_AUDIENCE,
            options={
                "verify_signature": True,
                "verify_exp": not allow_expired,
                "verify_iss": True,
                "verify_aud": True,
                "require": required_claims,
            },
        )
    except jwt.ExpiredSignatureError:
        logger.warning("Two-channel session check failed: reason=jwt_expired")
        raise _auth_401("Cyclops session has expired. Please sign in again.", "expired_session")
    except jwt.InvalidSignatureError:
        logger.warning("Two-channel session check failed: reason=invalid_jwt_signature")
        raise _auth_401("Invalid Cyclops session signature.", "invalid_jwt_signature")
    except jwt.InvalidIssuerError:
        logger.warning("Two-channel session check failed: reason=invalid_issuer")
        raise _auth_401("Invalid Cyclops session issuer.", "incorrect_jwt_claims")
    except jwt.InvalidAudienceError:
        logger.warning("Two-channel session check failed: reason=invalid_audience")
        raise _auth_401("Invalid Cyclops session audience.", "incorrect_jwt_claims")
    except jwt.MissingRequiredClaimError as exc:
        logger.warning("Two-channel session check failed: reason=missing_required_claim claim=%s", exc.claim)
        raise _auth_401("Full two-channel biometric Cyclops verification is required.", "incorrect_jwt_claims")
    except jwt.InvalidTokenError as exc:
        logger.warning(
            "Two-channel session check failed: reason=jwt_invalid err_type=%s",
            type(exc).__name__,
        )
        raise _auth_401("Invalid Cyclops session token.", "invalid_jwt_signature")

    if claims.get("purpose") != CYCLOPS_JWT_PURPOSE:
        logger.warning("Two-channel session check failed: reason=invalid_token_purpose")
        raise _auth_401("Invalid Cyclops session token purpose.", "incorrect_jwt_claims")

    if str(claims.get("jti") or "") != str(claims.get("session_id") or ""):
        logger.warning("Two-channel session check failed: reason=jti_session_mismatch")
        raise _auth_401("Invalid Cyclops session identity.", "incorrect_jwt_claims")

    return claims


# ==============================================================================
# Official Supabase Gate-1 Token Verification (Isolated from Cyclops Sessions)
# ==============================================================================

def _get_supabase_base_url() -> str:
    url = os.getenv("SUPABASE_URL") or os.getenv("NEXT_PUBLIC_SUPABASE_URL") or ""
    return url.strip().rstrip("/")


def _get_jwk_client(jwks_url: str) -> PyJWKClient:
    client = _JWK_CLIENTS.get(jwks_url)
    if client is None:
        client = PyJWKClient(jwks_url, cache_jwk_set=True, lifespan=300)
        _JWK_CLIENTS[jwks_url] = client
    return client


def verify_supabase_gate1_token(token: str) -> Dict[str, Any]:
    """
    Verifies a Supabase-issued JWT using the project's official cryptographic verification:
    - HS256 using `SUPABASE_JWT_SECRET`
    - ES256 / RS256 using `{SUPABASE_URL}/auth/v1/.well-known/jwks.json`

    Supabase Gate-1 tokens verify email/OAuth identity with Supabase ONLY and must NEVER
    be accepted as full two-channel Cyclops sessions.
    """
    raw_token = _extract_bearer_token(token)

    try:
        header = jwt.get_unverified_header(raw_token)
    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Malformed Supabase authentication token.",
        )

    alg = str(header.get("alg") or "").upper()
    if alg not in SUPABASE_ALLOWED_ALGS:
        logger.warning("Supabase token check failed: reason=disallowed_alg alg=%s", alg or "missing")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unsupported Supabase token signing algorithm.",
        )

    supabase_url = _get_supabase_base_url()
    expected_issuer = f"{supabase_url}/auth/v1" if supabase_url else None

    if alg == "HS256":
        supa_secret = os.getenv("SUPABASE_JWT_SECRET", "").strip()
        if not supa_secret or len(supa_secret.encode("utf-8")) < MIN_HMAC_KEY_BYTES:
            logger.error("Supabase HS256 verification blocked: reason=supabase_jwt_secret_missing_or_invalid")
            raise AuthConfigurationError("Supabase token verification is not configured on the server.")
        signing_key: Any = supa_secret
    else:
        if not supabase_url or not supabase_url.startswith("https://"):
            logger.error("Supabase JWKS verification blocked: reason=supabase_url_missing")
            raise AuthConfigurationError("Supabase JWKS verification URL is not configured on the server.")
        jwks_url = f"{supabase_url}/auth/v1/.well-known/jwks.json"
        try:
            jwk_client = _get_jwk_client(jwks_url)
            signing_key = jwk_client.get_signing_key_from_jwt(raw_token).key
        except Exception as exc:
            logger.warning("Supabase JWKS key resolution failed: err_type=%s", type(exc).__name__)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Unable to verify Supabase token signing key.",
            )

    decode_kwargs: Dict[str, Any] = {
        "algorithms": [alg],
        "audience": "authenticated",
        "options": {
            "verify_signature": True,
            "verify_exp": True,
            "verify_aud": True,
            "verify_iss": bool(expected_issuer),
            "require": ["sub", "exp", "aud"],
        },
    }
    if expected_issuer:
        decode_kwargs["issuer"] = expected_issuer

    try:
        claims = jwt.decode(raw_token, signing_key, **decode_kwargs)
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Supabase authentication token has expired.",
        )
    except jwt.InvalidTokenError as exc:
        logger.warning("Supabase token verification failed: err_type=%s", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid Supabase authentication token.",
        )

    if claims.get("purpose") == CYCLOPS_JWT_PURPOSE:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token purpose mismatch.",
        )

    return claims


# ==============================================================================
# Authoritative Two-Channel Session Dependency
# ==============================================================================

def _normalize_id_for_session(uid: Optional[str]) -> Optional[str]:
    if not uid:
        return None
    if database.use_postgres():
        from app import postgres_database
        return postgres_database.normalize_uuid(uid)
    return str(uid).strip()


async def get_verified_two_channel_session(
    authorization: Optional[str] = Header(None, alias="Authorization"),
) -> TwoChannelSessionContext:
    """
    Authoritative FastAPI dependency enforcing a fully authenticated
    two-channel Cyclops session (`sentinel_session`).

    Validates:
    - Cryptographic HS256 signature using `CYCLOPS_SESSION_SIGNING_KEY`
    - Issuer, audience, purpose, expiration, user identity, and session identity
    - Non-revocation in memory and PostgreSQL/SQLite `auth_sessions`
    - Completion of Gate 1 (email) and Gate 2 (mobile + biometric WebAuthn)
    """
    t_start = time.perf_counter()
    raw_token = _extract_bearer_token(authorization)
    claims = decode_cyclops_two_channel_token(raw_token)
    jwt_ms = (time.perf_counter() - t_start) * 1000.0

    user_id = str(claims.get("sub") or "").strip()
    session_id = str(claims.get("session_id") or "").strip()
    transaction_id = str(claims.get("transaction_id") or "").strip()
    try:
        security_tier = int(claims.get("security_tier") or 0)
    except (TypeError, ValueError):
        security_tier = 0

    if not user_id or not session_id or not transaction_id or security_tier < 2:
        logger.warning(
            "Two-channel session check failed: reason=incomplete_two_channel_claims has_sub=%s has_sess=%s has_tx=%s tier=%s",
            bool(user_id),
            bool(session_id),
            bool(transaction_id),
            security_tier,
        )
        raise _auth_401("Full two-channel biometric Cyclops verification is required.", "incorrect_jwt_claims")

    # Check in-memory revocation table maintained by auth_engine.revoke_session
    from app import auth_engine
    with auth_engine._lock:
        mem_sess = auth_engine._ACTIVE_SESSIONS.get(session_id)
        if mem_sess and mem_sess.get("isRevoked"):
            logger.warning("Two-channel session check failed: reason=in_memory_session_revoked")
            raise _auth_401("Cyclops session has been revoked.", "revoked_session")

    # Verify authoritative DB auth_sessions record without blocking the asyncio event loop
    t_db_start = time.perf_counter()
    try:
        tx = await run_in_threadpool(database.load_transaction, transaction_id)
    except Exception as db_exc:
        db_ms = (time.perf_counter() - t_db_start) * 1000.0
        logger.error(
            "Two-channel session check blocked by database error: err_type=%s jwt_ms=%.1f db_ms=%.1f",
            type(db_exc).__name__,
            jwt_ms,
            db_ms,
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Session verification service is temporarily unavailable. Please try again shortly.",
            headers={SESSION_REASON_HEADER: "database_unavailable"},
        )
    db_ms = (time.perf_counter() - t_db_start) * 1000.0
    total_ms = (time.perf_counter() - t_start) * 1000.0
    logger.info(
        "Two-channel session verified: jwt_ms=%.1f db_tx_ms=%.1f total_ms=%.1f",
        jwt_ms,
        db_ms,
        total_ms,
    )

    if not tx:
        logger.warning(
            "Two-channel session check failed: reason=transaction_not_found tx_prefix=%s",
            transaction_id[:8],
        )
        raise _auth_401("Associated Cyclops session record was not found.", "missing_database_session")

    if tx.get("isRevoked") or tx.get("state") == auth_engine.STATE_REVOKED:
        logger.warning(
            "Two-channel session check failed: reason=transaction_revoked tx_prefix=%s",
            transaction_id[:8],
        )
        raise _auth_401("This Cyclops session has been revoked.", "revoked_session")

    if not (tx.get("emailVerified") and tx.get("mobileVerified") and tx.get("biometricVerified")):
        logger.warning(
            "Two-channel session check failed: reason=biometric_gates_incomplete email_v=%s mob_v=%s bio_v=%s",
            bool(tx.get("emailVerified")),
            bool(tx.get("mobileVerified")),
            bool(tx.get("biometricVerified")),
        )
        raise _auth_401("Two-channel verification is incomplete for this session.", "incorrect_jwt_claims")

    if tx.get("state") != auth_engine.STATE_AUTHENTICATED:
        logger.warning(
            "Two-channel session check failed: reason=invalid_transaction_state state=%s",
            tx.get("state"),
        )
        raise _auth_401("Cyclops session is not in an authenticated state.", "incorrect_jwt_claims")

    tx_uid = _normalize_id_for_session(tx.get("userId"))
    claim_uid = _normalize_id_for_session(user_id)
    if not tx_uid or tx_uid != claim_uid:
        logger.warning("Two-channel session check failed: reason=user_ownership_mismatch")
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Session ownership mismatch.",
        )

    return TwoChannelSessionContext(
        user_id=user_id,
        email=str(claims.get("email") or tx.get("email") or ""),
        session_id=session_id,
        transaction_id=transaction_id,
    )


async def get_current_user(
    authorization: Optional[str] = Header(None, alias="Authorization"),
) -> UserContext:
    """
    FastAPI dependency enforcing verified two-channel Cyclops session authentication
    on profile, security settings, and device management endpoints.
    """
    session_ctx = await get_verified_two_channel_session(authorization)
    return UserContext(
        user_id=session_ctx.user_id,
        email=session_ctx.email,
        role="authenticated",
    )


def get_user_profile(user_id: str) -> Dict[str, Any]:
    """Retrieve profile data isolated to the given user, backed by persistent DB with cache."""
    db_profile = database.get_user_profile_by_user_id(user_id)
    if db_profile:
        _USER_PROFILES[user_id] = db_profile
        return db_profile

    cached = _USER_PROFILES.get(user_id)
    if cached:
        return cached

    return {
        "userId": user_id,
        "displayName": "",
        "fullName": "",
        "username": "",
        "country": "",
        "profilePictureUrl": "",
        "dateOfBirth": "",
        "preferredLanguage": "en",
        "timeZone": "UTC",
        "goal": "",
        "concerns": [],
        "experience": "",
        "onboardingCompleted": False,
    }


def save_user_profile(user_id: str, profile_data: Dict[str, Any]) -> Dict[str, Any]:
    """Update profile data with strict user isolation, validating username uniqueness if changed."""
    new_username = profile_data.get("username")
    if new_username:
        clean_user = new_username.strip().lower()
        if not re.match(r"^[a-zA-Z0-9_]{3,30}$", clean_user):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Username must be between 3 and 30 characters and contain only letters, numbers, and underscores.",
            )
        if not database.check_username_available(clean_user, exclude_user_id=user_id):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"The username '{new_username}' is already taken. Please choose another.",
            )
        profile_data["username"] = clean_user

    saved = database.save_or_update_user_profile(user_id, profile_data)
    _USER_PROFILES[user_id] = saved
    return saved


def delete_user_account(user_id: str) -> bool:
    """Purge all user-specific data upon account deletion."""
    deleted = database.delete_user_account(user_id)
    if user_id in _USER_PROFILES:
        del _USER_PROFILES[user_id]
    return deleted
