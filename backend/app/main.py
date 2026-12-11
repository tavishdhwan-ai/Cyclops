import logging
import secrets
import base64
import time
from typing import Optional, Dict, Any, List
from fastapi import FastAPI, Request, Response, status, UploadFile, File, Header, HTTPException, Depends, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.exceptions import RequestValidationError
from starlette.concurrency import run_in_threadpool
from app import database

logger = logging.getLogger("sentinel.main")

from app.schemas import (
    EmailScanRequest,
    EmailScanResponse,
    UrlScanRequest,
    DocumentScanResponse,
    DocumentScanPayload,
)
from app.scanner import analyze_demo_email


app = FastAPI(
    title="SentinelAI Backend",
    description="FastAPI Backend for SentinelAI Email Security Analysis",
    version="0.1.0",
)


@app.on_event("startup")
async def _startup_retention_purge():
    try:
        from app import gmail_ingestion_engine
        await run_in_threadpool(gmail_ingestion_engine.maybe_run_opportunistic_retention_purge, True)
    except Exception:
        pass

# Configure CORS to allow Chrome Extensions and local development endpoints
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    """Clean validation error response without exposing stack traces."""
    msg = "The request body failed schema validation."
    if exc.errors():
        first_err = exc.errors()[0]
        field = ".".join(str(loc) for loc in first_err.get("loc", []))
        msg = f"Validation failed for {field}: {first_err.get('msg', 'invalid value')}"
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={
            "error": "Validation Error",
            "message": msg,
            "detail": msg,
            "details": exc.errors(),
        },
    )


@app.exception_handler(Exception)
async def generic_exception_handler(request: Request, exc: Exception):
    """Generic error handler to prevent stack traces leaking to client."""
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "error": "Internal Server Error",
            "message": "An error occurred while processing the request.",
            "detail": "An internal error occurred. Please try again.",
        },
    )


@app.exception_handler(ValueError)
async def value_error_handler(request: Request, exc: ValueError):
    """Clean validation error response for invalid URLs or unsupported schemes."""
    return JSONResponse(
        status_code=status.HTTP_400_BAD_REQUEST,
        content={
            "error": "Bad Request",
            "message": str(exc),
            "detail": str(exc),
        },
    )


@app.get("/health", tags=["Health"])
async def health_check():
    """Health status endpoint."""
    return {
        "status": "ok",
        "service": "sentinelai-backend",
        "mode": "demo",
    }


@app.post("/scan-email", response_model=EmailScanResponse, tags=["Scanner"])
async def scan_email(request: EmailScanRequest = EmailScanRequest()):
    """
    Perform security analysis on provided email metadata/body.
    Returns deterministic rule-based scan response.
    """
    return analyze_demo_email(request)


@app.post("/scan-url", tags=["Scanner"])
async def scan_url_endpoint(request: UrlScanRequest):
    """
    Perform comprehensive, SSRF-protected website URL security analysis.
    Safely inspects domain age, DNS, redirect hops, static HTML, and external intelligence.
    """
    from app.scanner.url_pipeline import orchestrate_url_scan
    return await orchestrate_url_scan(request.url)


@app.post("/scan-document", response_model=DocumentScanResponse, tags=["Document Scanner"])
async def scan_document_upload(
    file: UploadFile = File(..., description="Document file to safely analyze")
):
    """
    Perform comprehensive 9-feature static security analysis on an uploaded document file.
    Inspects macros, embedded scripts, HTML phishing, hyperlinks, exploits, forms, and hidden text.
    Renders safe static preview without executing active content.
    """
    from app.scanner.doc_pipeline import orchestrate_document_scan
    file_bytes = await file.read()
    filename = file.filename or "uploaded_document.bin"
    return orchestrate_document_scan(file_bytes, filename)


@app.post("/scan-document-json", response_model=DocumentScanResponse, tags=["Document Scanner"])
async def scan_document_json(payload: DocumentScanPayload):
    """
    Perform comprehensive 9-feature static security analysis via JSON payload.
    Supports base64 file bytes or pre-configured test fixtures.
    """
    import base64
    from app.scanner.doc_pipeline import orchestrate_document_scan
    from app.scanner.presets import get_fixture_bytes

    if payload.file_content_base64:
        try:
            file_bytes = base64.b64decode(payload.file_content_base64)
        except Exception:
            raise ValueError("Invalid base64 encoding in file_content_base64.")
    else:
        # Load synthetic benign test fixture corresponding to requested preset or filename
        file_bytes = get_fixture_bytes(payload.preset or payload.file_name)

    return orchestrate_document_scan(file_bytes, payload.file_name)


# ==============================================================================
# Authenticated User Profile & Privacy Controls
# ==============================================================================
from fastapi import Depends
from app.auth import (
    UserContext,
    TwoChannelSessionContext,
    UserProfileUpdate,
    AccountDeleteRequest,
    get_current_user,
    get_verified_two_channel_session,
    verify_supabase_gate1_token,
    decode_cyclops_two_channel_token,
    get_user_profile,
    save_user_profile,
    delete_user_account,
)


@app.get("/api/user/profile", tags=["User Profile"])
async def get_profile_endpoint(user: UserContext = Depends(get_current_user)):
    """
    Retrieve current authenticated user's isolated profile.
    Requires verified Authorization Bearer token.
    """
    return get_user_profile(user.user_id)


@app.post("/api/user/profile", tags=["User Profile"])
async def update_profile_endpoint(
    payload: UserProfileUpdate,
    user: UserContext = Depends(get_current_user),
):
    """
    Update personal onboarding preferences and display name.
    Enforces verified two-channel authentication and user ownership checks.
    """
    target_user_id = user.user_id

    # Prevent modifying another user's profile
    if payload.userId and payload.userId != target_user_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: Cannot modify another user's profile.",
        )

    updated = save_user_profile(target_user_id, payload.model_dump(exclude_unset=True))
    return {
        "status": "success",
        "message": "User profile preferences saved.",
        "profile": updated,
    }


@app.delete("/api/user/account", tags=["User Profile"])
async def delete_account_endpoint(
    payload: Optional[AccountDeleteRequest] = None,
    user: UserContext = Depends(get_current_user),
):
    """
    Permanently erase user profile and associated account data.
    Enforces verified server-side authorization and ownership checks.
    """
    if payload and payload.userId and payload.userId != user.user_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: Cannot delete another user's account.",
        )

    deleted = delete_user_account(user.user_id)
    return {
        "status": "success",
        "deleted": deleted,
        "message": "User account and associated profile data have been permanently erased.",
    }


@app.get("/api/user/check-username", tags=["User Profile"])
async def check_username_endpoint(
    username: str = Query(..., min_length=1, max_length=50),
    authorization: Optional[str] = Header(None, alias="Authorization"),
):
    """
    Check if a given username is valid and available across all accounts.
    Allows an authenticated user to keep their own username when editing.
    """
    exclude_user_id = None
    if authorization:
        user_ctx = await get_current_user(authorization)
        exclude_user_id = user_ctx.user_id

    clean_user = username.strip().lower()
    is_avail = database.check_username_available(clean_user, exclude_user_id=exclude_user_id)
    return {
        "username": clean_user,
        "available": is_avail,
    }


@app.post("/api/user/avatar", tags=["User Profile"])
async def upload_avatar_endpoint(
    file: UploadFile = File(...),
    user_ctx: UserContext = Depends(get_current_user),
):

    allowed_types = {"image/jpeg", "image/png", "image/webp", "image/gif"}
    content_type = file.content_type or ""
    if content_type.lower() not in allowed_types:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid image format. Allowed formats: JPEG, PNG, WEBP, GIF.",
        )

    contents = await file.read()
    if len(contents) > 5 * 1024 * 1024:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="File size exceeds the 5MB maximum limit.",
        )

    b64_encoded = base64.b64encode(contents).decode("utf-8")
    data_uri = f"data:{content_type};base64,{b64_encoded}"

    # Persist avatar into user profile
    save_user_profile(user_ctx.user_id, {"profilePictureUrl": data_uri})

    return {
        "success": True,
        "avatarUrl": data_uri,
        "message": "Profile picture updated successfully.",
    }


# ==============================================================================
# Security & Devices Management Endpoints
# ==============================================================================

@app.get("/api/security/passkeys", tags=["Security Dashboard"])
async def get_passkeys_endpoint(user: UserContext = Depends(get_current_user)):
    """Retrieve all active WebAuthn passkeys registered to the current user."""
    passkeys = database.get_user_registered_passkeys(user.user_id)
    return {"passkeys": passkeys}


@app.delete("/api/security/passkeys/{credential_id}", tags=["Security Dashboard"])
async def revoke_passkey_endpoint(
    credential_id: str,
    user: UserContext = Depends(get_current_user),
):
    """Revoke a specific WebAuthn passkey belonging to the current user."""
    revoked = database.revoke_passkey_credential(user.user_id, credential_id)
    if not revoked:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Passkey credential not found or already revoked.",
        )
    return {"success": True, "message": "Passkey credential has been revoked."}


@app.get("/api/security/devices", tags=["Security Dashboard"])
async def get_trusted_devices_endpoint(user: UserContext = Depends(get_current_user)):
    """Retrieve all trusted devices enrolled for the current user."""
    devices = database.get_user_trusted_devices(user.user_id)
    return {"devices": devices}


@app.delete("/api/security/devices/{device_id}", tags=["Security Dashboard"])
async def revoke_device_endpoint(
    device_id: str,
    user: UserContext = Depends(get_current_user),
):
    """Revoke a specific trusted device and its associated push subscriptions."""
    revoked = database.revoke_trusted_device(user.user_id, device_id)
    if not revoked:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Device not found or already revoked.",
        )
    return {"success": True, "message": "Device access revoked."}


@app.get("/api/security/sessions", tags=["Security Dashboard"])
async def get_sessions_endpoint(user: UserContext = Depends(get_current_user)):
    """Retrieve all active sessions for the current user."""
    sessions = database.get_user_active_sessions(user.user_id)
    return {"sessions": sessions}


@app.delete("/api/security/sessions/{session_id}", tags=["Security Dashboard"])
async def revoke_session_endpoint(
    session_id: str,
    user: UserContext = Depends(get_current_user),
):
    """Revoke a specific active session."""
    revoked = database.revoke_user_session(user.user_id, session_id)
    if not revoked:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Session not found or already revoked.",
        )
    return {"success": True, "message": "Session revoked."}


@app.post("/api/security/sessions/revoke-others", tags=["Security Dashboard"])
async def revoke_other_sessions_endpoint(
    payload: Dict[str, Any] = {},
    user: UserContext = Depends(get_current_user),
):
    """Revoke all sessions for this user except the current active session."""
    current_session_id = payload.get("currentSessionId", "")
    revoked_count = database.revoke_all_other_sessions(user.user_id, current_session_id)
    return {
        "success": True,
        "revokedCount": revoked_count,
        "message": f"Revoked {revoked_count} other active session(s).",
    }


@app.get("/api/security/activity", tags=["Security Dashboard"])
async def get_activity_endpoint(
    limit: int = Query(50, ge=1, le=100),
    user: UserContext = Depends(get_current_user),
):
    """Retrieve real security and login audit history for the authenticated user."""
    events = database.get_user_audit_events(user.user_id, limit=limit)
    return {"activity": events}


@app.get("/api/security/preferences", tags=["Security Dashboard"])
async def get_security_preferences_endpoint(user: UserContext = Depends(get_current_user)):
    """Retrieve security notification preferences for the user."""
    prefs = database.get_security_preferences(user.user_id)
    return {"preferences": prefs}


@app.post("/api/security/preferences", tags=["Security Dashboard"])
async def update_security_preferences_endpoint(
    payload: Dict[str, bool],
    user: UserContext = Depends(get_current_user),
):
    """Update security notification preferences for the user."""
    updated = database.update_security_preferences(user.user_id, payload)
    return {"success": True, "preferences": updated}


# ==============================================================================
# Sentinel AI Authoritative Dual-Channel Authentication Endpoints
# ==============================================================================

from urllib.parse import urlparse
from app.webauthn import WEBAUTHN_ORIGIN
from app.auth_engine import (
    APP_PUBLIC_URL,
    StartAuthRequest,
    VerifyCallbackRequest,
    WebAuthnVerificationPayload,
    WebAuthnRegistrationPayload,
    SessionCompleteRequest,
    start_auth_transaction,
    confirm_email_gate,
    validate_mobile_challenge_access,
    complete_mobile_registration_gate,
    complete_mobile_biometric_gate,
    finalize_computer_session,
    get_transaction_status,
    revoke_session,
    resolve_pre_session_mobile_token,
)


def _resolve_trusted_app_origin(request: Request) -> Optional[str]:
    """Allow-listed origin extractor preventing hostile Origin/Referer header poisoning."""
    raw_header = request.headers.get("origin") or request.headers.get("referer")
    if not raw_header:
        return None
    parsed = urlparse(raw_header)
    if not parsed.scheme or not parsed.netloc:
        return None
    candidate = f"{parsed.scheme}://{parsed.netloc}".rstrip("/")
    allowed = {
        APP_PUBLIC_URL.rstrip("/"),
        WEBAUTHN_ORIGIN.rstrip("/"),
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    }
    return candidate if candidate in allowed else None


@app.post("/api/auth/start", tags=["Sentinel Auth"])
async def auth_start_endpoint(
    payload: StartAuthRequest,
    request: Request,
    user_agent: Optional[str] = Header(None, alias="User-Agent"),
):
    """
    Step 1: Start 2-channel authentication transaction with email and mobile number.
    Returns opaque transactionId and initiates Gate 1.
    """
    t0 = time.perf_counter()
    ip_address = request.client.host if request.client else None
    correlation_id = f"corr_{secrets.token_hex(8)}"
    try:
        result = start_auth_transaction(
            email=payload.email,
            phone_number=payload.phoneNumber,
            user_agent=user_agent or payload.userAgent,
            ip_address=ip_address,
            transaction_id=payload.transactionId,
        )
        duration_ms = round((time.perf_counter() - t0) * 1000, 2)
        result["durationMs"] = duration_ms
        logger.info(f"[{correlation_id}] Initiated auth transaction: {result.get('transactionId')} in {duration_ms}ms")
        return result
    except ValueError as e:
        logger.warning(f"[{correlation_id}] Auth transaction rejected: {str(e)}")
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    except Exception as e:
        logger.error(f"[{correlation_id}] Unexpected error in auth_start_endpoint: {str(e)}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to initiate authentication transaction. Please try again shortly.",
        )


@app.post("/api/auth/confirm-email", tags=["Sentinel Auth"])
async def auth_confirm_email_endpoint(
    payload: VerifyCallbackRequest,
    request: Request,
    authorization: Optional[str] = Header(None, alias="Authorization"),
):
    """
    Step 2: Gate 1 confirmation. Requires a cryptographically verified Supabase Gate-1
    access token matching the transaction email before advancing and issuing the mobile challenge.
    """
    supa_claims = verify_supabase_gate1_token(authorization)
    if supa_claims.get("is_anonymous"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Anonymous Supabase sessions cannot satisfy Gate 1 verification.",
        )

    verified_user_id = str(supa_claims.get("sub") or "").strip()
    verified_email = str(supa_claims.get("email") or "").strip().lower()
    if not verified_user_id or not verified_email:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Verified Supabase token is missing required user email identity claims.",
        )

    if payload.userId and str(payload.userId).strip() != verified_user_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Supplied userId does not match the verified Supabase identity.",
        )

    try:
        result = await confirm_email_gate(
            transaction_id=payload.transactionId,
            user_id=verified_user_id,
            override_app_url=_resolve_trusted_app_origin(request),
            verified_email=verified_email,
        )
        return result
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))


@app.get("/api/auth/status/{transaction_id}", tags=["Sentinel Auth"])
async def auth_status_endpoint(transaction_id: str):
    """
    Authoritative state check for waiting computer screen.
    """
    status_info = get_transaction_status(transaction_id)
    return status_info


@app.get("/api/auth/mobile-challenge", tags=["Sentinel Auth"])
async def auth_mobile_challenge_endpoint(
    t: str,
    user_agent: Optional[str] = Header(None, alias="User-Agent"),
):
    """
    Step 3: Opened on mobile via WhatsApp link.
    Inspects User-Agent; returns Access Denied if opened on desktop.
    """
    result = validate_mobile_challenge_access(mobile_token=t, user_agent=user_agent)
    if not result.get("valid"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=result.get("error", "Invalid verification link."),
        )
    return result


@app.post("/api/auth/webauthn/register", tags=["Sentinel Auth"])
async def auth_webauthn_register_endpoint(
    payload: WebAuthnRegistrationPayload,
    request: Request,
    user_agent: Optional[str] = Header(None, alias="User-Agent"),
    authorization: Optional[str] = Header(None, alias="Authorization"),
):
    """
    Submits WebAuthn attestation for platform passkey registration.
    First-time accounts require verified email mobileToken; accounts that already
    have a passkey additionally require an existing passkey assertion or a freshly
    authenticated two-channel session (<= 10 minutes old).
    """
    reauth_user_id: Optional[str] = None
    if authorization:
        session_ctx = await get_verified_two_channel_session(authorization=authorization)
        raw_tok = authorization.strip()
        if raw_tok.lower().startswith("bearer "):
            raw_tok = raw_tok[7:].strip()
        claims = decode_cyclops_two_channel_token(raw_tok)
        if int(time.time()) - int(claims.get("iat") or 0) > 600:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Recent two-channel biometric reauthentication is required to enroll an additional passkey.",
            )
        reauth_user_id = session_ctx.user_id

    ip_address = request.client.host if request.client else None
    try:
        result = complete_mobile_registration_gate(
            payload=payload,
            user_agent=user_agent,
            ip_address=ip_address,
            reauthenticated_user_id=reauth_user_id,
        )
        return result
    except PermissionError as e:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))


@app.post("/api/auth/webauthn/verify", tags=["Sentinel Auth"])
async def auth_webauthn_verify_endpoint(
    payload: WebAuthnVerificationPayload,
    request: Request,
    user_agent: Optional[str] = Header(None, alias="User-Agent"),
):
    """
    Step 4: Submits WebAuthn assertion from mobile platform authenticator.
    Validates assertion, consumes challenge atomically, completes Gate 2.
    """
    ip_address = request.client.host if request.client else None
    try:
        result = complete_mobile_biometric_gate(
            payload=payload,
            user_agent=user_agent,
            ip_address=ip_address,
        )
        return result
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))


@app.get("/api/auth/session", tags=["Sentinel Auth"])
async def auth_session_status_endpoint(
    response: Response,
    mode: Optional[str] = Query(None),
    session_ctx: TwoChannelSessionContext = Depends(get_verified_two_channel_session),
):
    """
    Authoritative server-side verification endpoint for the current Cyclops two-channel session.
    Validates JWT cryptographic signature, claims, expiry, and PostgreSQL/SQLite non-revocation.
    When mode='verify', skips redundant profile hydration for lightweight middleware verification.
    """
    response.headers["Cache-Control"] = "no-store"
    if mode == "verify":
        response.headers["Server-Timing"] = "profile;dur=0.0"
        return {
            "authenticated": True,
            "sessionId": session_ctx.session_id,
            "transactionId": session_ctx.transaction_id,
            "userId": session_ctx.user_id,
        }

    t0 = time.perf_counter()
    prof = await run_in_threadpool(get_user_profile, session_ctx.user_id)
    profile_ms = (time.perf_counter() - t0) * 1000.0
    response.headers["Server-Timing"] = f"profile;dur={profile_ms:.1f}"
    email = session_ctx.email or prof.get("email") or ""
    display_name = prof.get("displayName") or prof.get("fullName") or (email.split("@")[0] if email else "Cyclops User")
    return {
        "authenticated": True,
        "sessionId": session_ctx.session_id,
        "transactionId": session_ctx.transaction_id,
        "user": {
            "id": session_ctx.user_id,
            "email": email,
            "phoneNumber": prof.get("phoneNumber") or "",
            "displayName": display_name,
            "fullName": prof.get("fullName") or "",
            "username": prof.get("username") or "",
            "avatarUrl": prof.get("profilePictureUrl") or None,
            "securityTier": 2,
            "onboardingCompleted": bool(prof.get("onboardingCompleted", False)),
        },
        "profile": prof,
    }


@app.post("/api/auth/complete", tags=["Sentinel Auth"])
async def auth_complete_endpoint(
    payload: SessionCompleteRequest,
    request: Request,
    user_agent: Optional[str] = Header(None, alias="User-Agent"),
):
    """
    Step 5: Finalize authenticated session for computer browser after both gates pass.
    """
    ip_address = request.client.host if request.client else None
    try:
        session_info = finalize_computer_session(
            transaction_id=payload.transactionId,
            user_agent=user_agent,
            ip_address=ip_address,
        )
        return session_info
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))


@app.post("/api/auth/logout", tags=["Sentinel Auth"])
async def auth_logout_endpoint(
    authorization: Optional[str] = Header(None, alias="Authorization"),
):
    """
    Step 6: Revokes the authenticated session on the server.
    """
    t0 = time.perf_counter()
    raw_token = authorization
    if raw_token and raw_token.lower().startswith("bearer "):
        raw_token = raw_token[7:].strip()

    revoked = revoke_session(token=raw_token)
    duration_ms = round((time.perf_counter() - t0) * 1000, 2)
    logger.info(f"Session logout completed in {duration_ms}ms (revoked={revoked})")
    return {"success": True, "revoked": revoked, "durationMs": duration_ms, "message": "Session invalidated."}


# ------------------------------------------------------------------------------
# Web Push & Mobile Device Registration Endpoints
# ------------------------------------------------------------------------------

from pydantic import BaseModel
from app.push import get_vapid_public_key
from app.database import (
    save_push_subscription,
    register_device,
    get_devices_for_user,
)


class PushKeysModel(BaseModel):
    p256dh: str
    auth: str


class PushSubscriptionModel(BaseModel):
    endpoint: str
    keys: PushKeysModel


class PushSubscribeRequest(BaseModel):
    userId: Optional[str] = None
    mobileToken: Optional[str] = None
    subscription: PushSubscriptionModel
    deviceId: Optional[str] = None
    userAgent: Optional[str] = None


class DeviceRegisterRequest(BaseModel):
    deviceId: str
    userId: Optional[str] = None
    mobileToken: Optional[str] = None
    deviceName: Optional[str] = "Mobile Device"
    deviceType: Optional[str] = "mobile"
    platform: Optional[str] = "Unknown"
    credentialId: Optional[str] = None
    publicKey: Optional[str] = None


async def _resolve_device_or_push_actor(
    authorization: Optional[str],
    mobile_token: Optional[str],
    claimed_user_id: Optional[str],
) -> str:
    """
    Authorizes device metadata or push subscription operations using either:
    - An authenticated Cyclops two-channel session Bearer JWT, OR
    - An active, unconsumed pre-session mobile challenge token (?t=...) bound to the user.
    Never accepts unauthenticated userId-only requests.
    """
    if authorization:
        session_ctx = await get_verified_two_channel_session(authorization=authorization)
        authorized_uid = session_ctx.user_id
    elif mobile_token:
        try:
            authorized_uid = resolve_pre_session_mobile_token(mobile_token)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc))
    else:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication or a valid mobile verification challenge is required.",
        )

    if claimed_user_id and str(claimed_user_id).strip() != str(authorized_uid):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not authorized to register devices or push subscriptions for another user.",
        )

    return str(authorized_uid)


@app.get("/api/auth/push/vapid-public-key", tags=["Web Push"])
async def push_vapid_key_endpoint():
    """Returns VAPID public key for browser Push API subscription."""
    return {"publicKey": get_vapid_public_key()}


@app.post("/api/auth/push/subscribe", tags=["Web Push"])
async def push_subscribe_endpoint(
    payload: PushSubscribeRequest,
    authorization: Optional[str] = Header(None, alias="Authorization"),
):
    """Registers or updates a browser push subscription for an authorized session or mobile challenge."""
    actor_uid = await _resolve_device_or_push_actor(authorization, payload.mobileToken, payload.userId)
    endpoint = str(payload.subscription.endpoint or "").strip()
    if not endpoint.startswith("https://") or len(endpoint) < 16:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Push subscription endpoint must be a valid HTTPS URL.",
        )
    if not payload.subscription.keys.p256dh.strip() or not payload.subscription.keys.auth.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Push subscription keys are required.",
        )

    try:
        sub_record = {
            "user_id": actor_uid,
            "endpoint": endpoint,
            "p256dh": payload.subscription.keys.p256dh.strip(),
            "auth": payload.subscription.keys.auth.strip(),
            "device_id": payload.deviceId,
            "user_agent": payload.userAgent,
        }
        save_push_subscription(sub_record)
        return {"success": True, "message": "Push subscription registered."}
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(e))
    except Exception as e:
        logger.error(f"Error subscribing to push: {e}")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Failed to register push subscription: {str(e)}",
        )


@app.post("/api/auth/devices/register", tags=["Device Registration"])
async def device_register_endpoint(
    payload: DeviceRegisterRequest,
    authorization: Optional[str] = Header(None, alias="Authorization"),
):
    """
    Enrolls trusted mobile device metadata for push/UX association.
    Requires verified session or active mobile challenge token; never accepts raw passkey keys.
    """
    if payload.credentialId is not None or payload.publicKey is not None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Passkey credentials cannot be enrolled via metadata registration; complete WebAuthn attestation instead.",
        )

    actor_uid = await _resolve_device_or_push_actor(authorization, payload.mobileToken, payload.userId)
    if not payload.deviceId or not payload.deviceId.strip():
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="deviceId is required.")

    try:
        device_record = {
            "device_id": payload.deviceId.strip(),
            "user_id": actor_uid,
            "device_name": payload.deviceName or "Mobile Device",
            "device_type": payload.deviceType or "mobile",
            "platform": payload.platform or "Unknown",
        }
        register_device(device_record)
        return {"success": True, "message": "Device registered successfully."}
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(e))
    except Exception as e:
        logger.error(f"Error registering device: {e}")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Failed to register device: {str(e)}",
        )


@app.get("/api/auth/devices/{user_id}", tags=["Device Registration"])
async def list_user_devices_endpoint(
    user_id: str,
    user: UserContext = Depends(get_current_user),
):
    """Lists enrolled mobile devices strictly for the authenticated owning user."""
    if str(user_id).strip() != str(user.user_id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not authorized to access devices for another user.",
        )
    devices = get_devices_for_user(user.user_id)
    safe_devices = [{k: v for k, v in d.items() if k != "publicKey"} for d in devices]
    return {"userId": user.user_id, "devices": safe_devices}


# ==============================================================================
# Push-To-Approve Mobile Passkey Login Endpoints
# ==============================================================================

from app.push_auth_engine import (
    start_push_login_transaction,
    get_push_transaction_status,
    get_push_transaction_details,
    reject_push_login,
    approve_push_login,
    verify_push_login_passkey,
    finalize_push_login_session,
)


class PushLoginStartRequest(BaseModel):
    phoneNumber: str


class PushLoginRejectRequest(BaseModel):
    transactionId: str
    token: str


class PushLoginApproveRequest(BaseModel):
    transactionId: str
    token: str


class PushLoginVerifyPasskeyRequest(BaseModel):
    transactionId: str
    token: str
    credentialId: str
    clientDataJSON: str
    authenticatorData: str
    signature: str
    userHandle: Optional[str] = None


class PushLoginCompleteRequest(BaseModel):
    transactionId: str


@app.post("/api/auth/push-login/start", tags=["Push Login"])
async def push_login_start_endpoint(
    payload: PushLoginStartRequest,
    request: Request,
    user_agent: Optional[str] = Header(None, alias="User-Agent"),
):
    """
    Step 1: Start Push-To-Approve Login.
    Validates registered phone, creates expiring transaction, and dispatches real Web Push.
    """
    ip_address = request.client.host if request.client else None
    return start_push_login_transaction(
        raw_phone=payload.phoneNumber,
        ip_address=ip_address,
        user_agent=user_agent,
    )


@app.get("/api/auth/push-login/status/{transaction_id}", tags=["Push Login"])
async def push_login_status_endpoint(transaction_id: str):
    """
    Polled by original waiting device. Returns current state of login transaction.
    """
    return get_push_transaction_status(transaction_id)


@app.get("/api/auth/push-login/details", tags=["Push Login"])
async def push_login_details_endpoint(
    tx: str = Query(...),
    tok: str = Query(...),
):
    """
    Called by registered mobile browser opening notification URL.
    Returns request metadata (device, browser, request time, status).
    """
    return get_push_transaction_details(transaction_id=tx, mobile_token=tok)


@app.post("/api/auth/push-login/reject", tags=["Push Login"])
async def push_login_reject_endpoint(
    payload: PushLoginRejectRequest,
    request: Request,
    user_agent: Optional[str] = Header(None, alias="User-Agent"),
):
    """
    Step 2B: Mobile user taps 'No, it's not me'.
    Immediately blocks the transaction and prevents any further authentication.
    """
    ip_address = request.client.host if request.client else None
    return reject_push_login(
        transaction_id=payload.transactionId,
        mobile_token=payload.token,
        ip_address=ip_address,
        user_agent=user_agent,
    )


@app.post("/api/auth/push-login/approve", tags=["Push Login"])
async def push_login_approve_endpoint(
    payload: PushLoginApproveRequest,
    request: Request,
    user_agent: Optional[str] = Header(None, alias="User-Agent"),
):
    """
    Step 2A: Mobile user taps 'Yes, it's me'.
    Does NOT authorize by itself! Transitions to AWAITING_PASSKEY and returns WebAuthn options.
    """
    ip_address = request.client.host if request.client else None
    return approve_push_login(
        transaction_id=payload.transactionId,
        mobile_token=payload.token,
        ip_address=ip_address,
        user_agent=user_agent,
    )


@app.post("/api/auth/push-login/verify-passkey", tags=["Push Login"])
async def push_login_verify_passkey_endpoint(
    payload: PushLoginVerifyPasskeyRequest,
    request: Request,
    user_agent: Optional[str] = Header(None, alias="User-Agent"),
):
    """
    Step 3: Cryptographically verifies the mobile passkey assertion.
    Marks transaction AUTHENTICATED on success.
    """
    ip_address = request.client.host if request.client else None
    return verify_push_login_passkey(
        transaction_id=payload.transactionId,
        mobile_token=payload.token,
        credential_id=payload.credentialId,
        client_data_json=payload.clientDataJSON,
        authenticator_data=payload.authenticatorData,
        signature=payload.signature,
        user_handle=payload.userHandle,
        ip_address=ip_address,
        user_agent=user_agent,
    )


@app.post("/api/auth/push-login/complete", tags=["Push Login"])
async def push_login_complete_endpoint(
    payload: PushLoginCompleteRequest,
    request: Request,
    user_agent: Optional[str] = Header(None, alias="User-Agent"),
):
    """
    Step 4: Finalizes session on original device after mobile passkey succeeds.
    Single-use consumption: marks COMPLETED and creates authenticated session token.
    """
    ip_address = request.client.host if request.client else None
    return finalize_push_login_session(
        transaction_id=payload.transactionId,
        ip_address=ip_address,
        user_agent=user_agent,
    )


# ==============================================================================
# Gmail OAuth 2.0 Integration Endpoints (Stage 1: Secure Account Connection)
# ==============================================================================

from app.gmail_routes import router as gmail_integration_router
from app.mailbox_routes import router as mailbox_integration_router

app.include_router(gmail_integration_router)
app.include_router(mailbox_integration_router)





