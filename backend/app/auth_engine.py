"""
Sentinel AI Authoritative Dual-Channel Authentication & Session Engine.
Enforces:
Gate 1: Passwordless Email Verification
Gate 2: WhatsApp Single-Use Mobile Challenge & WebAuthn Platform Biometrics
Cross-Device Synchronization & Atomic Challenge Consumption.
"""
import os
import math
import time
import uuid
import hashlib
import secrets
import threading
from typing import Dict, Any, Optional, List, Tuple
from pydantic import BaseModel, Field

import re
import logging
from app.whatsapp import get_whatsapp_provider, WhatsAppSendResult
from app.push import dispatch_push_to_user
from app.webauthn import (
    generate_webauthn_challenge,
    verify_webauthn_assertion,
    create_registration_options,
    verify_registration,
    create_authentication_options,
    verify_authentication,
    WEBAUTHN_RP_ID,
    WEBAUTHN_ORIGIN,
)
from app.database import (
    save_transaction,
    load_transaction,
    consume_authenticated_transaction_for_finalization,
    save_challenge,
    load_challenge,
    record_db_audit,
    get_active_passkeys_for_user,
    get_device_by_credential_id,
    save_verified_passkey_device,
    update_device_sign_count,
    get_user_profile_by_email,
    get_user_profile_by_user_id,
)
import phonenumbers
from phonenumbers import NumberParseException

logger = logging.getLogger("sentinel.auth")

EMAIL_REGEX = re.compile(
    r"^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$"
)

def validate_email_address(raw_email: str) -> str:
    """
    Validates and normalizes email address format server-side.
    Rejects malformed emails, injection patterns, and excessive length.
    """
    if not raw_email or not isinstance(raw_email, str):
        raise ValueError("Work or personal email is required.")

    cleaned = raw_email.strip().lower()
    if len(cleaned) < 5 or len(cleaned) > 254:
        raise ValueError("Email address length must be between 5 and 254 characters.")

    if "\\" in cleaned or " " in cleaned or "@@" in cleaned:
        raise ValueError("Email address contains invalid characters.")

    if not EMAIL_REGEX.match(cleaned):
        raise ValueError("Please provide a valid email address.")

    return cleaned

def validate_and_normalize_phone(raw_phone: str) -> str:
    """
    Validates and normalizes phone numbers worldwide to international E.164 format.
    Ensures country code prefix (+) and rejects invalid or impossible numbers.
    """
    if not raw_phone or not isinstance(raw_phone, str):
        raise ValueError("Mobile phone number is required.")

    cleaned = raw_phone.strip()
    if not cleaned.startswith("+"):
        cleaned = "+" + cleaned

    try:
        parsed = phonenumbers.parse(cleaned, None)
        if not phonenumbers.is_valid_number(parsed):
            raise ValueError(f"The number {raw_phone} is not a valid international mobile number.")
        return phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
    except NumberParseException as e:
        raise ValueError(f"Invalid international phone format: {str(e)}")

from app.auth import issue_cyclops_session_jwt, decode_cyclops_two_channel_token

APP_PUBLIC_URL = os.getenv("NEXT_PUBLIC_APP_URL", "http://localhost:3000")

# Legal State Names matching Frontend state engine
STATE_EMAIL_REQUIRED = "EMAIL_REQUIRED"
STATE_EMAIL_PENDING = "EMAIL_PENDING"
STATE_EMAIL_VERIFIED = "EMAIL_VERIFIED"
STATE_MOBILE_PENDING = "MOBILE_PENDING"
STATE_MOBILE_CHALLENGE_ISSUED = "MOBILE_CHALLENGE_ISSUED"
STATE_MOBILE_VERIFICATION_PENDING = "MOBILE_VERIFICATION_PENDING"
STATE_BIOMETRIC_VERIFICATION_PENDING = "BIOMETRIC_VERIFICATION_PENDING"
STATE_AUTHENTICATED = "AUTHENTICATED"
STATE_EXPIRED = "EXPIRED"
STATE_REVOKED = "REVOKED"
STATE_FAILED = "FAILED"

_lock = threading.RLock()

# Authoritative In-Memory Cache (backed by transactional SQL database)
_TRANSACTIONS: Dict[str, Dict[str, Any]] = {}
_CHALLENGES: Dict[str, Dict[str, Any]] = {}  # token_hash -> challenge_data
_ACTIVE_SESSIONS: Dict[str, Dict[str, Any]] = {}
_AUDIT_LOGS: List[Dict[str, Any]] = []


def hash_token(raw_token: str) -> str:
    """Compute SHA-256 hash of single-use challenge token."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


class StartAuthRequest(BaseModel):
    email: str
    phoneNumber: str
    transactionId: Optional[str] = None
    userAgent: Optional[str] = None


class VerifyCallbackRequest(BaseModel):
    transactionId: str
    email: str
    userId: Optional[str] = None


class WebAuthnVerificationPayload(BaseModel):
    mobileToken: str
    credentialId: str
    clientDataJSON: Optional[str] = None
    authenticatorData: Optional[str] = None
    signature: Optional[str] = None
    credential: Optional[Dict[str, Any]] = None


class WebAuthnRegistrationPayload(BaseModel):
    mobileToken: str
    credential: Dict[str, Any]
    deviceId: Optional[str] = None
    deviceName: Optional[str] = "Mobile Device"
    platform: Optional[str] = "Mobile"
    existingPasskeyAssertion: Optional[Dict[str, Any]] = None


class SessionCompleteRequest(BaseModel):
    transactionId: str


def record_audit(
    tx_id: Optional[str],
    user_id: Optional[str],
    event: str,
    status: str,
    details: Optional[Dict[str, Any]] = None,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
):
    entry = {
        "id": f"audit_{secrets.token_hex(8)}",
        "transaction_id": tx_id,
        "user_id": user_id,
        "event_type": event,
        "status": status,
        "details": details or {},
        "ip_address": ip_address,
        "user_agent": user_agent,
        "created_at": time.time(),
    }
    with _lock:
        _AUDIT_LOGS.append(entry)
    try:
        record_db_audit(entry)
    except Exception as db_err:
        logger.error(f"Failed to record audit event: {db_err}")


def start_auth_transaction(
    email: str,
    phone_number: str,
    user_agent: Optional[str] = None,
    ip_address: Optional[str] = None,
    transaction_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Step 1: Initiates a new two-channel authentication transaction.
    Enforces email and phone association. Sets initial state to EMAIL_PENDING.
    Persists transaction to authoritative database.
    """
    normalized_email = validate_email_address(email)
    normalized_phone = validate_and_normalize_phone(phone_number)

    # Use client-provided secure transaction ID if valid format and unused, otherwise generate one
    if (
        transaction_id
        and isinstance(transaction_id, str)
        and transaction_id.startswith("tx_")
        and len(transaction_id) >= 20
        and re.match(r"^tx_[a-zA-Z0-9_\-]+$", transaction_id)
    ):
        with _lock:
            existing_tx = _TRANSACTIONS.get(transaction_id) or load_transaction(transaction_id)
        if existing_tx:
            raise ValueError("Authentication transaction already exists.")
        tx_id = transaction_id
    else:
        tx_id = f"tx_{secrets.token_hex(16)}"

    now = time.time()
    expires_at = now + 900  # 15 minutes lifetime

    transaction_record = {
        "id": tx_id,
        "email": normalized_email,
        "phoneNumber": normalized_phone,
        "state": STATE_EMAIL_PENDING,
        "emailVerified": False,
        "mobileVerified": False,
        "biometricVerified": False,
        "createdAt": now,
        "expiresAt": expires_at,
        "userAgent": user_agent,
        "ipAddress": ip_address,
        "whatsappDeliveryStatus": "unconfigured",
        "mobileChallengeTokenHash": None,
        "webauthnChallenge": None,
        "userId": None,
    }

    with _lock:
        _TRANSACTIONS[tx_id] = transaction_record

    try:
        save_transaction(transaction_record)
    except Exception as db_err:
        logger.error(f"Database error saving transaction: {db_err}", exc_info=True)
        raise ValueError(f"Database error saving transaction: {str(db_err)}")

    record_audit(
        tx_id=tx_id,
        user_id=None,
        event="AUTH_TRANSACTION_STARTED",
        status="SUCCESS",
        details={"email": normalized_email, "phone": normalized_phone},
        ip_address=ip_address,
        user_agent=user_agent,
    )

    return {
        "transactionId": tx_id,
        "state": STATE_EMAIL_PENDING,
        "expiresAt": expires_at,
    }


async def confirm_email_gate(
    transaction_id: str,
    user_id: Optional[str] = None,
    override_app_url: Optional[str] = None,
    verified_email: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Step 2: Gate 1 confirmation.
    Transitions state from EMAIL_PENDING -> EMAIL_VERIFIED -> MOBILE_CHALLENGE_ISSUED.
    Generates single-use WhatsApp mobile challenge and sends WhatsApp message.
    """
    with _lock:
        tx = _TRANSACTIONS.get(transaction_id)
        if not tx:
            db_tx = load_transaction(transaction_id)
            if db_tx:
                _TRANSACTIONS[transaction_id] = db_tx
                tx = db_tx

        if not tx:
            raise ValueError("Authentication transaction not found or expired.")

        if tx["expiresAt"] < time.time():
            tx["state"] = STATE_EXPIRED
            try:
                save_transaction(tx)
            except Exception:
                pass
            raise ValueError("Authentication transaction has expired. Please restart sign-in.")

        if verified_email is not None:
            normalized_verified = verified_email.strip().lower()
            if not normalized_verified or normalized_verified != str(tx.get("email") or "").strip().lower():
                raise ValueError("Verified Supabase email does not match authentication transaction.")

        if tx["emailVerified"]:
            # Already completed Gate 1
            return {
                "transactionId": transaction_id,
                "state": tx["state"],
                "emailVerified": True,
                "whatsappDeliveryStatus": tx.get("whatsappDeliveryStatus", "sent"),
                "pushDeliveryStatus": tx.get("pushDeliveryStatus", "no_registered_devices"),
                "pushSentCount": tx.get("pushSentCount", 0),
                "mobileVerificationUrl": tx.get("mobileVerificationUrl"),
            }

        # Authoritative Gate 1 Verification
        tx["emailVerified"] = True
        if not user_id:
            existing_user = get_user_profile_by_email(tx["email"])
            if existing_user and existing_user.get("userId"):
                user_id = existing_user["userId"]
            else:
                user_id = str(uuid.uuid4())
        tx["userId"] = user_id
        tx["state"] = STATE_EMAIL_VERIFIED

        # Generate single-use mobile challenge
        mobile_raw_token = secrets.token_urlsafe(32)
        token_h = hash_token(mobile_raw_token)
        webauthn_challenge = generate_webauthn_challenge()

        base_url = override_app_url or APP_PUBLIC_URL
        verify_url = f"{base_url}/verify-mobile?t={mobile_raw_token}"

        tx["mobileChallengeTokenHash"] = token_h
        tx["webauthnChallenge"] = webauthn_challenge
        tx["rawMobileToken"] = mobile_raw_token
        tx["mobileVerificationUrl"] = verify_url
        tx["state"] = STATE_MOBILE_CHALLENGE_ISSUED

        # Store challenge in challenges index with 10 minute expiry
        challenge_entry = {
            "tokenHash": token_h,
            "transactionId": transaction_id,
            "userId": tx["userId"],
            "webauthnChallenge": webauthn_challenge,
            "expiresAt": time.time() + 600,
            "consumedAt": None,
            "attempts": 0,
        }
        _CHALLENGES[token_h] = challenge_entry

    try:
        save_transaction(tx)
        save_challenge(challenge_entry)
    except Exception as db_err:
        logger.error(f"Database error saving email confirmation: {db_err}", exc_info=True)
        raise ValueError(f"Database error saving email confirmation: {str(db_err)}")

    # Dispatch WhatsApp message via configured provider
    provider = get_whatsapp_provider()
    base_url = override_app_url or APP_PUBLIC_URL
    verify_url = f"{base_url}/verify-mobile?t={mobile_raw_token}"

    send_result: WhatsAppSendResult = await provider.send_verification_link(
        phone_number=tx["phoneNumber"],
        verification_url=verify_url,
        transaction_id=transaction_id,
    )

    # Dispatch Standards-Based Web Push Notification (Zero Cost, Browser Native)
    push_payload = {
        "title": "Sentinel AI Biometric Authorization",
        "body": "Desktop session awaiting fingerprint authorization. Tap to approve.",
        "icon": "/icons/icon-192x192.png",
        "data": {
            "url": verify_url,
            "transactionId": transaction_id,
        },
    }
    push_result = dispatch_push_to_user(tx["userId"], push_payload)

    with _lock:
        tx["whatsappDeliveryStatus"] = send_result.status
        tx["whatsappMessageId"] = send_result.message_id
        tx["whatsappProvider"] = send_result.provider
        tx["whatsappConfigured"] = send_result.is_configured
        if send_result.error:
            tx["whatsappError"] = send_result.error
        tx["pushDeliveryStatus"] = push_result.get("status", "no_registered_devices")
        tx["pushSentCount"] = push_result.get("sent", 0)

    record_audit(
        tx_id=transaction_id,
        user_id=tx["userId"],
        event="GATE_ONE_EMAIL_VERIFIED",
        status="SUCCESS",
        details={
            "whatsapp_status": send_result.status,
            "whatsapp_configured": send_result.is_configured,
            "push_status": tx["pushDeliveryStatus"],
            "push_sent": tx["pushSentCount"],
        },
    )

    return {
        "transactionId": transaction_id,
        "state": tx["state"],
        "emailVerified": True,
        "whatsappDeliveryStatus": send_result.status,
        "whatsappConfigured": send_result.is_configured,
        "whatsappError": send_result.error,
        "pushDeliveryStatus": tx["pushDeliveryStatus"],
        "pushSentCount": tx["pushSentCount"],
        "mobileVerificationUrl": verify_url if (not send_result.is_configured and tx["pushSentCount"] == 0) else verify_url,
    }


def validate_mobile_challenge_access(
    mobile_token: str,
    user_agent: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Step 3: User opens link on mobile browser (from Push notification or direct link).
    Validates single-use token, checks preliminary device context.
    Determines whether user has an active passkey and prepares registration or authentication options.
    """
    token_h = hash_token(mobile_token)

    with _lock:
        challenge = _CHALLENGES.get(token_h)
        if not challenge:
            db_challenge = load_challenge(token_h)
            if db_challenge:
                _CHALLENGES[token_h] = db_challenge
                challenge = db_challenge

        if not challenge:
            return {"valid": False, "error": "Invalid or expired verification link."}

        if challenge["consumedAt"] is not None:
            return {"valid": False, "error": "This verification link has already been used."}

        if challenge["expiresAt"] < time.time():
            return {"valid": False, "error": "This verification link has expired."}

        tx = _TRANSACTIONS.get(challenge["transactionId"])
        if not tx:
            db_tx = load_transaction(challenge["transactionId"])
            if db_tx:
                _TRANSACTIONS[challenge["transactionId"]] = db_tx
                tx = db_tx

        if not tx or tx["expiresAt"] < time.time():
            return {"valid": False, "error": "Associated session has expired."}

        if (
            not tx.get("emailVerified")
            or tx.get("isRevoked")
            or tx.get("state") in (STATE_EXPIRED, STATE_REVOKED, STATE_FAILED)
        ):
            return {"valid": False, "error": "Associated authentication gate is incomplete or invalid."}

    # Preliminary Device Context Inspection
    ua = (user_agent or "").lower()
    is_mobile = bool(any(m in ua for m in ("iphone", "ipod", "android", "mobile")))
    is_desktop = not is_mobile and any(d in ua for d in ("windows nt", "macintosh", "mac os x", "linux"))

    if is_desktop:
        record_audit(
            tx_id=challenge["transactionId"],
            user_id=challenge["userId"],
            event="MOBILE_GATE_DESKTOP_DENIED",
            status="DENIED",
            user_agent=user_agent,
        )
        return {
            "valid": True,
            "desktopDenied": True,
            "headline": "Access Denied: Mobile Verification Required.",
            "message": "This verification step requires a supported mobile device (iOS or Android).",
        }

    # Check whether the user already has a registered passkey
    user_id = challenge["userId"]
    active_passkeys = get_active_passkeys_for_user(user_id) if user_id else []
    has_registered_passkey = len(active_passkeys) > 0

    registration_options = None
    authentication_options = None

    if not has_registered_passkey:
        auth_mode = "register"
        registration_options = create_registration_options(
            user_id=user_id or "user",
            user_name=tx.get("email", "user@sentinel.ai"),
            user_display_name=tx.get("email", "Sentinel AI User"),
            challenge=challenge["webauthnChallenge"],
        )
    else:
        auth_mode = "authenticate"
        authentication_options = create_authentication_options(
            registered_credentials=active_passkeys,
            challenge=challenge["webauthnChallenge"],
        )

    return {
        "valid": True,
        "desktopDenied": False,
        "transactionId": challenge["transactionId"],
        "webauthnChallenge": challenge["webauthnChallenge"],
        "rpId": WEBAUTHN_RP_ID,
        "userId": challenge["userId"],
        "mode": auth_mode,
        "hasRegisteredPasskey": has_registered_passkey,
        "registrationOptions": registration_options,
        "authenticationOptions": authentication_options,
        "registeredCredentials": [
            {"id": p["credentialId"]} for p in active_passkeys
        ],
        "requestContext": {
            "browser": tx.get("userAgent", "Desktop Browser"),
            "requestTime": tx.get("createdAt"),
            "email": tx.get("email"),
        },
    }


def complete_mobile_registration_gate(
    payload: WebAuthnRegistrationPayload,
    user_agent: Optional[str] = None,
    ip_address: Optional[str] = None,
    reauthenticated_user_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Step 4a: Mobile WebAuthn Registration Attestation Verification.
    - First-time users (0 active passkeys) may register using Gate-1 email verification (`mobileToken`).
    - Existing users with an active passkey CANNOT enroll an additional passkey via email verification alone;
      they must prove either a freshly authenticated two-channel session OR a valid existing-passkey assertion.
    """
    token_h = hash_token(payload.mobileToken)

    with _lock:
        challenge = _CHALLENGES.get(token_h)
        if not challenge:
            db_challenge = load_challenge(token_h)
            if db_challenge:
                _CHALLENGES[token_h] = db_challenge
                challenge = db_challenge

        if not challenge:
            raise ValueError("Challenge token not found or already purged.")

        if challenge["consumedAt"] is not None:
            raise ValueError("Replay detected: Challenge has already been consumed.")

        if challenge["expiresAt"] < time.time():
            raise ValueError("WebAuthn registration challenge expired.")

        tx = _TRANSACTIONS.get(challenge["transactionId"])
        if not tx:
            db_tx = load_transaction(challenge["transactionId"])
            if db_tx:
                _TRANSACTIONS[challenge["transactionId"]] = db_tx
                tx = db_tx

        if not tx:
            raise ValueError("Associated authentication transaction not found.")

        if tx["expiresAt"] < time.time():
            raise ValueError("Associated authentication transaction has expired.")

        if not tx.get("emailVerified"):
            raise ValueError("Email verification gate has not been completed for this transaction.")

        if tx.get("isRevoked") or tx.get("state") in (STATE_EXPIRED, STATE_REVOKED, STATE_AUTHENTICATED, STATE_FAILED):
            raise ValueError("Authentication transaction is no longer valid for registration.")

        expected_challenge = challenge["webauthnChallenge"]
        user_id = challenge["userId"]
        if not user_id or (tx.get("userId") and str(user_id) != str(tx.get("userId"))):
            raise ValueError("Challenge ownership mismatch.")

    # Passkey Enrollment Protection:
    # Existing users with an active passkey must authorize additional passkeys via
    # a freshly authenticated two-channel session OR an existing verified passkey assertion.
    existing_passkeys = get_active_passkeys_for_user(user_id)
    if existing_passkeys:
        has_fresh_two_channel_auth = bool(
            reauthenticated_user_id and str(reauthenticated_user_id) == str(user_id)
        )
        has_verified_existing_passkey = False

        if not has_fresh_two_channel_auth and payload.existingPasskeyAssertion:
            assertion = payload.existingPasskeyAssertion
            existing_cred_id = str(assertion.get("id") or assertion.get("rawId") or "").strip()
            existing_dev = get_device_by_credential_id(existing_cred_id) if existing_cred_id else None
            if (
                existing_dev
                and existing_dev.get("publicKey")
                and str(existing_dev.get("userId") or "") == str(user_id)
            ):
                try:
                    verified_existing = verify_authentication(
                        credential=assertion,
                        expected_challenge=expected_challenge,
                        credential_public_key=existing_dev["publicKey"],
                        credential_current_sign_count=existing_dev.get("signCount", 0),
                        expected_rp_id=WEBAUTHN_RP_ID,
                        expected_origin=WEBAUTHN_ORIGIN,
                        require_user_verification=True,
                    )
                    update_device_sign_count(existing_cred_id, verified_existing.new_sign_count)
                    has_verified_existing_passkey = True
                except Exception as exc:
                    record_audit(
                        tx_id=challenge["transactionId"],
                        user_id=user_id,
                        event="PASSKEY_ENROLLMENT_REAUTH_FAILED",
                        status="FAILURE",
                        details={"error": str(exc)},
                        ip_address=ip_address,
                        user_agent=user_agent,
                    )
                    raise PermissionError("Existing passkey reauthentication failed.")
            else:
                record_audit(
                    tx_id=challenge["transactionId"],
                    user_id=user_id,
                    event="PASSKEY_ENROLLMENT_REAUTH_FAILED",
                    status="FAILURE",
                    details={"error": "existing_passkey_not_found_or_cross_account"},
                    ip_address=ip_address,
                    user_agent=user_agent,
                )
                raise PermissionError("Presented existing passkey does not belong to this account.")

        if not (has_fresh_two_channel_auth or has_verified_existing_passkey):
            record_audit(
                tx_id=challenge["transactionId"],
                user_id=user_id,
                event="PASSKEY_ENROLLMENT_BLOCKED_EMAIL_ONLY",
                status="DENIED",
                details={"active_passkey_count": len(existing_passkeys)},
                ip_address=ip_address,
                user_agent=user_agent,
            )
            raise PermissionError(
                "Account already has a registered passkey. Enrolling an additional passkey requires "
                "verifying an existing passkey or a freshly authenticated two-channel session."
            )

    try:
        verified_reg = verify_registration(
            credential=payload.credential,
            expected_challenge=expected_challenge,
            expected_rp_id=WEBAUTHN_RP_ID,
            expected_origin=WEBAUTHN_ORIGIN,
            require_user_verification=True,
        )
    except Exception as e:
        record_audit(
            tx_id=challenge["transactionId"],
            user_id=user_id,
            event="WEBAUTHN_REGISTRATION_FAILED",
            status="FAILURE",
            details={"error": str(e)},
            ip_address=ip_address,
            user_agent=user_agent,
        )
        raise ValueError(f"Registration verification failed: {str(e)}")

    # Store verified credential in registered_devices
    save_verified_passkey_device(
        user_id=user_id,
        device_id=payload.deviceId,
        credential_id=verified_reg.credential_id,
        public_key=verified_reg.public_key,
        sign_count=verified_reg.sign_count,
        device_name=payload.deviceName or "Mobile Platform Authenticator",
        platform=payload.platform or "Mobile",
    )

    # Atomic consumption of challenge & completion of Gate 2
    now = time.time()
    with _lock:
        challenge["consumedAt"] = now
        tx["mobileVerified"] = True
        tx["biometricVerified"] = True
        tx["state"] = STATE_AUTHENTICATED

    try:
        save_challenge(challenge)
        save_transaction(tx)
    except Exception as db_err:
        logger.error(f"Database error saving registration verification: {db_err}", exc_info=True)
        raise ValueError(f"Database error saving registration verification: {str(db_err)}")

    record_audit(
        tx_id=challenge["transactionId"],
        user_id=user_id,
        event="GATE_TWO_MOBILE_REGISTRATION_VERIFIED",
        status="SUCCESS",
        details={
            "credential_id": verified_reg.credential_id,
            "user_verified": verified_reg.user_verified,
        },
        ip_address=ip_address,
        user_agent=user_agent,
    )

    return {
        "success": True,
        "transactionId": challenge["transactionId"],
        "state": STATE_AUTHENTICATED,
        "credentialId": verified_reg.credential_id,
        "message": "Mobile biometric passkey registered and session authorized. You may return to your computer.",
    }


def complete_mobile_biometric_gate(
    payload: WebAuthnVerificationPayload,
    user_agent: Optional[str] = None,
    ip_address: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Step 4: Mobile WebAuthn Assertion Verification.
    Cryptographically verifies assertion, atomically consumes challenge,
    updates sign counter, and signals cross-device completion of Gate 2.
    """
    token_h = hash_token(payload.mobileToken)

    with _lock:
        challenge = _CHALLENGES.get(token_h)
        if not challenge:
            db_challenge = load_challenge(token_h)
            if db_challenge:
                _CHALLENGES[token_h] = db_challenge
                challenge = db_challenge

        if not challenge:
            raise ValueError("Challenge token not found or already purged.")

        if challenge["consumedAt"] is not None:
            raise ValueError("Replay detected: Challenge has already been consumed.")

        if challenge["expiresAt"] < time.time():
            raise ValueError("WebAuthn challenge expired.")

        tx = _TRANSACTIONS.get(challenge["transactionId"])
        if not tx:
            db_tx = load_transaction(challenge["transactionId"])
            if db_tx:
                _TRANSACTIONS[challenge["transactionId"]] = db_tx
                tx = db_tx

        if not tx:
            raise ValueError("Associated authentication transaction not found.")

        if tx["expiresAt"] < time.time():
            raise ValueError("Associated authentication transaction has expired.")

        if not tx.get("emailVerified"):
            raise ValueError("Email verification gate has not been completed for this transaction.")

        if tx.get("isRevoked") or tx.get("state") in (STATE_EXPIRED, STATE_REVOKED, STATE_AUTHENTICATED, STATE_FAILED):
            raise ValueError("Authentication transaction is no longer valid for biometric verification.")

        expected_challenge = challenge["webauthnChallenge"]
        challenge_user_id = challenge.get("userId") or tx.get("userId")

    if not challenge_user_id:
        raise ValueError("Associated user identity missing from challenge.")

    # Retrieve registered passkey and strictly enforce ownership + cryptographic verification
    stored_device = get_device_by_credential_id(payload.credentialId)
    if not stored_device or not stored_device.get("publicKey"):
        record_audit(
            tx_id=challenge["transactionId"],
            user_id=challenge_user_id,
            event="WEBAUTHN_ASSERTION_FAILED",
            status="FAILURE",
            details={"error": "unregistered_credential"},
            ip_address=ip_address,
            user_agent=user_agent,
        )
        raise ValueError("Unregistered or inactive passkey credential.")

    if str(stored_device.get("userId") or "") != str(challenge_user_id):
        record_audit(
            tx_id=challenge["transactionId"],
            user_id=challenge_user_id,
            event="WEBAUTHN_ASSERTION_FAILED",
            status="FAILURE",
            details={"error": "cross_account_credential_rejected"},
            ip_address=ip_address,
            user_agent=user_agent,
        )
        raise ValueError("Presented passkey credential does not belong to this account.")

    cred_obj = payload.credential
    if not cred_obj:
        cred_obj = {
            "id": payload.credentialId,
            "rawId": payload.credentialId,
            "type": "public-key",
            "response": {
                "clientDataJSON": payload.clientDataJSON,
                "authenticatorData": payload.authenticatorData,
                "signature": payload.signature,
            },
        }

    try:
        verified_auth = verify_authentication(
            credential=cred_obj,
            expected_challenge=expected_challenge,
            credential_public_key=stored_device["publicKey"],
            credential_current_sign_count=stored_device.get("signCount", 0),
            expected_rp_id=WEBAUTHN_RP_ID,
            expected_origin=WEBAUTHN_ORIGIN,
            require_user_verification=True,
        )
        user_verified = verified_auth.user_verified
        update_device_sign_count(payload.credentialId, verified_auth.new_sign_count)
    except Exception as e:
        record_audit(
            tx_id=challenge["transactionId"],
            user_id=challenge_user_id,
            event="WEBAUTHN_ASSERTION_FAILED",
            status="FAILURE",
            details={"error": str(e)},
            ip_address=ip_address,
            user_agent=user_agent,
        )
        raise ValueError(f"WebAuthn assertion verification failed: {str(e)}")

    # Atomic consumption of challenge & completion of Gate 2
    now = time.time()
    with _lock:
        challenge["consumedAt"] = now
        tx["mobileVerified"] = True
        tx["biometricVerified"] = True
        tx["state"] = STATE_AUTHENTICATED

    try:
        save_challenge(challenge)
        save_transaction(tx)
    except Exception as db_err:
        logger.error(f"Database error saving biometric verification: {db_err}", exc_info=True)
        raise ValueError(f"Database error saving biometric verification: {str(db_err)}")

    record_audit(
        tx_id=challenge["transactionId"],
        user_id=challenge["userId"],
        event="GATE_TWO_MOBILE_BIOMETRIC_VERIFIED",
        status="SUCCESS",
        details={"user_verified": user_verified},
        ip_address=ip_address,
        user_agent=user_agent,
    )

    return {
        "success": True,
        "transactionId": challenge["transactionId"],
        "state": STATE_AUTHENTICATED,
        "message": "Mobile biometric authorization complete. You may return to your computer.",
    }


def finalize_computer_session(
    transaction_id: str,
    user_agent: Optional[str] = None,
    ip_address: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Step 5: Computer Browser Session Establishment.
    Atomically claims the transaction in persistent storage (PostgreSQL/SQLite)
    so concurrent requests or independent workers cannot finalize it twice.
    """
    tx = load_transaction(transaction_id)
    if not tx:
        with _lock:
            tx = _TRANSACTIONS.get(transaction_id)

    if not tx:
        raise ValueError("Transaction not found.")

    if tx["expiresAt"] < time.time():
        with _lock:
            if transaction_id in _TRANSACTIONS:
                _TRANSACTIONS[transaction_id]["state"] = STATE_EXPIRED
        raise ValueError("Authentication transaction has expired.")

    if not (tx["emailVerified"] and tx["mobileVerified"] and tx["biometricVerified"]):
        raise ValueError("Cannot establish session: Incomplete two-channel verification gates.")

    if tx.get("isRevoked") or tx.get("state") != STATE_AUTHENTICATED:
        raise ValueError("Cannot establish session: Invalid or revoked transaction state.")

    if tx.get("biometricStatus") == "session_finalized":
        raise ValueError("Authentication transaction has already been finalized.")

    # Atomic single-use DB claim serialized across workers by row-level lock
    try:
        consumed_tx = consume_authenticated_transaction_for_finalization(
            transaction_id,
            user_agent=user_agent,
            ip_address=ip_address,
        )
    except Exception as db_err:
        logger.error(f"Database error finalizing session: {db_err}", exc_info=True)
        raise ValueError(f"Database error updating finalized session: {str(db_err)}")

    if not consumed_tx:
        latest_tx = load_transaction(transaction_id)
        if not latest_tx:
            raise ValueError("Transaction not found.")
        if latest_tx["expiresAt"] < time.time():
            raise ValueError("Authentication transaction has expired.")
        if latest_tx.get("biometricStatus") == "session_finalized":
            raise ValueError("Authentication transaction has already been finalized.")
        raise ValueError("Cannot establish session: Incomplete or invalid transaction state.")

    user_id = consumed_tx["userId"]
    email = consumed_tx["email"]
    phone = consumed_tx["phoneNumber"]

    session_id = f"sess_{secrets.token_hex(16)}"
    token = issue_cyclops_session_jwt(
        user_id=user_id,
        session_id=session_id,
        transaction_id=transaction_id,
        email=email,
        phone_number=phone,
        security_tier=2,
        ttl_seconds=86400 * 7,
    )

    with _lock:
        _TRANSACTIONS[transaction_id] = consumed_tx
        _ACTIVE_SESSIONS[session_id] = {
            "sessionId": session_id,
            "userId": user_id,
            "email": email,
            "phoneNumber": phone,
            "createdAt": time.time(),
            "expiresAt": time.time() + 86400 * 7,
            "userAgent": user_agent,
            "ipAddress": ip_address,
            "isRevoked": False,
        }

    record_audit(
        tx_id=transaction_id,
        user_id=user_id,
        event="SESSION_ESTABLISHED",
        status="SUCCESS",
        details={"session_id": session_id},
        ip_address=ip_address,
        user_agent=user_agent,
    )

    # Look up user profile to determine display_name, full_name, onboarding_completed
    user_prof = get_user_profile_by_user_id(user_id) or {}
    display_name = user_prof.get("displayName") or user_prof.get("fullName") or email.split("@")[0]
    onboarding_completed = bool(user_prof.get("onboardingCompleted", False))
    avatar_url = user_prof.get("profilePictureUrl") or None

    return {
        "success": True,
        "sessionToken": token,
        "user": {
            "id": user_id,
            "email": email,
            "phoneNumber": phone,
            "displayName": display_name,
            "avatarUrl": avatar_url,
            "securityTier": 2,
            "onboardingCompleted": onboarding_completed,
        },
        "onboardingCompleted": onboarding_completed,
    }


def get_transaction_status(transaction_id: str) -> Dict[str, Any]:
    """Retrieve authoritative transaction status for cross-device waiting client."""
    with _lock:
        tx = _TRANSACTIONS.get(transaction_id)
        if not tx:
            db_tx = load_transaction(transaction_id)
            if db_tx:
                _TRANSACTIONS[transaction_id] = db_tx
                tx = db_tx

        if not tx:
            return {"exists": False, "state": STATE_EXPIRED}

        now = time.time()
        if tx["expiresAt"] <= now:
            tx["state"] = STATE_EXPIRED

        return {
            "exists": True,
            "transactionId": tx["id"],
            "state": tx["state"],
            "emailVerified": tx["emailVerified"],
            "mobileVerified": tx["mobileVerified"],
            "biometricVerified": tx["biometricVerified"],
            "whatsappDeliveryStatus": tx.get("whatsappDeliveryStatus", "unconfigured"),
            "whatsappConfigured": tx.get("whatsappConfigured", False),
            "whatsappError": tx.get("whatsappError"),
            "pushDeliveryStatus": tx.get("pushDeliveryStatus", "no_registered_devices"),
            "pushSentCount": tx.get("pushSentCount", 0),
            "mobileVerificationUrl": tx.get("mobileVerificationUrl"),
            "userAgent": tx.get("userAgent"),
            "createdAt": tx.get("createdAt"),
            "expiresAt": tx["expiresAt"],
            "serverTime": now,
            "secondsRemaining": (
                0
                if tx["state"] in (STATE_EXPIRED, STATE_REVOKED, STATE_FAILED)
                else max(0, int(math.ceil(tx["expiresAt"] - now)))
            ),
        }


def revoke_session(session_id: Optional[str] = None, token: Optional[str] = None) -> bool:
    """
    Cryptographically verifies the provided session token and revokes the active
    session on the server and in persistent storage. Rejects forged/unsigned tokens.
    """
    target_id = session_id
    target_tx_id = None
    if token:
        try:
            payload = decode_cyclops_two_channel_token(token, allow_expired=True)
            target_id = target_id or payload.get("session_id")
            target_tx_id = payload.get("transaction_id")
        except Exception:
            return False

    revoked_user_id = None
    with _lock:
        if target_id and target_id in _ACTIVE_SESSIONS:
            _ACTIVE_SESSIONS[target_id]["isRevoked"] = True
            revoked_user_id = _ACTIVE_SESSIONS[target_id].get("userId")

    db_revoked = False
    if target_tx_id:
        try:
            from app import database
            db_revoked = database.revoke_auth_session(target_tx_id)
        except Exception:
            pass

    if revoked_user_id is not None or db_revoked:
        record_audit(
            tx_id=target_tx_id,
            user_id=revoked_user_id,
            event="SESSION_REVOKED",
            status="SUCCESS",
            details={"session_id": target_id},
        )
        return True
    return False


def resolve_pre_session_mobile_token(mobile_token: str) -> str:
    """
    Validates an active, unconsumed pre-session mobile challenge token (`?t=...`)
    and returns the authoritative userId bound to its email-verified transaction.
    Raises ValueError on invalid, expired, consumed, or incomplete tokens.
    """
    if not mobile_token or not isinstance(mobile_token, str) or len(mobile_token.strip()) < 16:
        raise ValueError("Missing or malformed mobile verification token.")

    token_h = hash_token(mobile_token.strip())
    now = time.time()

    with _lock:
        challenge = _CHALLENGES.get(token_h)
        if not challenge:
            db_challenge = load_challenge(token_h)
            if db_challenge:
                _CHALLENGES[token_h] = db_challenge
                challenge = db_challenge

        if not challenge:
            raise ValueError("Invalid or unknown mobile challenge token.")

        if challenge.get("consumedAt") is not None:
            raise ValueError("Mobile challenge token has already been used.")

        if float(challenge.get("expiresAt") or 0) < now:
            raise ValueError("Mobile challenge token has expired.")

        tx_id = challenge.get("transactionId")
        tx = _TRANSACTIONS.get(tx_id) if tx_id else None
        if not tx and tx_id:
            db_tx = load_transaction(tx_id)
            if db_tx:
                _TRANSACTIONS[tx_id] = db_tx
                tx = db_tx

        if not tx or float(tx.get("expiresAt") or 0) < now:
            raise ValueError("Associated authentication transaction has expired.")

        if (
            not tx.get("emailVerified")
            or tx.get("isRevoked")
            or tx.get("state") in (STATE_EXPIRED, STATE_REVOKED, STATE_FAILED)
        ):
            raise ValueError("Email verification gate is incomplete or transaction is inactive.")

        bound_user_id = str(challenge.get("userId") or tx.get("userId") or "").strip()
        if not bound_user_id:
            raise ValueError("No verified user identity bound to challenge.")
        return bound_user_id

