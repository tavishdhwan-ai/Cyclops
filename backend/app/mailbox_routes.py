"""
FastAPI Router for Cyclops Universal Mailbox Connector (`/api/integrations/mailboxes`).

Enforces verified two-channel Cyclops session identity and `Cache-Control: no-store`
on every endpoint.
"""
from typing import Optional
from fastapi import APIRouter, Depends, Header, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from app import mailbox_service
from app.gmail_service import (
    CyclopsSessionContext,
    GmailIntegrationError,
    get_verified_cyclops_session,
)


def _set_no_store_headers(response: Response) -> None:
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
    response.headers["Pragma"] = "no-cache"


router = APIRouter(
    prefix="/api/integrations/mailboxes",
    tags=["Universal Mailbox Connector"],
    dependencies=[Depends(_set_no_store_headers)],
)


class DiscoverRequest(BaseModel):
    emailAddress: str


class ConnectMailboxRequest(BaseModel):
    emailAddress: str
    provider: Optional[str] = None
    action: str = "connect"
    privacyConsentAccepted: bool = False
    orgAuthorized: bool = False
    imapHost: Optional[str] = None
    imapPort: int = 993
    imapSecret: Optional[str] = None
    authMethod: str = "app_password"


def _error_response(exc: GmailIntegrationError) -> JSONResponse:
    return JSONResponse(
        status_code=exc.http_status,
        headers={
            "Cache-Control": "no-store, no-cache, must-revalidate, private",
            "Pragma": "no-cache",
        },
        content={
            "success": False,
            "error": exc.code,
            "code": exc.code,
            "message": exc.message,
            "detail": exc.message,
            "reauthRequired": exc.reauth_required,
        },
    )


@router.get("")
async def list_mailboxes_endpoint(
    session: CyclopsSessionContext = Depends(get_verified_cyclops_session),
):
    return mailbox_service.list_user_mailboxes(session)


@router.post("/discover")
async def discover_provider_endpoint(
    body: DiscoverRequest,
    session: CyclopsSessionContext = Depends(get_verified_cyclops_session),
):
    try:
        return mailbox_service.discover_provider(body.emailAddress)
    except ValueError as exc:
        return _error_response(GmailIntegrationError("invalid_email", str(exc), http_status=400))


@router.post("/connect")
async def connect_mailbox_endpoint(
    body: ConnectMailboxRequest,
    request: Request,
    user_agent: Optional[str] = Header(None, alias="User-Agent"),
    session: CyclopsSessionContext = Depends(get_verified_cyclops_session),
):
    ip_address = request.client.host if request.client else None
    try:
        return mailbox_service.start_universal_connection(
            session,
            email_address=body.emailAddress,
            provider=body.provider,
            action=body.action,
            privacy_consent_accepted=body.privacyConsentAccepted,
            org_authorized=body.orgAuthorized,
            imap_host=body.imapHost,
            imap_port=body.imapPort,
            imap_secret=body.imapSecret,
            auth_method=body.authMethod,
            ip_address=ip_address,
            user_agent=user_agent,
        )
    except GmailIntegrationError as exc:
        return _error_response(exc)


@router.post("/{connection_id}/disconnect")
async def disconnect_mailbox_endpoint(
    connection_id: str,
    request: Request,
    user_agent: Optional[str] = Header(None, alias="User-Agent"),
    session: CyclopsSessionContext = Depends(get_verified_cyclops_session),
):
    ip_address = request.client.host if request.client else None
    try:
        return await mailbox_service.disconnect_universal_mailbox(
            session,
            connection_id,
            ip_address=ip_address,
            user_agent=user_agent,
        )
    except GmailIntegrationError as exc:
        return _error_response(exc)

