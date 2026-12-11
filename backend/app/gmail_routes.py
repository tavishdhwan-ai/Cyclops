"""
FastAPI Router for Cyclops Gmail OAuth 2.0 Integration, Connection Management,
and Resumable Historical Mailbox Metadata Ingestion.
All endpoints enforce verified two-channel Cyclops session identity.
"""
from typing import Optional
from fastapi import APIRouter, Depends, Header, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from app.gmail_service import (
    CyclopsSessionContext,
    GmailIntegrationError,
    get_verified_cyclops_session,
    get_gmail_connection_status,
    start_gmail_oauth,
    process_gmail_oauth_callback,
    verify_gmail_connection,
    disconnect_gmail_connection,
)
from app import gmail_ingestion_engine
from app import ptg_engine

def _set_no_store_headers(response: Response) -> None:
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
    response.headers["Pragma"] = "no-cache"


router = APIRouter(
    prefix="/api/integrations/gmail",
    tags=["Gmail Integration"],
    dependencies=[Depends(_set_no_store_headers)],
)


class GmailStartRequest(BaseModel):
    action: str = "connect"
    privacyConsentAccepted: bool = False


class GmailCallbackRequest(BaseModel):
    state: Optional[str] = None
    code: Optional[str] = None
    error: Optional[str] = None


class IngestionConsentRequest(BaseModel):
    accept: bool = False
    withdraw: bool = False
    deleteExistingData: bool = False
    fullMailboxConfirmed: bool = False


class IngestionStartRequest(BaseModel):
    fullMailboxConfirmed: bool = False


class PtgConsentRequest(BaseModel):
    accept: bool = False
    withdraw: bool = False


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


@router.get("/status")
async def gmail_status_endpoint(
    session: CyclopsSessionContext = Depends(get_verified_cyclops_session),
):
    """Returns current Gmail connection status from local DB without calling Google APIs."""
    return get_gmail_connection_status(session)


@router.post("/start")
async def gmail_start_endpoint(
    payload: GmailStartRequest,
    request: Request,
    user_agent: Optional[str] = Header(None, alias="User-Agent"),
    session: CyclopsSessionContext = Depends(get_verified_cyclops_session),
):
    """Initiates server-side Google OAuth 2.0 + PKCE flow for connecting Gmail."""
    ip_address = request.client.host if request.client else None
    try:
        return start_gmail_oauth(
            user_ctx=session,
            action=payload.action,
            privacy_consent_accepted=payload.privacyConsentAccepted,
            ip_address=ip_address,
            user_agent=user_agent,
        )
    except GmailIntegrationError as exc:
        return _error_response(exc)


@router.post("/reconnect")
async def gmail_reconnect_endpoint(
    payload: GmailStartRequest,
    request: Request,
    user_agent: Optional[str] = Header(None, alias="User-Agent"),
    session: CyclopsSessionContext = Depends(get_verified_cyclops_session),
):
    """Initiates server-side Google OAuth 2.0 + PKCE flow specifically to reauthorise an existing connection."""
    ip_address = request.client.host if request.client else None
    try:
        return start_gmail_oauth(
            user_ctx=session,
            action="reconnect",
            privacy_consent_accepted=payload.privacyConsentAccepted,
            ip_address=ip_address,
            user_agent=user_agent,
        )
    except GmailIntegrationError as exc:
        return _error_response(exc)


@router.post("/callback")
async def gmail_callback_endpoint(
    payload: GmailCallbackRequest,
    request: Request,
    user_agent: Optional[str] = Header(None, alias="User-Agent"),
    session: CyclopsSessionContext = Depends(get_verified_cyclops_session),
):
    """
    Processes OAuth callback forwarded by Next.js server route.
    Validates session, state ownership, replay protection, exchanges code, verifies profile, and persists encrypted credentials.
    """
    ip_address = request.client.host if request.client else None
    try:
        return await process_gmail_oauth_callback(
            user_ctx=session,
            state=payload.state,
            code=payload.code,
            oauth_error=payload.error,
            ip_address=ip_address,
            user_agent=user_agent,
        )
    except GmailIntegrationError as exc:
        return _error_response(exc)


@router.post("/verify")
async def gmail_verify_endpoint(
    request: Request,
    user_agent: Optional[str] = Header(None, alias="User-Agent"),
    session: CyclopsSessionContext = Depends(get_verified_cyclops_session),
):
    """Explicitly verifies the live Gmail connection using the read-only Gmail profile endpoint."""
    ip_address = request.client.host if request.client else None
    try:
        return await verify_gmail_connection(
            user_ctx=session,
            ip_address=ip_address,
            user_agent=user_agent,
        )
    except GmailIntegrationError as exc:
        return _error_response(exc)


@router.post("/disconnect")
@router.delete("")
async def gmail_disconnect_endpoint(
    request: Request,
    user_agent: Optional[str] = Header(None, alias="User-Agent"),
    session: CyclopsSessionContext = Depends(get_verified_cyclops_session),
):
    """Disconnects Gmail, cancels/purges ingestion metadata, revokes Google OAuth token, and deletes local credentials."""
    ip_address = request.client.host if request.client else None
    try:
        return await disconnect_gmail_connection(
            user_ctx=session,
            ip_address=ip_address,
            user_agent=user_agent,
        )
    except GmailIntegrationError as exc:
        return _error_response(exc)


# ==============================================================================
# Resumable Historical Mailbox Metadata Ingestion Endpoints
# ==============================================================================


@router.get("/ingestion/status")
async def gmail_ingestion_status_endpoint(
    session: CyclopsSessionContext = Depends(get_verified_cyclops_session),
):
    """Returns metadata-ingestion config, consent state, and latest job checkpoints (no raw metadata)."""
    return gmail_ingestion_engine.get_ingestion_status(session)


@router.post("/ingestion/consent")
async def gmail_ingestion_consent_endpoint(
    payload: IngestionConsentRequest,
    request: Request,
    user_agent: Optional[str] = Header(None, alias="User-Agent"),
    session: CyclopsSessionContext = Depends(get_verified_cyclops_session),
):
    """Records or withdraws separate explicit mailbox metadata analysis consent."""
    ip_address = request.client.host if request.client else None
    try:
        return gmail_ingestion_engine.record_or_withdraw_consent(
            session,
            accept=payload.accept,
            withdraw=payload.withdraw,
            delete_existing_data=payload.deleteExistingData,
            full_mailbox_confirmed=payload.fullMailboxConfirmed,
            ip_address=ip_address,
            user_agent=user_agent,
        )
    except GmailIntegrationError as exc:
        return _error_response(exc)


@router.post("/ingestion/start")
async def gmail_ingestion_start_endpoint(
    payload: IngestionStartRequest,
    request: Request,
    user_agent: Optional[str] = Header(None, alias="User-Agent"),
    session: CyclopsSessionContext = Depends(get_verified_cyclops_session),
):
    """Creates or re-queues a resumable metadata-only ingestion job after verifying consent."""
    ip_address = request.client.host if request.client else None
    try:
        return gmail_ingestion_engine.start_ingestion_job(
            session,
            full_mailbox_confirmed=payload.fullMailboxConfirmed,
            ip_address=ip_address,
            user_agent=user_agent,
        )
    except GmailIntegrationError as exc:
        return _error_response(exc)


@router.post("/ingestion/step")
async def gmail_ingestion_step_endpoint(
    session: CyclopsSessionContext = Depends(get_verified_cyclops_session),
):
    """Executes one bounded, lease-fenced metadata ingestion batch (<=10s, <=20 messages)."""
    try:
        return await gmail_ingestion_engine.run_bounded_ingestion_step(session)
    except GmailIntegrationError as exc:
        return _error_response(exc)


@router.post("/ingestion/pause")
async def gmail_ingestion_pause_endpoint(
    session: CyclopsSessionContext = Depends(get_verified_cyclops_session),
):
    """Pauses the active ingestion job and fences active worker leases."""
    try:
        return gmail_ingestion_engine.pause_ingestion_job(session)
    except GmailIntegrationError as exc:
        return _error_response(exc)


@router.post("/ingestion/resume")
async def gmail_ingestion_resume_endpoint(
    session: CyclopsSessionContext = Depends(get_verified_cyclops_session),
):
    """Resumes a paused/interrupted/rate-limited job after re-verifying consent and connection."""
    try:
        return gmail_ingestion_engine.resume_ingestion_job(session)
    except GmailIntegrationError as exc:
        return _error_response(exc)


@router.post("/ingestion/cancel")
async def gmail_ingestion_cancel_endpoint(
    session: CyclopsSessionContext = Depends(get_verified_cyclops_session),
):
    """Cancels the active ingestion job and invalidates active worker leases."""
    try:
        return gmail_ingestion_engine.cancel_ingestion_job(session)
    except GmailIntegrationError as exc:
        return _error_response(exc)


@router.delete("/ingestion/data")
async def gmail_ingestion_delete_data_endpoint(
    request: Request,
    user_agent: Optional[str] = Header(None, alias="User-Agent"),
    session: CyclopsSessionContext = Depends(get_verified_cyclops_session),
):
    """Deletes all imported metadata & checkpoints while preserving Gmail OAuth connection."""
    ip_address = request.client.host if request.client else None
    try:
        return gmail_ingestion_engine.delete_imported_gmail_data(
            session,
            ip_address=ip_address,
            user_agent=user_agent,
        )
    except GmailIntegrationError as exc:
        return _error_response(exc)


@router.get("/trust-graph/status")
async def ptg_status_endpoint(
    session: CyclopsSessionContext = Depends(get_verified_cyclops_session),
):
    """Returns Personal Trust Graph feature flag, consent, generation, and job status."""
    try:
        return ptg_engine.get_ptg_status(session)
    except GmailIntegrationError as exc:
        return _error_response(exc)


@router.post("/trust-graph/consent")
async def ptg_consent_endpoint(
    body: PtgConsentRequest,
    request: Request,
    user_agent: Optional[str] = Header(None, alias="User-Agent"),
    session: CyclopsSessionContext = Depends(get_verified_cyclops_session),
):
    """Grants or withdraws explicit Personal Trust Graph construction consent."""
    ip_address = request.client.host if request.client else None
    try:
        return ptg_engine.record_or_withdraw_ptg_consent(
            session,
            accept=body.accept,
            withdraw=body.withdraw,
            ip_address=ip_address,
            user_agent=user_agent,
        )
    except GmailIntegrationError as exc:
        return _error_response(exc)


@router.post("/trust-graph/start")
async def ptg_start_endpoint(
    request: Request,
    user_agent: Optional[str] = Header(None, alias="User-Agent"),
    session: CyclopsSessionContext = Depends(get_verified_cyclops_session),
):
    """Starts a new generation-versioned Personal Trust Graph build job."""
    ip_address = request.client.host if request.client else None
    try:
        return ptg_engine.start_ptg_build(session, ip_address=ip_address, user_agent=user_agent)
    except GmailIntegrationError as exc:
        return _error_response(exc)


@router.post("/trust-graph/step")
async def ptg_step_endpoint(
    session: CyclopsSessionContext = Depends(get_verified_cyclops_session),
):
    """Executes one bounded, resumable Personal Trust Graph construction step."""
    try:
        return await ptg_engine.run_bounded_ptg_step(session)
    except GmailIntegrationError as exc:
        return _error_response(exc)


@router.post("/trust-graph/pause")
async def ptg_pause_endpoint(
    session: CyclopsSessionContext = Depends(get_verified_cyclops_session),
):
    try:
        return ptg_engine.control_ptg_job(session, action="pause")
    except GmailIntegrationError as exc:
        return _error_response(exc)


@router.post("/trust-graph/resume")
async def ptg_resume_endpoint(
    session: CyclopsSessionContext = Depends(get_verified_cyclops_session),
):
    try:
        return ptg_engine.control_ptg_job(session, action="resume")
    except GmailIntegrationError as exc:
        return _error_response(exc)


@router.post("/trust-graph/cancel")
async def ptg_cancel_endpoint(
    session: CyclopsSessionContext = Depends(get_verified_cyclops_session),
):
    try:
        return ptg_engine.control_ptg_job(session, action="cancel")
    except GmailIntegrationError as exc:
        return _error_response(exc)


@router.get("/trust-graph/graph")
async def ptg_graph_view_endpoint(
    search: Optional[str] = None,
    nodeType: Optional[str] = None,
    limit: int = 40,
    session: CyclopsSessionContext = Depends(get_verified_cyclops_session),
):
    """Returns bounded nodes and edges for the active ready graph generation."""
    try:
        return ptg_engine.get_ptg_graph_view(session, search=search, node_type=nodeType, limit=limit)
    except GmailIntegrationError as exc:
        return _error_response(exc)


@router.get("/trust-graph/node/{node_id}")
async def ptg_node_detail_endpoint(
    node_id: str,
    session: CyclopsSessionContext = Depends(get_verified_cyclops_session),
):
    """Returns decrypted node details, statistics, and connected neighbours."""
    try:
        return ptg_engine.get_ptg_node_detail(session, node_id)
    except GmailIntegrationError as exc:
        return _error_response(exc)


@router.delete("/trust-graph/data")
async def ptg_delete_data_endpoint(
    session: CyclopsSessionContext = Depends(get_verified_cyclops_session),
):
    """Fences active workers and deletes all Personal Trust Graph nodes, edges, and generations."""
    try:
        return ptg_engine.delete_ptg_data(session)
    except GmailIntegrationError as exc:
        return _error_response(exc)
