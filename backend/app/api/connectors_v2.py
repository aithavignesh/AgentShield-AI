"""Connected Services v2 REST APIs: Gmail, Google Drive, Web Content (SSRF-safe), Custom API."""

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.connectors.cloud_storage import CloudStorageConnector
from app.connectors.custom_api import CustomAPIConnector
from app.connectors.github import GitHubConnector
from app.connectors.gmail import GmailConnector
from app.connectors.google_drive import GoogleDriveConnector
from app.connectors.google_oauth import (
    DRIVE_READONLY_SCOPE,
    GMAIL_READONLY_SCOPE,
    GoogleOAuthService,
)
from app.connectors.messaging import SlackConnector, TeamsConnector
from app.connectors.web_content import SSRFBlockedError, WebContentConnector
from app.database.session import get_db
from app.models import AuditLog, IntegrationConnection, User
from app.schemas.v2 import GoogleConnectRequest, WebFetchRequest

router = APIRouter(prefix="/api/v2/connectors", tags=["Connectors v2"])


@router.get("/status")
def connectors_status(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    gmail = GmailConnector().get_status(db, current_user)
    drive = GoogleDriveConnector().get_status(db, current_user)
    web = WebContentConnector().get_status(db, current_user)
    custom = CustomAPIConnector().get_status(db, current_user)
    github = GitHubConnector().get_status(db, current_user)
    cloud = CloudStorageConnector().get_status(db, current_user)
    slack = SlackConnector().get_status(db, current_user)
    teams = TeamsConnector().get_status(db, current_user)
    db.commit()
    return {
        "items": [gmail, drive, web, custom, github, cloud, slack, teams],
        "oauth_configured": GoogleOAuthService.oauth_credentials_configured(),
    }


@router.post("/google/connect")
def connect_google_provider(
    payload: GoogleConnectRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    scopes = (
        [GMAIL_READONLY_SCOPE]
        if payload.provider == "gmail"
        else [DRIVE_READONLY_SCOPE]
    )
    return GoogleOAuthService.build_auth_url(
        db,
        user=current_user,
        provider=payload.provider,
        scopes=scopes,
    )


@router.get("/google/callback")
def google_oauth_callback(
    code: str = Query(...),
    state: str = Query(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    provider = state.split(":", 1)[0] if ":" in state else "gmail"
    try:
        conn = GoogleOAuthService.exchange_code(
            db, user=current_user, provider=provider, code=code, state=state
        )
        return {
            "provider": conn.provider,
            "status": conn.status,
            "scopes": conn.scopes,
        }
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
        ) from exc


@router.post("/{provider}/disconnect")
def disconnect_provider(
    provider: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    conn = (
        db.query(IntegrationConnection)
        .filter(
            IntegrationConnection.user_id == current_user.id,
            IntegrationConnection.organization_id == current_user.active_organization_id,
            IntegrationConnection.provider == provider,
        )
        .first()
    )
    if not conn:
        return {"provider": provider, "status": "DISCONNECTED"}

    conn.status = "DISCONNECTED"
    conn.encrypted_credentials = None
    db.add(
        AuditLog(
            organization_id=current_user.active_organization_id,
            event_type="CONNECTOR_DISCONNECTED",
            actor_user_id=current_user.id,
            decision="ALLOW",
            risk_level="LOW",
            origin_source="SYSTEM_POLICY",
            explanation=f"Disconnected integration '{provider}' and wiped stored tokens.",
            details={"provider": provider},
        )
    )
    db.commit()
    return {"provider": provider, "status": "DISCONNECTED"}


@router.post("/gmail/sync")
def sync_gmail(
    max_results: int = Query(default=5, ge=1, le=20),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    try:
        return GmailConnector().ingest_and_monitor(
            db, current_user, max_results=max_results
        )
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post("/google-drive/sync")
def sync_google_drive(
    max_files: int = Query(default=5, ge=1, le=20),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    try:
        return GoogleDriveConnector().ingest_and_monitor(
            db, current_user, max_files=max_files
        )
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post("/web/fetch")
def fetch_web_content(
    payload: WebFetchRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    try:
        return WebContentConnector().ingest_and_monitor(
            db,
            current_user,
            url=payload.url,
            session_id=payload.session_id,
        )
    except SSRFBlockedError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Failed to fetch external URL safely: {exc}",
        ) from exc


@router.post("/github/ingest")
def ingest_github(
    owner: str = Query(..., min_length=1),
    repo: str = Query(..., min_length=1),
    issue_number: int | None = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    try:
        return GitHubConnector().ingest_and_monitor(
            db, current_user, owner=owner, repo=repo, issue_number=issue_number
        )
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=f"GitHub API error: {exc}") from exc
