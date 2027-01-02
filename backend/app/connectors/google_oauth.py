"""Google OAuth 2.0 helper for read-only Gmail and Google Drive connectors."""

from datetime import datetime, timedelta, timezone
import secrets
from typing import Any, Dict, List, Optional
from urllib.parse import urlencode

import httpx
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import decrypt_secret_json, encrypt_secret_json
from app.models import AuditLog, IntegrationConnection, User

GOOGLE_AUTH_ENDPOINT = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_ENDPOINT = "https://oauth2.googleapis.com/token"

GMAIL_READONLY_SCOPE = "https://www.googleapis.com/auth/gmail.readonly"
DRIVE_READONLY_SCOPE = "https://www.googleapis.com/auth/drive.readonly"


class GoogleOAuthService:
    """Manages OAuth 2.0 authorization URLs, token exchange, refresh, and encrypted storage."""

    @staticmethod
    def oauth_credentials_configured() -> bool:
        settings = get_settings()
        return bool(settings.GOOGLE_CLIENT_ID and settings.GOOGLE_CLIENT_SECRET)

    @classmethod
    def build_auth_url(
        cls,
        db: Session,
        *,
        user: User,
        provider: str,
        scopes: List[str],
    ) -> Dict[str, Any]:
        settings = get_settings()
        if not cls.oauth_credentials_configured():
            return {
                "configured": False,
                "status": "OAUTH_REQUIRED",
                "message": (
                    "GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET are not configured in .env. "
                    "Add OAuth credentials to enable live Google connection; simulator remains active."
                ),
            }

        tenant_id = user.active_organization_id
        state_token = f"{provider}:{secrets.token_urlsafe(24)}"
        conn = (
            db.query(IntegrationConnection)
            .filter(
                IntegrationConnection.user_id == user.id,
                IntegrationConnection.organization_id == tenant_id,
                IntegrationConnection.provider == provider,
            )
            .first()
        )
        if not conn:
            conn = IntegrationConnection(
                user_id=user.id,
                organization_id=tenant_id,
                provider=provider,
                display_name=f"Google {provider.replace('_', ' ').title()}",
                status="OAUTH_REQUIRED",
                scopes=scopes,
                config_json={"pending_state": state_token},
            )
            db.add(conn)
        else:
            cfg = dict(conn.config_json or {})
            cfg["pending_state"] = state_token
            conn.config_json = cfg
        db.commit()

        params = {
            "client_id": settings.GOOGLE_CLIENT_ID,
            "redirect_uri": settings.GOOGLE_REDIRECT_URI,
            "response_type": "code",
            "scope": " ".join(scopes),
            "access_type": "offline",
            "prompt": "consent",
            "state": state_token,
        }
        return {
            "configured": True,
            "authorization_url": f"{GOOGLE_AUTH_ENDPOINT}?{urlencode(params)}",
            "state": state_token,
            "scopes": scopes,
        }

    @classmethod
    def exchange_code(
        cls,
        db: Session,
        *,
        user: User,
        provider: str,
        code: str,
        state: Optional[str] = None,
        http_client: Optional[httpx.Client] = None,
    ) -> IntegrationConnection:
        settings = get_settings()
        if not cls.oauth_credentials_configured():
            raise ValueError("Google OAuth client credentials are not configured.")

        conn = (
            db.query(IntegrationConnection)
            .filter(
                IntegrationConnection.user_id == user.id,
                IntegrationConnection.organization_id == user.active_organization_id,
                IntegrationConnection.provider == provider,
            )
            .first()
        )
        if conn and state:
            expected_state = (conn.config_json or {}).get("pending_state")
            if expected_state and expected_state != state:
                raise ValueError("Invalid OAuth state parameter.")

        token_payload = {
            "code": code,
            "client_id": settings.GOOGLE_CLIENT_ID,
            "client_secret": settings.GOOGLE_CLIENT_SECRET,
            "redirect_uri": settings.GOOGLE_REDIRECT_URI,
            "grant_type": "authorization_code",
        }

        if http_client is not None:
            resp = http_client.post(GOOGLE_TOKEN_ENDPOINT, data=token_payload)
        else:
            with httpx.Client(timeout=15) as client:
                resp = client.post(GOOGLE_TOKEN_ENDPOINT, data=token_payload)

        resp.raise_for_status()
        tokens = resp.json()
        expires_in = int(tokens.get("expires_in", 3600))
        secret_blob = {
            "access_token": tokens["access_token"],
            "refresh_token": tokens.get("refresh_token", ""),
            "token_type": tokens.get("token_type", "Bearer"),
            "expires_at": (datetime.now(timezone.utc) + timedelta(seconds=expires_in)).isoformat(),
        }

        if not conn:
            conn = IntegrationConnection(
                user_id=user.id,
                organization_id=user.active_organization_id,
                provider=provider,
                display_name=f"Google {provider.replace('_', ' ').title()}",
                scopes=tokens.get("scope", "").split() or [],
            )
            db.add(conn)

        conn.status = "CONNECTED"
        conn.encrypted_credentials = encrypt_secret_json(secret_blob)
        cfg = dict(conn.config_json or {})
        cfg.pop("pending_state", None)
        conn.config_json = cfg

        db.add(
            AuditLog(
                event_type="OAUTH_CONNECTED",
                actor_user_id=user.id,
                organization_id=user.active_organization_id,
                decision="ALLOW",
                risk_level="LOW",
                origin_source="SYSTEM_POLICY",
                explanation=f"Connected {provider} via read-only OAuth 2.0.",
                details={"provider": provider, "scopes": conn.scopes},
            )
        )
        db.commit()
        db.refresh(conn)
        return conn

    @staticmethod
    def get_access_token(conn: IntegrationConnection) -> Optional[str]:
        creds = decrypt_secret_json(conn.encrypted_credentials)
        return creds.get("access_token")
