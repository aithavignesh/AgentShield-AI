"""Slack & Microsoft Teams Enterprise Notification Connectors."""

from typing import Any, Dict

from sqlalchemy.orm import Session

from app.connectors.base import BaseConnector
from app.core.config import get_settings
from app.models import User


class SlackConnector(BaseConnector):
    """Webhook-backed Slack connector for security alerts and approval notifications."""

    provider = "slack"

    def is_configured(self, db: Session, user: User) -> bool:
        return bool(get_settings().SLACK_WEBHOOK_URL.strip())

    def get_status(self, db: Session, user: User) -> Dict[str, Any]:
        configured = self.is_configured(db, user)
        conn = self.get_or_create_connection(
            db,
            user,
            provider=self.provider,
            display_name="Slack Security Alerts & Approvals",
            default_scopes=["incoming-webhook"],
            default_status="CONNECTED" if configured else "CREDENTIALS_REQUIRED",
        )
        conn.status = "CONNECTED" if configured else "CREDENTIALS_REQUIRED"
        return {
            "provider": self.provider,
            "display_name": conn.display_name,
            "status": conn.status,
            "oauth_required": False,
            "configured": configured,
            "scopes": conn.scopes,
            "protection_boundary": (
                "Outbound notification webhook only (safe dashboard links, zero secrets or approval tokens). "
                "Does not authorize two-way action approval without authenticated dashboard session."
            ),
            "setup_instructions": "Set SLACK_WEBHOOK_URL to deliver real-time Slack alerts.",
        }

    def ingest_and_monitor(self, db: Session, user: User, **kwargs: Any) -> Dict[str, Any]:
        return {"provider": self.provider, "configured": self.is_configured(db, user)}


class TeamsConnector(BaseConnector):
    """Webhook-backed Microsoft Teams connector for enterprise approval notifications."""

    provider = "teams"

    def is_configured(self, db: Session, user: User) -> bool:
        return bool(get_settings().TEAMS_WEBHOOK_URL.strip())

    def get_status(self, db: Session, user: User) -> Dict[str, Any]:
        configured = self.is_configured(db, user)
        conn = self.get_or_create_connection(
            db,
            user,
            provider=self.provider,
            display_name="Microsoft Teams Governance Alerts",
            default_scopes=["webhook.send"],
            default_status="CONNECTED" if configured else "CREDENTIALS_REQUIRED",
        )
        conn.status = "CONNECTED" if configured else "CREDENTIALS_REQUIRED"
        return {
            "provider": self.provider,
            "display_name": conn.display_name,
            "status": conn.status,
            "oauth_required": False,
            "configured": configured,
            "scopes": conn.scopes,
            "protection_boundary": (
                "Outbound Teams webhook alerts only; approvers must authenticate into AgentShield UI to decide."
            ),
            "setup_instructions": "Set TEAMS_WEBHOOK_URL to deliver real-time Teams alerts.",
        }

    def ingest_and_monitor(self, db: Session, user: User, **kwargs: Any) -> Dict[str, Any]:
        return {"provider": self.provider, "configured": self.is_configured(db, user)}
