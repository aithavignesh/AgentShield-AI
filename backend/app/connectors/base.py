"""BaseConnector interface for external data and service integrations."""

from abc import ABC, abstractmethod
from typing import Any, Dict

from sqlalchemy.orm import Session

from app.models import IntegrationConnection, User


class BaseConnector(ABC):
    """Abstract connector contract so new services plug into AgentShield without modifying core gateway."""

    provider: str = "base"

    @abstractmethod
    def is_configured(self, db: Session, user: User) -> bool:
        """Return True only when valid credentials/configuration exist."""

    @abstractmethod
    def get_status(self, db: Session, user: User) -> Dict[str, Any]:
        """Return honest connection status, scopes, and setup instructions."""

    @abstractmethod
    def ingest_and_monitor(
        self, db: Session, user: User, **kwargs: Any
    ) -> Dict[str, Any]:
        """Fetch authorized content, classify provenance as UNTRUSTED where external, scan, and emit monitoring events."""

    @staticmethod
    def get_or_create_connection(
        db: Session,
        user: User,
        provider: str,
        display_name: str,
        default_scopes: list[str],
        default_status: str = "DISCONNECTED",
    ) -> IntegrationConnection:
        tenant_id = user.active_organization_id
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
                display_name=display_name,
                status=default_status,
                scopes=default_scopes,
                config_json={},
            )
            db.add(conn)
            db.flush()
        return conn
