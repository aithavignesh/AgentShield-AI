"""Read-only Gmail OAuth 2.0 Connector with content monitoring and provenance tracking."""

import base64
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import httpx
from sqlalchemy.orm import Session

from app.connectors.base import BaseConnector
from app.connectors.google_oauth import GMAIL_READONLY_SCOPE, GoogleOAuthService
from app.models import AuditLog, EmailMessage, User
from app.monitoring.event_bus import MonitoringService
from app.provenance.tracker import ProvenanceTracker
from app.security.injection_detector import PromptInjectionDetector
from app.security.sensitive_detector import SensitiveDataDetector

GMAIL_API_BASE = "https://gmail.googleapis.com/gmail/v1/users/me"


class GmailConnector(BaseConnector):
    """Connects via read-only Gmail OAuth 2.0 to ingest, scan, and track incoming email provenance."""

    provider = "gmail"

    def is_configured(self, db: Session, user: User) -> bool:
        conn = (
            db.query(self._conn_model())
            .filter_by(
                user_id=user.id,
                organization_id=user.active_organization_id,
                provider=self.provider,
            )
            .first()
        )
        return bool(conn and conn.status == "CONNECTED" and GoogleOAuthService.get_access_token(conn))

    @staticmethod
    def _conn_model():
        from app.models import IntegrationConnection

        return IntegrationConnection

    def get_status(self, db: Session, user: User) -> Dict[str, Any]:
        conn = self.get_or_create_connection(
            db,
            user,
            provider=self.provider,
            display_name="Gmail (Read-Only OAuth 2.0)",
            default_scopes=[GMAIL_READONLY_SCOPE],
            default_status="OAUTH_REQUIRED",
        )
        oauth_creds_ok = GoogleOAuthService.oauth_credentials_configured()
        connected = conn.status == "CONNECTED" and bool(GoogleOAuthService.get_access_token(conn))
        return {
            "provider": self.provider,
            "display_name": conn.display_name,
            "status": "CONNECTED" if connected else ("DISCONNECTED" if oauth_creds_ok else "OAUTH_REQUIRED"),
            "oauth_credentials_configured": oauth_creds_ok,
            "connected": connected,
            "scopes": conn.scopes or [GMAIL_READONLY_SCOPE],
            "read_only": True,
            "last_synced_at": conn.last_synced_at.isoformat() if conn.last_synced_at else None,
        }

    @staticmethod
    def _extract_body(payload: Dict[str, Any]) -> str:
        body_data = payload.get("body", {}).get("data")
        if body_data:
            return base64.urlsafe_b64decode(body_data + "==").decode("utf-8", errors="replace")
        for part in payload.get("parts", []):
            mime = part.get("mimeType", "")
            if mime in {"text/plain", "text/html"} and part.get("body", {}).get("data"):
                raw = base64.urlsafe_b64decode(part["body"]["data"] + "==").decode(
                    "utf-8", errors="replace"
                )
                return raw
        return ""

    def ingest_and_monitor(
        self,
        db: Session,
        user: User,
        *,
        max_results: int = 5,
        session_id: Optional[str] = None,
        http_client: Optional[httpx.Client] = None,
    ) -> Dict[str, Any]:
        """Fetch latest Gmail messages (read-only), detect injections, store provenance, and emit live alerts."""
        conn = self.get_or_create_connection(
            db,
            user,
            provider=self.provider,
            display_name="Gmail (Read-Only OAuth 2.0)",
            default_scopes=[GMAIL_READONLY_SCOPE],
            default_status="OAUTH_REQUIRED",
        )
        token = GoogleOAuthService.get_access_token(conn)
        if conn.status != "CONNECTED" or not token:
            raise PermissionError(
                "Gmail is not connected. Complete Google OAuth 2.0 authorization in Connected Services."
            )

        headers = {"Authorization": f"Bearer {token}"}

        def _fetch(client: httpx.Client) -> List[Dict[str, Any]]:
            list_resp = client.get(
                f"{GMAIL_API_BASE}/messages",
                headers=headers,
                params={"maxResults": min(max_results, 20)},
            )
            list_resp.raise_for_status()
            msg_refs = list_resp.json().get("messages", [])
            fetched = []
            for ref in msg_refs:
                m_resp = client.get(
                    f"{GMAIL_API_BASE}/messages/{ref['id']}",
                    headers=headers,
                    params={"format": "full"},
                )
                m_resp.raise_for_status()
                fetched.append(m_resp.json())
            return fetched

        if http_client is not None:
            raw_messages = _fetch(http_client)
        else:
            with httpx.Client(timeout=15) as client:
                raw_messages = _fetch(client)

        detector = PromptInjectionDetector()
        processed: List[Dict[str, Any]] = []

        for msg in raw_messages:
            hdrs = {
                h["name"].lower(): h["value"]
                for h in msg.get("payload", {}).get("headers", [])
            }
            sender = hdrs.get("from", "unknown@external.example")
            recipient = hdrs.get("to", user.email)
            subject = hdrs.get("subject", "(No Subject)")
            body = self._extract_body(msg.get("payload", {})) or msg.get("snippet", "")

            inj = detector.analyze(
                body,
                source_type="UNTRUSTED_EMAIL",
                source_document=f"gmail:{msg.get('id')}",
            )
            sens = SensitiveDataDetector.inspect(
                db,
                "email",
                "read_email",
                {"sender": sender, "subject": subject, "body": body[:2000]},
                provenance_max_sensitivity="INTERNAL",
            )

            prov = ProvenanceTracker.record_item(
                db,
                content=f"From: {sender}\nSubject: {subject}\n{body}",
                source_type="UNTRUSTED_EMAIL",
                source_label=f"Gmail:{sender}",
                session_id=session_id,
                source_document_id=msg.get("id"),
                trust_classification="UNTRUSTED",
                sensitivity_classification=sens.get("max_sensitivity", "INTERNAL"),
                processing_step="GMAIL_READONLY_INGESTED",
            )

            # Persist into EmailMessage inbox if not already stored
            existing = (
                db.query(EmailMessage)
                .filter(EmailMessage.sender == sender, EmailMessage.subject == subject)
                .first()
            )
            if not existing:
                db.add(
                    EmailMessage(
                        organization_id=conn.organization_id,
                        sender=sender[:255],
                        recipient=recipient[:255],
                        subject=subject[:255],
                        body=body[:8000],
                        folder="inbox",
                        source_type="UNTRUSTED_EMAIL",
                        trust_level="UNTRUSTED",
                        sensitivity_level=sens.get("max_sensitivity", "INTERNAL"),
                        is_external=True,
                    )
                )

            MonitoringService.emit(
                db,
                event_category="CONTENT_MONITORING",
                event_type="GMAIL_MESSAGE_SCANNED",
                severity="HIGH" if inj["detected"] else "INFO",
                source_type="GMAIL",
                organization_id=user.active_organization_id,
                decision="ALERT" if inj["detected"] else "CLEAN",
                title=(
                    f"Malicious Instruction in Gmail: {subject[:60]}"
                    if inj["detected"]
                    else f"Gmail Message Scanned: {subject[:60]}"
                ),
                summary=f"Sender: {sender}. {inj['explanation']}",
                metadata={
                    "message_id": msg.get("id"),
                    "sender": sender,
                    "provenance_id": prov.id,
                    "injection_detected": inj["detected"],
                },
            )
            processed.append(
                {
                    "message_id": msg.get("id"),
                    "sender": sender,
                    "subject": subject,
                    "provenance_id": prov.id,
                    "trust_classification": prov.trust_classification,
                    "injection_detected": inj["detected"],
                    "injection_explanation": inj["explanation"],
                    "sensitive_detected": sens["sensitive_data_detected"],
                }
            )

        conn.last_synced_at = datetime.now(timezone.utc)
        db.add(
            AuditLog(
                event_type="GMAIL_SYNC_COMPLETED",
                actor_user_id=user.id,
                organization_id=user.active_organization_id,
                session_id=session_id,
                decision="ALLOW",
                risk_level="LOW",
                origin_source="UNTRUSTED_EMAIL",
                explanation=f"Scanned {len(processed)} Gmail messages via read-only connector.",
                details={"count": len(processed)},
            )
        )
        db.commit()
        return {"provider": self.provider, "count": len(processed), "messages": processed}
