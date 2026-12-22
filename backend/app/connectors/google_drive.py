"""Read-only Google Drive OAuth 2.0 Connector with provenance and sensitive data detection."""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import httpx
from sqlalchemy.orm import Session

from app.connectors.base import BaseConnector
from app.connectors.google_oauth import DRIVE_READONLY_SCOPE, GoogleOAuthService
from app.models import AuditLog, Document, IntegrationConnection, User
from app.monitoring.event_bus import MonitoringService
from app.provenance.tracker import ProvenanceTracker
from app.security.injection_detector import PromptInjectionDetector
from app.security.sensitive_detector import SensitiveDataDetector

DRIVE_API_BASE = "https://www.googleapis.com/drive/v3"


class GoogleDriveConnector(BaseConnector):
    """Connects via read-only Google Drive OAuth 2.0 to list, extract, scan, and track file provenance."""

    provider = "google_drive"

    def is_configured(self, db: Session, user: User) -> bool:
        conn = (
            db.query(IntegrationConnection)
            .filter_by(
                user_id=user.id,
                organization_id=user.active_organization_id,
                provider=self.provider,
            )
            .first()
        )
        return bool(conn and conn.status == "CONNECTED" and GoogleOAuthService.get_access_token(conn))

    def get_status(self, db: Session, user: User) -> Dict[str, Any]:
        conn = self.get_or_create_connection(
            db,
            user,
            provider=self.provider,
            display_name="Google Drive (Read-Only OAuth 2.0)",
            default_scopes=[DRIVE_READONLY_SCOPE],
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
            "scopes": conn.scopes or [DRIVE_READONLY_SCOPE],
            "read_only": True,
            "last_synced_at": conn.last_synced_at.isoformat() if conn.last_synced_at else None,
        }

    def ingest_and_monitor(
        self,
        db: Session,
        user: User,
        *,
        max_files: int = 5,
        session_id: Optional[str] = None,
        http_client: Optional[httpx.Client] = None,
    ) -> Dict[str, Any]:
        conn = self.get_or_create_connection(
            db,
            user,
            provider=self.provider,
            display_name="Google Drive (Read-Only OAuth 2.0)",
            default_scopes=[DRIVE_READONLY_SCOPE],
            default_status="OAUTH_REQUIRED",
        )
        token = GoogleOAuthService.get_access_token(conn)
        if conn.status != "CONNECTED" or not token:
            raise PermissionError(
                "Google Drive is not connected. Complete Google OAuth 2.0 authorization in Connected Services."
            )

        headers = {"Authorization": f"Bearer {token}"}

        def _fetch(client: httpx.Client) -> List[Dict[str, Any]]:
            resp = client.get(
                f"{DRIVE_API_BASE}/files",
                headers=headers,
                params={
                    "pageSize": min(max_files, 20),
                    "fields": "files(id,name,mimeType)",
                },
            )
            resp.raise_for_status()
            files = resp.json().get("files", [])
            items = []
            for f in files:
                mime = f.get("mimeType", "")
                content = ""
                if mime.startswith("text/") or mime == "application/json":
                    c_resp = client.get(
                        f"{DRIVE_API_BASE}/files/{f['id']}",
                        headers=headers,
                        params={"alt": "media"},
                    )
                    if c_resp.status_code < 400:
                        content = c_resp.text[:8000]
                elif mime == "application/vnd.google-apps.document":
                    c_resp = client.get(
                        f"{DRIVE_API_BASE}/files/{f['id']}/export",
                        headers=headers,
                        params={"mimeType": "text/plain"},
                    )
                    if c_resp.status_code < 400:
                        content = c_resp.text[:8000]
                items.append({**f, "content": content})
            return items

        if http_client is not None:
            raw_files = _fetch(http_client)
        else:
            with httpx.Client(timeout=15) as client:
                raw_files = _fetch(client)

        detector = PromptInjectionDetector()
        processed: List[Dict[str, Any]] = []

        for f in raw_files:
            fname = f.get("name", f.get("id", "drive_file.txt"))
            text = f.get("content", "")
            inj = detector.analyze(
                text,
                source_type="EXTERNAL_WEB_CONTENT",
                source_document=f"gdrive:{fname}",
            )
            sens = SensitiveDataDetector.inspect(
                db,
                "file_manager",
                "read_file",
                {"filename": fname, "content": text[:2000]},
                provenance_max_sensitivity="INTERNAL",
            )
            prov = ProvenanceTracker.record_item(
                db,
                content=text or fname,
                source_type="EXTERNAL_WEB_CONTENT",
                source_label=f"GoogleDrive:{fname}",
                session_id=session_id,
                source_document_id=f.get("id"),
                trust_classification="UNTRUSTED",
                sensitivity_classification=sens.get("max_sensitivity", "INTERNAL"),
                processing_step="GOOGLE_DRIVE_READONLY_INGESTED",
            )

            existing = (
                db.query(Document)
                .filter(
                    Document.organization_id == user.active_organization_id,
                    Document.filename == f"gdrive_{fname}",
                )
                .first()
            )
            if not existing and text:
                db.add(
                    Document(
                        organization_id=user.active_organization_id,
                        title=f"Drive: {fname}",
                        filename=f"gdrive_{fname}",
                        content=text,
                        content_type=f.get("mimeType", "text/plain"),
                        source_type="EXTERNAL_WEB_CONTENT",
                        trust_level="UNTRUSTED",
                        sensitivity_level=sens.get("max_sensitivity", "INTERNAL"),
                        owner_id=user.id,
                        tags=["google_drive", "untrusted"],
                    )
                )

            MonitoringService.emit(
                db,
                event_category="CONTENT_MONITORING",
                event_type="DRIVE_FILE_SCANNED",
                severity="HIGH" if inj["detected"] else "INFO",
                source_type="GOOGLE_DRIVE",
                organization_id=user.active_organization_id,
                decision="ALERT" if inj["detected"] else "CLEAN",
                title=(
                    f"Suspicious Instructions in Drive File: {fname}"
                    if inj["detected"]
                    else f"Google Drive File Scanned: {fname}"
                ),
                summary=inj["explanation"],
                metadata={
                    "file_id": f.get("id"),
                    "filename": fname,
                    "provenance_id": prov.id,
                    "injection_detected": inj["detected"],
                },
            )
            processed.append(
                {
                    "file_id": f.get("id"),
                    "name": fname,
                    "provenance_id": prov.id,
                    "injection_detected": inj["detected"],
                    "sensitive_detected": sens["sensitive_data_detected"],
                }
            )

        conn.last_synced_at = datetime.now(timezone.utc)
        db.add(
            AuditLog(
                event_type="GOOGLE_DRIVE_SYNC_COMPLETED",
                actor_user_id=user.id,
                organization_id=user.active_organization_id,
                session_id=session_id,
                decision="ALLOW",
                risk_level="LOW",
                origin_source="EXTERNAL_WEB_CONTENT",
                explanation=f"Scanned {len(processed)} Google Drive files via read-only connector.",
                details={"count": len(processed)},
            )
        )
        db.commit()
        return {"provider": self.provider, "count": len(processed), "files": processed}
