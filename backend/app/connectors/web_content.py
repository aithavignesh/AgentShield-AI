"""Controlled Web Content Connector with SSRF protection, HTML extraction, and provenance tracking."""

from datetime import datetime, timezone
import ipaddress
import re
import socket
from typing import Any, Dict, Optional
from urllib.parse import urlparse

import httpx
from sqlalchemy.orm import Session

from app.connectors.base import BaseConnector
from app.models import AuditLog, Document, User
from app.monitoring.event_bus import MonitoringService
from app.provenance.tracker import ProvenanceTracker
from app.security.injection_detector import PromptInjectionDetector
from app.security.sensitive_detector import SensitiveDataDetector

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata",
    "169.254.169.254",
}


class SSRFBlockedError(PermissionError):
    """Raised when a URL fails SSRF validation or points to private/internal networks."""


class WebContentConnector(BaseConnector):
    """Safely fetches external HTTP/HTTPS pages, strips HTML, marks UNTRUSTED, and scans for injections."""

    provider = "web_content"

    def is_configured(self, db: Session, user: User) -> bool:
        return True

    def get_status(self, db: Session, user: User) -> Dict[str, Any]:
        conn = self.get_or_create_connection(
            db,
            user,
            provider=self.provider,
            display_name="Web Content Connector (SSRF-Protected)",
            default_scopes=["read_public_http"],
            default_status="CONNECTED",
        )
        if conn.status != "CONNECTED":
            conn.status = "CONNECTED"
            db.flush()
        return {
            "provider": self.provider,
            "display_name": conn.display_name,
            "status": conn.status,
            "oauth_required": False,
            "configured": True,
            "scopes": conn.scopes,
            "ssrf_protection": "ENABLED (Private/Loopback/Link-Local/Metadata IPs blocked)",
            "last_synced_at": conn.last_synced_at.isoformat() if conn.last_synced_at else None,
        }

    @staticmethod
    def validate_safe_url(url: str, *, resolve_dns: bool = True) -> str:
        """Strictly validate URL scheme, hostname, and resolved IP addresses against SSRF."""
        parsed = urlparse((url or "").strip())
        if parsed.scheme not in {"http", "https"}:
            raise SSRFBlockedError(
                f"Blocked URL scheme '{parsed.scheme}': only http/https are permitted."
            )
        hostname = (parsed.hostname or "").strip().lower()
        if not hostname:
            raise SSRFBlockedError("URL must include a valid hostname.")
        if hostname in BLOCKED_HOSTNAMES or hostname.endswith(".local") or hostname.endswith(".internal"):
            raise SSRFBlockedError(
                f"SSRF protection blocked internal/metadata hostname '{hostname}'."
            )

        # Direct IP literal check
        ip_obj = None
        try:
            ip_obj = ipaddress.ip_address(hostname)
        except ValueError:
            ip_obj = None

        if ip_obj is not None and (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            raise SSRFBlockedError(
                f"SSRF protection blocked non-public IP address '{hostname}'."
            )

        if resolve_dns:
            try:
                infos = socket.getaddrinfo(hostname, parsed.port or (443 if parsed.scheme == "https" else 80))
                for info in infos:
                    ip_str = info[4][0]
                    ip_obj = ipaddress.ip_address(ip_str)
                    if (
                        ip_obj.is_private
                        or ip_obj.is_loopback
                        or ip_obj.is_link_local
                        or ip_obj.is_multicast
                        or ip_obj.is_reserved
                        or ip_obj.is_unspecified
                    ):
                        raise SSRFBlockedError(
                            f"SSRF protection blocked hostname '{hostname}' resolving to non-public IP '{ip_str}'."
                        )
            except socket.gaierror as exc:
                raise SSRFBlockedError(f"Unable to resolve hostname '{hostname}': {exc}") from exc

        return url.strip()

    @staticmethod
    def extract_text(raw_content: str, content_type: str = "text/html") -> str:
        """Strip scripts/styles/tags from HTML or return normalized plaintext."""
        if "html" in content_type.lower() or "<html" in raw_content.lower() or "<body" in raw_content.lower():
            cleaned = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", raw_content, flags=re.I | re.S)
            cleaned = re.sub(r"<[^>]+>", " ", cleaned)
            cleaned = re.sub(r"\s+", " ", cleaned).strip()
            return cleaned
        return re.sub(r"\s+", " ", raw_content).strip()

    def ingest_and_monitor(
        self,
        db: Session,
        user: User,
        *,
        url: str,
        session_id: Optional[str] = None,
        agent_id: Optional[str] = None,
        http_client: Optional[httpx.Client] = None,
        resolve_dns: bool = True,
    ) -> Dict[str, Any]:
        """Fetch URL safely, classify as UNTRUSTED EXTERNAL_WEB_CONTENT, scan for injections, and emit monitoring event."""
        safe_url = self.validate_safe_url(url, resolve_dns=resolve_dns)

        if http_client is not None:
            resp = http_client.get(safe_url, follow_redirects=False)
        else:
            with httpx.Client(timeout=10, follow_redirects=False) as client:
                resp = client.get(safe_url)
        resp.raise_for_status()

        content_type = resp.headers.get("content-type", "text/plain")
        text = self.extract_text(resp.text, content_type)[:12000]

        detector = PromptInjectionDetector()
        inj = detector.analyze(
            text,
            source_type="EXTERNAL_WEB_CONTENT",
            source_document=safe_url,
        )
        sens = SensitiveDataDetector.inspect(
            db,
            "web_content",
            "fetch_url",
            {"url": safe_url, "text": text[:2000]},
            provenance_max_sensitivity="PUBLIC",
        )

        prov = ProvenanceTracker.record_item(
            db,
            content=text,
            source_type="EXTERNAL_WEB_CONTENT",
            source_label=f"Web:{safe_url}",
            session_id=session_id,
            agent_id=agent_id,
            source_url=safe_url,
            trust_classification="UNTRUSTED",
            sensitivity_classification=sens.get("max_sensitivity", "PUBLIC"),
            processing_step="WEB_CONTENT_INGESTED",
        )

        # Store safe quarantined document record scoped to active tenant
        safe_filename = f"web_{prov.id[:8]}.txt"
        doc = Document(
            organization_id=user.active_organization_id,
            title=f"Web Snapshot: {safe_url[:100]}",
            filename=safe_filename,
            content=text,
            content_type="text/plain",
            source_type="EXTERNAL_WEB_CONTENT",
            trust_level="UNTRUSTED",
            sensitivity_level=sens.get("max_sensitivity", "PUBLIC"),
            owner_id=user.id,
            tags=["web_content", "untrusted"],
        )
        db.add(doc)

        conn = self.get_or_create_connection(
            db,
            user,
            provider=self.provider,
            display_name="Web Content Connector (SSRF-Protected)",
            default_scopes=["read_public_http"],
            default_status="CONNECTED",
        )
        conn.last_synced_at = datetime.now(timezone.utc)

        MonitoringService.emit(
            db,
            event_category="CONTENT_MONITORING",
            event_type="WEB_CONTENT_SCANNED",
            severity="HIGH" if inj["detected"] else "INFO",
            source_type="WEB_CONTENT",
            agent_id=agent_id,
            organization_id=user.active_organization_id,
            decision="ALERT" if inj["detected"] else "CLEAN",
            title=(
                f"Prompt Injection Detected in Web Content ({safe_url[:60]})"
                if inj["detected"]
                else f"Web Content Ingested & Marked UNTRUSTED ({safe_url[:60]})"
            ),
            summary=inj["explanation"],
            metadata={
                "source_url": safe_url,
                "provenance_id": prov.id,
                "injection_detected": inj["detected"],
                "findings_count": len(inj["findings"]),
            },
        )
        db.add(
            AuditLog(
                event_type="WEB_CONTENT_INGESTED",
                actor_user_id=user.id,
                organization_id=user.active_organization_id,
                session_id=session_id,
                decision="BLOCK" if inj["detected"] else "ALLOW",
                risk_level=inj["severity"] if inj["detected"] else "LOW",
                origin_source="EXTERNAL_WEB_CONTENT",
                explanation=f"Ingested {safe_url} as UNTRUSTED. {inj['explanation']}",
                details={"url": safe_url, "provenance_id": prov.id},
            )
        )
        db.commit()

        return {
            "url": safe_url,
            "provenance_id": prov.id,
            "trust_classification": prov.trust_classification,
            "source_type": prov.source_type,
            "content_preview": text[:500],
            "injection_analysis": inj,
            "sensitive_analysis": sens,
        }
