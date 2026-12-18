"""Custom API Connector for gateway-controlled external REST tool calls with SSRF & allowlist enforcement."""

from typing import Any, Dict, Optional

import httpx
from sqlalchemy.orm import Session

from app.connectors.base import BaseConnector
from app.connectors.web_content import WebContentConnector
from app.models import User


class CustomAPIConnector(BaseConnector):
    """Forwards gateway-approved HTTP tool calls to allowlisted external APIs with SSRF protection."""

    provider = "custom_api"

    def is_configured(self, db: Session, user: User) -> bool:
        return True

    def get_status(self, db: Session, user: User) -> Dict[str, Any]:
        conn = self.get_or_create_connection(
            db,
            user,
            provider=self.provider,
            display_name="Custom API Tool Adapter",
            default_scopes=["gateway_authorized_http"],
            default_status="CONNECTED",
        )
        return {
            "provider": self.provider,
            "display_name": conn.display_name,
            "status": conn.status,
            "oauth_required": False,
            "configured": True,
            "scopes": conn.scopes,
        }

    def ingest_and_monitor(
        self,
        db: Session,
        user: User,
        *,
        url: str,
        method: str = "GET",
        payload: Optional[Dict[str, Any]] = None,
        http_client: Optional[httpx.Client] = None,
        resolve_dns: bool = True,
    ) -> Dict[str, Any]:
        safe_url = WebContentConnector.validate_safe_url(url, resolve_dns=resolve_dns)
        upper_method = method.upper()
        if upper_method not in {"GET", "POST"}:
            raise ValueError(f"Unsupported HTTP method '{method}' in CustomAPIConnector.")

        if http_client is not None:
            resp = http_client.request(upper_method, safe_url, json=payload)
        else:
            with httpx.Client(timeout=10, follow_redirects=False) as client:
                resp = client.request(upper_method, safe_url, json=payload)

        return {
            "status_code": resp.status_code,
            "url": safe_url,
            "body_preview": resp.text[:1000],
        }
