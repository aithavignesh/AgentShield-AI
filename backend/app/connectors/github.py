"""GitHub Connector: read-only issue/PR/repo inspection with untrusted provenance tracking."""

from typing import Any, Dict, List, Optional

import httpx
from sqlalchemy.orm import Session

from app.connectors.base import BaseConnector
from app.core.config import get_settings
from app.models import AuditLog, User
from app.monitoring.event_bus import MonitoringService
from app.provenance.tracker import ProvenanceTracker
from app.security.injection_detector import PromptInjectionDetector
from app.security.sensitive_detector import SensitiveDataDetector

GITHUB_API_BASE = "https://api.github.com"


class GitHubConnector(BaseConnector):
    """Inspects GitHub repos and issues/PRs under read-only boundary; writes require gateway approval."""

    provider = "github"

    def is_configured(self, db: Session, user: User) -> bool:
        return bool(get_settings().GITHUB_TOKEN.strip())

    def get_status(self, db: Session, user: User) -> Dict[str, Any]:
        configured = self.is_configured(db, user)
        conn = self.get_or_create_connection(
            db,
            user,
            provider=self.provider,
            display_name="GitHub Enterprise Connector",
            default_scopes=["repo:status", "public_repo:read"],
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
            "read_operations": ["github.list_repos", "github.read_issue"],
            "write_operations": ["github.create_release"],
            "protection_boundary": (
                "Live GitHub API calls require GITHUB_TOKEN. Issue/PR bodies are marked UNTRUSTED "
                "and scanned for prompt injection; write operations require gateway approval."
            ),
            "setup_instructions": "Set GITHUB_TOKEN in backend environment for live GitHub API access.",
        }

    def ingest_and_monitor(
        self,
        db: Session,
        user: User,
        *,
        owner: str,
        repo: str,
        issue_number: Optional[int] = None,
        http_client: Optional[httpx.Client] = None,
    ) -> Dict[str, Any]:
        token = get_settings().GITHUB_TOKEN.strip()
        if not token:
            raise PermissionError("GITHUB_TOKEN is not configured.")

        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        url = (
            f"{GITHUB_API_BASE}/repos/{owner}/{repo}/issues/{issue_number}"
            if issue_number
            else f"{GITHUB_API_BASE}/repos/{owner}/{repo}/issues?per_page=5"
        )

        if http_client is not None:
            resp = http_client.get(url, headers=headers)
        else:
            with httpx.Client(timeout=10, follow_redirects=False) as client:
                resp = client.get(url, headers=headers)
        resp.raise_for_status()
        raw = resp.json()
        issues: List[dict] = raw if isinstance(raw, list) else [raw]

        scanned_items = []
        threats_detected = 0
        for item in issues:
            text = f"{item.get('title', '')}\n{item.get('body') or ''}"
            inj = PromptInjectionDetector.analyze(text, source_type="GITHUB_ISSUE", use_llm=False)
            dlp = SensitiveDataDetector.scan_text(text)
            prov = ProvenanceTracker.record_item(
                db,
                content=text[:400],
                source_type="GITHUB_ISSUE",
                source_label=f"github:{owner}/{repo}#{item.get('number')}",
                organization_id=user.active_organization_id,
                source_url=item.get("html_url"),
                trust_classification="UNTRUSTED",
                sensitivity_classification="CONFIDENTIAL" if dlp["sensitive_found"] else "INTERNAL",
                processing_step="GITHUB_INGESTED",
            )
            if inj["detected"]:
                threats_detected += 1
                MonitoringService.emit(
                    db,
                    event_category="THREAT_SIGNAL",
                    event_type="GITHUB_INJECTION_DETECTED",
                    severity=inj["severity"],
                    source_type="GITHUB_ISSUE",
                    organization_id=user.active_organization_id,
                    decision="BLOCK",
                    title=f"Suspicious GitHub Issue Content ({owner}/{repo}#{item.get('number')})",
                    summary=inj["explanation"],
                )
            scanned_items.append(
                {
                    "number": item.get("number"),
                    "title": item.get("title"),
                    "provenance_id": prov.id,
                    "injection_detected": inj["detected"],
                    "sensitive_detected": dlp["sensitive_found"],
                }
            )

        db.add(
            AuditLog(
                event_type="GITHUB_CONTENT_INGESTED",
                actor_user_id=user.id,
                organization_id=user.active_organization_id,
                decision="ALLOW",
                risk_level="HIGH" if threats_detected else "LOW",
                origin_source="GITHUB_ISSUE",
                explanation=f"Ingested {len(scanned_items)} GitHub items ({threats_detected} flagged).",
                details={"owner": owner, "repo": repo, "threats": threats_detected},
            )
        )
        db.commit()
        return {"owner": owner, "repo": repo, "ingested": len(scanned_items), "threats_detected": threats_detected, "items": scanned_items}
