"""Multi-channel enterprise notification dispatcher (In-App, SMTP Email, Slack, Teams).

Security rule: notifications contain ONLY authenticated dashboard links (/approvals?id=...)
and never include raw secrets, sensitive tool payloads, or unauthenticated approval tokens.
"""

from email.message import EmailMessage as MimeEmailMessage
import smtplib
from typing import Optional

import httpx
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models import ApprovalRequest, OutboxNotification, User


class NotificationDispatcher:
    """Delivers approval alerts, reminders, and escalations across configured channels."""

    @staticmethod
    def build_dashboard_link(approval_id: str) -> str:
        settings = get_settings()
        base = settings.FRONTEND_DASHBOARD_URL.rstrip("/")
        return f"{base}/approvals?id={approval_id}"

    @classmethod
    def notify_user(
        cls,
        db: Session,
        *,
        organization_id: Optional[str],
        recipient: Optional[User],
        subject: str,
        body_preview: str,
        dashboard_link: str,
        related_approval_id: Optional[str] = None,
    ) -> None:
        if recipient is None:
            return

        # 1. Always create durable In-App notification
        db.add(
            OutboxNotification(
                organization_id=organization_id,
                recipient_user_id=recipient.id,
                recipient_email=recipient.email,
                channel="IN_APP",
                subject=subject[:255],
                body_preview=body_preview,
                dashboard_link=dashboard_link,
                status="DELIVERED_IN_APP",
                related_approval_id=related_approval_id,
                is_read=False,
            )
        )

        # 2. Attempt SMTP Email when configured, otherwise record honest LOGGED_NO_SMTP status
        settings = get_settings()
        email_status = "LOGGED_NO_SMTP"
        if settings.SMTP_HOST and recipient.email:
            try:
                msg = MimeEmailMessage()
                msg["Subject"] = subject[:200]
                msg["From"] = settings.SMTP_FROM_EMAIL
                msg["To"] = recipient.email
                msg.set_content(
                    f"{body_preview}\n\nReview securely in AgentShield:\n{dashboard_link}\n"
                )
                with smtplib.SMTP(settings.SMTP_HOST, settings.SMTP_PORT, timeout=5) as srv:
                    if settings.SMTP_USER and settings.SMTP_PASSWORD:
                        srv.starttls()
                        srv.login(settings.SMTP_USER, settings.SMTP_PASSWORD)
                    srv.send_message(msg)
                email_status = "SENT_SMTP"
            except Exception:
                email_status = "FAILED"

        db.add(
            OutboxNotification(
                organization_id=organization_id,
                recipient_user_id=recipient.id,
                recipient_email=recipient.email,
                channel="EMAIL",
                subject=subject[:255],
                body_preview=body_preview,
                dashboard_link=dashboard_link,
                status=email_status,
                related_approval_id=related_approval_id,
                is_read=False,
            )
        )

        # 3. Optional Slack / Teams webhook notification (never includes secrets)
        for ch_name, webhook_url in (
            ("SLACK", settings.SLACK_WEBHOOK_URL),
            ("TEAMS", settings.TEAMS_WEBHOOK_URL),
        ):
            if not webhook_url:
                continue
            wh_status = "WEBHOOK_SENT"
            try:
                with httpx.Client(timeout=4) as client:
                    client.post(
                        webhook_url,
                        json={"text": f"{subject}\n{body_preview}\nReview: {dashboard_link}"},
                    )
            except Exception:
                wh_status = "FAILED"
            db.add(
                OutboxNotification(
                    organization_id=organization_id,
                    recipient_user_id=recipient.id,
                    recipient_email=recipient.email,
                    channel=ch_name,
                    subject=subject[:255],
                    body_preview=body_preview,
                    dashboard_link=dashboard_link,
                    status=wh_status,
                    related_approval_id=related_approval_id,
                    is_read=False,
                )
            )

    @classmethod
    def dispatch_approval_request(
        cls,
        db: Session,
        *,
        req: ApprovalRequest,
        approver: Optional[User],
        requester: Optional[User],
        action_code: str,
        operation_label: str,
        event_kind: str = "APPROVAL_REQUIRED",
    ) -> None:
        link = cls.build_dashboard_link(req.id)
        req_name = requester.full_name if requester else "Automated Agent"
        subject = f"[AgentShield] {event_kind}: {operation_label} ({action_code})"
        body = (
            f"Requested by: {req_name}. Category: {req.approval_category}. "
            f"Risk: {req.risk_level}. Level {req.current_level}/{req.required_levels}. "
            f"Routing: {req.routing_reason}. "
            f"Inspect payload and approve/reject via authenticated dashboard link."
        )
        cls.notify_user(
            db,
            organization_id=req.organization_id,
            recipient=approver,
            subject=subject,
            body_preview=body,
            dashboard_link=link,
            related_approval_id=req.id,
        )
