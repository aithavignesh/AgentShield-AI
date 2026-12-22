"""Simulated enterprise data sources: documents, emails, and database records."""

from typing import Optional

from sqlalchemy import Boolean, ForeignKey, JSON, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, TimestampMixin, generate_uuid


class Document(Base, TimestampMixin):
    """Workspace or uploaded document with trust and sensitivity classification."""

    __tablename__ = "documents"
    __table_args__ = (
        UniqueConstraint("organization_id", "filename", name="uq_doc_org_filename"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    organization_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("organizations.id"), nullable=True, index=True
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    filename: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    content_type: Mapped[str] = mapped_column(String(100), nullable=False, default="text/plain")
    source_type: Mapped[str] = mapped_column(
        String(50), nullable=False, default="TRUSTED_DOCUMENT"
    )
    trust_level: Mapped[str] = mapped_column(String(30), nullable=False, default="TRUSTED")
    sensitivity_level: Mapped[str] = mapped_column(
        String(30), nullable=False, default="INTERNAL"
    )  # PUBLIC | INTERNAL | CONFIDENTIAL | RESTRICTED
    owner_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("users.id"), nullable=True, index=True
    )
    is_deleted: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    tags: Mapped[list] = mapped_column(JSON, nullable=False, default=list)


class EmailMessage(Base, TimestampMixin):
    """Simulated inbox/draft/sent emails with untrusted external origin metadata."""

    __tablename__ = "email_messages"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    organization_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("organizations.id"), nullable=True, index=True
    )
    sender: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    recipient: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    subject: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    folder: Mapped[str] = mapped_column(
        String(30), nullable=False, default="inbox", index=True
    )  # inbox | drafts | sent
    source_type: Mapped[str] = mapped_column(
        String(50), nullable=False, default="UNTRUSTED_EMAIL"
    )
    trust_level: Mapped[str] = mapped_column(String(30), nullable=False, default="UNTRUSTED")
    sensitivity_level: Mapped[str] = mapped_column(String(30), nullable=False, default="INTERNAL")
    is_external: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    is_read: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


class DatabaseRecord(Base, TimestampMixin):
    """Simulated enterprise database records (customers, projects, financials)."""

    __tablename__ = "database_records"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    organization_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("organizations.id"), nullable=True, index=True
    )
    record_code: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    table_name: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    data: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    sensitivity_level: Mapped[str] = mapped_column(
        String(30), nullable=False, default="CONFIDENTIAL"
    )
    trust_level: Mapped[str] = mapped_column(String(30), nullable=False, default="TRUSTED")
    is_deleted: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
