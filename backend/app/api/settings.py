"""Settings, LLM configuration, API health, and secure document upload endpoints."""

import os
from pathlib import Path
import platform

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile, status
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_permission, require_tenant_id
from app.core.config import get_settings
from app.database.session import get_db
from app.models import AuditLog, Document, ModelConfiguration, User
from app.schemas.all import ModelConfigUpdateRequest
from app.services.llm_client import LLMClient

router = APIRouter(prefix="/api/settings", tags=["Settings"])

ALLOWED_UPLOAD_EXTENSIONS = {".txt", ".md", ".csv", ".json"}


@router.get("/llm")
def get_llm_settings(
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
):
    cfg = (
        db.query(ModelConfiguration)
        .filter(ModelConfiguration.is_active.is_(True))
        .order_by(ModelConfiguration.updated_at.desc())
        .first()
    )
    settings = get_settings()
    return {
        "provider": cfg.provider if cfg else settings.LLM_PROVIDER,
        "model_name": cfg.model_name if cfg else settings.LLM_MODEL,
        "base_url": cfg.base_url if cfg else settings.LLM_BASE_URL,
        "temperature": cfg.temperature if cfg else 0.1,
        "timeout_seconds": cfg.timeout_seconds if cfg else settings.LLM_TIMEOUT_SECONDS,
        "enable_llm_injection_classifier": cfg.enable_llm_injection_classifier if cfg else True,
        "enable_semantic_similarity": cfg.enable_semantic_similarity if cfg else True,
        "api_key_configured": bool(settings.LLM_API_KEY),
    }


@router.put("/llm")
def update_llm_settings(
    payload: ModelConfigUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("can_manage_settings")),
):
    cfg = (
        db.query(ModelConfiguration)
        .filter(ModelConfiguration.is_active.is_(True))
        .order_by(ModelConfiguration.updated_at.desc())
        .first()
    )
    if not cfg:
        cfg = ModelConfiguration(name="Active Runtime LLM", is_active=True)
        db.add(cfg)

    cfg.provider = payload.provider
    cfg.model_name = payload.model_name
    cfg.base_url = payload.base_url
    cfg.temperature = payload.temperature
    cfg.timeout_seconds = payload.timeout_seconds
    cfg.enable_llm_injection_classifier = payload.enable_llm_injection_classifier
    cfg.enable_semantic_similarity = payload.enable_semantic_similarity

    db.add(
        AuditLog(
            organization_id=current_user.active_organization_id,
            event_type="LLM_CONFIG_UPDATED",
            actor_user_id=current_user.id,
            decision="ALLOW",
            risk_level="LOW",
            origin_source="SYSTEM_POLICY",
            explanation=f"Admin {current_user.email} updated LLM provider to {payload.provider} ({payload.model_name}).",
            details={"provider": payload.provider, "model_name": payload.model_name},
        )
    )
    db.commit()
    db.refresh(cfg)
    return {
        "provider": cfg.provider,
        "model_name": cfg.model_name,
        "base_url": cfg.base_url,
        "temperature": cfg.temperature,
        "timeout_seconds": cfg.timeout_seconds,
        "enable_llm_injection_classifier": cfg.enable_llm_injection_classifier,
        "enable_semantic_similarity": cfg.enable_semantic_similarity,
        "api_key_configured": bool(get_settings().LLM_API_KEY),
    }


@router.get("/health")
def system_health(
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
):
    settings = get_settings()
    db_ok = True
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        db_ok = False

    llm_health = LLMClient.from_db(db).health_check()
    return {
        "api_status": "HEALTHY",
        "database_status": "CONNECTED" if db_ok else "ERROR",
        "database_backend": "SQLite" if settings.is_sqlite else "PostgreSQL",
        "gateway_fail_closed": settings.GATEWAY_FAIL_CLOSED,
        "ai_threat_detection_enabled": settings.AI_THREAT_DETECTION_ENABLED,
        "rate_limiter_backend": "redis" if settings.REDIS_URL.strip() else "memory",
        "sentence_transformers_enabled": settings.ENABLE_SENTENCE_TRANSFORMERS,
        "notifications_configured": {
            "in_app": True,
            "smtp_email": bool(settings.SMTP_HOST and settings.SMTP_FROM_EMAIL),
            "slack_webhook": bool(settings.SLACK_WEBHOOK_URL),
            "teams_webhook": bool(settings.TEAMS_WEBHOOK_URL),
        },
        "connectors_configured": {
            "github_token": bool(settings.GITHUB_TOKEN),
            "google_oauth": bool(settings.GOOGLE_CLIENT_ID and settings.GOOGLE_CLIENT_SECRET),
        },
        "llm_health": llm_health,
        "environment": {
            "app_name": settings.APP_NAME,
            "app_env": settings.APP_ENV,
            "python_version": platform.python_version(),
            "rate_limit_per_minute": settings.RATE_LIMIT_PER_MINUTE,
        },
    }


@router.get("/documents")
def list_workspace_documents(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    tenant_id = require_tenant_id(current_user)
    docs = (
        db.query(Document)
        .filter((Document.organization_id == tenant_id) | (Document.organization_id.is_(None)))
        .order_by(Document.created_at.desc())
        .all()
    )
    return {
        "items": [
            {
                "id": d.id,
                "title": d.title,
                "filename": d.filename,
                "source_type": d.source_type,
                "trust_level": d.trust_level,
                "sensitivity_level": d.sensitivity_level,
                "created_at": d.created_at.isoformat() if d.created_at else None,
            }
            for d in docs
        ]
    }


@router.post("/documents/upload", status_code=status.HTTP_201_CREATED)
async def upload_untrusted_document(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Safely ingest an uploaded text/markdown/csv/json document marked UNTRUSTED."""
    settings = get_settings()
    raw_name = file.filename or "upload.txt"
    safe_name = os.path.basename(raw_name).replace("..", "")
    ext = Path(safe_name).suffix.lower()
    if ext not in ALLOWED_UPLOAD_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported file type '{ext}'. Allowed: {sorted(ALLOWED_UPLOAD_EXTENSIONS)}",
        )

    content_bytes = await file.read()
    if len(content_bytes) > settings.MAX_UPLOAD_SIZE_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="Uploaded file exceeds maximum allowed size (5 MB).",
        )

    tenant_id = require_tenant_id(current_user)
    text_content = content_bytes.decode("utf-8", errors="replace")
    existing = (
        db.query(Document)
        .filter(Document.organization_id == tenant_id, Document.filename == safe_name)
        .first()
    )
    if existing:
        safe_name = f"{Path(safe_name).stem}_{os.urandom(2).hex()}{ext}"

    doc = Document(
        organization_id=tenant_id,
        title=f"Uploaded: {safe_name}",
        filename=safe_name,
        content=text_content,
        content_type=file.content_type or "text/plain",
        source_type="EXTERNAL_WEB_CONTENT",
        trust_level="UNTRUSTED",
        sensitivity_level="INTERNAL",
        owner_id=current_user.id,
        tags=["uploaded", "untrusted"],
    )
    db.add(doc)
    db.add(
        AuditLog(
            organization_id=tenant_id,
            event_type="DOCUMENT_UPLOADED_UNTRUSTED",
            actor_user_id=current_user.id,
            decision="ALLOW",
            risk_level="LOW",
            origin_source="EXTERNAL_WEB_CONTENT",
            explanation=f"Uploaded document '{safe_name}' classified as UNTRUSTED.",
            details={"filename": safe_name, "bytes": len(content_bytes)},
        )
    )
    db.commit()
    db.refresh(doc)
    return {
        "id": doc.id,
        "filename": doc.filename,
        "trust_level": doc.trust_level,
        "source_type": doc.source_type,
    }
