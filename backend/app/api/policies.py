"""Security Policy Management REST endpoints."""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.api.deps import (
    assert_same_tenant,
    get_current_user,
    require_permission,
    require_tenant_id,
)
from app.database.session import get_db
from app.models import AuditLog, SecurityPolicy, User
from app.schemas.all import PolicyCreateRequest, PolicyUpdateRequest

router = APIRouter(prefix="/api/policies", tags=["Policies"])


def _serialize_policy(p: SecurityPolicy) -> dict:
    return {
        "id": p.id,
        "name": p.name,
        "description": p.description,
        "organization_id": p.organization_id,
        "version": p.version,
        "is_active": p.is_active,
        "allowed_tools": p.allowed_tools,
        "restricted_tools": p.restricted_tools,
        "allowed_destinations": p.allowed_destinations,
        "blocked_destinations": p.blocked_destinations or [],
        "blocked_operations": p.blocked_operations,
        "absolute_blocked_operations": p.absolute_blocked_operations or [],
        "approval_required_actions": p.approval_required_actions,
        "sensitive_classifications": p.sensitive_classifications,
        "block_untrusted_external_transfer": p.block_untrusted_external_transfer,
        "block_prompt_injection": p.block_prompt_injection,
        "fail_closed": p.fail_closed,
        "dlp_redact_sensitive_args": p.dlp_redact_sensitive_args,
        "allow_self_approval": p.allow_self_approval,
        "approval_amount_threshold_usd": p.approval_amount_threshold_usd,
        "require_multi_level_above_usd": p.require_multi_level_above_usd,
        "allowed_hours_utc": p.allowed_hours_utc,
        "department_restrictions": p.department_restrictions or {},
        "created_at": p.created_at.isoformat() if p.created_at else None,
        "updated_at": p.updated_at.isoformat() if p.updated_at else None,
    }


@router.get("")
def list_policies(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    tenant_id = require_tenant_id(current_user)
    policies = (
        db.query(SecurityPolicy)
        .filter(SecurityPolicy.organization_id == tenant_id)
        .order_by(SecurityPolicy.updated_at.desc())
        .all()
    )
    return {"items": [_serialize_policy(p) for p in policies]}


@router.post("", status_code=status.HTTP_201_CREATED)
def create_policy(
    payload: PolicyCreateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("can_manage_policies")),
):
    tenant_id = require_tenant_id(current_user)
    if payload.organization_id and payload.organization_id != tenant_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cross-tenant policy creation denied.",
        )

    existing = (
        db.query(SecurityPolicy)
        .filter(SecurityPolicy.organization_id == tenant_id, SecurityPolicy.name == payload.name)
        .first()
    )
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A policy with this name already exists in your organization.",
        )

    if payload.is_active:
        db.query(SecurityPolicy).filter(SecurityPolicy.organization_id == tenant_id).update(
            {"is_active": False}
        )

    data = payload.model_dump()
    data["organization_id"] = tenant_id
    policy = SecurityPolicy(**data, version=1)
    db.add(policy)
    db.flush()
    db.add(
        AuditLog(
            event_type="POLICY_CREATED",
            actor_user_id=current_user.id,
            organization_id=tenant_id,
            decision="ALLOW",
            risk_level="MEDIUM",
            origin_source="SYSTEM_POLICY",
            explanation=f"Admin {current_user.email} created policy '{policy.name}'.",
            details={"policy_id": policy.id, "version": policy.version, "organization_id": tenant_id},
        )
    )
    db.commit()
    db.refresh(policy)
    return _serialize_policy(policy)


@router.put("/{policy_id}")
def update_policy(
    policy_id: str,
    payload: PolicyUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("can_manage_policies")),
):
    tenant_id = require_tenant_id(current_user)
    policy = db.query(SecurityPolicy).filter(SecurityPolicy.id == policy_id).first()
    if not policy:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Policy not found.")
    assert_same_tenant(policy.organization_id, tenant_id, "Cross-tenant policy modification denied.")

    update_data = payload.model_dump(exclude_unset=True)
    if update_data.get("organization_id") and update_data["organization_id"] != tenant_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot reassign a security policy to another organization.",
        )
    update_data.pop("organization_id", None)

    if update_data.get("is_active") is True:
        db.query(SecurityPolicy).filter(
            SecurityPolicy.organization_id == tenant_id,
            SecurityPolicy.id != policy_id,
        ).update({"is_active": False})

    for key, value in update_data.items():
        setattr(policy, key, value)
    policy.version += 1

    db.add(
        AuditLog(
            event_type="POLICY_UPDATED",
            actor_user_id=current_user.id,
            organization_id=tenant_id,
            decision="ALLOW",
            risk_level="MEDIUM",
            origin_source="SYSTEM_POLICY",
            explanation=f"Admin {current_user.email} updated policy '{policy.name}' to v{policy.version}.",
            details={"policy_id": policy.id, "version": policy.version, "changes": list(update_data.keys())},
        )
    )
    db.commit()
    db.refresh(policy)
    return _serialize_policy(policy)
