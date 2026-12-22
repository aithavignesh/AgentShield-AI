"""Authentication REST endpoints: register (with optional tenant onboarding), login, current profile."""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, limiter, resolve_tenant_context
from app.core.security import create_access_token, hash_password, verify_password
from app.database.session import get_db
from app.models import AuditLog, Organization, Role, User
from app.schemas.all import (
    ChangePasswordRequest,
    TokenResponse,
    UserLoginRequest,
    UserProfileUpdateRequest,
    UserRegisterRequest,
    UserResponse,
)
from app.services.tenant import (
    ensure_membership,
    list_user_organizations,
    provision_organization,
)

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


def _to_user_response(user: User, db: Optional[Session] = None) -> UserResponse:
    orgs = list_user_organizations(db, user) if db is not None else []
    active_org_id = user.active_organization_id
    org_name = None
    for item in orgs:
        if item["id"] == active_org_id:
            org_name = item["name"]
            break
    return UserResponse(
        id=user.id,
        email=user.email,
        full_name=user.full_name,
        role=user.active_role_name,
        department=user.department,
        organization_id=active_org_id,
        organization_name=org_name,
        organizations=orgs,
        department_id=user.active_department_id,
        team_id=user.team_id,
        manager_id=user.active_manager_id,
        job_title=user.job_title,
        is_active=user.is_active,
        permissions=user.effective_permissions or {},
    )


@router.post("/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
@limiter.limit("20/minute")
def register(request: Request, payload: UserRegisterRequest, db: Session = Depends(get_db)):
    existing = db.query(User).filter(User.email == payload.email.lower()).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        )

    creating_new_org = bool(payload.organization_name and payload.organization_name.strip())
    if creating_new_org:
        clean_org_name = payload.organization_name.strip()
        if db.query(Organization).filter(Organization.name == clean_org_name).first():
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Organization '{clean_org_name}' already exists. Ask an admin for an invitation.",
            )
        target_role = db.query(Role).filter(Role.name == "organization_owner").first()
        if not target_role:
            target_role = Role(
                name="organization_owner",
                description="Organization Owner",
                permissions={
                    "can_use_agent": True,
                    "can_manage_policies": True,
                    "can_approve_actions": True,
                    "can_run_attacks": True,
                    "can_export_audit": True,
                    "can_manage_settings": True,
                    "can_manage_organization": True,
                    "can_manage_employees": True,
                    "can_suspend_agents": True,
                    "can_delegate_approvals": True,
                    "can_escalate_approvals": True,
                    "can_view_org_audit": True,
                },
            )
            db.add(target_role)
            db.flush()
    else:
        target_role = db.query(Role).filter(Role.name == "analyst").first()
        if not target_role:
            target_role = Role(
                name="analyst",
                description="Default analyst role",
                permissions={
                    "can_use_agent": True,
                    "can_manage_policies": False,
                    "can_approve_actions": True,
                    "can_run_attacks": True,
                    "can_export_audit": True,
                    "can_manage_settings": False,
                },
            )
            db.add(target_role)
            db.flush()

    user = User(
        email=payload.email.lower(),
        full_name=payload.full_name.strip(),
        hashed_password=hash_password(payload.password),
        role_id=target_role.id,
        organization_id=None,
        department=payload.department,
        is_active=True,
    )
    db.add(user)
    db.flush()

    if creating_new_org:
        org, membership, _policy = provision_organization(
            db,
            name=payload.organization_name.strip(),
            domain=payload.organization_domain or (payload.email.split("@")[-1] if "@" in payload.email else "enterprise.local"),
            industry="Enterprise AI Security",
            owner=user,
        )
        user._active_org_id = org.id
        user._active_membership = membership
    else:
        default_org = db.query(Organization).filter(Organization.is_active.is_(True)).first()
        if default_org:
            user.organization_id = default_org.id
            membership = ensure_membership(
                db,
                organization_id=default_org.id,
                user=user,
                role_id=target_role.id,
                is_active=True,
                is_default=True,
            )
            user._active_org_id = default_org.id
            user._active_membership = membership

    active_org_id = user.active_organization_id
    db.add(
        AuditLog(
            event_type="ORGANIZATION_ONBOARDED" if creating_new_org else "USER_REGISTERED",
            actor_user_id=user.id,
            organization_id=active_org_id,
            decision="ALLOW",
            risk_level="LOW",
            origin_source="USER_INPUT",
            explanation=(
                f"Onboarded new organization '{payload.organization_name}' and owner {user.email}."
                if creating_new_org
                else f"Registered new analyst account {user.email}."
            ),
            details={"department": user.department, "organization_id": active_org_id},
        )
    )
    db.commit()
    db.refresh(user)
    resolve_tenant_context(db, user, jwt_org_id=active_org_id)

    token = create_access_token(
        user.id,
        user.active_role_name,
        organization_id=active_org_id,
    )
    return TokenResponse(access_token=token, user=_to_user_response(user, db))


@router.post("/login", response_model=TokenResponse)
@limiter.limit("30/minute")
def login(request: Request, payload: UserLoginRequest, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == payload.email.lower()).first()
    if not user or not verify_password(payload.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is disabled.",
        )

    resolve_tenant_context(db, user)
    role_name = user.active_role_name
    active_org_id = user.active_organization_id
    token = create_access_token(user.id, role_name, organization_id=active_org_id)
    db.add(
        AuditLog(
            event_type="USER_LOGIN",
            actor_user_id=user.id,
            organization_id=active_org_id,
            decision="ALLOW",
            risk_level="LOW",
            origin_source="USER_INPUT",
            explanation=f"User {user.email} signed in.",
            details={"role": role_name, "organization_id": active_org_id},
        )
    )
    db.commit()
    return TokenResponse(access_token=token, user=_to_user_response(user, db))


@router.get("/me", response_model=UserResponse)
def me(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return _to_user_response(current_user, db)


@router.put("/me", response_model=UserResponse)
def update_profile(
    payload: UserProfileUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    active_org_id = current_user.active_organization_id
    current_user.full_name = payload.full_name.strip()
    if payload.department is not None:
        current_user.department = payload.department.strip() or "Engineering"
    db.add(
        AuditLog(
            event_type="USER_PROFILE_UPDATED",
            actor_user_id=current_user.id,
            organization_id=active_org_id,
            decision="ALLOW",
            risk_level="LOW",
            origin_source="USER_INPUT",
            explanation=f"User {current_user.email} updated profile metadata.",
            details={"department": current_user.department},
        )
    )
    db.commit()
    db.refresh(current_user)
    resolve_tenant_context(db, current_user, jwt_org_id=active_org_id)
    return _to_user_response(current_user, db)


@router.post("/change-password")
def change_password(
    payload: ChangePasswordRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if not verify_password(payload.current_password, current_user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Current password is incorrect.",
        )
    current_user.hashed_password = hash_password(payload.new_password)
    db.add(
        AuditLog(
            event_type="USER_PASSWORD_CHANGED",
            actor_user_id=current_user.id,
            organization_id=current_user.active_organization_id,
            decision="ALLOW",
            risk_level="MEDIUM",
            origin_source="USER_INPUT",
            explanation=f"User {current_user.email} changed account password.",
            details={},
        )
    )
    db.commit()
    return {"status": "updated", "message": "Password changed successfully."}
