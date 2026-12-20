"""Authentication REST endpoints: register, login, current profile."""

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, limiter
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

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


def _to_user_response(user: User) -> UserResponse:
    return UserResponse(
        id=user.id,
        email=user.email,
        full_name=user.full_name,
        role=user.role.name if user.role else "viewer",
        department=user.department,
        organization_id=user.organization_id,
        department_id=user.department_id,
        team_id=user.team_id,
        manager_id=user.manager_id,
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

    analyst_role = db.query(Role).filter(Role.name == "analyst").first()
    if not analyst_role:
        analyst_role = Role(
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
        db.add(analyst_role)
        db.flush()

    default_org = db.query(Organization).filter(Organization.is_active.is_(True)).first()
    user = User(
        email=payload.email.lower(),
        full_name=payload.full_name.strip(),
        hashed_password=hash_password(payload.password),
        role_id=analyst_role.id,
        organization_id=default_org.id if default_org else None,
        department=payload.department,
        is_active=True,
    )
    db.add(user)
    db.flush()
    db.add(
        AuditLog(
            event_type="USER_REGISTERED",
            actor_user_id=user.id,
            decision="ALLOW",
            risk_level="LOW",
            origin_source="USER_INPUT",
            explanation=f"Registered new analyst account {user.email}.",
            details={"department": user.department},
        )
    )
    db.commit()
    db.refresh(user)

    token = create_access_token(user.id, analyst_role.name)
    return TokenResponse(access_token=token, user=_to_user_response(user))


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

    role_name = user.role.name if user.role else "viewer"
    token = create_access_token(user.id, role_name)
    db.add(
        AuditLog(
            event_type="USER_LOGIN",
            actor_user_id=user.id,
            decision="ALLOW",
            risk_level="LOW",
            origin_source="USER_INPUT",
            explanation=f"User {user.email} signed in.",
            details={"role": role_name},
        )
    )
    db.commit()
    return TokenResponse(access_token=token, user=_to_user_response(user))


@router.get("/me", response_model=UserResponse)
def me(current_user: User = Depends(get_current_user)):
    return _to_user_response(current_user)


@router.put("/me", response_model=UserResponse)
def update_profile(
    payload: UserProfileUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    current_user.full_name = payload.full_name.strip()
    if payload.department is not None:
        current_user.department = payload.department.strip() or "Engineering"
    db.add(
        AuditLog(
            event_type="USER_PROFILE_UPDATED",
            actor_user_id=current_user.id,
            decision="ALLOW",
            risk_level="LOW",
            origin_source="USER_INPUT",
            explanation=f"User {current_user.email} updated profile metadata.",
            details={"department": current_user.department},
        )
    )
    db.commit()
    db.refresh(current_user)
    return _to_user_response(current_user)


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
            decision="ALLOW",
            risk_level="MEDIUM",
            origin_source="USER_INPUT",
            explanation=f"User {current_user.email} changed account password.",
            details={},
        )
    )
    db.commit()
    return {"status": "updated", "message": "Password changed successfully."}
