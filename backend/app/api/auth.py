"""Authentication, session lifecycle, refresh-token rotation, reauthentication, and account recovery REST APIs."""

from datetime import datetime, timedelta, timezone
import hmac
import secrets
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, limiter, require_recent_reauth, resolve_tenant_context
from app.core.config import get_settings
from app.core.security import (
    create_access_token,
    generate_password_reset_token,
    hash_api_key,
    hash_password,
    verify_password,
)
from app.database.session import get_db
from app.database.tenant_rls import set_session_tenant_context, system_rls_context
from app.models import (
    AuditLog,
    Organization,
    OutboxNotification,
    PasswordResetToken,
    Role,
    SecurityEvent,
    User,
    UserSession,
)
from app.monitoring.event_bus import MonitoringService
from app.schemas.all import (
    ChangePasswordRequest,
    PasswordResetConfirmSchema,
    PasswordResetRequestSchema,
    ReauthRequest,
    RefreshTokenRequest,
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


def _format_refresh_token(session_id: str, random_part: str) -> str:
    return f"ags_rt_{session_id}.{random_part}"


def _parse_refresh_session_id(raw_refresh: str) -> Optional[str]:
    cleaned = (raw_refresh or "").strip()
    if cleaned.startswith("ags_rt_") and "." in cleaned:
        prefix_part = cleaned[len("ags_rt_"):].split(".", 1)[0]
        return prefix_part or None
    return None


def _issue_user_session_tokens(
    db: Session,
    user: User,
    *,
    active_org_id: Optional[str],
    request: Optional[Request] = None,
    reauth_at: Optional[datetime] = None,
) -> tuple[str, str, UserSession]:
    settings = get_settings()
    now = datetime.now(timezone.utc)
    rand_secret = secrets.token_urlsafe(32)
    sess = UserSession(
        user_id=user.id,
        organization_id=active_org_id,
        refresh_token_hash="pending",
        token_family_id=secrets.token_hex(16),
        session_version=int(getattr(user, "token_version", 1) or 1),
        ip_address=(request.client.host if request and request.client else None),
        user_agent=(request.headers.get("user-agent", "")[:255] if request else None),
        last_seen_at=now,
        reauth_at=reauth_at,
        expires_at=now + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
        is_revoked=False,
    )
    db.add(sess)
    db.flush()

    raw_refresh = _format_refresh_token(sess.id, rand_secret)
    sess.refresh_token_hash = hash_api_key(raw_refresh)

    access_token = create_access_token(
        user.id,
        user.active_role_name,
        organization_id=active_org_id,
        session_id=sess.id,
        token_version=int(getattr(user, "token_version", 1) or 1),
        reauth_at=reauth_at,
    )
    return access_token, raw_refresh, sess


def dispatch_password_reset_notification(
    db: Session,
    *,
    user: User,
    raw_token: str,
) -> None:
    """Record redacted account recovery notification in outbox (delivery hook for SMTP/integrations)."""
    _ = raw_token  # Never persist raw recovery tokens into notification previews or audit logs
    db.add(
        OutboxNotification(
            organization_id=user.organization_id,
            recipient_user_id=user.id,
            recipient_email=user.email,
            channel="IN_APP",
            subject="AgentShield Account Recovery Requested",
            body_preview=(
                f"A password recovery token was generated for {user.email}. "
                "Complete reset within 15 minutes using your recovery link."
            ),
            dashboard_link="/login?mode=reset",
            status="QUEUED",
        )
    )


@router.post("/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
@limiter.limit("20/minute")
def register(request: Request, payload: UserRegisterRequest, db: Session = Depends(get_db)):
    with system_rls_context(db, reason="user_registration"):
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
            token_version=1,
        )
        db.add(user)
        db.flush()

        if creating_new_org:
            org, membership, _policy = provision_organization(
                db,
                name=payload.organization_name.strip(),
                domain=payload.organization_domain
                or (payload.email.split("@")[-1] if "@" in payload.email else "enterprise.local"),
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
        now = datetime.now(timezone.utc)
        resolve_tenant_context(db, user, jwt_org_id=active_org_id)
        token, refresh_token, sess = _issue_user_session_tokens(
            db, user, active_org_id=active_org_id, request=request, reauth_at=now
        )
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
                details={"department": user.department, "organization_id": active_org_id, "session_id": sess.id},
            )
        )
        db.commit()
        db.refresh(user)
        resolve_tenant_context(db, user, jwt_org_id=active_org_id)

    set_session_tenant_context(db, active_org_id, bypass=False)
    return TokenResponse(
        access_token=token,
        refresh_token=refresh_token,
        session_id=sess.id,
        expires_in=get_settings().ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        user=_to_user_response(user, db),
    )


@router.post("/login", response_model=TokenResponse)
@limiter.limit("30/minute")
def login(request: Request, payload: UserLoginRequest, db: Session = Depends(get_db)):
    settings = get_settings()
    now = datetime.now(timezone.utc)
    user = db.query(User).filter(User.email == payload.email.lower()).first()

    if user and user.locked_until:
        locked_dt = (
            user.locked_until
            if user.locked_until.tzinfo
            else user.locked_until.replace(tzinfo=timezone.utc)
        )
        if now < locked_dt:
            with system_rls_context(db, reason="login_lockout_audit"):
                db.add(
                    AuditLog(
                        event_type="LOGIN_LOCKED_OUT",
                        actor_user_id=user.id,
                        organization_id=user.organization_id,
                        decision="BLOCK",
                        risk_level="HIGH",
                        origin_source="USER_INPUT",
                        explanation=f"Blocked login attempt for locked account {user.email}.",
                        details={"locked_until": locked_dt.isoformat()},
                    )
                )
                db.commit()
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Account temporarily locked due to repeated failed login attempts. Try again later.",
            )

    if not user or not verify_password(payload.password, user.hashed_password):
        if user:
            with system_rls_context(db, reason="login_failed_attempt"):
                user.failed_login_attempts = int(user.failed_login_attempts or 0) + 1
                user.last_failed_login_at = now
                if user.failed_login_attempts >= settings.MAX_FAILED_LOGIN_ATTEMPTS:
                    user.locked_until = now + timedelta(minutes=settings.LOGIN_LOCKOUT_MINUTES)
                    event_type = "LOGIN_BRUTE_FORCE_LOCKOUT"
                    risk = "HIGH"
                    if user.organization_id:
                        MonitoringService.emit(
                            db,
                            event_category="THREAT_ALERT",
                            event_type=event_type,
                            severity="HIGH",
                            source_type="AUTH",
                            organization_id=user.organization_id,
                            decision="BLOCK",
                            title=f"Account Locked After Brute-Force Attempts: {user.email}",
                            summary=f"{user.failed_login_attempts} consecutive failed logins triggered temporary lockout.",
                        )
                else:
                    event_type = "USER_LOGIN_FAILED"
                    risk = "MEDIUM"
                db.add(
                    AuditLog(
                        event_type=event_type,
                        actor_user_id=user.id,
                        organization_id=user.organization_id,
                        decision="BLOCK",
                        risk_level=risk,
                        origin_source="USER_INPUT",
                        explanation=f"Failed password attempt #{user.failed_login_attempts} for {user.email}.",
                        details={"failed_attempts": user.failed_login_attempts},
                    )
                )
                db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is disabled.",
        )

    with system_rls_context(db, reason="user_login_resolve"):
        user.failed_login_attempts = 0
        user.locked_until = None
        resolve_tenant_context(db, user)
        active_org_id = user.active_organization_id
        token, refresh_token, sess = _issue_user_session_tokens(
            db, user, active_org_id=active_org_id, request=request, reauth_at=now
        )
        db.add(
            AuditLog(
                event_type="USER_LOGIN",
                actor_user_id=user.id,
                organization_id=active_org_id,
                decision="ALLOW",
                risk_level="LOW",
                origin_source="USER_INPUT",
                explanation=f"User {user.email} signed in.",
                details={
                    "role": user.active_role_name,
                    "organization_id": active_org_id,
                    "session_id": sess.id,
                },
            )
        )
        db.commit()

    set_session_tenant_context(db, active_org_id, bypass=False)
    return TokenResponse(
        access_token=token,
        refresh_token=refresh_token,
        session_id=sess.id,
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        user=_to_user_response(user, db),
    )


@router.post("/refresh", response_model=TokenResponse)
@limiter.limit("60/minute")
def refresh_session(
    request: Request,
    payload: RefreshTokenRequest,
    db: Session = Depends(get_db),
):
    """Rotate refresh token with automatic reuse-detection and family revocation."""
    settings = get_settings()
    now = datetime.now(timezone.utc)
    raw = payload.refresh_token.strip()
    presented_hash = hash_api_key(raw)
    sid = _parse_refresh_session_id(raw)

    with system_rls_context(db, reason="refresh_token_rotation"):
        sess = (
            db.query(UserSession).filter(UserSession.id == sid).first()
            if sid
            else db.query(UserSession).filter(UserSession.refresh_token_hash == presented_hash).first()
        )
        if not sess:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh token.")

        user = db.query(User).filter(User.id == sess.user_id).first()
        if not hmac.compare_digest(presented_hash, sess.refresh_token_hash):
            # Previously rotated refresh token replayed -> compromise/reuse detected -> revoke entire token family
            family_sessions = (
                db.query(UserSession)
                .filter(UserSession.token_family_id == sess.token_family_id, UserSession.is_revoked.is_(False))
                .all()
            )
            for item in family_sessions:
                item.is_revoked = True
                item.revoked_at = now
                item.revoked_reason = "REFRESH_TOKEN_REUSE_DETECTED"
            if user:
                user.token_version = int(getattr(user, "token_version", 1) or 1) + 1
                db.add(
                    AuditLog(
                        event_type="REFRESH_TOKEN_REUSE_DETECTED",
                        actor_user_id=user.id,
                        organization_id=user.organization_id,
                        decision="BLOCK",
                        risk_level="CRITICAL",
                        origin_source="SYSTEM_POLICY",
                        explanation=f"Revoked token family {sess.token_family_id} after refresh token reuse.",
                        details={"session_id": sess.id, "token_family_id": sess.token_family_id},
                    )
                )
                if user.organization_id:
                    MonitoringService.emit(
                        db,
                        event_category="THREAT_ALERT",
                        event_type="REFRESH_TOKEN_REUSE_DETECTED",
                        severity="CRITICAL",
                        source_type="AUTH",
                        organization_id=user.organization_id,
                        decision="BLOCK",
                        title=f"Refresh Token Reuse Detected: {user.email}",
                        summary="Revoked active session family after stale refresh token replay.",
                    )
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Refresh token reuse detected; session family revoked.",
            )

        if sess.is_revoked or not user or not user.is_active:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session has been revoked.")

        exp_dt = sess.expires_at if sess.expires_at.tzinfo else sess.expires_at.replace(tzinfo=timezone.utc)
        if now > exp_dt:
            sess.is_revoked = True
            sess.revoked_at = now
            sess.revoked_reason = "EXPIRED"
            db.commit()
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token has expired.")

        resolve_tenant_context(db, user, jwt_org_id=sess.organization_id)
        active_org_id = user.active_organization_id

        # Rotate refresh token & clear reauth_at so refreshed sessions require password confirmation for privileged ops
        new_refresh = _format_refresh_token(sess.id, secrets.token_urlsafe(32))
        sess.refresh_token_hash = hash_api_key(new_refresh)
        sess.last_seen_at = now
        sess.reauth_at = None
        sess.organization_id = active_org_id
        sess.session_version = int(getattr(user, "token_version", 1) or 1)
        new_access = create_access_token(
            user.id,
            user.active_role_name,
            organization_id=active_org_id,
            session_id=sess.id,
            token_version=int(getattr(user, "token_version", 1) or 1),
            reauth_at=None,
        )
        db.commit()

    set_session_tenant_context(db, active_org_id, bypass=False)
    return TokenResponse(
        access_token=new_access,
        refresh_token=new_refresh,
        session_id=sess.id,
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        user=_to_user_response(user, db),
    )


@router.post("/reauthenticate")
@limiter.limit("30/minute")
def reauthenticate(
    request: Request,
    payload: ReauthRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Verify current password and refresh reauth timestamp on active session for privileged actions."""
    if not verify_password(payload.password, current_user.hashed_password):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid password for reauthentication.")

    now = datetime.now(timezone.utc)
    sess: Optional[UserSession] = getattr(current_user, "_active_session", None)
    if sess is not None:
        sess.reauth_at = now
    active_org_id = current_user.active_organization_id
    new_token = create_access_token(
        current_user.id,
        current_user.active_role_name,
        organization_id=active_org_id,
        session_id=sess.id if sess else None,
        token_version=int(getattr(current_user, "token_version", 1) or 1),
        reauth_at=now,
    )
    db.add(
        AuditLog(
            event_type="USER_REAUTHENTICATED",
            actor_user_id=current_user.id,
            organization_id=active_org_id,
            decision="ALLOW",
            risk_level="LOW",
            origin_source="USER_INPUT",
            explanation=f"User {current_user.email} completed privileged-action reauthentication.",
            details={"session_id": sess.id if sess else None},
        )
    )
    db.commit()
    return {
        "status": "reauthenticated",
        "reauth_at": now.isoformat(),
        "access_token": new_token,
    }


@router.get("/sessions")
def list_my_sessions(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """List server-tracked sessions for the authenticated user."""
    active_sess: Optional[UserSession] = getattr(current_user, "_active_session", None)
    rows = (
        db.query(UserSession)
        .filter(UserSession.user_id == current_user.id)
        .order_by(UserSession.created_at.desc())
        .limit(25)
        .all()
    )
    return {
        "items": [
            {
                "id": s.id,
                "organization_id": s.organization_id,
                "ip_address": s.ip_address,
                "user_agent": s.user_agent,
                "is_current": bool(active_sess and s.id == active_sess.id),
                "is_revoked": s.is_revoked,
                "revoked_reason": s.revoked_reason,
                "last_seen_at": s.last_seen_at.isoformat() if s.last_seen_at else None,
                "expires_at": s.expires_at.isoformat() if s.expires_at else None,
                "created_at": s.created_at.isoformat() if s.created_at else None,
            }
            for s in rows
        ]
    }


@router.post("/logout")
def logout_current_session(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Revoke current server-side user session immediately."""
    sess: Optional[UserSession] = getattr(current_user, "_active_session", None)
    if sess is not None and not sess.is_revoked:
        sess.is_revoked = True
        sess.revoked_at = datetime.now(timezone.utc)
        sess.revoked_reason = "USER_LOGOUT"
    db.add(
        AuditLog(
            event_type="USER_LOGOUT",
            actor_user_id=current_user.id,
            organization_id=current_user.active_organization_id,
            decision="ALLOW",
            risk_level="LOW",
            origin_source="USER_INPUT",
            explanation=f"User {current_user.email} logged out and revoked session.",
            details={"session_id": sess.id if sess else None},
        )
    )
    db.commit()
    return {"status": "logged_out", "session_revoked": True}


@router.post("/sessions/{session_id}/revoke")
def revoke_specific_session(
    session_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Revoke one of the current user's tracked sessions."""
    target = (
        db.query(UserSession)
        .filter(UserSession.id == session_id, UserSession.user_id == current_user.id)
        .first()
    )
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session not found.")
    target.is_revoked = True
    target.revoked_at = datetime.now(timezone.utc)
    target.revoked_reason = "USER_REVOKED_SESSION"
    db.add(
        AuditLog(
            event_type="USER_SESSION_REVOKED",
            actor_user_id=current_user.id,
            organization_id=current_user.active_organization_id,
            decision="ALLOW",
            risk_level="MEDIUM",
            origin_source="USER_INPUT",
            explanation=f"Revoked session {target.id}.",
            details={"session_id": target.id},
        )
    )
    db.commit()
    return {"id": target.id, "is_revoked": True}


@router.post("/sessions/revoke-all")
def revoke_all_sessions(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_recent_reauth),
):
    """Revoke every active session and bump token_version (requires recent reauthentication)."""
    now = datetime.now(timezone.utc)
    rows = (
        db.query(UserSession)
        .filter(UserSession.user_id == current_user.id, UserSession.is_revoked.is_(False))
        .all()
    )
    for s in rows:
        s.is_revoked = True
        s.revoked_at = now
        s.revoked_reason = "REVOKE_ALL_SESSIONS"
    current_user.token_version = int(getattr(current_user, "token_version", 1) or 1) + 1
    db.add(
        AuditLog(
            event_type="USER_ALL_SESSIONS_REVOKED",
            actor_user_id=current_user.id,
            organization_id=current_user.active_organization_id,
            decision="ALLOW",
            risk_level="MEDIUM",
            origin_source="USER_INPUT",
            explanation=f"Revoked {len(rows)} active sessions and incremented token_version for {current_user.email}.",
            details={"revoked_count": len(rows), "token_version": current_user.token_version},
        )
    )
    db.commit()
    return {"revoked_count": len(rows), "token_version": current_user.token_version}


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
    with system_rls_context(db, reason="profile_update_refresh"):
        resolve_tenant_context(db, current_user, jwt_org_id=active_org_id)
    set_session_tenant_context(db, active_org_id, bypass=False)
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

    now = datetime.now(timezone.utc)
    active_sess: Optional[UserSession] = getattr(current_user, "_active_session", None)
    current_user.hashed_password = hash_password(payload.new_password)
    current_user.token_version = int(getattr(current_user, "token_version", 1) or 1) + 1

    # Revoke all OTHER sessions so stolen sessions cannot persist across password change
    others = (
        db.query(UserSession)
        .filter(UserSession.user_id == current_user.id, UserSession.is_revoked.is_(False))
        .all()
    )
    for s in others:
        if active_sess and s.id == active_sess.id:
            s.session_version = current_user.token_version
            s.reauth_at = now
            continue
        s.is_revoked = True
        s.revoked_at = now
        s.revoked_reason = "PASSWORD_CHANGED"

    fresh_token = create_access_token(
        current_user.id,
        current_user.active_role_name,
        organization_id=current_user.active_organization_id,
        session_id=active_sess.id if active_sess else None,
        token_version=current_user.token_version,
        reauth_at=now,
    )
    db.add(
        AuditLog(
            event_type="USER_PASSWORD_CHANGED",
            actor_user_id=current_user.id,
            organization_id=current_user.active_organization_id,
            decision="ALLOW",
            risk_level="MEDIUM",
            origin_source="USER_INPUT",
            explanation=f"User {current_user.email} changed password and invalidated prior sessions.",
            details={"token_version": current_user.token_version},
        )
    )
    db.commit()
    return {
        "status": "updated",
        "message": "Password changed successfully.",
        "access_token": fresh_token,
    }


@router.post("/password-reset/request")
@limiter.limit("10/minute")
def request_password_reset(
    request: Request,
    payload: PasswordResetRequestSchema,
    db: Session = Depends(get_db),
):
    """Initiate non-enumerating single-use account recovery token flow."""
    settings = get_settings()
    now = datetime.now(timezone.utc)
    email = payload.email.strip().lower()
    with system_rls_context(db, reason="password_reset_request"):
        user = db.query(User).filter(User.email == email, User.is_active.is_(True)).first()
        if user:
            prior = (
                db.query(PasswordResetToken)
                .filter(PasswordResetToken.user_id == user.id, PasswordResetToken.used_at.is_(None))
                .all()
            )
            for item in prior:
                item.used_at = now

            raw_token, token_hash = generate_password_reset_token()
            db.add(
                PasswordResetToken(
                    user_id=user.id,
                    token_hash=token_hash,
                    expires_at=now + timedelta(minutes=settings.PASSWORD_RESET_TTL_MINUTES),
                )
            )
            dispatch_password_reset_notification(db, user=user, raw_token=raw_token)
            db.add(
                AuditLog(
                    event_type="PASSWORD_RESET_REQUESTED",
                    actor_user_id=user.id,
                    organization_id=user.organization_id,
                    decision="ALLOW",
                    risk_level="MEDIUM",
                    origin_source="USER_INPUT",
                    explanation=f"Password reset token issued for {user.email}.",
                    details={},
                )
            )
            db.commit()

    return {
        "status": "accepted",
        "message": "If an active account matches that email, recovery instructions have been issued.",
    }


@router.post("/password-reset/confirm")
@limiter.limit("10/minute")
def confirm_password_reset(
    request: Request,
    payload: PasswordResetConfirmSchema,
    db: Session = Depends(get_db),
):
    """Validate single-use recovery token, update password, and revoke all existing sessions."""
    now = datetime.now(timezone.utc)
    token_hash = hash_api_key(payload.token.strip())
    with system_rls_context(db, reason="password_reset_confirm"):
        rec = (
            db.query(PasswordResetToken)
            .filter(PasswordResetToken.token_hash == token_hash)
            .first()
        )
        if not rec or rec.used_at is not None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid or already-used password reset token.",
            )
        exp_dt = rec.expires_at if rec.expires_at.tzinfo else rec.expires_at.replace(tzinfo=timezone.utc)
        if now > exp_dt:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Password reset token has expired.",
            )

        user = db.query(User).filter(User.id == rec.user_id).first()
        if not user or not user.is_active:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Account is unavailable for password reset.",
            )

        rec.used_at = now
        user.hashed_password = hash_password(payload.new_password)
        user.failed_login_attempts = 0
        user.locked_until = None
        user.token_version = int(getattr(user, "token_version", 1) or 1) + 1

        active_sessions = (
            db.query(UserSession)
            .filter(UserSession.user_id == user.id, UserSession.is_revoked.is_(False))
            .all()
        )
        for s in active_sessions:
            s.is_revoked = True
            s.revoked_at = now
            s.revoked_reason = "PASSWORD_RESET"

        db.add(
            AuditLog(
                event_type="PASSWORD_RESET_COMPLETED",
                actor_user_id=user.id,
                organization_id=user.organization_id,
                decision="ALLOW",
                risk_level="MEDIUM",
                origin_source="USER_INPUT",
                explanation=f"Completed password recovery and revoked {len(active_sessions)} sessions for {user.email}.",
                details={"revoked_sessions": len(active_sessions), "token_version": user.token_version},
            )
        )
        db.commit()

    return {"status": "reset_complete", "message": "Password has been reset and existing sessions revoked."}
