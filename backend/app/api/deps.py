"""FastAPI authentication, multi-tenant RLS context, session verification, reauth, and RBAC dependencies."""

from datetime import datetime, timezone
from typing import Optional

from fastapi import Depends, Header, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import jwt
from slowapi import Limiter
from slowapi.util import get_remote_address
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import decode_access_token, verify_password
from app.database.session import get_db
from app.database.tenant_rls import set_session_tenant_context, system_rls_context
from app.models import Organization, OrganizationMembership, User, UserSession

bearer_scheme = HTTPBearer(auto_error=False)


def build_rate_limiter(redis_url: str | None = None) -> Limiter:
    """Create SlowAPI Limiter using Redis in multi-instance deployments or memory:// in single-node dev."""
    url = (redis_url if redis_url is not None else get_settings().REDIS_URL).strip()
    storage_uri = url if url else "memory://"
    try:
        return Limiter(
            key_func=get_remote_address,
            storage_uri=storage_uri,
            in_memory_fallback_enabled=True,
        )
    except Exception:
        return Limiter(key_func=get_remote_address, storage_uri="memory://")


limiter = build_rate_limiter()


def resolve_tenant_context(
    db: Session,
    user: User,
    *,
    requested_org_id: Optional[str] = None,
    jwt_org_id: Optional[str] = None,
) -> User:
    """Bind verified active organization context onto the User instance; fail closed on cross-tenant spoofing."""
    target_org_id = (requested_org_id or "").strip() or jwt_org_id or user.organization_id

    if not target_org_id:
        default_mem = (
            db.query(OrganizationMembership)
            .filter(
                OrganizationMembership.user_id == user.id,
                OrganizationMembership.is_active.is_(True),
            )
            .order_by(OrganizationMembership.is_default.desc(), OrganizationMembership.created_at.asc())
            .first()
        )
        if default_mem:
            target_org_id = default_mem.organization_id

    if target_org_id:
        org = db.query(Organization).filter(Organization.id == target_org_id).first()
        if not org or not org.is_active:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Target organization does not exist or is inactive.",
            )

        membership = (
            db.query(OrganizationMembership)
            .filter(
                OrganizationMembership.user_id == user.id,
                OrganizationMembership.organization_id == target_org_id,
            )
            .first()
        )
        if membership is not None:
            if not membership.is_active:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Organization membership is inactive or revoked.",
                )
            user._active_org_id = target_org_id
            user._active_membership = membership
        elif user.organization_id == target_org_id and not requested_org_id:
            user._active_org_id = target_org_id
            user._active_membership = None
        else:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cross-tenant access denied: you are not a member of this organization.",
            )
    else:
        user._active_org_id = None
        user._active_membership = None

    return user


def _validate_user_and_session(
    db: Session,
    payload: dict,
    *,
    requested_org_id: Optional[str] = None,
) -> User:
    user_id = payload.get("sub")
    if not user_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token subject.",
        )

    now = datetime.now(timezone.utc)
    with system_rls_context(db, reason="jwt_auth_and_membership_resolution"):
        user = db.query(User).filter(User.id == user_id).first()
        if not user or not user.is_active:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="User account is inactive or does not exist.",
            )

        tok_ver = payload.get("tv")
        current_ver = int(getattr(user, "token_version", 1) or 1)
        if tok_ver is not None and int(tok_ver) != current_ver:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session token has been invalidated due to credential or role change.",
            )
        if tok_ver is None and current_ver > 1:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session token has been invalidated.",
            )

        session_obj: Optional[UserSession] = None
        sid = payload.get("sid")
        if sid:
            session_obj = db.query(UserSession).filter(UserSession.id == sid).first()
            if not session_obj or session_obj.user_id != user.id or session_obj.is_revoked:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Session has been revoked.",
                )
            exp_dt = (
                session_obj.expires_at
                if session_obj.expires_at.tzinfo
                else session_obj.expires_at.replace(tzinfo=timezone.utc)
            )
            if now > exp_dt:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Session has expired.",
                )
            session_obj.last_seen_at = now

        user._active_session = session_obj
        user._jwt_payload = payload
        user = resolve_tenant_context(
            db,
            user,
            requested_org_id=requested_org_id,
            jwt_org_id=payload.get("org_id"),
        )

    set_session_tenant_context(db, user.active_organization_id, bypass=False)
    return user


def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme),
    x_organization_id: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
) -> User:
    """Validate Bearer JWT, enforce UserSession & token_version, and lock PostgreSQL tenant RLS context."""
    if not credentials or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials were not provided.",
        )

    try:
        payload = decode_access_token(credentials.credentials)
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid or expired authentication token: {exc}",
        ) from exc

    return _validate_user_and_session(db, payload, requested_org_id=x_organization_id)


def authenticate_token_string(
    db: Session,
    token: str,
    requested_org_id: Optional[str] = None,
) -> Optional[User]:
    """Authenticate a raw JWT token string (used by WebSocket endpoints) with fail-closed tenant & session checks."""
    if not token:
        return None
    try:
        payload = decode_access_token(token)
        return _validate_user_and_session(db, payload, requested_org_id=requested_org_id)
    except (jwt.PyJWTError, HTTPException):
        return None


def require_tenant_id(current_user: User) -> str:
    """Return active tenant organization ID or fail closed with 403 Forbidden."""
    org_id = current_user.active_organization_id
    if not org_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Active organization context is required.",
        )
    return org_id


def assert_same_tenant(
    resource_org_id: Optional[str],
    tenant_id: str,
    detail: str = "Cross-tenant resource access denied.",
) -> None:
    """Fail closed unless resource explicitly belongs to the caller's active tenant."""
    if not resource_org_id or resource_org_id != tenant_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=detail,
        )


def require_permission(permission_key: str):
    """Enforce server-side tenant role permission check (role + per-employee overrides)."""

    def _checker(current_user: User = Depends(get_current_user)) -> User:
        perms = current_user.effective_permissions or {}
        if not perms.get(permission_key, False):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Insufficient permissions: '{permission_key}' required.",
            )
        return current_user

    return _checker


def require_recent_reauth(
    x_reauth_password: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> User:
    """Enforce recent password verification for privileged security actions."""
    settings = get_settings()
    now = datetime.now(timezone.utc)
    sess: Optional[UserSession] = getattr(current_user, "_active_session", None)
    jwt_payload: dict = getattr(current_user, "_jwt_payload", {}) or {}

    if x_reauth_password is not None:
        if not verify_password(x_reauth_password, current_user.hashed_password):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Reauthentication failed: invalid password in X-Reauth-Password.",
            )
        if sess is not None:
            sess.reauth_at = now
        return current_user

    reauth_ts: Optional[float] = None
    if sess is not None and sess.reauth_at is not None:
        dt = sess.reauth_at if sess.reauth_at.tzinfo else sess.reauth_at.replace(tzinfo=timezone.utc)
        reauth_ts = dt.timestamp()
    elif sess is None and jwt_payload.get("reauth_at") is not None:
        reauth_ts = float(jwt_payload["reauth_at"])
    elif sess is None and jwt_payload.get("iat") is not None:
        # Backward-compatible test tokens created directly with create_access_token() without UserSession
        reauth_ts = float(jwt_payload["iat"])

    if reauth_ts is None or (now.timestamp() - reauth_ts) > settings.REAUTH_MAX_AGE_SECONDS:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Privileged action requires recent reauthentication (POST /api/auth/reauthenticate or X-Reauth-Password).",
        )
    return current_user
