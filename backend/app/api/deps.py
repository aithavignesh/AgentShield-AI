"""FastAPI authentication, RBAC authorization, and rate-limiting dependencies."""

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import jwt
from slowapi import Limiter
from slowapi.util import get_remote_address
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import decode_access_token
from app.database.session import get_db
from app.models import User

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


def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    """Validate Bearer JWT token and return active User."""
    if not credentials or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials were not provided.",
        )

    try:
        payload = decode_access_token(credentials.credentials)
        user_id = payload.get("sub")
        if not user_id:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid token subject.",
            )
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid or expired authentication token: {exc}",
        ) from exc

    user = db.query(User).filter(User.id == user_id).first()
    if not user or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account is inactive or does not exist.",
        )
    return user


def require_permission(permission_key: str):
    """Enforce server-side role permission check (role + per-user overrides)."""

    def _checker(current_user: User = Depends(get_current_user)) -> User:
        perms = current_user.effective_permissions or {}
        if not perms.get(permission_key, False):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Insufficient permissions: '{permission_key}' required.",
            )
        return current_user

    return _checker
