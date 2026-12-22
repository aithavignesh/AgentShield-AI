"""Authentication, password hashing, JWT tokens, API keys, Fernet encryption, and payload canonical hashing."""

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import secrets
from typing import Any, Dict, Optional, Tuple

import bcrypt
from cryptography.fernet import Fernet, InvalidToken
import jwt

from app.core.config import get_settings


def hash_password(password: str) -> str:
    """Hash a plaintext password using bcrypt."""
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(password.encode("utf-8"), salt).decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a plaintext password against a stored bcrypt hash."""
    try:
        return bcrypt.checkpw(
            plain_password.encode("utf-8"),
            hashed_password.encode("utf-8"),
        )
    except ValueError:
        return False


def create_access_token(
    subject: str,
    role: str,
    expires_delta: Optional[timedelta] = None,
    organization_id: Optional[str] = None,
    *,
    session_id: Optional[str] = None,
    token_version: Optional[int] = None,
    reauth_at: Optional[datetime] = None,
    jti: Optional[str] = None,
) -> str:
    """Create a signed JWT access token bound to user identity, role, session, and active tenant."""
    settings = get_settings()
    now = datetime.now(timezone.utc)
    expire = now + (expires_delta or timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES))
    payload: Dict[str, Any] = {
        "sub": subject,
        "role": role,
        "tok_type": "access",
        "jti": jti or secrets.token_hex(12),
        "exp": expire,
        "iat": now,
    }
    if organization_id:
        payload["org_id"] = organization_id
    if session_id:
        payload["sid"] = session_id
    if token_version is not None:
        payload["tv"] = int(token_version)
    if reauth_at is not None:
        ts = reauth_at if reauth_at.tzinfo else reauth_at.replace(tzinfo=timezone.utc)
        payload["reauth_at"] = int(ts.timestamp())
    return jwt.encode(payload, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


def decode_access_token(token: str) -> Dict[str, Any]:
    """Decode and validate a JWT access token."""
    settings = get_settings()
    payload = jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
    tok_type = payload.get("tok_type")
    if tok_type and tok_type != "access":
        raise jwt.InvalidTokenError("Token is not a user access token.")
    return payload


def mint_agent_session_token(
    *,
    agent_id: str,
    agent_code: str,
    organization_id: Optional[str],
    key_version: int,
    scopes: Optional[list] = None,
    ttl_seconds: int = 300,
) -> Tuple[str, str, int]:
    """Mint a short-lived signed JWT agent session token bound to tenant, agent, and key version."""
    settings = get_settings()
    now = datetime.now(timezone.utc)
    clamped_ttl = max(30, min(int(ttl_seconds), 900))
    expire = now + timedelta(seconds=clamped_ttl)
    jti = secrets.token_hex(16)
    payload: Dict[str, Any] = {
        "sub": agent_id,
        "agent_code": agent_code,
        "org_id": organization_id or "",
        "kv": int(key_version),
        "scopes": list(scopes or []),
        "tok_type": "agent_session",
        "jti": jti,
        "iat": now,
        "exp": expire,
    }
    token = jwt.encode(payload, settings.SECRET_KEY, algorithm=settings.ALGORITHM)
    return token, jti, int(expire.timestamp())


def decode_agent_session_token(token: str) -> Dict[str, Any]:
    """Decode and verify a short-lived external agent session token."""
    settings = get_settings()
    payload = jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
    if payload.get("tok_type") != "agent_session":
        raise jwt.InvalidTokenError("Invalid agent session token type.")
    return payload


def generate_refresh_token() -> Tuple[str, str]:
    """Generate a high-entropy opaque refresh token and its HMAC-SHA256 hash."""
    raw = f"ags_rt_{secrets.token_urlsafe(36)}"
    return raw, hash_api_key(raw)


def generate_password_reset_token() -> Tuple[str, str]:
    """Generate a high-entropy single-use password reset token and its HMAC-SHA256 hash."""
    raw = f"ags_rst_{secrets.token_urlsafe(32)}"
    return raw, hash_api_key(raw)


def compute_payload_hash(
    tool_name: str,
    operation: str,
    arguments: Dict[str, Any],
    policy_version: int = 1,
    agent_id: Optional[str] = None,
) -> str:
    """Compute a deterministic SHA-256 hash binding approval to exact payload, agent, and policy version."""
    canonical = json.dumps(
        {
            "tool_name": tool_name,
            "operation": operation,
            "arguments": arguments,
            "policy_version": policy_version,
            "agent_id": agent_id or "",
        },
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def generate_agent_api_key() -> Tuple[str, str, str]:
    """Generate a high-entropy agent API key, its display prefix, and SHA-256 hash."""
    raw_token = f"ags_live_{secrets.token_urlsafe(32)}"
    prefix = raw_token[:16]
    digest = hash_api_key(raw_token)
    return raw_token, prefix, digest


def hash_api_key(raw_key: str) -> str:
    """Hash an API key using HMAC-SHA256 keyed by SECRET_KEY (or deterministic SHA-256)."""
    settings = get_settings()
    return hmac.new(
        settings.SECRET_KEY.encode("utf-8"),
        raw_key.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def verify_api_key_hash(raw_key: str, stored_hash: str) -> bool:
    """Constant-time verification of an agent API key."""
    candidate = hash_api_key(raw_key)
    return hmac.compare_digest(candidate, stored_hash)


def _get_fernet() -> Fernet:
    settings = get_settings()
    if settings.INTEGRATION_ENCRYPTION_KEY:
        raw_key = settings.INTEGRATION_ENCRYPTION_KEY.encode("utf-8")
        return Fernet(raw_key)
    derived = hashlib.sha256(settings.SECRET_KEY.encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(derived))


def encrypt_secret_json(data: Dict[str, Any]) -> str:
    """Encrypt integration OAuth tokens or secrets at rest with Fernet AES-128-CBC+HMAC."""
    serialized = json.dumps(data, sort_keys=True).encode("utf-8")
    return _get_fernet().encrypt(serialized).decode("utf-8")


def decrypt_secret_json(ciphertext: Optional[str]) -> Dict[str, Any]:
    """Decrypt stored integration credentials; returns empty dict on invalid/missing token."""
    if not ciphertext:
        return {}
    try:
        raw = _get_fernet().decrypt(ciphertext.encode("utf-8"))
        return json.loads(raw.decode("utf-8"))
    except (InvalidToken, ValueError, json.JSONDecodeError):
        return {}


def compute_request_signature(secret: str, timestamp: str, body_str: str) -> str:
    """Compute HMAC-SHA256 request signature for integrity verification."""
    msg = f"{timestamp}.{body_str}".encode("utf-8")
    return hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def mint_execution_token(
    *,
    tool_call_id: str,
    action_code: str,
    decision: str,
    payload_hash: str,
    ttl_seconds: int = 60,
) -> Tuple[str, int]:
    """Mint a short-lived HMAC-SHA256 capability token authorizing a single tool execution."""
    settings = get_settings()
    exp = int(datetime.now(timezone.utc).timestamp()) + max(5, int(ttl_seconds))
    msg = f"{tool_call_id}:{action_code}:{decision}:{payload_hash}:{exp}".encode("utf-8")
    sig = hmac.new(settings.SECRET_KEY.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return sig, exp


def verify_execution_token(
    *,
    token: str,
    tool_call_id: str,
    action_code: str,
    decision: str,
    payload_hash: str,
    expires_at_ts: int,
) -> bool:
    """Verify HMAC capability token and expiry before executing any protected tool."""
    if not token or decision not in {"ALLOW", "APPROVED"}:
        return False
    if int(datetime.now(timezone.utc).timestamp()) > int(expires_at_ts):
        return False
    settings = get_settings()
    msg = f"{tool_call_id}:{action_code}:{decision}:{payload_hash}:{int(expires_at_ts)}".encode("utf-8")
    expected = hmac.new(settings.SECRET_KEY.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return hmac.compare_digest(token, expected)


def compute_audit_record_hash(
    *,
    event_type: str,
    action_code: Optional[str],
    decision: Optional[str],
    explanation: str,
    details: Dict[str, Any],
    prev_record_hash: Optional[str],
) -> str:
    """Compute a tamper-evident SHA-256 chain digest over an AuditLog entry."""
    canonical = json.dumps(
        {
            "event_type": event_type,
            "action_code": action_code or "",
            "decision": decision or "",
            "explanation": explanation,
            "details": details or {},
            "prev_record_hash": prev_record_hash or ("0" * 64),
        },
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def redact_secrets(text: str) -> str:
    """Mask common API keys, bearer tokens, PII, and credential patterns before logging."""
    import re

    patterns = [
        (r"(sk-[A-Za-z0-9_-]{12,})", "sk-***REDACTED***"),
        (r"(ags_live_[A-Za-z0-9_-]{8,})", "ags_live_***REDACTED***"),
        (r"(gh[pousr]_[A-Za-z0-9_]{12,})", "ghp_***REDACTED***"),
        (r"(AKIA[0-9A-Z]{16})", "AKIA***REDACTED***"),
        (r"(Bearer\s+[A-Za-z0-9._-]{10,})", "Bearer ***REDACTED***"),
        (r"(api[_-]?key\s*[:=]\s*['\"]?)([A-Za-z0-9_-]{8,})", r"\1***REDACTED***"),
        (r"(password\s*[:=]\s*['\"]?)([^\s'\"]{4,})", r"\1***REDACTED***"),
        (r"\b(\d{3}-\d{2}-\d{4})\b", "***-**-****"),
    ]
    sanitized = text
    for pattern, replacement in patterns:
        sanitized = re.sub(pattern, replacement, sanitized, flags=re.IGNORECASE)
    return sanitized


def redact_sensitive_payload(data: Any) -> Any:
    """Recursively redact secrets/PII inside tool argument dictionaries."""
    if isinstance(data, str):
        return redact_secrets(data)
    if isinstance(data, dict):
        return {k: redact_sensitive_payload(v) for k, v in data.items()}
    if isinstance(data, list):
        return [redact_sensitive_payload(v) for v in data]
    return data
