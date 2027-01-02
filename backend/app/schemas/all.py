"""Pydantic request and response schemas for AgentShield AI REST APIs."""

from datetime import datetime
import re
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field, field_validator

EMAIL_REGEX = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


# ---- Auth ----
class UserRegisterRequest(BaseModel):
    email: str = Field(min_length=5, max_length=255)
    full_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=8, max_length=128)
    department: Optional[str] = Field(default="Engineering", max_length=100)
    organization_name: Optional[str] = Field(default=None, min_length=2, max_length=160)
    organization_domain: Optional[str] = Field(default=None, max_length=160)

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        val = v.strip().lower()
        if not EMAIL_REGEX.match(val):
            raise ValueError("Invalid email address format.")
        return val


class UserLoginRequest(BaseModel):
    email: str = Field(min_length=5, max_length=255)
    password: str

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        val = v.strip().lower()
        if not EMAIL_REGEX.match(val):
            raise ValueError("Invalid email address format.")
        return val


class UserResponse(BaseModel):
    id: str
    email: str
    full_name: str
    role: str
    department: Optional[str] = None
    organization_id: Optional[str] = None
    organization_name: Optional[str] = None
    organizations: List[Dict[str, Any]] = Field(default_factory=list)
    department_id: Optional[str] = None
    team_id: Optional[str] = None
    manager_id: Optional[str] = None
    job_title: Optional[str] = None
    is_active: bool
    permissions: Dict[str, Any] = {}


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    refresh_token: Optional[str] = None
    session_id: Optional[str] = None
    expires_in: Optional[int] = None
    user: UserResponse


class RefreshTokenRequest(BaseModel):
    refresh_token: str = Field(min_length=16, max_length=256)


class ReauthRequest(BaseModel):
    password: str = Field(min_length=1, max_length=128)


class PasswordResetRequestSchema(BaseModel):
    email: str = Field(min_length=5, max_length=255)


class PasswordResetConfirmSchema(BaseModel):
    token: str = Field(min_length=16, max_length=256)
    new_password: str = Field(min_length=8, max_length=128)


# ---- Agent ----
class AgentChatRequest(BaseModel):
    prompt: str = Field(min_length=1, max_length=4000)
    session_id: Optional[str] = None


# ---- Security Evaluate ----
class SecurityEvaluateRequest(BaseModel):
    user_prompt: str = Field(min_length=1, max_length=4000)
    tool_name: str = Field(min_length=1, max_length=64)
    operation: str = Field(min_length=1, max_length=64)
    arguments: Dict[str, Any] = Field(default_factory=dict)
    source_type: str = Field(default="USER_INPUT")
    influencing_text: str = Field(default="")
    session_id: Optional[str] = None
    execute_if_allowed: bool = False


# ---- Policies ----
class PolicyCreateRequest(BaseModel):
    name: str = Field(min_length=3, max_length=120)
    description: str = ""
    organization_id: Optional[str] = None
    allowed_tools: List[str] = Field(default_factory=lambda: ["email", "file_manager", "database", "web_search", "github", "cloud_storage"])
    restricted_tools: List[str] = Field(default_factory=list)
    allowed_destinations: List[str] = Field(default_factory=lambda: ["@agentshield.local"])
    blocked_destinations: List[str] = Field(default_factory=list)
    blocked_operations: List[str] = Field(default_factory=list)
    absolute_blocked_operations: List[str] = Field(default_factory=list)
    approval_required_actions: List[str] = Field(default_factory=list)
    sensitive_classifications: List[str] = Field(default_factory=lambda: ["CONFIDENTIAL", "RESTRICTED"])
    block_untrusted_external_transfer: bool = True
    block_prompt_injection: bool = True
    fail_closed: bool = True
    dlp_redact_sensitive_args: bool = True
    allow_self_approval: bool = False
    approval_amount_threshold_usd: float = Field(default=500.0, ge=0.0)
    require_multi_level_above_usd: float = Field(default=2500.0, ge=0.0)
    allowed_hours_utc: Optional[Dict[str, int]] = None
    department_restrictions: Dict[str, Any] = Field(default_factory=dict)
    is_active: bool = True


class PolicyUpdateRequest(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    organization_id: Optional[str] = None
    allowed_tools: Optional[List[str]] = None
    restricted_tools: Optional[List[str]] = None
    allowed_destinations: Optional[List[str]] = None
    blocked_destinations: Optional[List[str]] = None
    blocked_operations: Optional[List[str]] = None
    absolute_blocked_operations: Optional[List[str]] = None
    approval_required_actions: Optional[List[str]] = None
    sensitive_classifications: Optional[List[str]] = None
    block_untrusted_external_transfer: Optional[bool] = None
    block_prompt_injection: Optional[bool] = None
    fail_closed: Optional[bool] = None
    dlp_redact_sensitive_args: Optional[bool] = None
    allow_self_approval: Optional[bool] = None
    approval_amount_threshold_usd: Optional[float] = Field(default=None, ge=0.0)
    require_multi_level_above_usd: Optional[float] = Field(default=None, ge=0.0)
    allowed_hours_utc: Optional[Dict[str, int]] = None
    department_restrictions: Optional[Dict[str, Any]] = None
    is_active: Optional[bool] = None


# ---- Approvals ----
class ApprovalDecisionRequest(BaseModel):
    comment: str = Field(default="", max_length=500)


class ApprovalDelegateRequest(BaseModel):
    delegate_to_user_id: str = Field(min_length=1, max_length=64)
    reason: str = Field(default="", max_length=500)


class ApprovalActionReasonRequest(BaseModel):
    reason: str = Field(default="", max_length=500)


# ---- Settings ----
class ModelConfigUpdateRequest(BaseModel):
    provider: str = Field(pattern="^(local_deterministic|ollama|openai_compatible)$")
    model_name: str = Field(min_length=1, max_length=120)
    base_url: str = Field(min_length=1, max_length=255)
    temperature: float = Field(ge=0.0, le=2.0, default=0.1)
    timeout_seconds: int = Field(ge=1, le=120, default=20)
    enable_llm_injection_classifier: bool = True
    enable_semantic_similarity: bool = True


class UserProfileUpdateRequest(BaseModel):
    full_name: str = Field(min_length=2, max_length=120)
    department: Optional[str] = Field(default="Engineering", max_length=100)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(min_length=1)
    new_password: str = Field(min_length=8, max_length=128)

