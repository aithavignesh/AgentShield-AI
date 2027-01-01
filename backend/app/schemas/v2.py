"""Pydantic schemas for AgentShield AI 2.0 Gateway, Connectors, and Live Monitor."""

from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class AgentRegisterRequest(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    description: str = Field(default="", max_length=1000)
    registered_tools: List[str] = Field(
        default_factory=lambda: ["email", "file_manager", "database", "web_search", "web_content", "github", "cloud_storage"]
    )
    allowed_operations: List[str] = Field(default_factory=list)
    policy_config: Dict[str, Any] = Field(default_factory=dict)
    department_id: Optional[str] = None
    trust_tier: str = Field(default="STANDARD", pattern="^(LOW|STANDARD|TRUSTED|RESTRICTED)$")
    can_delegate: bool = False
    rate_limit_per_minute: int = Field(default=60, ge=1, le=2000)
    daily_tool_call_budget: int = Field(default=500, ge=1, le=100000)
    max_spending_usd: float = Field(default=1000.0, ge=0.0)
    key_ttl_days: Optional[int] = Field(default=None, ge=1, le=365)


class AgentKeyRotateRequest(BaseModel):
    key_ttl_days: Optional[int] = Field(default=None, ge=1, le=365)


class AgentTokenExchangeRequest(BaseModel):
    ttl_seconds: int = Field(default=300, ge=30, le=900)
    scopes: List[str] = Field(default_factory=list)


class AgentTokenRevokeRequest(BaseModel):
    token_jti: Optional[str] = Field(default=None, min_length=6, max_length=64)
    reason: str = Field(default="Revoked by security administrator", max_length=120)


class AgentSuspendRequest(BaseModel):
    reason: str = Field(default="Suspended by security administrator", max_length=500)


class AgentLimitsUpdateRequest(BaseModel):
    rate_limit_per_minute: Optional[int] = Field(default=None, ge=1, le=2000)
    daily_tool_call_budget: Optional[int] = Field(default=None, ge=1, le=100000)
    max_spending_usd: Optional[float] = Field(default=None, ge=0.0)
    max_consecutive_blocks: Optional[int] = Field(default=None, ge=1, le=100)
    trust_tier: Optional[str] = Field(default=None, pattern="^(LOW|STANDARD|TRUSTED|RESTRICTED)$")
    can_delegate: Optional[bool] = None


class ToolOutputScanRequest(BaseModel):
    tool_name: str = Field(min_length=1, max_length=64)
    output_text: str = Field(min_length=1, max_length=50000)
    source_type: str = Field(default="TOOL_OUTPUT", max_length=64)
    session_id: Optional[str] = None


class AgentCommRuleCreateRequest(BaseModel):
    source_agent_id: str
    target_agent_id: str
    allowed: bool = True
    allowed_operations: List[str] = Field(default_factory=list)
    require_approval: bool = False


class AgentHandoffRequest(BaseModel):
    target_agent_id: str
    user_request: str = Field(min_length=1, max_length=4000)
    tool_name: str = Field(min_length=1, max_length=64)
    operation: Optional[str] = Field(default=None, max_length=64)
    arguments: Dict[str, Any] = Field(default_factory=dict)
    parent_provenance_ids: List[str] = Field(default_factory=list)
    influencing_text: str = Field(default="")
    session_id: Optional[str] = None


class DataSourceContextItem(BaseModel):
    source_id: Optional[str] = None
    source_type: str = Field(default="EXTERNAL_WEB_CONTENT")
    source_label: str = Field(default="ExternalDataSource")
    source_url: Optional[str] = None
    content: str = Field(default="")
    trust_classification: Optional[str] = None
    sensitivity_classification: str = Field(default="INTERNAL")
    parent_ids: List[str] = Field(default_factory=list)
    processing_step: str = Field(default="EXTERNAL_AGENT_RETRIEVED")


class ToolCallContext(BaseModel):
    user_request: str = Field(min_length=1, max_length=4000)
    session_id: Optional[str] = None
    data_sources: List[DataSourceContextItem] = Field(default_factory=list)
    influencing_text: str = Field(default="")
    parent_provenance_ids: List[str] = Field(default_factory=list)


class GatewayToolCallRequest(BaseModel):
    request_id: Optional[str] = Field(default=None, max_length=128)
    idempotency_key: Optional[str] = Field(default=None, max_length=128)
    tool_name: str = Field(min_length=1, max_length=64)
    operation: Optional[str] = Field(default=None, max_length=64)
    arguments: Dict[str, Any] = Field(default_factory=dict)
    context: ToolCallContext


class WebFetchRequest(BaseModel):
    url: str = Field(min_length=7, max_length=1000)
    session_id: Optional[str] = None


class GoogleConnectRequest(BaseModel):
    provider: str = Field(pattern="^(gmail|google_drive)$")


class PlatformConnectionCreateRequest(BaseModel):
    platform_slug: str = Field(min_length=2, max_length=48)
    display_name: str = Field(min_length=2, max_length=140)
    connection_method: str = Field(
        default="mcp_streamable_http",
        pattern="^(mcp_streamable_http|openapi_action|function_calling|sdk_adapter|rest_api)$",
    )
    auth_mode: str = Field(
        default="agent_api_key_bearer",
        pattern="^(agent_api_key_bearer|short_lived_jwt|hmac_signed|oauth_dcr_metadata)$",
    )
    agent_id: Optional[str] = None
    allowed_tools: List[str] = Field(
        default_factory=lambda: ["email", "file_manager", "database", "web_search"]
    )
    allowed_operations: List[str] = Field(default_factory=list)
    config_json: Dict[str, Any] = Field(default_factory=dict)


class PlatformToolsUpdateRequest(BaseModel):
    allowed_tools: List[str] = Field(default_factory=list)
    allowed_operations: List[str] = Field(default_factory=list)
    auth_mode: Optional[str] = Field(
        default=None,
        pattern="^(agent_api_key_bearer|short_lived_jwt|hmac_signed|oauth_dcr_metadata)$",
    )

