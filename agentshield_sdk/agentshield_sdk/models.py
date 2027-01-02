"""Typed Pydantic models for AgentShield SDK requests and gateway decisions."""

from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class DataSourceItem(BaseModel):
    source_id: Optional[str] = None
    source_type: str = "EXTERNAL_WEB_CONTENT"
    source_label: str = "ExternalDataSource"
    source_url: Optional[str] = None
    content: str = ""
    trust_classification: Optional[str] = None
    sensitivity_classification: str = "INTERNAL"
    parent_ids: List[str] = Field(default_factory=list)
    processing_step: str = "EXTERNAL_AGENT_RETRIEVED"


class ToolCallContext(BaseModel):
    user_request: str = Field(min_length=1)
    session_id: Optional[str] = None
    data_sources: List[DataSourceItem] = Field(default_factory=list)
    influencing_text: str = ""
    parent_provenance_ids: List[str] = Field(default_factory=list)


class GatewayDecisionResult(BaseModel):
    decision: str
    action_id: str
    tool_call_id: str
    tool_name: str
    operation: str
    arguments: Dict[str, Any] = Field(default_factory=dict)
    executed: bool = False
    execution_status: str = "PENDING"
    execution_result: Optional[Dict[str, Any]] = None
    reason: str = ""
    risk_score: float = 0.0
    risk_level: str = "LOW"
    intent_match: bool = False
    prompt_injection_detected: bool = False
    sensitive_data_detected: bool = False
    destination_authorized: bool = False
    approval_request_id: Optional[str] = None
    audit_reference: Optional[str] = None
    execution_capability_token: Optional[str] = None
    agent_id: Optional[str] = None
    session_id: Optional[str] = None
    request_id: Optional[str] = None
    provenance_ids: List[str] = Field(default_factory=list)
    latency_ms: float = 0.0
    idempotent_replay: bool = False
    request_signed: bool = False

    @property
    def is_allowed(self) -> bool:
        return self.decision == "ALLOW"

    @property
    def is_blocked(self) -> bool:
        return self.decision == "BLOCK"

    @property
    def requires_approval(self) -> bool:
        return self.decision == "REQUIRE_APPROVAL"


class AgentProfile(BaseModel):
    id: str
    agent_code: str
    name: str
    description: str = ""
    registered_tools: List[str] = Field(default_factory=list)
    allowed_operations: List[str] = Field(default_factory=list)
    status: str = "ACTIVE"
    execution_state: str = "ACTIVE"
    trust_tier: str = "STANDARD"
    can_delegate: bool = False


class GatewayHealth(BaseModel):
    status: str
    gateway_version: str
    fail_closed: bool
    ai_threat_detection_enabled: bool = True
    active_policy: Optional[str] = None
    active_policy_version: Optional[int] = None
    replay_protection: bool = True
