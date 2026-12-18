"""Pydantic schemas for AgentShield AI 2.0 Gateway, Connectors, and Live Monitor."""

from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class AgentRegisterRequest(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    description: str = Field(default="", max_length=1000)
    registered_tools: List[str] = Field(
        default_factory=lambda: ["email", "file_manager", "database", "web_search", "web_content"]
    )
    allowed_operations: List[str] = Field(default_factory=list)
    policy_config: Dict[str, Any] = Field(default_factory=dict)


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
