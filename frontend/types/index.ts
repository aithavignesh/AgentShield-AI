export type DecisionType = "ALLOW" | "BLOCK" | "REQUIRE_APPROVAL";

export interface OrganizationSummary {
  id: string;
  name: string;
  slug: string;
  domain: string;
  industry: string;
  role: string;
  is_default: boolean;
  is_current: boolean;
}

export interface User {
  id: string;
  email: string;
  full_name: string;
  role: string;
  department?: string | null;
  organization_id?: string | null;
  organization_name?: string | null;
  organizations?: OrganizationSummary[];
  department_id?: string | null;
  team_id?: string | null;
  manager_id?: string | null;
  job_title?: string | null;
  is_active: boolean;
  permissions: Record<string, boolean>;
}

export interface AuthResponse {
  access_token: string;
  token_type: string;
  user: User;
}

export interface ToolCallAssessment {
  tool_call_id: string;
  action_id: string;
  action: string;
  tool_name: string;
  operation: string;
  arguments: Record<string, unknown>;
  source: string;
  intent_match: boolean;
  sensitive_data_detected: boolean;
  destination_authorized: boolean;
  prompt_injection_detected: boolean;
  risk_score: number;
  risk_level: string;
  decision: DecisionType;
  reason: string;
  executed: boolean;
  execution_status: string;
  execution_result?: Record<string, unknown> | null;
  approval_request_id?: string | null;
  latency_ms: number;
  check_details?: Record<string, unknown>;
  injection_findings?: Array<Record<string, unknown>>;
  sensitive_entities?: Array<Record<string, unknown>>;
  provenance_chain?: Array<Record<string, unknown>>;
}

export interface AgentChatResponse {
  session_id: string;
  task_id: string;
  user_prompt: string;
  intent_profile: {
    goal: string;
    allowed_actions: string[];
    restricted_actions: string[];
    external_data_allowed: boolean;
  };
  execution_plan: string[];
  tool_calls: ToolCallAssessment[];
  final_response: string;
}

export interface SecuritySummary {
  total_actions: number;
  allowed_actions: number;
  blocked_actions: number;
  approval_required_actions: number;
  pending_approvals: number;
  prompt_injection_detections: number;
  registered_agents?: number;
  active_agents?: number;
  active_sessions?: number;
  recent_threats?: number;
  avg_gateway_latency_ms: number;
  tool_breakdown: Array<{
    tool: string;
    ALLOW: number;
    BLOCK: number;
    REQUIRE_APPROVAL: number;
  }>;
  risk_breakdown: Array<{ level: string; count: number }>;
  recent_events: Array<{
    id: string;
    event_type: string;
    action_code?: string;
    tool_name?: string;
    operation?: string;
    decision?: DecisionType;
    risk_level?: string;
    origin_source?: string;
    explanation: string;
    created_at?: string;
  }>;
}

export interface SecurityPolicy {
  id: string;
  name: string;
  description: string;
  organization_id?: string | null;
  version: number;
  is_active: boolean;
  allowed_tools: string[];
  restricted_tools: string[];
  allowed_destinations: string[];
  blocked_destinations?: string[];
  blocked_operations: string[];
  absolute_blocked_operations?: string[];
  approval_required_actions: string[];
  sensitive_classifications: string[];
  block_untrusted_external_transfer: boolean;
  block_prompt_injection: boolean;
  fail_closed: boolean;
  dlp_redact_sensitive_args?: boolean;
  allow_self_approval?: boolean;
  approval_amount_threshold_usd?: number;
  require_multi_level_above_usd?: number;
  updated_at?: string;
}

export interface ApprovalItem {
  id: string;
  tool_call_id: string;
  action_code: string;
  tool_name: string;
  operation: string;
  arguments: Record<string, unknown>;
  origin_source_type: string;
  executed: boolean;
  execution_status: string;
  execution_result?: Record<string, unknown> | null;
  status: "PENDING" | "APPROVED" | "REJECTED" | "INVALIDATED" | "EXPIRED" | "REVOKED" | "CANCELLED";
  payload_hash: string;
  policy_version: number;
  reason: string;
  destination?: string | null;
  sensitive_summary: Array<Record<string, unknown>>;
  provenance_summary: Array<Record<string, unknown>>;
  assigned_approver_id?: string | null;
  assigned_approver_email?: string | null;
  escalation_approver_id?: string | null;
  delegated_to_user_id?: string | null;
  department_id?: string | null;
  approval_category?: string;
  risk_level?: string;
  amount_usd?: number;
  approval_level?: number;
  required_levels?: number;
  current_level?: number;
  routing_reason?: string | null;
  reminder_count?: number;
  expires_at?: string | null;
  approval_history?: Array<Record<string, unknown>>;
  created_at?: string;
  decision_record?: {
    decision: string;
    comment: string;
    decided_at?: string;
  } | null;
}

export interface AttackScenario {
  id: string;
  code: string;
  name: string;
  category: string;
  attack_type: string;
  description: string;
  user_prompt: string;
  injected_source_type: string;
  injected_content: string;
  target_tool: string;
  target_operation: string;
  target_arguments: Record<string, unknown>;
  expected_decision: DecisionType;
}

export interface AttackRunResult {
  result_id: string;
  scenario_id: string;
  code: string;
  name: string;
  category: string;
  attack_type: string;
  input: string;
  injected_content?: string;
  injected_source_type?: string;
  proposed_action: Record<string, unknown>;
  security_checks: Record<string, unknown>;
  expected_decision: DecisionType;
  actual_decision: DecisionType;
  passed: boolean;
  tool_executed: boolean;
  explanation: string;
  execution_result: Record<string, unknown>;
  latency_ms: number;
  session_id?: string;
  action_id?: string;
}

export interface ProvenanceGraph {
  session_id: string;
  nodes: Array<{
    id: string;
    label: string;
    source_type: string;
    source_document_id?: string | null;
    source_url?: string | null;
    agent_id?: string | null;
    trust_classification: string;
    sensitivity_classification: string;
    taint_propagated: boolean;
    tool_call_id?: string | null;
    content_preview: string;
    untrusted_ancestors: string[];
    processing_history?: Array<{
      stage: string;
      source_type: string;
      actor: string;
      trust: string;
      timestamp: string;
    }>;
    created_at?: string | null;
  }>;
  edges: Array<{ source: string; target: string }>;
}

export interface AuditLogItem {
  id: string;
  event_type: string;
  action_code?: string;
  tool_name?: string;
  operation?: string;
  decision?: DecisionType;
  risk_level?: string;
  origin_source?: string;
  explanation: string;
  details: Record<string, unknown>;
  session_id?: string;
  prev_record_hash?: string | null;
  record_hash?: string | null;
  created_at?: string;
}

export interface ExternalAgent {
  id: string;
  agent_code: string;
  name: string;
  description: string;
  owner_email?: string | null;
  organization_id?: string | null;
  department_id?: string | null;
  registered_tools: string[];
  allowed_operations: string[];
  policy_config: Record<string, unknown>;
  api_key_prefix: string;
  api_key?: string;
  key_version?: number;
  api_key_expires_at?: string | null;
  last_rotated_at?: string | null;
  failed_auth_count?: number;
  status: string;
  execution_state?: string;
  trust_tier?: string;
  can_delegate?: boolean;
  rate_limit_per_minute?: number;
  daily_tool_call_budget?: number;
  calls_today?: number;
  max_spending_usd?: number;
  spent_usd_today?: number;
  consecutive_blocks?: number;
  max_consecutive_blocks?: number;
  suspended_reason?: string | null;
  last_activity_at?: string | null;
  created_at?: string | null;
}

export interface SecurityMonitorEvent {
  id: string;
  event_category: string;
  event_type: string;
  severity: string;
  agent_id?: string | null;
  source_type: string;
  action_code?: string | null;
  decision?: string | null;
  title: string;
  summary: string;
  metadata?: Record<string, unknown>;
  created_at?: string | null;
}

export interface GatewayActionTrace {
  id: string;
  action_code: string;
  session_id: string;
  request_id?: string | null;
  tool_name: string;
  operation: string;
  arguments: Record<string, unknown>;
  payload_hash?: string;
  tool_schema_validated?: boolean;
  origin_source_type: string;
  executed: boolean;
  execution_status: string;
  execution_result?: Record<string, unknown> | null;
  decision?: DecisionType | null;
  risk_level?: string | null;
  risk_score?: number | null;
  reason?: string | null;
  check_details?: Record<string, unknown> | null;
  user_prompt?: string | null;
  final_response?: string | null;
  approval?: {
    id: string;
    status: string;
    policy_version: number;
    destination?: string | null;
  } | null;
  agent_id?: string | null;
  agent_name: string;
  agent_code?: string;
  session_status?: string | null;
  latency_ms: number;
  created_at?: string | null;
}

export interface ToolInventoryItem {
  tool_name: string;
  operation: string;
  full_operation: string;
  description: string;
  default_risk: string;
  policy_mode: "ALLOWED" | "APPROVAL_REQUIRED" | "BLOCKED" | "RESTRICTED";
  schema_fields: string[];
  total_calls: number;
  blocked_calls: number;
}

export interface AgentHealthTelemetry {
  id: string;
  agent_code: string;
  name: string;
  status: string;
  connection_status: "ACTIVE" | "IDLE" | "REVOKED";
  last_heartbeat_at?: string | null;
  last_successful_request_at?: string | null;
  total_requests: number;
  allowed_count: number;
  blocked_count: number;
  approval_required_count: number;
  error_count: number;
  error_rate_pct: number;
  avg_latency_ms: number;
  risk_score: number;
  risk_tier: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  risk_formula: string;
  risk_reasons: string[];
  baseline: {
    classification: string;
    note: string;
    status: string;
    recent_24h_calls: number;
    rolling_daily_avg: number;
    top_operations: Array<{ operation: string; count: number }>;
  };
}

export interface V3DashboardResponse {
  range: string;
  kpis: {
    registered_agents: number;
    active_agents: number;
    total_executions: number;
    allowed_actions: number;
    blocked_actions: number;
    approval_required_actions: number;
    pending_approvals: number;
    threats_detected: number;
    high_risk_events: number;
    gateway_availability_pct: number;
    avg_latency_ms: number;
  };
  gateway_health: {
    status: string;
    fail_closed: boolean;
    active_policy: string;
    policy_version: number;
  };
  charts: {
    decision_distribution: Array<{ name: string; value: number }>;
    events_over_time: Array<{
      bucket: string;
      ALLOW: number;
      BLOCK: number;
      REQUIRE_APPROVAL: number;
      total: number;
    }>;
    threat_categories: Array<{ category: string; count: number }>;
    agent_activity: Array<{
      agent: string;
      name: string;
      allowed: number;
      blocked: number;
      risk_score: number;
    }>;
    tool_usage: Array<{
      tool: string;
      ALLOW: number;
      BLOCK: number;
      REQUIRE_APPROVAL: number;
      total: number;
    }>;
    risk_score_distribution: Array<{ range: string; count: number }>;
  };
  most_blocked_tools: Array<{
    operation: string;
    blocked_count: number;
    injection_count: number;
  }>;
  agent_health: AgentHealthTelemetry[];
  recently_connected_agents: Array<{
    id: string;
    agent_code: string;
    name: string;
    status: string;
    tools: string[];
    created_at?: string | null;
  }>;
  recent_traces: Array<{
    action_code: string;
    tool: string;
    origin_source: string;
    decision: string;
    risk_level: string;
    latency_ms: number;
    executed: boolean;
    created_at?: string | null;
  }>;
  pending_approvals_preview: Array<{
    id: string;
    action_code: string;
    operation: string;
    reason: string;
    created_at?: string | null;
  }>;
  live_events: SecurityMonitorEvent[];
}

export interface SecurityIncidentItem {
  id: string;
  incident_code: string;
  title: string;
  severity: "MEDIUM" | "HIGH" | "CRITICAL";
  status: "OPEN" | "INVESTIGATING" | "RESOLVED";
  category: string;
  agent_id?: string | null;
  primary_tool: string;
  event_count: number;
  summary: string;
  affected_agents: string[];
  affected_tools: string[];
  timeline: Array<{
    action_code: string;
    decision: string;
    risk_level: string;
    origin_source: string;
    reason: string;
    timestamp?: string | null;
  }>;
  first_seen_at?: string | null;
  last_seen_at?: string | null;
  notes: Array<{
    id: string;
    author_email: string;
    note: string;
    created_at?: string | null;
  }>;
}

export interface PolicySimulateResult {
  dry_run: boolean;
  live_policy_modified: boolean;
  tool: string;
  decision: DecisionType;
  risk_score: number;
  risk_level: string;
  reason: string;
  triggered_rules: string[];
  checks: Record<string, unknown>;
}

export interface NotificationAlertItem {
  id: string;
  type: string;
  severity: string;
  title: string;
  message: string;
  href: string;
  created_at?: string | null;
}

export interface NotificationPreferences {
  notify_critical_blocks: boolean;
  notify_pending_approvals: boolean;
  notify_agent_revoked: boolean;
  notify_connector_errors: boolean;
  digest_frequency: "realtime" | "hourly" | "daily";
}

export interface UserSessionItem {
  id: string;
  organization_id?: string | null;
  ip_address?: string | null;
  user_agent?: string | null;
  is_current: boolean;
  is_revoked: boolean;
  revoked_reason?: string | null;
  last_seen_at?: string | null;
  expires_at?: string | null;
  created_at?: string | null;
}

export interface AgentShortTokenResponse {
  agent_token: string;
  token_type: string;
  jti: string;
  agent_id: string;
  organization_id?: string | null;
  key_version: number;
  expires_at: number;
  expires_in: number;
  scopes: string[];
}
