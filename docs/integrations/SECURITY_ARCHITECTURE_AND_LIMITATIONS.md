# Security Architecture, Guarantees, and Honest Limitations

## Core Principle

Every protected tool call — whether initiated via Remote MCP (`/mcp`), REST Gateway v2 (`/api/v2/gateway/tool-call`), Python SDK, JavaScript SDK, or LangGraph/OpenAI/LangChain adapters — evaluates through the single centralized `SecurityGateway` (`backend/app/security/gateway.py`) and tenant-isolated PostgreSQL Row-Level Security (`tenant_rls.py`).

## Security Properties Verified by Automated Tests

1. **Deterministic Authorization Priority**: Authentication failures, unauthorized tools, prohibited destinations, absolute tenant prohibitions, and payload hash mismatches (`BLOCK`) cannot be overridden by AI threat classifiers or `AI_THREAT_DETECTION_ENABLED=false`.
2. **Non-Bypassable Internal Tool Registry**: Calling `ToolSimulatorRegistry.execute(...)` without a gateway-signed authorization token raises `SecurityGatewayBypassError`.
3. **Payload-Bound Human Approvals**: Pending approvals bind cryptographically to the canonical `payload_hash`, `agent_id`, and `policy_version`; mutating action parameters invalidates approval execution.
4. **Anti-Replay & Credential Lifecycle**: `GatewayReplayNonce` prevents duplicate `request_id` replay (`409`); expired keys, revoked connectors/agents, and closed MCP sessions (`DELETE /mcp`) reject subsequent access (`401`/`403`/`404`).
5. **Multi-Tenant Isolation + PostgreSQL RLS**: Cross-tenant `X-Organization-ID` spoofing returns `403`, and PostgreSQL `FORCE ROW LEVEL SECURITY` on tenant tables (including `ai_platform_connections`) fails closed (`0 rows`) without tenant transaction context under `agentshield_app` (`NOSUPERUSER NOBYPASSRLS`).
6. **Fail-Closed Availability**: SDKs raise `AgentShieldUnavailableError` if the gateway times out or returns 5xx; MCP handlers never execute tools if security evaluation errors.

## Honest Scope & Remaining Limitations

- **Enforcement Boundary**: AgentShield protects operations routed through its `/mcp` server, `/api/v2/gateway/*` APIs, or SDK-guarded tools. Standalone third-party IDE extensions, local OS shells, or direct database/API clients with out-of-band credentials remain outside AgentShield's security perimeter.
- **No Claim of Universal Perfection**: Heuristic and DLP scanners reduce prompt injection and data-leak risk alongside deterministic rules, but deterministic allowlists, least-privilege scopes, and human approvals remain essential controls.
- **Cloud SaaS Connectors**: Live cloud SaaS invocations from ChatGPT Developer Mode, Claude.ai web, Microsoft Copilot Studio, and Mistral Le Chat require a publicly reachable HTTPS deployment and platform workspace accounts, and were not exercised against external cloud vendors in this local validation run.
