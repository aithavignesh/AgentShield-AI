# AgentShield AI 3.0 – Context-Aware Runtime Security Gateway for Generative AI Agents

AgentShield AI 3.0 is a reusable, externally connectable **runtime security gateway and SecOps control plane** that sits between Generative AI agents (LangGraph, LangChain, Python via `agentshield_sdk`, Node.js, MCP proxies, and custom REST agents) and tools or data sources (Email/Gmail, File Manager/Google Drive, Database, SSRF-protected Web Content).

Every proposed tool operation passes through the gateway before execution and is evaluated across prompt injection detection, multi-stage data provenance & taint propagation, user intent alignment, sensitive data classification, strict schema validation, replay protection, optional HMAC request signing (`X-Request-Signature`), deterministic fail-closed policy enforcement, and SHA-256 payload-bound human approval.

> **Security Scope Statement:** Protection is guaranteed strictly for tool operations routed through and enforced by the AgentShield gateway. AgentShield cannot automatically intercept uninstrumented external applications or direct local tool invocations outside the gateway.

---

## What's New in AgentShield AI 4.0 (Enterprise Governance & Non-Bypassable Execution)

1. **Deterministic Security Core & Capability Execution Tokens**:
   - Supports `AI_THREAT_DETECTION_ENABLED=false` deterministic-only mode where rules, schemas, provenance taint, intent matching, DLP redaction, and policy rules operate with zero LLM dependency.
   - `ToolSimulatorRegistry` requires single-use HMAC-SHA256 `GatewayAuthorizationContext` execution tokens bound to `ToolCall.executed == False` and exact SHA-256 payload hashes (`SecurityGatewayBypassError` otherwise).
2. **Enterprise Organization & Intelligent Human Approvals (`/organization`, `/approvals`)**:
   - Normalized `Organization`, `Department` (spending caps, restricted tools, destinations), `Team`, `EmployeeInvitation`, and 7 enterprise RBAC roles (`organization_owner`, `company_administrator`, `security_administrator`, `department_manager`, `authorized_approver`, `employee`, `developer`) + per-user permission overrides.
   - Self-approval denial for employees/developers/analysts, manager hierarchy routing, multi-level dollar thresholds, delegation, escalation, cancellation, expiry/reminders, and in-app/SMTP/Slack/Teams notifications with safe authenticated links.
3. **Agent Execution Control, Multi-Agent Security & Tamper-Evident Audit Chain**:
   - Agent execution states (`ACTIVE`, `SUSPENDED`, `REVOKED`), auto-quarantine on repeated blocks, per-agent rate/budget/spend caps, `scan-tool-output` endpoint, explicit `AgentCommunicationRule` + isolated `/agent-handoff`, and SHA-256 hash-chained `AuditLog` verified via `GET /api/audit/verify-integrity`.
4. **Expanded SDKs & Connectors**:
   - Added TypeScript/JavaScript SDK (`sdk-js/`), expanded Python `agentshield_sdk/` (LangChain, LangGraph, CrewAI, AutoGen adapters + HMAC signing), and connector boundaries for GitHub, Cloud Storage, Slack/Teams webhooks alongside Gmail, Google Drive, Web Content (SSRF-guarded), and Custom APIs.

## Previous Milestones (v3.0)

1. **Multi-Environment API Resolution & Health Monitoring**:
   - Eliminated hardcoded LAN IP overrides in `frontend/.env.local`; [frontend/services/api.ts](frontend/services/api.ts) dynamically follows `localhost`, `127.0.0.1`, active LAN hosts, runtime `localStorage` overrides, or production `NEXT_PUBLIC_API_URL`.
   - Backend CORS supports explicit `CORS_ORIGINS` plus development `CORS_ORIGIN_REGEX` for dynamic LAN access while rejecting unknown external origins with `400 Bad Request`.
   - Live `/health` latency badge, unreachable-backend alert banner with inline retry & URL switcher.
2. **AgentShield 3.0 Cybersecurity SaaS UI (`#10172A`, `#356DF3`, `#17C8D4`, `#7957E8`, `#14B8A6`)**:
   - Custom SVG AgentShield logo & wordmark, light/dark themes, skeleton loaders, responsive mobile/tablet drawers, and unified card/typography hierarchy across all 21 application routes.
   - Completely redesigned interactive **Landing Page** (`/`), time-windowed **Overview Dashboard** (`1h`, `24h`, `7d`, `30d`), **8-Step Guided Integration Wizard** (`/integrations`), **Agent Activity Timeline + Detail Drawer** (`/live-monitor`), **Security Incident Center** (`/incidents`), **User Profile & RBAC Matrix** (`/profile`), **Dry-Run Policy Simulator** (`/policies`), **Developer Sandbox** (`/developer-portal`), and **HTML/CSV Security Reports** (`/audit`, `/dashboard`).
3. **Observable Agent Risk Scores & Heuristic Behavior Baselines (`/api/v3/agents/health`)**:
   - Calculates transparent per-agent risk scores (`min(100, block_rate*45 + high_risk_ratio*30 + min(30, injection_hits*10))`) with factor explanations, connection heartbeats, error rates, and clearly labeled heuristic baseline monitoring.
4. **Optional HMAC Request Signing**:
   - External `/api/v2/gateway/tool-call` and `/evaluate` validate `X-Request-Signature` (`sha256=<hmac>`) over `{timestamp}:{request_id}:{payload_hash}` using the agent's API credential and fail closed on invalid digests.

---

## Core Architecture

```text
AI Agent (Playground / LangGraph / LangChain / Python SDK / Node.js / MCP)
   │
   ▼  X-Agent-API-Key · X-Request-Timestamp · X-Request-Signature · request_id
FastAPI Runtime Security Gateway (/api/v2/gateway/* & /api/security/*)
   ├── 1. Agent Auth & Tool Allowlist + Replay Nonce Verification
   ├── 2. Strict Pydantic Argument Schema Validation
   ├── 3. Multi-Layer Prompt Injection Detector
   ├── 4. Multi-Stage Data Provenance & Taint Propagation Engine
   ├── 5. Dynamic User Intent Analyzer & Sensitive Data Detector
   └── 6. Deterministic Fail-Closed PolicyEngine
          ├── ALLOW ──────────────► Controlled Tool Simulator / Adapter ──► Trace + Audit
          ├── BLOCK ──────────────► Halted (0 tool executions) ────────────► SecurityIncident + Alert
          └── REQUIRE_APPROVAL ───► SHA-256 Bound Queue (/approvals) ──────► Executed Only Upon Approval
```

---

## Repository Structure

```text
AGENTSHIELD AI/
├── agentshield_sdk/              # Installable Python SDK package + unit tests
├── backend/
│   ├── alembic/                  # Alembic database migrations (v1, v2, v3)
│   ├── app/
│   │   ├── agents/               # Internal LangGraph StateGraph AI agent
│   │   ├── api/                  # FastAPI routers (auth, agent, security, gateway_v2, connectors_v2, monitoring_v2, v3_analytics, policies, approvals, provenance, audit, attacks, settings)
│   │   ├── approvals/            # Payload-hash-bound HITL approval service
│   │   ├── attacks/              # Attack Simulation Lab scenarios & runner
│   │   ├── core/                 # Settings, CORS regex, bcrypt/Argon2, JWT, HMAC payload hash
│   │   ├── database/             # SQLAlchemy engine, session factory, idempotent seed script
│   │   ├── models/               # Normalized ORM models (v1, v2, v3 SecurityIncident/IncidentNote/NotificationPreference)
│   │   ├── policies/             # Deterministic fail-closed PolicyEngine
│   │   ├── provenance/           # Multi-stage ProvenanceTracker with taint inheritance
│   │   ├── security/             # PromptInjectionDetector, UserIntentAnalyzer, SensitiveDataDetector, SecurityGateway
│   │   └── main.py               # FastAPI entrypoint with outer CORSMiddleware + SlowAPI
│   └── tests/                    # Unit, security-property, API integration, v2 gateway, and v3 analytics tests
├── frontend/
│   ├── app/                      # 21 Next.js 15 App Router pages
│   ├── components/               # AppShell, AgentShieldLogo, BackendConnectivityBanner, UI primitives
│   ├── services/                 # Environment-aware apiFetch, pingBackendHealth, report downloads
│   ├── tests/                    # Playwright E2E test suite
│   └── .env.local                # Local dev default (NEXT_PUBLIC_API_URL=http://localhost:8000)
├── docs/
│   ├── PROJECT_REPORT.md         # Architecture, ER diagram, DFD, benchmarks, threat model
│   └── screenshots/v3/           # Captured UI screenshots across dark and light modes
├── docker-compose.yml
└── .env.example
```

---

## Windows 11 Local Setup & Multi-Environment Configuration

### Prerequisites
- Python 3.11+ (tested on Python 3.13.3)
- Node.js 20+ (tested on Node v24.18.0)

### 1. Environment Variables
Copy `.env.example` to `.env` if customizing settings (defaults use local SQLite `backend/agentshield.db` and `local_deterministic` mode with zero external API keys required):
```powershell
Copy-Item .env.example .env
```

Key environment variables:
- `NEXT_PUBLIC_API_URL` (`frontend/.env.local`): Set to `http://localhost:8000` for local development (automatically adapts to the browser's active LAN hostname in local networks), or set to your HTTPS domain in production. Restart Next.js after editing `.env.local`.
- `CORS_ORIGINS` & `CORS_ORIGIN_REGEX`: Explicit allowed origins plus dev LAN regex. Never use `*` with credentials.
- `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET`: Optional read-only OAuth 2.0 credentials for Gmail/Drive connectors (simulator stays active when unset).

### 2. Backend Setup (PowerShell)
```powershell
cd backend
python -m venv --system-site-packages .venv
.\.venv\Scripts\pip.exe install -r requirements.txt
.\.venv\Scripts\alembic.exe upgrade head
.\.venv\Scripts\python.exe -m app.database.seed
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 0.0.0.0 --port 8000
```
Interactive OpenAPI docs: `http://127.0.0.1:8000/docs`

### 3. Frontend Setup (New PowerShell Terminal)
> On Windows PowerShell if `npm.ps1` is restricted, run `npm.cmd` and `npx.cmd`.
```powershell
cd frontend
npm.cmd install
npm.cmd run dev -- -H 0.0.0.0 -p 3000
```
Open `http://localhost:3000` (or `http://<your-lan-ip>:3000` from LAN devices).

---

## Developer Quick Start (Python, Node.js, MCP, REST)

Register an external agent in **Agent Integrations** (`/integrations`) to obtain a one-time `ags_live_...` API key:

```python
from agentshield_sdk import AgentShieldClient

client = AgentShieldClient(
    base_url="http://localhost:8000",
    api_key="ags_live_YOUR_AGENT_KEY",
)
result = client.execute_tool(
    tool_name="email",
    operation="list_emails",
    arguments={"limit": 5},
    context={"user_request": "Read my latest emails"},
)
print(result.decision)
```

---

## Seeded Demo Accounts

| Role | Email | Password | Capabilities |
| :--- | :--- | :--- | :--- |
| **Admin** | `admin@agentshield.local` | `AdminShield123!` | Full access: policies, org governance, agents, approvals, settings |
| **Department Manager** | `dept.manager@agentshield.local` | `ManagerShield123!` | Approves department requests, suspends agents, delegates approvals |
| **Authorized Approver** | `approver@agentshield.local` | `ApproverShield123!` | Finance & compliance approval authority |
| **Employee** | `employee@agentshield.local` | `EmployeeShield123!` | Safe agent tools; sensitive actions route to department manager |
| **Developer** | `developer@agentshield.local` | `DeveloperShield123!` | SDK/API integration & attack lab without self-approval privilege |
| **Analyst** | `analyst@agentshield.local` | `AnalystShield123!` | Monitoring, incidents, attack lab, approvals, reports |
| **Researcher** | `demo@agentshield.local` | `DemoShield123!` | Agent Playground, Attack Lab, Approvals |

---

## Security & Threat Model Notes
- **Fail-Closed Guarantee**: Missing policies, invalid schemas, unknown tools, or analyzer failures result in `BLOCK`.
- **HMAC & Payload Integrity**: Pending approvals bind `SHA-256(tool_name, operation, arguments, policy_version, agent_id)`. Mutating payload arguments or policy version invalidates approval.
- **Known Limitations**: Protection applies only to gateway-routed tool calls; heuristic baselines are statistical summaries (not ML-validated anomaly classifiers); local simulator tools do not mutate real external mailboxes or cloud drives by default.

---

## Testing Commands

```powershell
# Backend + SDK Unit, Integration, Gateway v2, and v3 Analytics Tests (29 tests)
.\backend\.venv\Scripts\python.exe -m pytest agentshield_sdk/tests backend/tests -v

# Frontend Production Build (TypeScript + ESLint + 22 routes)
cd frontend
npm.cmd run build

# Full Playwright E2E Suite
npx.cmd playwright test --reporter=list
```

## Changelog (v3.0)
- **v3.0**: Resolved hardcoded LAN IP timeout bug; redesigned entire 21-route UI in Navy/Electric Blue/Cyan/Violet design system; added Overview time filters (`1h`/`24h`/`7d`/`30d`), 8-step Integration Wizard, Activity Timeline drawer, Incident Center, Policy Simulator, Agent Risk Scores & Heuristic Baselines, CSV/HTML Reports, User Profile, Notifications, Developer Sandbox, and HMAC `X-Request-Signature`.
- **v2.0**: Added reusable Gateway v2 API, `agentshield_sdk`, Gmail/Drive/Web connectors, Live Security Monitor, and external LangGraph demo.
- **v1.0**: Initial AgentShield AI gateway, Provenance Tracker, Prompt Injection Detector, Approval Center, and Attack Simulation Lab.

For academic report details, ER/DFD/Use-Case diagrams, and empirical benchmark outputs, see [docs/PROJECT_REPORT.md](docs/PROJECT_REPORT.md).
