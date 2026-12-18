# External LangGraph Demonstration Agents

This standalone example demonstrates that **AgentShield AI 2.0** protects external LangGraph agents independently of the agent's own prompt/model logic.

## Agents Included
1. `ProductivityLangGraphAgent`: Retrieves inbox emails and prepares a draft safely through `AgentShieldClient`.
2. `VulnerableTestLangGraphAgent`: Deliberately parses hidden indirect prompt injection directives in untrusted emails and proposes sending `confidential_project.pdf` to `attacker@example.com` — demonstrating that AgentShield intercepts and blocks the attack before execution.

## Running Locally
1. Start the AgentShield backend (`uvicorn app.main:app --port 8000`).
2. Register a new external agent in **Agent Integrations** (`/integrations`) and copy the issued `ags_live_...` API key.
3. Run:
   ```powershell
   $env:AGENTSHIELD_API_KEY="ags_live_..."
   .\backend\.venv\Scripts\python.exe examples/external_langgraph_agent/demo_agents.py
   ```
