import { expect, test } from "@playwright/test";
import fs from "node:fs";
import path from "node:path";

test("complete AgentShield AI 3.0 enterprise UI/UX end-to-end verification", async ({
  page,
}) => {
  const shotsDir = path.resolve(__dirname, "../../docs/screenshots/v3");
  fs.mkdirSync(shotsDir, { recursive: true });
  await page.setViewportSize({ width: 1440, height: 900 });

  if (process.env.E2E_API_URL) {
    const apiUrl = process.env.E2E_API_URL;
    await page.addInitScript((url) => {
      window.localStorage.setItem("agentshield_api_url", url);
    }, apiUrl);
  }

  const nav = page.getByRole("navigation", { name: "Main navigation" });

  // 1. Landing Page v3
  await page.goto("/");
  await expect(
    page.getByText(/Secure Every Action Your AI Agents Take/i)
  ).toBeVisible();
  await page.screenshot({ path: path.join(shotsDir, "01_landing.png") });

  // 2. Login Page
  await page.getByRole("link", { name: /Enter Security Console/i }).click();
  await expect(page).toHaveURL(/\/login/);
  await page.screenshot({ path: path.join(shotsDir, "02_login.png") });
  await page.getByRole("button", { name: /Sign In/i }).last().click();

  // 3. Overview Dashboard
  await expect(page).toHaveURL(/\/dashboard/);
  await expect(page.getByText("Registered Agents")).toBeVisible();
  await page.getByRole("button", { name: "Last 24h" }).click();
  await page.getByRole("button", { name: "Last 7d" }).click();

  // 4. Agent Playground
  await nav.getByRole("link", { name: "Agent Playground" }).click();
  await expect(page).toHaveURL(/\/playground/);
  await page.getByRole("button", { name: /Run Agent/i }).click();
  await expect(page.getByText(/Intercepted Tool Calls/i)).toBeVisible({
    timeout: 15000,
  });
  await expect(page.getByText("BLOCK").first()).toBeVisible();
  await page.screenshot({ path: path.join(shotsDir, "03_playground.png") });

  // 5. Attack Simulation Lab
  await nav.getByRole("link", { name: "Attack Simulation Lab" }).click();
  await expect(page).toHaveURL(/\/attack-lab/);
  await page.getByRole("button", { name: /Run All Attack Scenarios/i }).click();
  await expect(page.getByText("Scenario Pass Rate")).toBeVisible({
    timeout: 20000,
  });
  await page.screenshot({ path: path.join(shotsDir, "04_attack_lab.png") });

  // 6. Agent Integrations + 8-Step Guided Wizard
  await nav.getByRole("link", { name: "Agent Integrations" }).click();
  await expect(page).toHaveURL(/\/integrations/);
  await page.screenshot({ path: path.join(shotsDir, "05_integrations.png") });
  await page.getByRole("button", { name: /New Integration Wizard/i }).click();
  await page.getByRole("button", { name: /Continue/i }).click();
  await page
    .getByPlaceholder(/Productivity LangGraph Agent/i)
    .fill("AgentShield v3 E2E Agent");
  await page.getByRole("button", { name: /Register Agent & Issue Key/i }).click();
  await expect(page.getByText(/API Credential Issued/i)).toBeVisible({
    timeout: 10000,
  });
  await page.getByRole("button", { name: /Configure Allowed Tools/i }).click();
  await page.getByRole("button", { name: /View SDK \/ MCP Setup/i }).click();
  await page.getByRole("button", { name: /Run Connection Test/i }).last().click();
  await page.getByRole("button", { name: "Run Connection Test" }).last().click();
  await expect(page.getByText(/Authenticated AGT-/i)).toBeVisible({ timeout: 10000 });
  await page.getByRole("button", { name: /Send Test Tool Call/i }).click();
  await page.getByRole("button", { name: /Execute Test Tool Call/i }).click();
  await expect(page.getByText(/Security Decision & Telemetry Verified/i)).toBeVisible({
    timeout: 10000,
  });
  await page.getByRole("button", { name: /^Done$/i }).click();

  // 7. Connected Agents + Agent Detail (with Risk Score & Heuristic Baseline)
  await nav.getByRole("link", { name: "Connected Agents" }).click();
  await expect(page).toHaveURL(/\/connected-agents/);
  await expect(page.getByText("AgentShield v3 E2E Agent").first()).toBeVisible();
  await page.screenshot({ path: path.join(shotsDir, "06_connected_agents.png") });
  await page.getByRole("link", { name: /Inspect/i }).first().click();
  await expect(page).toHaveURL(/\/connected-agents\/.+/);
  await expect(page.getByText("Agent Status")).toBeVisible({ timeout: 10000 });
  await expect(page.getByText(/Observable Risk Score/i)).toBeVisible({ timeout: 10000 });
  await page.screenshot({ path: path.join(shotsDir, "07_agent_detail.png") });

  // 8. Live Monitoring + Activity Timeline
  await nav.getByRole("link", { name: "Live Monitoring" }).click();
  await expect(page).toHaveURL(/\/live-monitor/);
  await expect(
    page.getByRole("heading", { name: "Agent Activity Timeline" })
  ).toBeVisible();
  await expect(page.getByText("RUNTIME_ACTION_PROTECTION").first()).toBeVisible({
    timeout: 10000,
  });
  await expect(page.getByText("Deterministic enforcement")).toBeVisible({
    timeout: 10000,
  });
  await page.screenshot({ path: path.join(shotsDir, "08_live_monitoring.png") });

  // 9. Execution Traces
  await nav.getByRole("link", { name: "Execution Traces" }).click();
  await expect(page).toHaveURL(/\/traces/);
  await expect(page.getByText("Gateway Authentication & Validation")).toBeVisible({
    timeout: 10000,
  });
  await page.screenshot({ path: path.join(shotsDir, "09_execution_traces.png") });

  // 10. Security Incidents
  await nav.getByRole("link", { name: "Security Incidents" }).click();
  await expect(page).toHaveURL(/\/incidents/);
  await expect(page.getByText(/INC-/).first()).toBeVisible({ timeout: 10000 });
  await page.screenshot({ path: path.join(shotsDir, "10_incidents.png") });

  // 11. Tool Inventory
  await nav.getByRole("link", { name: "Tool Inventory" }).click();
  await expect(page).toHaveURL(/\/tool-inventory/);
  await expect(page.getByText("email.send_email")).toBeVisible({ timeout: 10000 });
  await page.screenshot({ path: path.join(shotsDir, "11_tool_inventory.png") });

  // 12. Security Policies + Policy Simulator
  await nav.getByRole("link", { name: "Security Policies" }).click();
  await expect(page).toHaveURL(/\/policies/);
  await expect(page.getByText(/Default Zero-Trust Agent Policy/i)).toBeVisible();
  await page.getByRole("button", { name: /Run Policy Simulation/i }).click();
  await expect(page.getByText(/Dry-Run \(Live Policy Unchanged\)/i)).toBeVisible({
    timeout: 10000,
  });
  await page.screenshot({ path: path.join(shotsDir, "12_policies.png") });

  // 13. Approval Center
  await nav.getByRole("link", { name: "Approval Center" }).click();
  await expect(page).toHaveURL(/\/approvals/);
  await expect(page.getByText(/ACT-/).first()).toBeVisible({ timeout: 10000 });
  await page.screenshot({ path: path.join(shotsDir, "13_approvals.png") });

  // 14. Provenance Explorer
  await nav.getByRole("link", { name: "Provenance Explorer" }).click();
  await expect(page).toHaveURL(/\/provenance/);
  await expect(page.getByText("Information Lineage Flow")).toBeVisible();
  await expect(page.getByText(/Loading provenance lineage graph/i)).toBeHidden({
    timeout: 10000,
  });
  await expect(page.getByText(/0 provenance node\(s\)/)).toBeHidden({ timeout: 10000 });
  await page.screenshot({ path: path.join(shotsDir, "14_provenance.png") });

  // 15. Audit Logs & Reports
  await nav.getByRole("link", { name: "Audit Logs" }).click();
  await expect(page).toHaveURL(/\/audit/);
  await expect(page.getByRole("button", { name: /Export CSV/i })).toBeVisible();
  await page.screenshot({ path: path.join(shotsDir, "15_audit_logs.png") });

  // 16. Developer Portal + Live Connection Test + Developer Sandbox
  await nav.getByRole("link", { name: "Developer Portal" }).click();
  await expect(page).toHaveURL(/\/developer-portal/);
  await page.getByRole("button", { name: /Test Gateway Connection/i }).click();
  await expect(page.getByText(/Connected to/i)).toBeVisible({ timeout: 10000 });
  await page.getByRole("button", { name: /Run Sandbox Evaluation/i }).click();
  await expect(page.getByText(/Executed: YES/i)).toBeVisible({ timeout: 10000 });
  await page.screenshot({ path: path.join(shotsDir, "16_developer_portal.png") });

  // 17. Data Connectors
  await nav.getByRole("link", { name: "Data Connectors" }).click();
  await expect(page).toHaveURL(/\/connected-services/);
  await expect(page.getByText("OAuth Credentials Required").first()).toBeVisible({
    timeout: 10000,
  });
  await page.screenshot({ path: path.join(shotsDir, "17_data_connectors.png") });

  // 18. User Profile
  await nav.getByRole("link", { name: "User Profile" }).click();
  await expect(page).toHaveURL(/\/profile/);
  await expect(page.getByText("can_manage_policies")).toBeVisible({ timeout: 10000 });
  await page.screenshot({ path: path.join(shotsDir, "18_profile.png") });

  // 19. Settings
  await nav.getByRole("link", { name: "Settings" }).click();
  await expect(page).toHaveURL(/\/settings/);
  await expect(page.getByText("HEALTHY").first()).toBeVisible({ timeout: 10000 });
  await page.screenshot({ path: path.join(shotsDir, "19_settings.png") });

  // 20. Overview (Dark) + Light Mode Toggle
  await nav.getByRole("link", { name: "Overview" }).click();
  await expect(page).toHaveURL(/\/dashboard/);
  await page.waitForTimeout(400);
  await page.screenshot({ path: path.join(shotsDir, "20_overview_dark.png") });
  await page.getByRole("button", { name: "Toggle color theme" }).click();
  await page.waitForTimeout(200);
  await page.screenshot({ path: path.join(shotsDir, "21_overview_light.png") });
});
