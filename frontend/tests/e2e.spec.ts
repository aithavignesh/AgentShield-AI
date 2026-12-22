import { expect, Page, test } from "@playwright/test";
import fs from "node:fs";
import path from "node:path";

async function assertNoHorizontalOverflow(page: Page, contextLabel: string) {
  const overflow = await page.evaluate(() => {
    return {
      scrollWidth: document.documentElement.scrollWidth,
      innerWidth: window.innerWidth,
    };
  });
  expect(
    overflow.scrollWidth,
    `Horizontal overflow detected on ${contextLabel}: scrollWidth=${overflow.scrollWidth} > innerWidth=${overflow.innerWidth}`
  ).toBeLessThanOrEqual(overflow.innerWidth + 1);
}

async function assertNoBrokenMedia(page: Page, contextLabel: string) {
  const brokenImages = await page.evaluate(() => {
    const imgs = Array.from(document.querySelectorAll("img"));
    return imgs
      .filter((img) => !img.complete || img.naturalWidth === 0)
      .map((img) => img.src);
  });
  expect(brokenImages, `Broken images on ${contextLabel}`).toEqual([]);
}

test("AgentShield AI red-and-white enterprise UI/UX full end-to-end, theme & responsive suite", async ({
  page,
}) => {
  const shotsDir = path.resolve(__dirname, "../../docs/screenshots/red-white");
  fs.mkdirSync(shotsDir, { recursive: true });

  const consoleErrors: string[] = [];
  const pageErrors: string[] = [];
  const httpErrors: string[] = [];
  page.on("console", (msg) => {
    if (msg.type() === "error") {
      const txt = msg.text();
      // Live Monitor tries ws:// first and falls back cleanly to 8s polling in offline/restricted contexts
      if (!txt.includes("WebSocket connection to")) {
        consoleErrors.push(txt);
      }
    }
  });
  page.on("response", (res) => {
    if (res.status() >= 400) {
      httpErrors.push(`${res.status()} ${res.url()}`);
    }
  });
  page.on("pageerror", (err) => {
    pageErrors.push(err.message);
  });

  if (process.env.E2E_API_URL) {
    const apiUrl = process.env.E2E_API_URL;
    await page.addInitScript((url) => {
      window.localStorage.setItem("agentshield_api_url", url);
    }, apiUrl);
  }

  // 1. Desktop 1440px Landing Page + Interactive Gateway Tabs
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/");
  await expect(
    page.getByText(/Secure Every Action Your AI Agents Take/i)
  ).toBeVisible();
  await assertNoHorizontalOverflow(page, "Landing Desktop 1440");
  await assertNoBrokenMedia(page, "Landing Desktop 1440");

  // Toggle gateway decision tabs on hero preview
  await page.getByRole("button", { name: /^ALLOW$/ }).click();
  await expect(page.getByText(/Action authorized and executed in controlled simulator/i)).toBeVisible();
  await page.getByRole("button", { name: /^REQUIRE_APPROVAL$/ }).click();
  await expect(page.getByText(/Queued for explicit human approval/i)).toBeVisible();
  await page.getByRole("button", { name: /^BLOCK$/ }).click();
  await page.screenshot({ path: path.join(shotsDir, "01_landing_light.png") });

  // 2. Navigate to /login & test Account Registration flow first
  await page.getByRole("link", { name: /Get Started/i }).first().click();
  await expect(page).toHaveURL(/\/login/);
  await assertNoHorizontalOverflow(page, "Login 1440");
  await page.screenshot({ path: path.join(shotsDir, "02_login_light.png") });

  const uniqueEmail = `e2e_user_${Date.now()}@agentshield.local`;
  await page.getByRole("button", { name: "Register" }).click();
  await page.getByPlaceholder("Alex Rivera").fill("E2E QA Operator");
  await page.getByPlaceholder("admin@agentshield.local").fill(uniqueEmail);
  await page.getByPlaceholder("Minimum 8 characters").fill("SecurePass#2026");
  await page.getByRole("button", { name: /Create Account/i }).click();
  await expect(page).toHaveURL(/\/dashboard/, { timeout: 15000 });

  // Sign out newly registered analyst account and log in with Admin credentials for full RBAC coverage
  await page.getByRole("button", { name: /Sign Out/i }).click();
  await expect(page).toHaveURL(/\/login/);
  await page.getByRole("button", { name: /SecOps Admin/i }).click();
  await page.locator('button[type="submit"]').click();
  await expect(page).toHaveURL(/\/dashboard/, { timeout: 15000 });

  const nav = page.getByRole("navigation", { name: "Main navigation" });

  // 3. Overview Dashboard (Light mode default) + Time Filters
  await expect(page.getByText("Registered Agents")).toBeVisible({ timeout: 10000 });
  await expect(page.getByText(/Gateway HEALTHY/i)).toBeVisible({ timeout: 10000 });
  await page.getByRole("button", { name: "Last 24h" }).click();
  await page.getByRole("button", { name: "Last 7d" }).click();
  await assertNoHorizontalOverflow(page, "Dashboard Light 1440");
  await page.screenshot({ path: path.join(shotsDir, "03_dashboard_light.png") });

  // 4. Playground
  await nav.getByRole("link", { name: "Playground" }).click();
  await expect(page).toHaveURL(/\/playground/);
  await page.getByRole("button", { name: /Run Agent/i }).click();
  await expect(page.getByText(/Intercepted Tool Calls/i)).toBeVisible({
    timeout: 15000,
  });
  await expect(page.getByText("BLOCK").first()).toBeVisible();
  await assertNoHorizontalOverflow(page, "Playground 1440");
  await page.screenshot({ path: path.join(shotsDir, "04_playground.png") });

  // 5. Attack Lab
  await nav.getByRole("link", { name: "Attack Lab" }).click();
  await expect(page).toHaveURL(/\/attack-lab/);
  await page.getByRole("button", { name: /Run All Attack Scenarios/i }).click();
  await expect(page.getByText("Scenario Pass Rate")).toBeVisible({
    timeout: 20000,
  });
  await assertNoHorizontalOverflow(page, "Attack Lab 1440");
  await page.screenshot({ path: path.join(shotsDir, "05_attack_lab.png") });

  // 6. Agent Integrations + 8-Step Guided Wizard
  await nav.getByRole("link", { name: "Agent Integrations" }).click();
  await expect(page).toHaveURL(/\/integrations/);
  await page.screenshot({ path: path.join(shotsDir, "06_integrations.png") });
  await page.getByRole("button", { name: /New Integration Wizard/i }).click();
  await page.getByRole("button", { name: /Continue/i }).click();
  await page
    .getByPlaceholder(/Productivity LangGraph Agent/i)
    .fill("AgentShield RW E2E Agent");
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

  // 7. AI Agents + Detail Page
  await nav.getByRole("link", { name: "AI Agents" }).click();
  await expect(page).toHaveURL(/\/connected-agents/);
  await expect(page.getByText("AgentShield RW E2E Agent").first()).toBeVisible();
  await assertNoHorizontalOverflow(page, "Connected Agents 1440");
  await page.screenshot({ path: path.join(shotsDir, "07_connected_agents.png") });
  await page.getByRole("link", { name: /Inspect/i }).first().click();
  await expect(page).toHaveURL(/\/connected-agents\/.+/);
  await expect(page.getByText("Agent Status")).toBeVisible({ timeout: 10000 });
  await expect(page.getByText(/Observable Risk Score/i)).toBeVisible({ timeout: 10000 });

  // 8. Security Monitoring + Activity Timeline
  await nav.getByRole("link", { name: "Security Monitoring" }).click();
  await expect(page).toHaveURL(/\/live-monitor/);
  await expect(
    page.getByRole("heading", { name: "Agent Activity Timeline" })
  ).toBeVisible();
  await expect(page.getByText("RUNTIME_ACTION_PROTECTION").first()).toBeVisible({
    timeout: 10000,
  });
  await assertNoHorizontalOverflow(page, "Live Monitor 1440");
  await page.screenshot({ path: path.join(shotsDir, "08_live_monitoring.png") });

  // 9. Execution Traces
  await nav.getByRole("link", { name: "Execution Traces" }).click();
  await expect(page).toHaveURL(/\/traces/);
  await expect(page.getByText("Gateway Authentication & Validation")).toBeVisible({
    timeout: 10000,
  });
  await assertNoHorizontalOverflow(page, "Execution Traces 1440");
  await page.screenshot({ path: path.join(shotsDir, "09_execution_traces.png") });

  // 10. Security Incidents
  await nav.getByRole("link", { name: "Security Incidents" }).click();
  await expect(page).toHaveURL(/\/incidents/);
  await expect(page.getByText(/INC-/).first()).toBeVisible({ timeout: 10000 });
  await assertNoHorizontalOverflow(page, "Incidents 1440");

  // 11. Tool Inventory
  await nav.getByRole("link", { name: "Tool Inventory" }).click();
  await expect(page).toHaveURL(/\/tool-inventory/);
  await expect(page.getByText("email.send_email")).toBeVisible({ timeout: 10000 });

  // 12. Policy Management + Policy Simulator
  // 11.5 Organization & Governance (+ Multi-Tenant Onboarding & Switching)
  await nav.getByRole("link", { name: "Organization" }).click();
  await expect(page).toHaveURL(/\/organization/);
  await expect(page.getByText(/Acme Cyber Defense Corp/i)).toBeVisible({ timeout: 10000 });
  await expect(page.getByText(/Reporting Hierarchy & Employee Directory/i)).toBeVisible();
  const onboardedTenant = `E2E Tenant ${Date.now()}`;
  await page.getByPlaceholder("Organization Name (e.g. NovaBank AI)").fill(onboardedTenant);
  await page.getByRole("button", { name: /Onboard Isolated Organization/i }).click();
  await expect(
    page.locator("div.rounded-lg.border", { hasText: onboardedTenant }).getByRole("button", { name: "Selected" }),
  ).toBeVisible({ timeout: 10000 });
  await page
    .locator("div.rounded-lg.border", { hasText: "Acme Cyber Defense Corp" })
    .getByRole("button", { name: "Switch" })
    .click();
  await expect(
    page.locator("div.rounded-lg.border", { hasText: "Acme Cyber Defense Corp" }).getByRole("button", { name: "Selected" }),
  ).toBeVisible({ timeout: 10000 });
  await assertNoHorizontalOverflow(page, "Organization 1440");

  // 12. Policy Management & Simulator
  await nav.getByRole("link", { name: "Policy Management" }).click();
  await expect(page).toHaveURL(/\/policies/);
  await expect(page.getByText(/Default Zero-Trust Agent Policy/i)).toBeVisible();
  await page.getByRole("button", { name: /Run Policy Simulation/i }).click();
  await expect(page.getByText(/Dry-Run \(Live Policy Unchanged\)/i)).toBeVisible({
    timeout: 10000,
  });
  await assertNoHorizontalOverflow(page, "Policies 1440");
  await page.screenshot({ path: path.join(shotsDir, "10_policies.png") });

  // 13. Human Approvals
  await nav.getByRole("link", { name: "Human Approvals" }).click();
  await expect(page).toHaveURL(/\/approvals/);
  await expect(page.getByText(/ACT-/).first()).toBeVisible({ timeout: 10000 });
  await page.screenshot({ path: path.join(shotsDir, "11_approvals.png") });

  // 14. Provenance
  await nav.getByRole("link", { name: "Provenance" }).click();
  await expect(page).toHaveURL(/\/provenance/);
  await expect(page.getByText("Information Lineage Flow")).toBeVisible();
  await expect(page.getByText(/Loading provenance lineage graph/i)).toBeHidden({
    timeout: 10000,
  });
  await expect(page.getByText(/0 provenance node\(s\)/)).toBeHidden({ timeout: 10000 });
  await page.screenshot({ path: path.join(shotsDir, "12_provenance.png") });

  // 15. Audit & Reports
  await nav.getByRole("link", { name: "Audit & Reports" }).click();
  await expect(page).toHaveURL(/\/audit/);
  await expect(page.getByRole("button", { name: /Export CSV/i })).toBeVisible();
  await page.getByRole("button", { name: /Verify Hash Chain/i }).click();
  await expect(page.getByText(/Audit Chain Integrity:/i)).toBeVisible({ timeout: 10000 });
  await page.screenshot({ path: path.join(shotsDir, "13_audit_logs.png") });

  // 16. Developer Portal + Live Connection Test + Sandbox
  await nav.getByRole("link", { name: "Developer Portal" }).click();
  await expect(page).toHaveURL(/\/developer-portal/);
  await page.getByRole("button", { name: /Test Gateway Connection/i }).click();
  await expect(page.getByText(/Connected to/i)).toBeVisible({ timeout: 10000 });
  await page.getByRole("button", { name: /Run Sandbox Evaluation/i }).click();
  await expect(page.getByText(/Executed: YES/i)).toBeVisible({ timeout: 10000 });
  await page.screenshot({ path: path.join(shotsDir, "14_developer_portal.png") });

  // 17. Connected Services
  await nav.getByRole("link", { name: "Connected Services" }).click();
  await expect(page).toHaveURL(/\/connected-services/);
  await expect(page.getByText("OAuth Credentials Required").first()).toBeVisible({
    timeout: 10000,
  });

  // 18. User Profile
  await nav.getByRole("link", { name: "User Profile" }).click();
  await expect(page).toHaveURL(/\/profile/);
  await expect(page.getByText("can_manage_policies")).toBeVisible({ timeout: 10000 });

  // 19. Settings
  await nav.getByRole("link", { name: "Settings" }).click();
  await expect(page).toHaveURL(/\/settings/);
  await expect(page.getByText("HEALTHY").first()).toBeVisible({ timeout: 10000 });

  // 20. Dark Mode Toggle on Dashboard + Sidebar Collapse
  await nav.getByRole("link", { name: "Overview" }).click();
  await expect(page).toHaveURL(/\/dashboard/);
  await page.getByRole("button", { name: "Toggle color theme" }).click();
  await expect(page.locator("html")).toHaveClass(/dark/);
  await page.waitForTimeout(300);
  await page.screenshot({ path: path.join(shotsDir, "15_dashboard_dark.png") });
  // Switch back to crisp Light mode
  await page.getByRole("button", { name: "Toggle color theme" }).click();
  await expect(page.locator("html")).not.toHaveClass(/dark/);

  // Sidebar collapse & expand test on desktop
  await page.getByRole("button", { name: "Collapse sidebar" }).click();
  await page.getByRole("button", { name: "Expand sidebar" }).click();

  // 21. Responsive Viewport Matrix: Laptop 1280px, Tablet 768px, Mobile 430px & 375px
  const viewports: Array<{ name: string; width: number; height: number }> = [
    { name: "Laptop 1280", width: 1280, height: 800 },
    { name: "Tablet 768", width: 768, height: 1024 },
    { name: "Mobile 430", width: 430, height: 932 },
    { name: "Mobile 375", width: 375, height: 812 },
  ];

  for (const vp of viewports) {
    await page.setViewportSize({ width: vp.width, height: vp.height });
    await page.goto("/dashboard");
    await expect(page.getByText("Registered Agents")).toBeVisible({ timeout: 10000 });
    await assertNoHorizontalOverflow(page, `Dashboard (${vp.name})`);
    if (vp.width === 375) {
      await page.screenshot({ path: path.join(shotsDir, "16_dashboard_mobile_375.png") });
      // Open & close mobile drawer
      await page.getByRole("button", { name: "Open navigation" }).click();
      await expect(page.getByRole("link", { name: "Attack Lab" }).last()).toBeVisible();
      await page.getByRole("button", { name: "Close navigation" }).click();
    }
  }

  // Mobile 375px Landing page & drawer verification
  await page.setViewportSize({ width: 375, height: 812 });
  await page.goto("/");
  await assertNoHorizontalOverflow(page, "Landing (Mobile 375)");
  await page.screenshot({ path: path.join(shotsDir, "17_landing_mobile_375.png") });
  await page.getByRole("button", { name: "Toggle navigation menu" }).click();
  await expect(page.getByRole("link", { name: "Get Started" }).last()).toBeVisible();

  // Final runtime error assertions
  expect(httpErrors, "Unexpected >=400 HTTP responses").toEqual([]);
  expect(consoleErrors, "Browser console errors detected").toEqual([]);
  expect(pageErrors, "Uncaught browser page errors detected").toEqual([]);
});
