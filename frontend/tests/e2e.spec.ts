import { expect, test } from "@playwright/test";

const ADMIN_EMAIL = "admin@agentshield.local";
const ADMIN_PASS = "AdminShield123!";

async function loginAsAdmin(page: import("@playwright/test").Page) {
  await page.goto("/login");
  await page.locator('input[type="email"]').fill(ADMIN_EMAIL);
  await page.locator('input[type="password"]').fill(ADMIN_PASS);
  await Promise.all([
    page.waitForURL("**/dashboard", { timeout: 25_000 }),
    page.locator('form button[type="submit"]').click(),
  ]);
  await expect(page.getByText("Gateway HEALTHY")).toBeVisible({ timeout: 20_000 });
}

test.describe("AgentShield AI v7 Enterprise SOC UI", () => {
  test("1. Landing, login, all 13 SOC nav routes, v7 tabs, and interactive workflows", async ({
    page,
  }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    const consoleErrors: string[] = [];
    const pageErrors: string[] = [];

    page.on("console", (msg) => {
      if (msg.type() === "error") {
        consoleErrors.push(msg.text());
      }
    });
    page.on("pageerror", (err) => {
      pageErrors.push(err.message);
    });

    // Landing Page & Dark Mode check
    await page.goto("/");
    await expect(page.getByText(/Secure Every Action Your AI Agents Take/i)).toBeVisible();
    await loginAsAdmin(page);

    const nav = page.locator('nav[aria-label="Main navigation"]');
    await expect(nav).toBeVisible();

    // 1. Overview (/dashboard)
    await expect(page.getByText("Registered Agents")).toBeVisible();
    await expect(page.getByRole("heading", { name: "Agent Risk Leaderboard" })).toBeVisible();

    // 2. Threat Intelligence (/threat-intelligence)
    await nav.getByRole("link", { name: "Threat Intelligence", exact: true }).click();
    await page.waitForURL("**/threat-intelligence");
    await expect(page.getByRole("heading", { name: "Threat Intelligence", exact: true })).toBeVisible();
    await page.getByRole("tab", { name: /Multi-Step Attack Correlation/i }).click();
    await page.getByRole("tab", { name: /Attack Patterns & Summaries/i }).click();

    // 3. Behavioral Analytics (/behavioral-analytics)
    await nav.getByRole("link", { name: "Behavioral Analytics", exact: true }).click();
    await page.waitForURL("**/behavioral-analytics");
    await expect(page.getByRole("heading", { name: "Behavioral Analytics", exact: true })).toBeVisible();
    await page.getByRole("tab", { name: /Agent Risk Leaderboard/i }).click();
    await page.getByRole("tab", { name: /Risk Score & Volume Trends/i }).click();

    // 4. Security Operations (/security-operations)
    await nav.getByRole("link", { name: "Security Operations", exact: true }).click();
    await page.waitForURL("**/security-operations");
    await expect(page.getByRole("heading", { name: "Security Operations", exact: true })).toBeVisible();
    await page.getByRole("tab", { name: /Incident Investigation/i }).click();
    await page.getByRole("tab", { name: /Automated Responses/i }).click();
    await page.getByRole("tab", { name: /Execution Traces/i }).click();

    // 5. Integrations (/integrations) - Wizard registration FIRST so Agent Management has at least 1 agent to inspect
    await nav.getByRole("link", { name: "Integrations", exact: true }).click();
    await page.waitForURL("**/integrations");
    await expect(page.getByRole("heading", { name: "Integrations", exact: true })).toBeVisible();
    await page.getByRole("button", { name: /New Integration Wizard/i }).click();
    await page.getByRole("button", { name: /Continue/i }).click();
    const wizardAgentName = `E2E SOC Agent ${Date.now()}`;
    await page.getByPlaceholder("e.g. Productivity LangGraph Agent").fill(wizardAgentName);
    await page.getByRole("button", { name: /Register Agent & Issue Key/i }).click();
    await expect(page.getByText(/API Credential Issued/i)).toBeVisible({ timeout: 15_000 });
    await page.getByRole("button", { name: /^Close$/i }).click();
    await page.getByRole("tab", { name: /Connected Services/i }).click();
    await page.getByRole("tab", { name: /Integration Health/i }).click();

    // 5b. Connect AI Tools (/connectors): platform catalog, wizard -> PENDING_TEST -> live probe -> CONNECTED
    await page.getByRole("link", { name: /Connect AI Tools/i }).click();
    await page.waitForURL("**/connectors");
    await expect(page.getByRole("heading", { name: "Connect AI Tools", exact: true })).toBeVisible();
    await page.getByRole("button", { name: /^Connect$/i }).first().click();
    await page.getByRole("button", { name: /Create Connector & Proceed to Verification/i }).click();
    await expect(page.getByText(/PENDING_TEST/i).first()).toBeVisible({ timeout: 15_000 });
    await page.getByRole("button", { name: /Run Live Connection Test/i }).click();
    await expect(page.getByText(/PROTOCOL_VERIFIED_LOCAL/i).first()).toBeVisible({ timeout: 15_000 });
    await expect(page.getByText(/Local mcp_streamable_http handshake & policy/i).first()).toBeVisible({ timeout: 15_000 });
    await page.getByRole("button", { name: /Save Tool Permissions/i }).click();
    await page.getByRole("tab", { name: /Integration Activity/i }).click();

    // 6. Agent Management (/connected-agents) & [id] detail tabs
    await nav.getByRole("link", { name: "Agent Management", exact: true }).click();
    await page.waitForURL("**/connected-agents");
    await expect(page.getByRole("heading", { name: "Agent Management", exact: true })).toBeVisible();
    await page.getByRole("tab", { name: /Dynamic Risk Profiles/i }).click();
    await page.getByRole("tab", { name: /Quotas & Lifecycle/i }).click();
    await page.getByRole("tab", { name: /Agent Directory/i }).click();
    await page.getByRole("link", { name: "Inspect" }).first().click();
    await page.waitForURL("**/connected-agents/*");
    await expect(page.getByText("Agent Status")).toBeVisible();
    await expect(page.getByRole("heading", { name: "Dynamic Explainable Risk Profile" })).toBeVisible();
    await page.getByRole("tab", { name: /Credentials & Tokens/i }).click();
    await page.getByRole("tab", { name: /Permissions & Quotas/i }).click();
    await page.getByRole("tab", { name: /Execution Activity/i }).click();

    // 7. Policy Center (/policies)
    await nav.getByRole("link", { name: "Policy Center", exact: true }).click();
    await page.waitForURL("**/policies");
    await expect(page.getByRole("heading", { name: "Default Zero-Trust Agent Policy" })).toBeVisible({ timeout: 15_000 });
    await page.getByRole("tab", { name: /Policy Simulator/i }).click();
    await expect(page.getByText("Dry-Run (Live Policy Unchanged)").first()).toBeVisible();
    await page.getByRole("button", { name: /Run Policy Simulation/i }).click();
    await expect(page.getByText("Triggered Rules").first()).toBeVisible({ timeout: 15_000 });
    await page.getByRole("tab", { name: /Tool Modes/i }).click();
    await page.getByRole("tab", { name: /Policy Versions/i }).click();

    // 8. Approvals (/approvals)
    await nav.getByRole("link", { name: "Approvals", exact: true }).click();
    await page.waitForURL("**/approvals");
    await expect(page.getByRole("heading", { name: "Human Approval Center", exact: true })).toBeVisible();
    await page.getByRole("tab", { name: /Approval History/i }).click();
    await page.getByRole("tab", { name: /Delegation & Escalation/i }).click();

    // 9. Attack Lab (/attack-lab)
    await nav.getByRole("link", { name: "Attack Lab", exact: true }).click();
    await page.waitForURL("**/attack-lab");
    await page.getByRole("button", { name: /Run All Attack Scenarios/i }).click();
    await expect(page.getByText("Scenario Pass Rate").first()).toBeVisible();
    await page.getByRole("tab", { name: /Benchmark Results/i }).click();

    // 10. Activity & Audit (/audit)
    await nav.getByRole("link", { name: "Activity & Audit", exact: true }).click();
    await page.waitForURL("**/audit");
    await expect(page.getByRole("button", { name: /Export CSV/i })).toBeVisible();
    await page.getByRole("button", { name: /Verify Hash Chain/i }).click();
    await expect(page.getByText(/Audit Chain Integrity:/i).first()).toBeVisible({ timeout: 15_000 });
    await page.getByRole("tab", { name: /Tool-Call History/i }).click();
    await page.getByRole("tab", { name: /Provenance Lineage/i }).click();

    // 11. Organization (/organization)
    await nav.getByRole("link", { name: "Organization", exact: true }).click();
    await page.waitForURL("**/organization");
    await expect(page.getByText("Acme Cyber Defense Corp").first()).toBeVisible();
    await expect(page.getByText(/Reporting Hierarchy & Employee Directory/i).first()).toBeVisible();
    await page.getByPlaceholder("Organization Name (e.g. NovaBank AI)").fill(`NovaBank SOC ${Date.now()}`);
    await page.getByRole("button", { name: /Onboard Isolated Organization/i }).click();
    await expect(page.getByText("Isolated Organization Onboarded").first()).toBeVisible({ timeout: 15_000 });
    // Switch back to Acme Cyber Defense Corp so subsequent checks stay in seeded org
    await page.getByRole("button", { name: /^Switch$/i }).first().click();
    await expect(page.getByText("Active Tenant Switched").first()).toBeVisible({ timeout: 15_000 });
    await page.getByRole("tab", { name: /Departments & Budgets/i }).click();
    await page.getByRole("tab", { name: /Employees & Invites/i }).click();
    await page.getByRole("tab", { name: /Roles & RBAC Matrix/i }).click();

    // 12. Reports & Analytics (/reports)
    await nav.getByRole("link", { name: "Reports & Analytics", exact: true }).click();
    await page.waitForURL("**/reports");
    await expect(page.getByRole("heading", { name: "Reports & Analytics", exact: true })).toBeVisible();
    await page.getByRole("button", { name: "24h", exact: true }).click();
    await expect(page.getByText(/Enforcement Activity Over Time \(24h\)/i).first()).toBeVisible();

    // 13. Settings (/settings) including Active Sessions & Account Security
    await nav.getByRole("link", { name: "Settings", exact: true }).click();
    await page.waitForURL("**/settings");
    await expect(page.getByText("LLM Provider Configuration").first()).toBeVisible();
    await page.getByRole("tab", { name: /Account & Security/i }).click();
    await expect(page.getByText("Privileged-Action Reauthentication")).toBeVisible();
    await page.getByRole("tab", { name: /Active Sessions/i }).click();
    await expect(page.getByRole("button", { name: /Revoke All Active Sessions/i })).toBeVisible();
    await page.getByRole("tab", { name: /Notifications & Corpus/i }).click();
    await expect(page.getByText("Workspace Document Corpus & Untrusted Upload Sandbox")).toBeVisible();

    expect(pageErrors, `Uncaught page errors: ${pageErrors.join("; ")}`).toEqual([]);
    expect(consoleErrors, `Console errors: ${consoleErrors.join("; ")}`).toEqual([]);
  });

  test("2. Direct URL access, page reloads on preserved routes, and mobile responsiveness", async ({
    page,
  }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    await loginAsAdmin(page);

    const preservedRoutes = [
      "/live-monitor",
      "/incidents",
      "/traces",
      "/tool-inventory",
      "/playground",
      "/provenance",
      "/connected-services",
      "/connectors",
      "/developer-portal",
      "/profile",
    ];

    for (const route of preservedRoutes) {
      await page.goto(route);
      await page.reload();
      await expect(page.locator("main")).toBeVisible({ timeout: 15_000 });
    }

    // Mobile responsive drawer check at 375x812 with no horizontal overflow
    await page.setViewportSize({ width: 375, height: 812 });
    await page.goto("/dashboard");
    await expect(page.getByText("Gateway HEALTHY")).toBeVisible();
    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth > window.innerWidth + 2
    );
    expect(overflow).toBeFalsy();

    // Open mobile navigation drawer
    await page.getByRole("button", { name: /Open navigation/i }).click();
    await expect(page.getByRole("link", { name: "Threat Intelligence" })).toBeVisible();
  });
});
