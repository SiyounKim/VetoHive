import type { Page } from "@playwright/test";
import { E2E, NOT_CONFIGURED } from "./env";
import { expect, expectAccessible, settled, test } from "./fixtures";

test.skip(!E2E.configured, NOT_CONFIGURED);

const PAGES: [string, string | RegExp][] = [
  ["/", "Overview"],
  ["/events", "Security events"],
  ["/tool-calls", "Tool calls"],
  ["/approvals", "Approvals"],
  ["/agents", "Agents"],
  ["/incidents", "Incidents"],
  ["/policies", "Policies"],
  ["/integrations", "Integrations"],
  ["/integrations/customer-refund", "Set up customer refunds"],
  ["/audit", "Audit log"],
  ["/usage", "Usage and cost"],
  ["/detection", "Detection"],
  ["/shadow", "Shadow evaluation"],
  ["/shadow/new", "New shadow evaluation"],
  ["/settings/users", "Users"],
  ["/settings/tenant", "Tenant"],
  ["/settings/account", "Account security"],
];

async function firstId(page: Page, path: string, key: string): Promise<string | null> {
  const response = await page.request.get(path);
  expect(response.ok(), `GET ${path}`).toBe(true);
  const items = ((await response.json()) as Record<string, { id?: string; version?: number }[]>)[key] ?? [];
  const first = items[0];
  return first ? String(first.id ?? first.version) : null;
}

test.describe("every page renders cleanly", () => {
  for (const [path, heading] of PAGES) {
    test(`${path} (light and dark)`, async ({ page }) => {
      await page.goto(path);
      await settled(page, heading);
      await expectAccessible(page, `${path} light`);
      // A fresh load in dark mode: switching live would let axe sample mid-transition colours.
      await page.emulateMedia({ colorScheme: "dark" });
      await page.reload();
      await settled(page, heading);
      await expectAccessible(page, `${path} dark`);
    });
  }

  test("detail pages", async ({ page }) => {
    const details: [string, string, string, RegExp][] = [
      ["/v1/admin/events?limit=1", "events", "/events/", /^Event /],
      ["/v1/admin/tool-calls?limit=1", "tool_calls", "/tool-calls/", /^Tool call /],
      ["/v1/admin/agents", "agents", "/agents/", /./],
      ["/v1/admin/incidents?limit=1", "incidents", "/incidents/", /^#\d+/],
      ["/v1/admin/policies", "versions", "/policies/", /^Policy v\d+/],
    ];
    let visited = 0;
    for (const [api, key, prefix, heading] of details) {
      const id = await firstId(page, api, key);
      if (!id) continue;
      await page.goto(`${prefix}${id}`);
      await settled(page, heading);
      await expectAccessible(page, `${prefix}${id}`);
      visited += 1;
    }
    expect(visited, "the demo tenant has data for every detail page").toBe(details.length);
  });
});

test("sign-in page is accessible and does not reveal which part was wrong", async ({ browser }) => {
  const context = await browser.newContext({ storageState: { cookies: [], origins: [] } });
  const page = await context.newPage();
  const response = await page.goto("/login?next=https://evil.example/");
  const csp = response?.headers()["content-security-policy"] ?? "";
  expect(csp).toMatch(/script-src 'self' 'nonce-[^']+' 'strict-dynamic'/);
  expect(csp).toContain("frame-ancestors 'none'");
  expect(response?.headers()["x-frame-options"]).toBe("DENY");
  await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
  await expectAccessible(page, "/login");
  await page.getByLabel("Organization").fill("no-such-tenant");
  await page.getByLabel("Email").fill("nobody@example.invalid");
  await page.getByLabel("Password").fill("not-the-password-1");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.locator("#login-error")).toHaveText("Invalid credentials, or the account is temporarily locked.");
  await expect(page.locator("#login-error")).toHaveAttribute("role", "alert");
  await expect(page).toHaveURL(/\/login/);
  await context.close();
});

test("signed-out visitors are sent to sign-in, keeping a same-origin destination only", async ({ browser }) => {
  const context = await browser.newContext({ storageState: { cookies: [], origins: [] } });
  const page = await context.newPage();
  await page.goto("/events?min_severity=high");
  await expect(page).toHaveURL(/\/login\?next=%2Fevents%3Fmin_severity%3Dhigh/);
  await context.close();
});

test("the image optimiser is off, so no request reaches an image decoder", async ({ request }) => {
  const response = await request.get("/_next/image?url=%2Ficon.svg&w=64&q=75");
  expect(response.status()).toBe(404);
  expect(response.headers()["content-security-policy"]).toContain("default-src 'self'");
});
