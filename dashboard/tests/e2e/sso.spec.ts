import type { Page } from "@playwright/test";
import { E2E, NOT_CONFIGURED, configured } from "./env";
import { expect, expectAccessible, settled, test } from "./fixtures";

// The console's part of single sign-on. The identity provider is a page made up here, and where the API would
// have to ask it something, its answer is as well: backend/tests/integration/test_sso.py has the API's part.
test.skip(!E2E.configured, NOT_CONFIGURED);

const PROVIDER = "https://login.acme.example/authorize?client_id=honeybee";

async function provider(page: Page) {
  await page.route("https://login.acme.example/**", (route) => route.fulfill({ contentType: "text/html", body: "<h1>Acme sign-in</h1>" }));
}

async function answers(page: Page, path: string, json: unknown): Promise<unknown[]> {
  const asked: unknown[] = [];
  await page.route(`**${path}`, async (route) => {
    asked.push(route.request().postDataJSON());
    await route.fulfill({ json });
  });
  return asked;
}

test("the sign-in page sends people to their organization's identity provider, and says what came of it", async ({ browser }) => {
  const env = configured();
  const context = await browser.newContext({ storageState: { cookies: [], origins: [] } });
  const page = await context.newPage();
  const alert = page.locator("#login-error"); // Next.js has an alert of its own, which reads out new pages
  try {
    await page.goto("/login?next=%2Fapprovals%3Fstatus%3Dpending");
    const button = page.getByRole("button", { name: "Use single sign-on" });
    await button.click();
    await expect(alert).toHaveText("Enter your organization first.");
    await page.getByLabel("Organization").fill(env.tenant);
    await button.click(); // the API itself: the demo tenant has no identity provider
    await expect(alert).toHaveText("Single sign-on is not set up for this organization.");
    await expectAccessible(page, "sign-in");

    await provider(page);
    const asked = await answers(page, "/v1/auth/sso/start", { url: PROVIDER });
    await button.click();
    await expect(page.getByRole("heading", { name: "Acme sign-in" })).toBeVisible();
    expect(page.url()).toBe(PROVIDER);
    expect(asked).toEqual([{ tenant: env.tenant, next: "/approvals?status=pending" }]);

    await page.goto("/login?sso=no_role");
    await expect(alert).toHaveText("Your groups at the identity provider give you no role here. Ask an administrator.");
    await expect(page.getByLabel("Organization")).toHaveValue(env.tenant);
    await page.goto(`/login?sso=${encodeURIComponent("Call 555-0100 to unlock your account")}`);
    await expect(alert).toHaveText("That did not work. Start again.");

    // The user's own second factor is still missing. What is needed for it does not stay in the address.
    const rest = new URLSearchParams({ tenant: env.tenant, challenge: "x".repeat(43), next: "/events" });
    await page.goto("about:blank");
    await page.goto(`/login#${rest}`);
    await expect(page.getByText("for your account here")).toBeVisible();
    expect(new URL(page.url()).hash).toBe("");
    await expectAccessible(page, "sign-in code after the identity provider");
    await page.getByLabel("Authentication code").fill("123456");
    await page.getByRole("button", { name: "Verify" }).click(); // the API itself: it knows no such challenge
    await expect(alert).toHaveText("That sign-in has expired. Start again.");
  } finally {
    await context.close();
  }
});

test("a user connects their account with their identity", async ({ page }) => {
  await page.route("**/v1/auth/me", async (route) => {
    const response = await route.fetch();
    const session = (await response.json()) as { user: Record<string, unknown> };
    await route.fulfill({ response, json: { ...session, user: { ...session.user, sso: { available: true, connected: false } } } });
  });
  await provider(page);
  const asked = await answers(page, "/v1/auth/sso/connect", { url: PROVIDER });
  await page.goto("/settings/account?sso=account_exists");
  await settled(page, "Account security");
  await expect(page.getByRole("alert").filter({ hasText: "Not connected" })).toContainText("belongs to another account here");
  await expect(page).toHaveURL(/\/settings\/account$/); // said once
  await expectAccessible(page, "account security with single sign-on");
  const form = page.locator("form").filter({ has: page.getByRole("button", { name: "Connect my account" }) });
  await form.getByLabel("Your password").fill("my own password");
  await form.getByRole("button", { name: "Connect my account" }).click();
  await expect(page.getByRole("heading", { name: "Acme sign-in" })).toBeVisible();
  expect(asked).toEqual([{ password: "my own password" }]);

  await page.goto("/settings/account?sso=connected");
  await settled(page, "Account security");
  await expect(page.getByRole("status")).toContainText("Your account is connected with your identity provider.");
});

test("an administrator says who signs people in", async ({ page }) => {
  let shown: Record<string, unknown> = {
    redirect_uri: "https://console.acme.example/v1/auth/sso/acme/callback",
    provider: null,
    users_connected: 0,
    users_not_connected: 4,
  };
  const sent: Record<string, unknown>[] = [];
  await page.route("**/v1/admin/sso", async (route) => {
    if (route.request().method() === "PUT") {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      sent.push({ ...body });
      delete body.client_secret; // as the API: nobody gets it back
      shown = { ...shown, provider: { ...body, passwords_allowed: true, updated_at: "2026-12-26T12:00:00Z", updated_by: "user:1" } };
    }
    await route.fulfill({ json: shown });
  });
  await page.goto("/settings/tenant");
  await settled(page, "Tenant");
  const card = page.locator("section").filter({ has: page.getByRole("heading", { name: "Single sign-on" }) });
  await expect(card).toContainText("Not set up");
  await card.getByRole("button", { name: "Set up…" }).click();
  await expect(card).toContainText("https://console.acme.example/v1/auth/sso/acme/callback");
  await card.getByLabel(/^Name/).fill("Acme SSO");
  await card.getByLabel("Issuer").fill("https://login.acme.example");
  await card.getByLabel("Client ID").fill("honeybee");
  await card.getByLabel("Client secret").fill("not a real one");
  await card.getByLabel("Domains of your e-mail addresses").fill("acme.example");
  await card.getByLabel("Claim with the roles").fill("groups");
  await card.getByLabel("Roles for its values").fill("secops = security_analyst, approver\nit = root");
  await card.getByRole("button", { name: "Check and save" }).click();
  await expect(card.getByRole("alert")).toContainText("No such role: root");
  await expectAccessible(page, "tenant with the form for single sign-on");
  await card.getByLabel("Roles for its values").fill("secops = security_analyst, approver\nit = admin");
  await card.getByRole("button", { name: "Check and save" }).click();
  await expect(page.getByRole("status")).toContainText("Acme SSO answers and accepts Honeybee.");
  expect(sent).toEqual([
    {
      name: "Acme SSO", issuer: "https://login.acme.example", client_id: "honeybee", client_secret: "not a real one", enabled: true,
      email_domains: ["acme.example"], scopes: [], required_claims: {}, role_claim: "groups",
      roles: { secops: ["security_analyst", "approver"], it: ["admin"] }, create_users: false, asks_second_factor: false,
    },
  ]);
  await expect(card).toContainText("0 active users connected, 4 not");
  await expect(card).toContainText('Whoever can add people to "it" at the provider can make them administrators here.');
  // Whoever has not come through the provider cannot leave it as the only way in.
  await expect(card.getByRole("button", { name: "Refuse passwords…" })).toBeDisabled();
  await expect(card).toContainText("sign in through the provider first");
  await expectAccessible(page, "tenant with single sign-on");
});
