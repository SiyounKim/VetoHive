import { createHmac, randomBytes } from "node:crypto";
import type { APIRequestContext, Page } from "@playwright/test";
import { E2E, NOT_CONFIGURED, configured } from "./env";
import { expect, expectAccessible, settled, test } from "./fixtures";

test.skip(!E2E.configured, NOT_CONFIGURED);

// RFC 6238 with the server's parameters (HMAC-SHA1, six digits, 30-second steps). The secret is
// that of a throwaway user this test creates; the demo administrator is not touched.
function base32Decode(text: string): Buffer {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const ch of text.replace(/[\s=]/g, "").toUpperCase()) {
    const value = alphabet.indexOf(ch);
    if (value < 0) throw new Error(`not base32: ${ch}`);
    bits += value.toString(2).padStart(5, "0");
  }
  const bytes = bits.match(/.{8}/g) ?? [];
  return Buffer.from(bytes.map((b) => parseInt(b, 2)));
}

function totp(secret: string, step: number): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const mac = createHmac("sha1", base32Decode(secret)).update(counter).digest();
  const offset = mac[mac.length - 1]! & 0x0f;
  return ((mac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).toString().padStart(6, "0");
}

const stepNow = () => Math.floor(Date.now() / 30_000);

async function adminWrite(request: APIRequestContext, method: "post" | "patch", path: string, data?: unknown) {
  const me = await request.get("/v1/auth/me");
  expect(me.ok()).toBe(true);
  const { csrf_token } = (await me.json()) as { csrf_token: string };
  const response = await request[method](path, { data: data ?? {}, headers: { "X-CSRF-Token": csrf_token } });
  expect(response.ok(), `${method.toUpperCase()} ${path}: ${response.status()}`).toBe(true);
  return (await response.json()) as Record<string, unknown>;
}

async function passwordStep(page: Page, tenant: string, email: string, password: string) {
  await page.goto("/login");
  await page.getByLabel("Organization").fill(tenant);
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();
}

test("a user turns on two-factor sign-in, signs in with a code, and an administrator resets it", async ({ page, browser }) => {
  const env = configured();
  const email = `mfa-e2e-${Date.now()}@example.com`;
  const password = randomBytes(18).toString("base64url");
  const created = await adminWrite(page.request, "post", "/v1/admin/users", {
    email,
    display_name: "MFA end-to-end test user",
    password,
    roles: ["viewer"],
  });

  const context = await browser.newContext();
  const user = await context.newPage();
  try {
    // Set up: the key is shown once, as a QR code (a data: image the CSP allows) and as text.
    await passwordStep(user, env.tenant, email, password);
    await settled(user, "Overview");
    await user.getByRole("link", { name: "Account security" }).click();
    await settled(user, "Account security");
    await user.getByRole("button", { name: "Set up two-factor authentication" }).click();
    await expect(user.getByRole("img", { name: "QR code with the key for your authenticator app" })).toBeVisible();
    const secret = ((await user.locator("code").first().textContent()) ?? "").replace(/\s/g, "");
    expect(secret).toMatch(/^[A-Z2-7]{32}$/);
    await expectAccessible(user, "account security set-up");
    const enabledAt = stepNow();
    await user.getByLabel("Your password").fill(password);
    await user.getByLabel("Code from the app").fill(totp(secret, enabledAt));
    await user.getByRole("button", { name: "Turn on" }).click();
    await expect(user.getByRole("status")).toContainText("Two-factor authentication is on.");

    // The password alone no longer signs in: a wrong code is refused, the next code works.
    await user.getByRole("button", { name: "Sign out" }).click();
    await passwordStep(user, env.tenant, email, password);
    const code = user.getByLabel("Authentication code");
    await expect(code).toBeVisible();
    const valid = new Set([-1, 0, 1, 2].map((d) => totp(secret, enabledAt + d)));
    const wrong = ["000000", "111111", "222222"].find((c) => !valid.has(c))!;
    await code.fill(wrong);
    await user.getByRole("button", { name: "Verify" }).click();
    await expect(user.locator("#login-error")).toHaveText("Invalid code, or the account is temporarily locked.");
    // The step used to turn it on is spent; the next one is within the accepted drift.
    await code.fill(totp(secret, enabledAt + 1));
    await user.getByRole("button", { name: "Verify" }).click();
    await settled(user, "Overview");

    // A lost device: an administrator resets the factor, and the user's sessions end.
    await page.goto("/settings/users");
    await settled(page, "Users");
    const row = page.getByRole("row", { name: new RegExp(email.replace(/[.+]/g, "\\$&")) });
    await row.getByRole("button", { name: "Reset two-factor…" }).click();
    const dialog = page.getByRole("dialog", { name: `Reset two-factor authentication for ${email}?` });
    await dialog.getByRole("button", { name: "Reset", exact: true }).click();
    await expect(page.getByRole("status")).toContainText(`${email} has no second factor now`);
    await user.reload();
    await expect(user).toHaveURL(/\/login/);
  } finally {
    await context.close();
    await adminWrite(page.request, "patch", `/v1/admin/users/${String(created.id)}`, { status: "disabled" });
  }
});
