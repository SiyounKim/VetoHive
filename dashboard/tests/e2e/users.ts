import type { APIRequestContext, Page } from "@playwright/test";
import { expect } from "./fixtures";

/** A state change through the admin API, with the session of ``request`` (the seeded administrator). */
export async function adminWrite(request: APIRequestContext, method: "post" | "patch", path: string, data?: unknown) {
  const me = await request.get("/v1/auth/me");
  expect(me.ok()).toBe(true);
  const { csrf_token } = (await me.json()) as { csrf_token: string };
  const response = await request[method](path, { data: data ?? {}, headers: { "X-CSRF-Token": csrf_token } });
  expect(response.ok(), `${method.toUpperCase()} ${path}: ${response.status()}`).toBe(true);
  return (await response.json()) as Record<string, unknown>;
}

export async function passwordStep(page: Page, tenant: string, email: string, password: string) {
  await page.goto("/login");
  await page.getByLabel("Organization").fill(tenant);
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();
}

/** On Account security: a first sign-in ends up there and can do nothing else. */
export async function changePassword(page: Page, current: string, next: string) {
  await page.getByLabel("Current password").fill(current);
  await page.getByLabel(/^New password/).fill(next);
  await page.getByLabel("Repeat the new password").fill(next);
  await page.getByRole("button", { name: "Change password" }).click();
}
