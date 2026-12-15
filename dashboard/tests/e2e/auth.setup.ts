import { expect, test as setup } from "@playwright/test";
import { E2E, NOT_CONFIGURED, STATE_FILE, configured } from "./env";

setup("sign in as the tenant admin", async ({ page }) => {
  setup.skip(!E2E.configured, NOT_CONFIGURED);
  const env = configured();
  await page.goto("/login");
  await page.getByLabel("Organization").fill(env.tenant);
  await page.getByLabel("Email").fill(env.email);
  await page.getByLabel("Password").fill(env.password);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Overview" })).toBeVisible();
  await page.context().storageState({ path: STATE_FILE });
});
