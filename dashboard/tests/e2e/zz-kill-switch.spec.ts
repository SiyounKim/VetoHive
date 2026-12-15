import { E2E, NOT_CONFIGURED } from "./env";
import { expect, settled, test } from "./fixtures";

test.skip(!E2E.configured, NOT_CONFIGURED);

// Runs last: engaging the kill switch also cancels every pending approval in the tenant.
test("the kill switch is announced on every page until released", async ({ page }) => {
  await page.goto("/settings/tenant");
  await settled(page, "Tenant");
  await page.getByRole("button", { name: "Engage kill switch…" }).click();
  let dialog = page.getByRole("dialog", { name: "Engage the kill switch?" });
  await dialog.getByLabel("Reason").fill("e2e: emergency stop drill");
  await dialog.getByRole("button", { name: "Engage", exact: true }).click();
  await expect(page.getByRole("status")).toContainText("Kill switch engaged.");
  const banner = page.getByRole("region", { name: "Kill switch" });
  await expect(banner).toBeVisible(); // the action refreshes the shell; no wait for its poll

  await page.goto("/events");
  await settled(page, "Security events");
  await expect(page.getByRole("region", { name: "Kill switch" })).toContainText("e2e: emergency stop drill");

  await page.goto("/settings/tenant");
  await settled(page, "Tenant");
  await page.getByRole("button", { name: "Release kill switch…" }).click();
  dialog = page.getByRole("dialog", { name: "Release the kill switch?" });
  await dialog.getByLabel("Reason").fill("e2e: drill over");
  await dialog.getByRole("button", { name: "Release", exact: true }).click();
  await expect(page.getByRole("status")).toContainText("Kill switch released.");
  await page.reload();
  await settled(page, "Tenant");
  await expect(page.getByRole("region", { name: "Kill switch" })).toHaveCount(0);
});
