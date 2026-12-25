import { randomBytes } from "node:crypto";
import { E2E, NOT_CONFIGURED, configured } from "./env";
import { expect, expectAccessible, settled, test } from "./fixtures";
import { adminWrite, changePassword, passwordStep } from "./users";

test.skip(!E2E.configured, NOT_CONFIGURED);

test("a new user replaces the password they were given, and an administrator resets a forgotten one", async ({ page, browser }) => {
  const env = configured();
  const email = `password-e2e-${Date.now()}@example.com`;
  const own = randomBytes(18).toString("base64url");

  // The administrator generates a temporary password. It is shown once more, to pass it on.
  await page.goto("/settings/users");
  await settled(page, "Users");
  const form = page.locator("form").filter({ has: page.getByRole("button", { name: "Add user" }) });
  await form.getByLabel("Email").fill(email);
  await form.getByLabel("Display name").fill("Password end-to-end test user");
  await form.getByLabel("Subject in user tokens").fill("emp-4711");
  await form.getByRole("button", { name: "Generate a password" }).click();
  const temporary = await form.getByLabel("Temporary password").inputValue();
  expect(temporary).toMatch(/^([a-z2-9]{5}-){3}[a-z2-9]{5}$/);
  await form.getByRole("button", { name: "Add user" }).click();
  await expect(page.getByRole("status")).toContainText(temporary);
  await expect(form.getByLabel("Temporary password")).toHaveValue("");
  const row = page.getByRole("row", { name: new RegExp(email.replace(/[.+]/g, "\\$&")) });
  await expect(row).toContainText("Temporary password expires in 7 days");
  await expect(row).toContainText("In user tokens: emp-4711");
  await expectAccessible(page, "users");
  await row.getByRole("button", { name: "Subject…" }).click();
  const subject = page.getByRole("dialog", { name: `Subject of ${email} in user tokens` });
  await subject.getByLabel("Subject in user tokens").fill("emp-4712");
  await subject.getByRole("button", { name: "Save subject" }).click();
  await expect(row).toContainText("In user tokens: emp-4712");
  // Administrators approve things too, so they can enter their own subject, but not disable themselves.
  const mine = page.getByRole("row", { name: new RegExp(env.email.replace(/[.+]/g, "\\$&")) });
  await expect(mine.getByRole("button")).toHaveText(["Subject…"]);
  const { users } = (await (await page.request.get("/v1/admin/users")).json()) as { users: { id: string; email: string }[] };
  const id = users.find((u) => u.email === email)!.id;

  const context = await browser.newContext();
  const user = await context.newPage();
  try {
    // The first sign-in ends on the account page, whatever page was asked for, and stays there.
    await passwordStep(user, env.tenant, email, temporary);
    await settled(user, "Account security");
    await expect(user.getByRole("region", { name: "Choose your own password" })).toBeVisible();
    await expect(user.getByRole("navigation", { name: "Main" }).getByRole("link")).toHaveText(["Account security"]);
    await user.goto("/events");
    await settled(user, "Account security");
    await expect(user).toHaveURL(/\/settings\/account$/);
    expect((await user.request.get("/v1/admin/events")).status()).toBe(403);
    await expectAccessible(user, "account security with a temporary password");

    // A password that is easy to guess is refused by the API, with its reason.
    await changePassword(user, temporary, "password1234");
    await expect(user.getByRole("alert").filter({ hasText: "Not changed" })).toContainText("This is a very common password.");
    await user.getByLabel("Repeat the new password").fill("something-else-1");
    await expect(user.getByText("Does not match the new password yet.")).toBeVisible();
    await expect(user.getByRole("button", { name: "Change password" })).toBeDisabled();
    await changePassword(user, temporary, own);
    await expect(user.getByRole("status")).toContainText("Your password is changed.");
    await user.getByRole("link", { name: "Security events" }).click();
    await settled(user, "Security events");

    // Forgotten: the administrator hands over another one, and the user's sessions end.
    await row.getByRole("button", { name: "Reset password…" }).click();
    const dialog = page.getByRole("dialog", { name: `Reset the password of ${email}?` });
    const second = await dialog.getByLabel("Temporary password").inputValue();
    expect(second).not.toBe(temporary);
    await expectAccessible(page, "the password reset dialog");
    await dialog.getByRole("button", { name: "Reset", exact: true }).click();
    await expect(page.getByRole("status")).toContainText(second);
    await user.reload();
    await expect(user).toHaveURL(/\/login/);
    await passwordStep(user, env.tenant, email, own);
    await expect(user.locator("#login-error")).toHaveText("Invalid credentials, or the account is temporarily locked.");
    await passwordStep(user, env.tenant, email, second);
    await settled(user, "Account security");
    await expect(user.getByRole("region", { name: "Choose your own password" })).toBeVisible();
  } finally {
    await context.close();
    await adminWrite(page.request, "patch", `/v1/admin/users/${id}`, { status: "disabled" });
  }
});
