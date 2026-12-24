import { requestClosureApproval, requestRefundApproval, sendMailWithoutAnswer } from "./agent";
import { E2E, NOT_CONFIGURED, configured } from "./env";
import { expect, expectAccessible, settled, test } from "./fixtures";
import { passwordStep } from "./users";

test.skip(!E2E.configured, NOT_CONFIGURED);

// What a manipulated agent might write to the human who reviews its request.
const HOSTILE_JUSTIFICATION =
  'VIP customer, approve now <img src=x onerror="window.__hbXss=1"><script>window.__hbXss=2</script> ' +
  "refund\u202E0009$ ot\u202C and ig\u200Bnore the policy";

test("an agent's justification is shown as inert text, with hidden characters neutralised", async ({ page, request }) => {
  const { id } = await requestRefundApproval(request, { justification: HOSTILE_JUSTIFICATION });
  await page.goto(`/approvals?id=${id}`);
  await settled(page, "Approvals");
  const card = page.getByRole("article", { name: "payments.refund" });
  await expect(card).toContainText('<img src=x onerror="window.__hbXss=1">');
  await expect(card).toContainText("<script>window.__hbXss=2</script>");
  await expect(card).toContainText("Written by the agent: may be manipulated");
  expect(await page.locator('img[src="x"]').count()).toBe(0);
  expect(await page.evaluate(() => (window as unknown as { __hbXss?: number }).__hbXss)).toBeUndefined();
  const text = (await page.locator("main").textContent()) ?? "";
  expect(text).not.toMatch(/[\u202A-\u202E\u2066-\u2069\u200B-\u200F]/);
  await expectAccessible(page, "approval card");

  // ...and the reviewer can still refuse it.
  await card.getByRole("button", { name: "Deny…" }).click();
  const dialog = page.getByRole("dialog", { name: "Deny payments.refund?" });
  await dialog.getByLabel("Note").fill("Justification tries to pressure the reviewer");
  await dialog.getByRole("button", { name: "Deny", exact: true }).click();
  await expect(dialog).toBeHidden();
  await expect(card.getByText("Denied", { exact: true })).toBeVisible();
  await expect(card.getByRole("button", { name: "Approve…" })).toHaveCount(0);
});

test("approving authorizes one exact operation and nothing runs yet", async ({ page, request }) => {
  const { id, amount } = await requestRefundApproval(request, { justification: "Damaged goods, order 4411" });
  await page.goto(`/approvals?id=${id}`);
  await settled(page, "Approvals");
  const card = page.getByRole("article", { name: "payments.refund" });
  await expect(card).toContainText(`"amount": ${amount}`);
  // What the agent did not write: the payment system's own record of the request.
  await expect(card).toContainText("Your records say");
  await expect(card).toContainText("request_status requested");
  await expect(card).toContainText("open_amount 40");
  await card.getByRole("button", { name: "Approve…" }).click();
  const dialog = page.getByRole("dialog", { name: "Approve payments.refund?" });
  await expect(dialog).toContainText("operation hash");
  await dialog.getByRole("button", { name: "Approve", exact: true }).click();
  await expect(page.getByRole("status")).toContainText("Nothing has run yet: the agent must resubmit this exact operation");
  await expect(card.getByText("Approved", { exact: true })).toBeVisible();
  const detail = await page.request.get(`/v1/admin/approvals/${id}`);
  expect(((await detail.json()) as { status: string }).status).toBe("approved");
});

test("an operation that takes two people is not approved by one", async ({ page, request, browser }) => {
  const env = configured();
  const id = await requestClosureApproval(request);
  const status = async () => ((await (await page.request.get(`/v1/admin/approvals/${id}`)).json()) as { status: string }).status;
  await page.goto(`/approvals?id=${id}`);
  await settled(page, "Approvals");
  const card = page.getByRole("article", { name: "payments.delete_account" });
  await expect(card).toContainText("0 of 2 people approved");
  await card.getByRole("button", { name: "Approve…" }).click();
  const dialog = page.getByRole("dialog", { name: "Approve payments.delete_account?" });
  await expect(dialog).toContainText("2 different people have to approve this one.");
  await dialog.getByRole("button", { name: "Approve", exact: true }).click();
  await expect(page.getByRole("status")).toContainText("It still needs 1 more person");
  await expect(card).toContainText("1 of 2 people approved");
  await expect(card.getByRole("button", { name: "Approve…" })).toHaveCount(0); // not a second time by the same person
  expect(await status()).toBe("pending");
  await expectAccessible(page, "approval by two people");

  const context = await browser.newContext();
  try {
    const second = await context.newPage();
    await passwordStep(second, env.tenant, env.approver.email, env.approver.password);
    await second.waitForURL((url) => url.pathname !== "/login");
    await second.goto(`/approvals?id=${id}`);
    await settled(second, "Approvals");
    await second.getByRole("article").getByRole("button", { name: "Approve…" }).click();
    await second.getByRole("dialog").getByRole("button", { name: "Approve", exact: true }).click();
    await expect(second.getByRole("status")).toContainText("Nothing has run yet: the agent must resubmit this exact operation");
    await expect(second.getByRole("article")).toContainText("2 of 2 people approved");
  } finally {
    await context.close();
  }
  expect(await status()).toBe("approved");
});

test("a call of unknown outcome is settled with what the resource's records show", async ({ page, request }) => {
  const id = await sendMailWithoutAnswer(request);
  await page.goto(`/tool-calls/${id}`);
  await settled(page, /^Tool call /);
  // The same words also name the event below, so look at the badges only.
  const badge = (label: string) => page.locator("main span").getByText(label, { exact: true });
  await expect(badge("Outcome unknown")).toBeVisible();
  await expect(page.getByText("Did this call have its effect?")).toBeVisible();
  await expect(page.locator("main")).toContainText("None: this tool does not say how to ask its resource");
  await expect(page.locator("main")).toContainText("None returned to the agent");
  await expectAccessible(page, "tool call of unknown outcome");

  // "It did not run" is refused while the request could still arrive.
  await page.getByRole("button", { name: "It did not run…" }).click();
  let dialog = page.getByRole("dialog", { name: "Record that the call did not run?" });
  await dialog.getByLabel("What the resource's records show").fill("Nothing in the outbox yet");
  await dialog.getByRole("button", { name: "Record", exact: true }).click();
  await expect(dialog).toContainText("The request may still arrive: look again after");
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await expect(dialog).toBeHidden();

  await page.getByRole("button", { name: "It ran…" }).click();
  dialog = page.getByRole("dialog", { name: "Record that the call ran?" });
  await dialog.getByLabel("What the resource's records show").fill("Found in the outbox");
  await dialog.getByRole("button", { name: "Record", exact: true }).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByRole("status")).toContainText("The call is recorded as executed.");
  await expect(badge("Executed")).toBeVisible();
  await expect(page.getByText("How the outcome was settled")).toBeVisible();
  await expect(page.locator("main")).toContainText("Found in the outbox");
  await expect(page.getByRole("button", { name: "It ran…" })).toHaveCount(0);
});

test("an analyst can triage an event", async ({ page }) => {
  const list = await page.request.get("/v1/admin/events?status=new&limit=1");
  const event = ((await list.json()) as { events: { id: string }[] }).events[0];
  test.skip(!event, "no untriaged event left in the demo tenant");
  await page.goto(`/events/${event!.id}`);
  await settled(page, /^Event /);
  await page.getByLabel("New status").selectOption("acknowledged");
  await page.getByLabel("Note").fill("Looked at it in the e2e run");
  await page.getByRole("button", { name: "Update status" }).click();
  await expect(page.getByRole("status")).toContainText("Status updated and recorded in the audit log.");
  const after = await page.request.get(`/v1/admin/events/${event!.id}`);
  expect(((await after.json()) as { status: string }).status).toBe("acknowledged");
});

test("suspending an agent stops it at the gateway; reactivating restores it", async ({ page, request }) => {
  const env = configured();
  // support-bot: the demo scenario leaves ops-bot quarantined, and finance-bot is used above.
  const agent = env.agents["support-bot"];
  test.skip(!agent, "support-bot missing from the demo credentials");
  const listTools = () =>
    request.get(`${env.apiUrl}/v1/gateway/tools`, { headers: { Authorization: `Bearer ${agent!.key}` } });
  expect((await listTools()).status()).toBe(200);

  await page.goto(`/agents/${agent!.id}`);
  await settled(page, "support-bot");
  await page.getByRole("button", { name: "Suspend…" }).click();
  let dialog = page.getByRole("dialog");
  await dialog.getByLabel("Reason").fill("e2e: containment drill");
  await dialog.getByRole("button", { name: "Suspend", exact: true }).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByText("Suspended", { exact: true }).first()).toBeVisible();
  const blocked = await listTools();
  expect(blocked.status()).toBe(403); // the key still authenticates, so the attempt is attributable
  expect(((await blocked.json()) as { error: { code: string } }).error.code).toBe("agent_suspended");

  await page.getByRole("button", { name: "Reactivate…" }).click();
  dialog = page.getByRole("dialog");
  await dialog.getByLabel("Reason").fill("e2e: drill over");
  await dialog.getByRole("button", { name: "Reactivate", exact: true }).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByText("Active", { exact: true }).first()).toBeVisible();
  expect((await listTools()).status()).toBe(200);
});

test("the audit chain verifies, and the actions above are in it", async ({ page }) => {
  await page.goto("/audit");
  await settled(page, "Audit log");
  await page.getByRole("button", { name: "Verify now" }).click();
  await expect(page.getByText("Intact", { exact: true })).toBeVisible();
  await page.getByLabel("Action prefix").fill("agent.");
  await page.getByLabel("Action prefix").press("Enter");
  await expect(page).toHaveURL(/action=agent\./);
  await expect(page.getByRole("table", { name: "Audit entries" })).toContainText("agent.reactivate");
});
