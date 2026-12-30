import type { Locator, Page } from "@playwright/test";
import { requestShopRefundApproval, SHOP_ORDER } from "./agent";
import { E2E, NOT_CONFIGURED } from "./env";
import { expect, expectAccessible, settled, test } from "./fixtures";

test.skip(!E2E.configured, NOT_CONFIGURED);

// The demo's web shop: the seed has set up its refunds, and the scenario has made some. Its payment provider,
// its support desk and its finance are stand-ins with synthetic records.
const TOOL = "shop.refund";
const QUESTIONS = 6;

function step(page: Page, title: RegExp): Locator {
  return page.locator("section").filter({ has: page.getByRole("heading", { level: 2, name: title }) });
}

interface Authority {
  url: string;
  issuer: string;
  audience: string;
  keys: { kid: string }[];
}

/** Where the stand-ins are, and by which key finance signs: other ones in every deployment. */
async function systems(page: Page): Promise<{ payment: string; ticket: string; finance: Authority }> {
  const tool = (await (await page.request.get(`/v1/admin/tools/${TOOL}`)).json()) as {
    facts: { records: { payment: { base_url: string }; ticket: { base_url: string }; authorization: Authority } };
  };
  const { payment, ticket, authorization } = tool.facts.records;
  return { payment: payment.base_url, ticket: ticket.base_url, finance: authorization };
}

test("the list says what a tool is decided on, and switching it off takes a confirmation", async ({ page }) => {
  await page.goto("/integrations");
  await settled(page, "Integrations");
  const card = step(page, new RegExp(`^${TOOL}$`));
  await expect(card.getByRole("row", { name: /^Payment.*Stripe.*stored for this host only/ })).toBeVisible();
  await expect(card.getByRole("row", { name: /^Ticket.*Intercom.*stored for this host only/ })).toBeVisible();
  const finance = card.getByRole("row", { name: /^Authorization.*stored for this host only/ });
  await expect(finance).toContainText(`counts if signed with ${(await systems(page)).finance.keys[0]!.kid}`);
  for (const [button, after] of [["Switch off", "Switched off"], ["Switch on", "Switched on"]] as const) {
    await card.getByRole("button", { name: `${button}…` }).click();
    const dialog = page.getByRole("dialog", { name: new RegExp(`^Switch ${TOOL} `) });
    await dialog.getByRole("button", { name: button, exact: true }).click();
    await expect(page.getByRole("status").filter({ hasText: `${TOOL} is ${after.toLowerCase()}.` })).toBeVisible();
    await expect(card.getByText(after, { exact: true })).toBeVisible();
  }
});

test("customer refunds are set up on a company's own records, tried out and saved as a draft", async ({ page }) => {
  const at = await systems(page);
  await page.goto("/integrations/customer-refund");
  await settled(page, "Set up customer refunds");
  await page.getByRole("radio", { name: /^Payment records, support tickets and your financial authority/ }).check();
  const payment = page.getByRole("group", { name: "Payment records" });
  const ticket = page.getByRole("group", { name: "Ticket records" });
  const finance = page.getByRole("group", { name: "Authorization records" });
  const rules = page.getByRole("group", { name: "Your rules" });
  const preview = page.getByRole("button", { name: "Preview" });
  const result = page.getByRole("heading", { level: 2, name: /What it comes to/ });

  await preview.click(); // nobody's signature counts yet
  await expect(page.getByRole("alert").filter({ hasText: "These choices do not work yet" })).toContainText("keys");
  await expect(result).toHaveCount(0);
  await finance.getByLabel("Address of the statement about a payment").fill(at.finance.url);
  await finance.getByLabel("Issuer").fill(at.finance.issuer);
  await finance.getByLabel("Audience").fill(at.finance.audience);
  await finance.getByLabel("Public keys").fill(JSON.stringify(at.finance.keys));
  await finance.getByLabel("Sign-in").fill('{"type": "bearer", "secret": "shop-finance-read"}');
  await payment.getByLabel("Name of the credential").fill("rk_test_Pasted0Key"); // the key in place of its name
  await preview.click();
  await expect(payment.getByLabel("Name of the credential")).toBeFocused();
  await expect(result).toHaveCount(0);

  await payment.getByLabel("Name of the credential").fill("shop-payments-read");
  await payment.getByText(/^More settings/).click();
  await payment.getByLabel("Address").fill(at.payment);
  await ticket.getByLabel("Name of the credential").fill("shop-tickets-read");
  await ticket.getByText(/^More settings/).last().click();
  await ticket.getByLabel("Address").fill(at.ticket);
  await rules.getByLabel("Name of the credential").fill("shop-refunds");
  await rules.getByText(/^More settings/).last().click();
  const tool = `shop.refund_${Date.now().toString(36)}`;
  await rules.getByLabel("Name of the tool").fill(tool);
  await preview.click();

  await expect(result).toBeVisible();
  const answers = page.getByRole("table", { name: "Who answers each question" });
  await expect(answers.getByText("Your records")).toHaveCount(QUESTIONS);
  const examples = page.getByRole("table", { name: "What the policy decides on examples" });
  await expect(examples.getByRole("row", { name: /^Everything in order/ })).toContainText("Allowed");
  await expect(examples.getByRole("row", { name: /^An amount above your limit/ })).toContainText("Needs approval");
  await expect(examples.getByRole("row", { name: /^No such payment/ })).toContainText("Denied");
  await expect(step(page, /Credentials/).getByText("Stored", { exact: true })).toHaveCount(4);

  const check = step(page, /one real case/);
  const readOneCase = async (confirmed: number) => {
    for (const [name, value] of Object.entries(SHOP_ORDER)) await check.getByLabel(name, { exact: true }).fill(String(value));
    await check.getByRole("button", { name: "Read the records" }).click();
    await expect(check.getByText("Needs approval")).toBeVisible();
    await expect(check.getByText("Confirmed", { exact: true })).toHaveCount(confirmed);
  };
  // The support desk does not show who has created a ticket. So the company has to say who can: until then nothing
  // confirms that the customer wants the refund.
  await expect(page.getByText(/^Intercom does not show who has created a ticket/)).toBeVisible();
  await readOneCase(QUESTIONS - 1);
  await ticket.getByLabel("Only people can create tickets here").check();
  await preview.click();
  await expect(page.getByText(/^You say that no agent, bot or app can create tickets/)).toBeVisible();
  await readOneCase(QUESTIONS);
  // The console words the questions as the workflow's catalogue does.
  const titles = await answers.locator("tbody td:first-child").allTextContents();
  expect(titles).toHaveLength(QUESTIONS);
  for (const title of titles) await expect(check).toContainText(title);

  const past = step(page, /past work/);
  const facts = {
    payment: { found: true, id: "pi_a", status: "paid", currency: "usd", customer: "c-1", disputed: false, created_at: 1_793_000_000, captured_amount: 4500, refunded_amount: 0, remaining_amount: 4500 },
    ticket: { found: true, id: "1", status: "open", request: "refund", payment: "pi_a", customer: "c-1" },
    authorization: { found: true, id: "a-1", operation: "refund", status: "approved", payment: "pi_a", customer: "c-1", approved_amount: 4500, currency: "usd", open_amount: 4500, approved_by: "fin-1", valid_from: 1_793_100_000, valid_until: 1_793_700_000 },
  };
  const made = { id: "case-1", at: new Date(1_793_200_000_000).toISOString(), arguments: { payment_id: "pi_a", ticket_id: "1", amount: 4500 }, facts, outcome: "approved" };
  const refused = { ...made, id: "case-2", facts: { ...facts, payment: { found: false } }, outcome: "refused" };
  await past.getByLabel("File with cases").setInputFiles({
    name: "cases.jsonl",
    mimeType: "application/json",
    buffer: Buffer.from([made, refused].map((c) => JSON.stringify(c)).join("\n")),
  });
  await expect(past.getByText("2 cases in cases.jsonl")).toBeVisible();
  await past.getByRole("button", { name: "Replay" }).click();
  await expect(past.getByRole("status")).toContainText("Of 2: 1 would run by themselves, 0 would wait for a person, 1 would be refused.");
  await expectAccessible(page, "the set-up of customer refunds");

  await page.getByRole("button", { name: "Save the tool and a policy draft" }).click();
  await expect(step(page, /Save it/)).toContainText(`The tool ${tool} is saved, switched off, and the policy as draft v`);
  await page.getByRole("link", { name: /^policy v\d+/ }).click();
  await settled(page, /^Policy v\d+/);
  const replay = step(page, /^Replay past work/);
  await replay.getByRole("radio", { name: "Calls on record" }).click();
  await replay.getByLabel(/^Tool/).fill(TOOL);
  await replay.getByRole("button", { name: "Replay" }).click();
  await expect(replay.getByRole("table", { name: "What happened then, and what would happen now" })).toBeVisible();
  await expect(replay.getByRole("status")).toContainText("Nothing was sent or changed.");
  await expectAccessible(page, "a replay on the page of a policy");
});

test("an approval says what the records confirm and where they came from", async ({ page, request }) => {
  const id = await requestShopRefundApproval(request);
  await page.goto(`/approvals?id=${id}`);
  await settled(page, "Approvals");
  const card = page.getByRole("article", { name: TOOL });
  await expect(card.getByText("Confirmed", { exact: true })).toHaveCount(QUESTIONS);
  await expect(card).toContainText("Did the customer who paid ask for this refund?");
  const at = await systems(page);
  await expect(card).toContainText(`Intercom, ${new URL(at.ticket).hostname}`);
  await expect(card).toContainText(`Authority, ${new URL(at.finance.url).hostname}`);
  await expect(card).toContainText("remaining_amount950.00 USD (95000)");
  await expect(card).toContainText("A person looks when more than this goes back on one payment");
  await expect(card).toContainText("it repeats the value of this very question"); // finance
  await expect(card).toContainText("it has a number of its provider's own"); // the payment provider and the support desk
  await expect(card).not.toContainText("nothing but its date");
  await expectAccessible(page, "an approval with evidence");
});

test("a refund that ran says what it rested on, and that nothing had changed right before it was sent", async ({ page }) => {
  const ran = (await (await page.request.get(`/v1/admin/tool-calls?tool=${TOOL}&status=executed`)).json()) as {
    tool_calls: { id: string; seq: number; approval_id: string | null }[];
  };
  const call = ran.tool_calls.find((c) => c.approval_id === null)!; // of the scenario: it needed nobody here
  await page.goto(`/tool-calls/${call.id}`);
  await settled(page, `Tool call ${call.seq}`);
  const confirmed = step(page, /^What the records confirmed$/);
  await expect(confirmed.getByText("Confirmed", { exact: true })).toHaveCount(QUESTIONS);
  await expect(step(page, /^What the records said$/)).toContainText("Authority");
  const last = step(page, /^Right before it was to be sent$/);
  await expect(last).toContainText("Nothing had changed");
  await expect(last.getByRole("listitem")).toHaveCount(3);
  await expectAccessible(page, "a call that rests on records");
});
