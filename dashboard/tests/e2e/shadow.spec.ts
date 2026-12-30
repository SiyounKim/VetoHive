import { readFileSync } from "node:fs";
import type { Download, Locator, Page, Request } from "@playwright/test";
import { E2E, NOT_CONFIGURED } from "./env";
import { expect, expectAccessible, settled, test } from "./fixtures";

test.skip(!E2E.configured, NOT_CONFIGURED);

// The made-up refunds are always the same ones: backend/tests/unit/test_shadow.py has the same numbers for the
// offline command. So both ways to evaluate a file read it alike.
const EXAMPLE = { sha256: "2914bf716e25905f0c8aeb9c098c007aeb7ac7552ac593a2e951923364e6dcd4", lines: 240, read: 235, runs: 168, person: 29 };

const card = (page: Page, title: string | RegExp): Locator =>
  page.locator("section").filter({ has: page.getByRole("heading", { level: 2, name: title }) });

function sent(page: Page): Promise<Request> {
  return page.waitForRequest((r) => r.method() === "POST" && r.url().endsWith("/v1/admin/shadow/studies"));
}

async function textOf(download: Promise<Download>): Promise<{ name: string; text: string }> {
  const file = await download;
  return { name: file.suggestedFilename(), text: readFileSync(await file.path(), "utf8") };
}

test("made-up refunds are evaluated, read, exported and deleted, and no name ever leaves the browser", async ({ page }) => {
  await page.goto("/shadow");
  await settled(page, "Shadow evaluation");
  await page.getByRole("link", { name: "New evaluation" }).click();
  await settled(page, "New shadow evaluation");
  await page.getByRole("button", { name: "Try it with made-up refunds" }).click();
  await expect(page.getByRole("status").filter({ hasText: "Made-up refunds: 240 lines, 17 columns." })).toBeVisible();
  const name = `Browser test ${Date.now().toString(36)}`;
  await page.getByLabel("Name of this evaluation").fill(name);
  await page.getByText("exactly as they are sent").click();
  await expect(page.getByRole("table", { name: "Lines as they are sent" }).getByRole("row")).toHaveCount(6);
  await expectAccessible(page, "/shadow/new with a file");

  const request = sent(page);
  await page.getByRole("button", { name: "Evaluate" }).click();
  const body = (await request).postData()!;
  // The names, the words and the titles of the file. The settings and our own words are all that goes along.
  for (const own of ["PAY-", "C-", "refunded", "declined", "money back", "Refund date", "Chargeback", "Note"]) expect(body).not.toContain(own);

  await expect(page).toHaveURL(/\/shadow\/[0-9a-f-]{36}$/);
  await settled(page, name);
  await expect(page.getByText(`${EXAMPLE.runs} of ${EXAMPLE.read} refunds would have run without anybody looking`)).toBeVisible();
  await expect(card(page, "How to check it")).toContainText(EXAMPLE.sha256);
  await expect(card(page, /^Lines that were left out: 5 of 240/)).toBeVisible();

  const figure = page.getByRole("figure", { name: "What would have happened, by what is connected" });
  await figure.getByRole("button", { name: "Show table" }).click();
  await expect(figure.getByRole("row", { name: /^All of these/ })).toContainText(`${EXAMPLE.runs} (71.5%)`);
  await figure.getByRole("button", { name: "Show chart" }).click();
  await figure.getByRole("group").focus();
  await page.keyboard.press("ArrowDown");
  await expect(figure.locator("[aria-live=polite]")).toHaveText(/^Payment records and support tickets: Runs by itself 0, A person decides 222, /);

  const compared = page.getByRole("table", { name: "What your company did, and what these rules say" });
  const made = compared.getByRole("row", { name: /^Refund made/ });
  const all = await made.textContent();
  await page.getByLabel("The next three tables, with these connected").selectOption({ label: "Payment records" });
  await expect(made).not.toHaveText(all!); // nothing runs by itself on payment records alone
  await expectAccessible(page, "a shadow report, light");
  await page.emulateMedia({ colorScheme: "dark" });
  await page.reload();
  await settled(page, name);
  await expectAccessible(page, "a shadow report, dark");

  let download = textOf(page.waitForEvent("download"));
  await page.getByRole("link", { name: "All lines (CSV)" }).click();
  const table = await download;
  expect(table.name).toMatch(/^shadow-[0-9a-f]{8}\.csv$/);
  expect(table.text.trim().split("\r\n")).toHaveLength(EXAMPLE.read + 1);
  download = textOf(page.waitForEvent("download"));
  await page.getByRole("link", { name: "Report as a page" }).click();
  const report = await download;
  expect(report.name).toMatch(/\.html$/);
  expect(report.text).toContain(EXAMPLE.sha256);
  expect(report.text).not.toMatch(/<script|PAY-1/i);

  await page.getByRole("button", { name: "Delete…" }).click();
  await page.getByRole("dialog", { name: "Delete this evaluation?" }).getByRole("button", { name: "Delete", exact: true }).click();
  await expect(page).toHaveURL(/\/shadow$/);
  await settled(page, "Shadow evaluation");
  await expect(page.getByRole("link", { name })).toHaveCount(0);
  const entries = await page.request.get("/v1/admin/audit?limit=50");
  const actions = ((await entries.json()) as { entries: { action: string }[] }).entries.map((e) => e.action);
  expect(actions).toEqual(expect.arrayContaining(["shadow.evaluate", "shadow.export", "shadow.delete"]));
});

test("a company's own file is read as it writes, and what does not belong in a column stays behind", async ({ page }) => {
  const file = {
    name: "Erstattungen Mustermann.csv",
    mimeType: "text/csv",
    buffer: Buffer.from(
      [
        "Datum;Betrag;Status;Buchung;Kunde;Bezahlt;Bezahlt am;Bemerkung",
        "01.07.2026 10:00;49,50;erstattet;PAY-77;Erika Mustermann;99,00;15.06.2026;bitte schnell",
        "02.07.2026 11:00;1.250,00;abgelehnt;PAY-78;Max Mustermann;1.250,00;16.06.2026;",
        "03.07.2026 12:00;Erika Mustermann;erstattet;PAY-79;Erika Mustermann;10,00;16.06.2026;",
        "04.07.2026 12:00;5,00;Kulanz Mustermann;PAY-80;Erika Mustermann;10,00;16.06.2026;",
      ].join("\r\n"),
      "latin1",
    ),
  };
  await page.goto("/shadow/new");
  await settled(page, "New shadow evaluation");
  await page.getByLabel("File with refunds").setInputFiles(file);
  const columns = card(page, "2. What its columns say");
  const choices = {
    "When the refund was decided on (needed)": "Datum",
    "How much was refunded, or asked for (needed)": "Betrag",
    "What became of it (needed)": "Status",
    "Which payment. Lines with the same one are refunds of it": "Buchung",
    "How much was collected": "Bezahlt",
    "When it was paid": "Bezahlt am",
    "Who paid": "Kunde",
  };
  const choice = (name: string) => columns.getByRole("combobox", { name, exact: true });
  for (const [label, title] of Object.entries(choices)) await choice(label).selectOption(title);
  await choice("What erstattet means").selectOption("made");
  await choice("What abgelehnt means").selectOption("refused");
  await choice("The currency of the payment and of the refund").selectOption("The same for every line…");
  await columns.getByLabel("The same for every line: The currency of the payment and of the refund").fill("eur");
  const rules = card(page, "3. How it writes them, and your limits");
  await rules.getByRole("textbox", { name: /^Currency/ }).fill("eur");
  await rules.getByLabel("A person looks at refunds above").fill("50000");
  await rules.getByRole("combobox", { name: "Decimal mark" }).selectOption(",");
  await rules.getByRole("combobox", { name: /^Dates/ }).selectOption("day_first");
  const what = card(page, "4. What is sent");
  await expect(what).toContainText("How much was refunded, or asked for: 1 line");
  await expect(what).toContainText("What became of it: 1 line");

  const download = textOf(page.waitForEvent("download"));
  await what.getByRole("button", { name: "Save these settings as a file" }).click();
  const settings = await download;
  expect(JSON.parse(settings.text)).toMatchObject({
    columns: { at: "Datum", "payment.customer": "Kunde" },
    study: { limits: { currency: "eur", person_above: 50000 }, writing: { decimal_mark: ",", words: { outcome: { made: ["erstattet"], refused: ["abgelehnt"] } } } },
  });
  expect(settings.text).not.toContain("Mustermann");

  // Another day: the settings of last time, and the file.
  await page.reload();
  await settled(page, "New shadow evaluation");
  await page.getByLabel(/^Settings from another time/).setInputFiles({ name: settings.name, mimeType: "application/json", buffer: Buffer.from(settings.text) });
  await page.getByLabel("File with refunds").setInputFiles(file);
  await expect(choice("Who paid")).toHaveValue("Kunde");
  const request = sent(page);
  await what.getByRole("button", { name: "Evaluate" }).click();
  const body = (await request).postData()!;
  for (const own of ["Mustermann", "PAY-", "erstattet", "abgelehnt", "Kulanz", "schnell", "Betrag", "Kunde", "Buchung"]) expect(body).not.toContain(own);
  expect(JSON.parse(body).lines.map((line: unknown[]) => line.slice(0, 4))).toEqual([
    [2, "01.07.2026 10:00", "49,50", "made"],
    [3, "02.07.2026 11:00", "1.250,00", "refused"],
    [4, "03.07.2026 12:00", "?", "made"],
    [5, "04.07.2026 12:00", "5,00", "?"],
  ]);
  await settled(page, "Past refunds");
  await expect(card(page, /^Lines that were left out: 2 of 4/)).toBeVisible();
  await expect(page.getByRole("row", { name: /^Refund made/ })).toContainText("EUR 49.50");

  await page.getByRole("button", { name: "Delete…" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Delete", exact: true }).click();
  await expect(page).toHaveURL(/\/shadow$/);
});

test("a file that is none, or is too long, is not used", async ({ page }) => {
  await page.goto("/shadow/new");
  await settled(page, "New shadow evaluation");
  const input = page.getByLabel("File with refunds");
  await input.setInputFiles({ name: "a.csv", mimeType: "text/csv", buffer: Buffer.from("A,B\n") });
  await expect(page.getByRole("alert").filter({ hasText: "There is no line in it" })).toBeVisible();
  await input.setInputFiles({ name: "b.csv", mimeType: "text/csv", buffer: Buffer.from(`A,B\n${"1,2\n".repeat(5001)}`) });
  await expect(page.getByRole("alert").filter({ hasText: "It has 5,001 lines" })).toContainText("honeybee shadow");
  await expect(page.getByRole("button", { name: "Evaluate" })).toHaveCount(0);
});

test("an organization that only evaluates begins here, and is shown nothing that it does not have", async ({ page }) => {
  // As the API answers for such an organization (backend/tests/integration/test_shadow.py).
  await page.route("**/v1/auth/me", async (route) => {
    const response = await route.fetch();
    const session = await response.json();
    session.user.evaluation_only = true;
    session.user.permissions = ["audit:read", "shadow:read", "shadow:write", "tenant:manage", "users:manage"];
    await route.fulfill({ response, json: session });
  });
  await page.goto("/");
  await expect(page).toHaveURL(/\/shadow$/);
  await settled(page, "Shadow evaluation");
  await expect(page.getByRole("region", { name: "Evaluation only" })).toBeVisible();
  const menu = page.getByRole("navigation", { name: "Main" }).getByRole("link");
  await expect(menu).toHaveText(["Audit log", "Shadow evaluation", "Users", "Tenant", "Account security"]);
  await menu.filter({ hasText: "Tenant" }).click();
  await settled(page, "Tenant");
  await expect(page.getByRole("heading", { level: 2 })).toHaveText(["Two-factor authentication", "Data retention"]);
  await expect(page.getByRole("row", { name: /^Shadow evaluations/ })).toContainText("30");
});
