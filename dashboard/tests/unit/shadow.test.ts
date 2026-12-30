import { describe, expect, it } from "vitest";
import {
  guessColumns, meaningsOf, money, moneyOf, parseSheet, range, settingsFile, settingsFrom, tableToSend, textOf, titlesOf, UNREADABLE,
  usualMeaning, wordsIn, type ShadowColumn,
} from "@/lib/shadow";

const column = (name: string, reads: ShadowColumn["reads"], more: Partial<ShadowColumn> = {}): ShadowColumn => ({
  name, reads, about: name, words: [], required: false, names: null, ...more,
});
const COLUMNS: ShadowColumn[] = [
  column("at", "time", { required: true }),
  column("amount", "amount", { required: true }),
  column("outcome", "word", { required: true, words: ["made", "refused", "open"] }),
  column("by_a_person", "yes_no", { words: ["yes", "no"] }),
  column("minutes", "minutes"),
  column("payment.id", "name", { names: "payment" }),
  column("payment.currency", "currency"),
  column("payment.customer", "name", { names: "customer" }),
  column("ticket.customer", "name", { names: "customer" }),
];
const ITSELF = Object.fromEntries(COLUMNS.map((c) => [c.name, c.name]));
const sheetOf = (...rows: string[][]) => ({ headers: COLUMNS.map((c) => c.name), rows: rows.map((cells, i) => ({ line: i + 2, cells })) });

describe("a company's table", () => {
  it.each([
    ["commas", "A,B\n1,2\n"],
    ["semicolons, where commas are decimal marks", "A;B\n1;2\n"],
    ["tabs", "A\tB\n1\t2\n"],
    ["Windows line ends", "A,B\r\n1,2\r\n"],
    ["no line end at the end", "A,B\n1,2"],
    ["spaces around the titles", " A , B \n1,2\n"],
  ])("is read with %s", (_, text) => {
    expect(parseSheet(text)).toEqual({ headers: ["A", "B"], rows: [{ line: 2, cells: ["1", "2"] }] });
  });

  it("numbers its lines as a spreadsheet does, also around empty ones", () => {
    expect(parseSheet("A,B\n1,2\n\n,\n3,4\n").rows.map((r) => r.line)).toEqual([2, 5]);
  });

  it("may have delimiters, quotes and line ends in its cells", () => {
    expect(parseSheet('A,B\n"x, y","say ""hello""\nagain"\nz,\n').rows).toEqual([
      { line: 2, cells: ["x, y", 'say "hello"\nagain'] },
      { line: 3, cells: ["z", ""] },
    ]);
  });

  it("is UTF-8, with or without a mark in front, or what Windows writes", () => {
    const bytes = (...codes: number[]) => new Uint8Array(codes).buffer;
    expect(textOf(new TextEncoder().encode("Größe").buffer as ArrayBuffer)).toBe("Größe");
    expect(textOf(bytes(0xef, 0xbb, 0xbf, 0x41))).toBe("A");
    expect(textOf(bytes(0x47, 0x72, 0xf6, 0xdf, 0x65))).toBe("Größe");
  });

  it("offers only titles that name one column", () => {
    expect(titlesOf(parseSheet("A,B,A,\n1,2,3,4\n"))).toEqual(["B"]);
  });
});

describe("what a column says", () => {
  it("is guessed only from our own names, however they are written", () => {
    const sheet = parseSheet("Payment ID,AMOUNT,Betrag,Outcome,outcome \n1,2,3,4,5\n");
    expect(guessColumns(sheet, COLUMNS)).toEqual({ "payment.id": "Payment ID", amount: "AMOUNT" });
  });

  it("knows our words and the usual ones for yes and no, and no others", () => {
    const [outcome, byAPerson] = [COLUMNS[2]!, COLUMNS[3]!];
    expect(usualMeaning(outcome, " Made ")).toBe("made");
    expect(usualMeaning(byAPerson, "TRUE")).toBe("yes");
    expect(usualMeaning(byAPerson, "0")).toBe("no");
    expect(usualMeaning(outcome, "succeeded")).toBeUndefined();
  });

  it("lists the words of a column, the most frequent first", () => {
    const sheet = parseSheet("X\nopen\n Paid\npaid \n\n");
    expect(wordsIn(sheet, "X")).toEqual([{ word: "Paid", lines: 2 }, { word: "open", lines: 1 }]);
  });
});

describe("what is sent", () => {
  it("has a number for each name, the same for the same one, and the lines with their numbers", () => {
    const sheet = sheetOf(
      ["2026-07-01", "12.50", "made", "yes", "3", "PAY-1", "usd", "Ann@Example.com", "ann@example.com"],
      ["2026-07-02", "1,000.00", "refused", "no", "", "PAY-2", "usd", "Bob", "PAY-1"],
    );
    const { table, names } = tableToSend(sheet, ITSELF, {}, COLUMNS);
    expect(table.columns).toEqual(COLUMNS.map((c) => c.name));
    expect(table.lines).toEqual([
      [2, "2026-07-01", "12.50", "made", "yes", "3", 1, "usd", 2, 2],
      [3, "2026-07-02", "1,000.00", "refused", "no", null, 3, "usd", 4, 5], // a customer who is called like a payment is another one
    ]);
    expect(names).toBe(5);
  });

  it("has only the columns that were chosen, in our order and by our names", () => {
    const sheet = parseSheet("Note,Sum,When\nsecret,5.00,2026-07-01\n");
    const { table } = tableToSend(sheet, { amount: "Sum", at: "When" }, {}, COLUMNS);
    expect(table).toEqual({ columns: ["at", "amount"], lines: [[2, "2026-07-01", "5.00"]] });
  });

  it("has our words in place of the company's", () => {
    const sheet = sheetOf(["2026-07-01", "5", "Settled for Mrs. Smith", "y", "", "", "", "", ""]);
    const meanings = { outcome: { "settled for mrs. smith": "made" } };
    const [line] = tableToSend(sheet, ITSELF, meanings, COLUMNS).table.lines;
    expect(line!.slice(3, 5)).toEqual(["made", "yes"]);
  });

  // The company chooses the columns, and chooses a wrong one some day: a column of names for the amount, a
  // column of notes for the outcome. Whatever is in a cell, it does not leave the browser.
  it.each(["Smith", "ann@example.com", "4242 4242 4242 4242 Ann", "2026-07-01 Ann Smith", "<b>5</b>", "=1+1", "12.50 for Ann", "+49 30 12345 Ann", "DE89 3704"])(
    "never has %j in it, in whatever column that is",
    (secret) => {
      const sheet = sheetOf(COLUMNS.map(() => secret));
      const { table } = tableToSend(sheet, ITSELF, {}, COLUMNS);
      expect(table.lines[0]!.slice(1).every((cell) => cell === UNREADABLE || typeof cell === "number")).toBe(true);
      expect(JSON.stringify(table)).not.toContain(secret);
    },
  );

  it.each(["2026-07-01", "2026-07-01T10:09:00Z", "2026-07-01 10:09:00.123+02:00", "31.01.2026 14:05", "01/31/2026, 2:05 PM"])(
    "has the time %j as it is written",
    (time) => {
      expect(tableToSend(sheetOf([time]), { at: "at" }, {}, COLUMNS).table.lines[0]).toEqual([2, time]);
    },
  );

  it.each(["12.50", "1,234.50", "1.234,50", "1'234.50", "1\u2019234.50", "1\u00a0234,50", "1\u202f234,50", "-3.00"])(
    "has the amount %j as it is written",
    (amount) => {
      expect(tableToSend(sheetOf(["", amount]), { amount: "amount" }, {}, COLUMNS).table.lines[0]).toEqual([2, amount]);
    },
  );
});

describe("settings in a file", () => {
  const map = {
    columns: { at: "Day", amount: "Sum" },
    study: {
      name: "Summer",
      limits: { currency: "eur", person_above: 50_000 },
      writing: { decimal_mark: ",", words: { outcome: { made: ["Paid Out", "ok"], refused: ["no"] } }, for_all: { "payment.currency": "eur" } },
    },
  };

  it("are those of the offline command, and come back as they were", () => {
    const settings = settingsFrom(JSON.stringify(map))!;
    expect(settings.mapping).toEqual(map.columns);
    expect(settings.meanings).toEqual({ outcome: { "paid out": "made", ok: "made", no: "refused" } });
    expect(settings.study.writing).toEqual({ decimal_mark: ",", for_all: { "payment.currency": "eur" } });
    expect(settingsFrom(settingsFile(settings))).toEqual(settings);
    expect(JSON.parse(settingsFile(settings)).study.writing.words).toEqual({ outcome: { made: ["paid out", "ok"], refused: ["no"] } });
  });

  it("have no words in them if nobody stated any", () => {
    const settings = settingsFrom(JSON.stringify({ columns: {}, study: {} }))!;
    expect(JSON.parse(settingsFile(settings)).study.writing).toEqual({});
  });

  it.each(["", "[]", "42", '{"columns": {}}', '{"columns": [], "study": {}}', '{"columns": {}, "study": {"writing": {"words": {"outcome": 5}}}}'])(
    "are not made out of %j",
    (text) => {
      expect(settingsFrom(text)).toBeNull();
    },
  );

  it("say what a word means once, also if the file says it twice", () => {
    expect(meaningsOf({ outcome: { made: ["A", " a "] } })).toEqual({ outcome: { a: "made" } });
  });
});

describe("figures", () => {
  it("are written with as many decimals as the currency has here", () => {
    expect(money(1_234_550, "usd", 2)).toBe("USD 12,345.50");
    expect(money(4_950, "jpy", 0)).toBe("JPY 4,950");
    expect(moneyOf({ usd: 100, eur: 250 }, 2)).toBe("USD 1.00 + EUR 2.50");
    expect(moneyOf({}, 2)).toBe("–");
  });

  it("are a range where the file leaves something open, and one number where it does not", () => {
    expect(range(3, 5, String)).toBe("3 to 5");
    expect(range(4, 4, String)).toBe("4");
    expect(range(4.01, 4.04, (n) => n.toFixed(1))).toBe("4.0");
    expect(range(null, null, String)).toBe("–");
  });
});
