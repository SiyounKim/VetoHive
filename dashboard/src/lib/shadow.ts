// Shadow evaluations (ADR-0028). The company's file is read in the browser and stays there. What is sent is
// a table of our own columns: numbers instead of names, our words instead of the company's, and dates and
// amounts as they are written. Everything else is a "?" on its way out, whatever a cell contains.

import type { Schema, Values } from "./schema";

export type Verdict = "runs" | "person" | "refused" | "unsaid";
export const VERDICTS: readonly Verdict[] = ["runs", "person", "refused", "unsaid"];

export interface ShadowColumn {
  name: string;
  reads: "time" | "amount" | "currency" | "yes_no" | "word" | "name" | "minutes";
  about: string;
  words: string[];
  required: boolean;
  /** Whose names these are. Those of the same kind are compared with each other. */
  names: string | null;
}

/** GET /v1/admin/shadow/fields */
export interface Catalogue {
  columns: ShadowColumn[];
  limits: Schema;
  writing: Schema;
  reviews: Schema;
  stages: { id: string; title: string; description: string; records: string[] }[];
  max_lines: number;
  why: Record<string, string>;
  verdicts: Record<Verdict, string>;
}

export interface Amounts {
  lines: number;
  amounts: Record<string, number>;
}
export interface Looks {
  looks: number;
  minutes: number | null;
  cost: number | null;
}
export interface Stage {
  id: string;
  title: string;
  records: string[];
  rules_sha256: string;
  verdicts: Record<Verdict, Amounts>;
  compared: Record<string, Record<Verdict, number>>;
  why: (Amounts & { code: string; text: string })[];
  lacks: (Amounts & { column: string; text: string })[];
}
export interface ListedLine {
  line: number;
  day: string;
  amount: number;
  currency: string;
  why: string[];
}
export interface Report {
  format: number;
  name: string;
  input: {
    lines: number;
    read: number;
    left_out: number;
    problems: { line: number; column: string; why: string }[];
    problems_by_kind: { column: string; why: string; lines: number }[];
    from: string | null;
    until: string | null;
    columns: string[];
    for_all: Record<string, string>;
    day_only: number;
    sha256: string;
  };
  /** What the refunds are called in the policy. */
  tool: string;
  limits: { currency: string; person_above: number; people_needed: number; refund_days: number; unasked: string; approval_days: number };
  decimals: number;
  at_the_time: Record<"made" | "refused" | "open" | "by_a_person" | "by_nobody" | "not_stated", Amounts>;
  stages: Stage[];
  reviews: {
    minutes_each: number | null;
    minutes_from: string | null;
    cost_per_hour: number | null;
    currency: string;
    at_the_time: Looks;
    not_stated: number;
    stages: { stage: string; least: Looks; most: Looks }[];
  };
  to_look_at: Record<"refused_though_made" | "runs_though_refused", Amounts & { listed: ListedLine[] }>;
  caveats: string[];
  results_sha256: string;
}
export interface StudyView {
  id: string;
  name: string;
  created_at: string;
  created_by: string;
  expires_at: string;
  report: Report;
}

// ------------------------------------------------------------------------------------------- the file

export interface Sheet {
  headers: string[];
  /** `line`: as a spreadsheet shows it. Lines with nothing in them are left out, and count. */
  rows: { line: number; cells: string[] }[];
}

/** Spreadsheets save as UTF-8, or as Windows has done it for ever. */
export function textOf(bytes: ArrayBuffer): string {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return new TextDecoder("windows-1252").decode(bytes);
  }
}

const DELIMITERS = [",", ";", "\t", "|"] as const;

/** The one that the first line has most of, outside quotes. */
function delimiterOf(text: string): string {
  const first = text.split("\n", 1)[0]!.split('"').filter((_, i) => i % 2 === 0).join("");
  const count = (d: string) => first.split(d).length - 1;
  return DELIMITERS.reduce<string>((best, d) => (count(d) > count(best) ? d : best), ",");
}

/** Reads a table as Python's csv module does, so that both ways to evaluate a file number its lines alike. */
export function parseSheet(text: string): Sheet {
  const delimiter = delimiterOf(text);
  const records: string[][] = [];
  let cells: string[] = [];
  let cell = "";
  let quoted = false; // inside quotes
  let begun = false; // the cell has begun, so that a quote in it is a letter like any other
  const endRecord = () => {
    records.push(cells.length || begun ? [...cells, cell] : []);
    cells = [];
    cell = "";
    begun = false;
  };
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (quoted) {
      if (c !== '"') cell += c;
      else if (text[i + 1] === '"') {
        cell += '"';
        i++;
      } else quoted = false;
    } else if (c === '"' && !begun) {
      quoted = begun = true;
    } else if (c === delimiter) {
      cells.push(cell);
      cell = "";
      begun = false;
      // An empty last cell is one, too.
      if (i === text.length - 1) endRecord();
    } else if (c === "\n" || c === "\r") {
      if (c === "\r" && text[i + 1] === "\n") i++;
      endRecord();
    } else {
      cell += c;
      begun = true;
    }
  }
  if (cells.length || begun) endRecord();
  const headers = (records[0] ?? []).map((h) => h.trim());
  const rows = records
    .slice(1)
    .map((found, i) => ({ line: i + 2, cells: found }))
    .filter((row) => row.cells.some((c) => c.trim()));
  return { headers, rows };
}

// --------------------------------------------------------------------------- what its columns and words mean

/** Our column -> the file's. */
export type Mapping = Record<string, string>;
/** Column -> what the file says there, trimmed and in small letters -> what that means here. */
export type Meanings = Record<string, Record<string, string>>;

/** The titles that a column can be chosen by: each names one column. */
export function titlesOf({ headers }: Sheet): string[] {
  return headers.filter((title) => title && headers.indexOf(title) === headers.lastIndexOf(title));
}

const USUAL: Record<string, readonly string[]> = { yes: ["true", "1", "y"], no: ["false", "0", "n"] };

const said = (value: string) => value.trim().toLowerCase();

/** Columns whose title is ours. The others are for a person to say: a wrong guess is worse than none. */
export function guessColumns(sheet: Sheet, columns: ShadowColumn[]): Mapping {
  const plain = (s: string) => s.toLowerCase().replace(/[^a-z0-9]/g, "");
  const found: Mapping = {};
  for (const column of columns) {
    const fits = titlesOf(sheet).filter((title) => plain(title) === plain(column.name));
    if (fits.length === 1) found[column.name] = fits[0]!;
  }
  return found;
}

/** What a word means without anybody saying so. */
export function usualMeaning(column: ShadowColumn, word: string): string | undefined {
  const w = said(word);
  return column.words.find((m) => m === w || (USUAL[m] ?? []).includes(w));
}

export function meaningOf(column: ShadowColumn, word: string, meanings: Meanings): string | undefined {
  const own = meanings[column.name]?.[said(word)];
  return own ?? usualMeaning(column, word);
}

/** The words that a column of the file uses, the most frequent first. */
export function wordsIn(sheet: Sheet, title: string): { word: string; lines: number }[] {
  const at = sheet.headers.indexOf(title);
  const found = new Map<string, { word: string; lines: number }>();
  for (const { cells } of sheet.rows) {
    const word = (cells[at] ?? "").trim();
    if (!word) continue;
    const entry = found.get(said(word));
    if (entry) entry.lines++;
    else found.set(said(word), { word, lines: 1 });
  }
  return [...found.values()].sort((a, b) => b.lines - a.lines);
}

/** The settings of `honeybee shadow` have the words by what they mean: column -> our word -> the company's. */
export type Words = Record<string, Record<string, string[]>>;

export function meaningsOf(words: Words): Meanings {
  const found: Meanings = {};
  for (const [column, byMeaning] of Object.entries(words))
    found[column] = Object.fromEntries(Object.entries(byMeaning).flatMap(([meaning, list]) => list.map((w) => [said(w), meaning])));
  return found;
}

export function wordsOf(meanings: Meanings): Words {
  const found: Words = {};
  for (const [column, own] of Object.entries(meanings))
    for (const [word, meaning] of Object.entries(own)) ((found[column] ??= {})[meaning] ??= []).push(word);
  return found;
}

// ------------------------------------------------------------------------------------- what is sent

export type SentCell = string | number | null;
export interface SentTable {
  columns: string[];
  /** The number of the line, and then a cell for each column. */
  lines: SentCell[][];
}

/** What stands for anything that has no place in its column. The API leaves the line out and says why. */
export const UNREADABLE = "?";
const LOOKS_LIKE: Partial<Record<ShadowColumn["reads"], RegExp>> = {
  amount: /^-?\d[\d.,'\u2019 \u00a0\u202f]{0,39}$/,
  minutes: /^\d[\d.,'\u2019 \u00a0\u202f]{0,39}$/,
  time: /^\d[\d.:/,+ TZWAaPpMm-]{0,39}$/,
  currency: /^[A-Za-z]{3}$/,
};

/** As the gateway compares them: addresses without regard to capitals. */
function nameOf(kind: string, value: string): string {
  return kind === "customer" && value.includes("@") ? value.toLowerCase() : value;
}

/**
 * The table that leaves the browser. No name is in it, no word of the company's and no column that nobody
 * needs: a name becomes a number, the same for the same name, and nobody here learns whose it is.
 */
export function tableToSend(sheet: Sheet, mapping: Mapping, meanings: Meanings, columns: ShadowColumn[]): { table: SentTable; names: number } {
  const used = columns.flatMap((column) => {
    const at = mapping[column.name] === undefined ? -1 : sheet.headers.indexOf(mapping[column.name]!);
    return at < 0 ? [] : [{ column, at }];
  });
  const places = new Map<string, number>();
  const send = (column: ShadowColumn, given: string): SentCell => {
    const value = given.trim();
    if (!value) return null;
    if (column.names !== null) {
      const key = `${column.names}\n${nameOf(column.names, value)}`;
      if (!places.has(key)) places.set(key, places.size + 1);
      return places.get(key)!;
    }
    if (column.words.length) return meaningOf(column, value, meanings) ?? UNREADABLE;
    return LOOKS_LIKE[column.reads]?.test(value) ? value : UNREADABLE;
  };
  const lines = sheet.rows.map(({ line, cells }) => [line, ...used.map(({ column, at }) => send(column, cells[at] ?? ""))]);
  return { table: { columns: used.map(({ column }) => column.name), lines }, names: places.size };
}

// ------------------------------------------------------------------------------- settings kept in a file

export interface Settings {
  mapping: Mapping;
  meanings: Meanings;
  study: { name: string; limits: Values; writing: Values; reviews: Values };
}

const isRecord = (v: unknown): v is Values => v !== null && typeof v === "object" && !Array.isArray(v);
const records = (v: unknown): Values => (isRecord(v) ? v : {});
const all = (v: unknown, holds: (one: unknown) => boolean) => isRecord(v) && Object.values(v).every(holds);
const isWords = (v: unknown): v is Words =>
  all(v, (byMeaning) => all(byMeaning, (list) => Array.isArray(list) && list.every((word) => typeof word === "string")));

/** The settings file of the console and of `honeybee shadow`: one format, so either can go on with it. */
export function settingsFrom(text: string): Settings | null {
  let found: unknown;
  try {
    found = JSON.parse(text);
  } catch {
    return null;
  }
  if (!isRecord(found) || !isRecord(found.columns) || !isRecord(found.study)) return null;
  const { words = {}, ...writing } = records(found.study.writing);
  if (!isWords(words)) return null;
  const mapping = Object.fromEntries(Object.entries(found.columns).filter((e): e is [string, string] => typeof e[1] === "string"));
  const { name, limits, reviews } = found.study;
  const study = { name: typeof name === "string" ? name : "", limits: records(limits), writing, reviews: records(reviews) };
  return { mapping, meanings: meaningsOf(words), study };
}

export function settingsFile({ mapping, meanings, study }: Settings): string {
  const words = wordsOf(meanings);
  const writing = Object.keys(words).length ? { ...study.writing, words } : study.writing;
  return `${JSON.stringify({ columns: mapping, study: { ...study, writing } }, null, 2)}\n`;
}

// ------------------------------------------------------------------------------------------ the report

/** An amount in the smallest unit of its currency, as people write it. */
export function money(amount: number, currency: string, decimals: number): string {
  const whole = (amount / 10 ** decimals).toLocaleString("en-US", { minimumFractionDigits: decimals, maximumFractionDigits: decimals });
  return `${currency.toUpperCase()} ${whole}`;
}

export function moneyOf(amounts: Record<string, number>, decimals: number): string {
  return Object.entries(amounts).map(([currency, amount]) => money(amount, currency, decimals)).join(" + ") || "–";
}

/** One number, or a range where the file does not say enough for one. */
export function range(least: number | null, most: number | null, format: (n: number) => string): string {
  if (least === null || most === null) return "–";
  return format(least) === format(most) ? format(least) : `${format(least)} to ${format(most)}`;
}
