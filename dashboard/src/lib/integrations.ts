// The answers of /v1/admin/integrations and /v1/admin/policies/replay, and how the console words them.
import type { Decision } from "./types";
import type { Schema, Values } from "./schema";
import { revealInvisible } from "./text";

export interface Finding {
  level: "problem" | "warning" | "note";
  code: string;
  text: string;
}

export type Verdict = "confirmed" | "refuted" | "unknown";

/** What the records said to each question of a workflow (ADR-0019). */
export interface EvidenceReport {
  workflow: string;
  confirmed: boolean;
  answers: { question: string; verdict: Verdict; effect: Decision; unmet: string[] }[];
}

/** By what an answer shows that it was made for this question and is no older copy (ADR-0027). Without any of
 * these it has nothing but its date, and a person decides. */
export type ShownBy = "nonce" | "number" | "name";

/** Where a record came from, and what became of asking. */
export interface Source {
  provider: string;
  host: string;
  record?: string;
  /** stale: made before the question, or nobody can say when. unverified: it did not prove who made it, for whom or
   * about what. */
  result: "found" | "not_found" | "stale" | "unverified" | "unavailable";
  as_of?: string;
  shown_by?: ShownBy;
  credential?: string;
  problem?: string;
  notes?: string[];
  milliseconds?: number;
}

const SHOWN: Record<ShownBy, string> = {
  nonce: "it repeats the value of this very question",
  number: "it has a number of its provider's own",
  name: "no record can have such a name",
};

/** Why an answer is taken for one of now, in words. Null for what is no usable answer in the first place. */
export function shownBy({ result, shown_by }: Pick<Source, "result" | "shown_by">): string | null {
  if (result !== "found" && result !== "not_found") return null;
  return shown_by ? (SHOWN[shown_by] ?? shown_by) : "nothing but its date shows that it is of now";
}

/** What came of asking for every record again, right before the operation was sent. */
export interface Confirmation {
  at: string;
  result: "confirmed" | "records_changed" | "facts_unavailable" | "decision_outdated";
  /** The records that had changed, by their kinds, or why the policy no longer lets the operation through. */
  detail?: string;
  sources?: Record<string, Pick<Source, "result" | "as_of" | "shown_by" | "problem">>;
}

export interface StoredCredential {
  name: string;
  stored: boolean;
  hosts: string[];
}

export interface Integration {
  tool: string;
  enabled: boolean;
  execution_mode: string;
  workflows: string[];
  /** Those of them that let a support ticket say who authorized something. It cannot, so a person decides (ADR-0026). */
  outdated: string[];
  acts_through: { host: string | null; credential: StoredCredential | null } | null;
  sources: {
    kind: string;
    provider: string;
    title: string;
    host: string;
    argument: string;
    credentials: StoredCredential[];
    /** How its answers show that they are of now. Null: by nothing but a date, so a person decides. */
    shown_by: ShownBy | null;
    last_24h: Record<string, number>;
    last_at: string | null;
    /** The public keys of a financial authority: only what they have signed counts. */
    keys?: { kid: string; thumbprint: string }[];
  }[];
  problem: string | null;
}

export interface Provider {
  provider: string;
  title: string;
  hosts: string[];
  checked_against: string;
  docs: string | null;
  read_permission: string;
  refuse_permission: string;
  settings: Schema;
}

export interface Template {
  id: string;
  title: string;
  description: string;
  questions: { id: string; title: string }[];
  settings: Schema;
  starting_points: { id: string; title: string; description: string; sources: Record<string, Values>; settings: Values }[];
  records: { kind: string; required: boolean; fields: string[]; providers: Provider[] }[];
}

export interface Choices {
  sources: Record<string, Values>;
  settings: Values;
}

export interface Verdicts {
  decision: Decision;
  reasons: { layer: string; code: string; message: string; effect: string; rule_id: string | null }[];
  evidence: EvidenceReport[];
}

export interface NeededCredential {
  name: string;
  host: string;
  /** Whose records it reads; null for the one that makes the change. */
  reads: string | null;
  permission: string;
  stored: boolean;
  hosts: string[];
}

export interface Preview {
  template: string;
  ready: boolean;
  findings: Finding[];
  credentials: NeededCredential[];
  coverage: { question: string; title: string; answered_by: "records" | "person" | "nobody"; missing: string[] }[];
  examples: (Verdicts & { id: string; title: string })[];
  tool: { definition: Values & { name: string; input_schema: Schema }; exists: boolean; unchanged: boolean };
  policy: { base_version: number | null; document: Values; unchanged: boolean; replaces_workflow: boolean; new_rules: string[] };
}

export interface Check extends Verdicts {
  records: Record<string, Source & { fields: Values | null }>;
}

export interface Applied {
  tool: { name: string; enabled: boolean; version: number };
  policy: { version: number | null; unchanged?: boolean; status?: string };
  findings: Finding[];
}

export type Before = "ran" | "approved" | "refused" | "open" | "denied" | "unknown";

export interface ReplayEntry {
  id: string;
  at: string;
  tool: string;
  agent: string | null;
  resource: string | null;
  before: Before;
  decision: Decision | null;
  reasons: Verdicts["reasons"];
  evidence: EvidenceReport[];
  left_out: string | null;
  notes: string[];
}

export interface Replay {
  source: "calls" | "cases";
  policy: { version: number | null; document_hash: string };
  replayed: number;
  decisions: Record<Decision, number>;
  compared: Partial<Record<Before, Record<Decision, number>>>;
  remarks: { level: "warning" | "note"; code: string; count: number; text: string }[];
  left_out: Record<string, number>;
  explained: Record<string, string>;
  not_shown: string[];
  entries: ReplayEntry[];
  next_before_seq: number | null;
}

export const BEFORE: Record<Before, string> = {
  ran: "Ran by itself",
  approved: "Approved by a person",
  refused: "Refused by a person",
  open: "Held, and nobody decided",
  denied: "Refused by the policy of the time",
  unknown: "Not said",
};

export const ANSWERED_BY: Record<Preview["coverage"][number]["answered_by"], string> = {
  records: "Your records",
  person: "A person, each time",
  nobody: "Nobody: every call is refused",
};

/** The questions that a refund workflow asks, by the names that the policy gives them. */
export const QUESTION: Record<string, string> = {
  payment_exists: "Is there such a payment, and was it collected?",
  customer_intent: "Did the customer who paid ask for this refund?",
  eligibility: "Is the payment one that you refund?",
  financial_authorization: "Has your financial authority authorized it, for this much?",
  execution_timing: "May it be made now?",
  remaining_amount: "Is enough of the payment left?",
};

const TIMES = new Set(["created_at", "approved_at", "valid_from", "valid_until"]);
/** Every provider counts these in hundredths. For any other currency, only the number on record is shown. */
const HUNDREDTHS = new Set(["aud", "brl", "cad", "chf", "czk", "dkk", "eur", "gbp", "hkd", "inr", "mxn", "nok", "nzd", "pln", "sek", "sgd", "usd", "zar"]);
const MONEY = new Intl.NumberFormat("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 });

/**
 * What a payment, ticket or customer record says, for a person. An amount keeps the number that is on record,
 * since an operation is approved with that one.
 */
export function recordFields(record: Values): [string, string][] {
  const currency = String(record.currency ?? "");
  return Object.entries(record)
    .filter(([name, value]) => name !== "found" && value !== null)
    .map(([name, value]) => {
      if (typeof value === "number" && TIMES.has(name)) {
        return [name, `${new Date(value * 1000).toISOString().slice(0, 16).replace("T", " ")} UTC`];
      }
      if (typeof value === "number" && name.endsWith("_amount") && HUNDREDTHS.has(currency)) {
        return [name, `${MONEY.format(value / 100)} ${currency.toUpperCase()} (${value})`];
      }
      return [name, revealInvisible(String(value))];
    });
}

/** The rows of the comparison, in a fixed order, with their sums. */
export function comparison(replay: Pick<Replay, "compared">): { before: Before; label: string; counts: Record<Decision, number>; total: number }[] {
  return (Object.keys(BEFORE) as Before[]).flatMap((before) => {
    const counts = replay.compared[before];
    return counts ? [{ before, label: BEFORE[before], counts, total: counts.allow + counts.require_approval + counts.deny }] : [];
  });
}

/** What is worth a look comes first: a changed answer, then the rest, then what was left out. */
export function byInterest(entries: ReplayEntry[]): ReplayEntry[] {
  const same: Partial<Record<Before, Decision>> = { ran: "allow", approved: "require_approval", open: "require_approval", denied: "deny" };
  const rank = (e: ReplayEntry): number => {
    if (e.decision === null) return 3;
    if ((e.before === "refused" || e.before === "denied") && e.decision === "allow") return 0;
    if ((e.before === "approved" || e.before === "ran") && e.decision === "deny") return 0;
    return same[e.before] === undefined || same[e.before] === e.decision ? 2 : 1;
  };
  return entries
    .map((entry, index) => ({ entry, index, rank: rank(entry) }))
    .sort((a, b) => a.rank - b.rank || a.index - b.index)
    .map(({ entry }) => entry);
}

/** One entry per credential: a company may use one key for the records of two kinds. */
export function byCredential(needed: NeededCredential[]): { name: string; hosts: string[]; uses: NeededCredential[]; stored: boolean; elsewhere: string[] }[] {
  const names = [...new Set(needed.map((c) => c.name))];
  return names.map((name) => {
    const uses = needed.filter((c) => c.name === name);
    const hosts = [...new Set(uses.map((c) => c.host))];
    const meant = uses[0]!.hosts;
    return {
      name,
      hosts,
      uses,
      stored: uses[0]!.stored && hosts.every((host) => meant.includes(host)),
      // Storing it again takes these hosts away, and whatever else uses it there stops working.
      elsewhere: meant.filter((host) => !hosts.includes(host)),
    };
  });
}

/** The state of a stored credential that something needs at `host`. No hosts: it may be sent anywhere. */
export function credentialState(credential: StoredCredential, host: string | null): { ok: boolean; text: string } {
  if (!credential.stored) return { ok: false, text: "not stored" };
  if (!credential.hosts.length) return { ok: false, text: "may be sent to any host" };
  if (host !== null && !credential.hosts.includes(host)) return { ok: false, text: `stored for ${credential.hosts.join(", ")}` };
  return { ok: true, text: "stored for this host only" };
}
