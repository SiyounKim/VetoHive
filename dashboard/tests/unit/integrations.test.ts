import { describe, expect, it } from "vitest";
import {
  byCredential, byInterest, comparison, credentialState, recordFields, shownBy,
  type NeededCredential, type ReplayEntry,
} from "@/lib/integrations";

function entry(id: string, before: ReplayEntry["before"], decision: ReplayEntry["decision"]): ReplayEntry {
  return { id, before, decision, at: "", tool: "t", agent: null, resource: null, reasons: [], evidence: [], left_out: null, notes: [] };
}

describe("what a record says, for a person", () => {
  it("has times in words and amounts in the currency, next to the number that is on record", () => {
    expect(recordFields({ found: true, currency: "usd", open_amount: 95_050, created_at: 1_798_055_650, disputed: false, live: null })).toEqual([
      ["currency", "usd"],
      ["open_amount", "950.50 USD (95050)"],
      ["created_at", "2026-12-23 19:54 UTC"],
      ["disputed", "false"],
    ]);
  });

  it("guesses no decimals", () => {
    for (const currency of ["krw", "kwd", "mga", "xyz", undefined]) expect(recordFields({ currency, open_amount: 5000 })).toContainEqual(["open_amount", "5000"]);
  });

  it("makes hidden characters visible", () => {
    expect(recordFields({ customer: "a\u202Eb" })[0]?.[1]).not.toMatch(/\u202E/);
  });
});

describe("what shows that a record is of now", () => {
  it("is in words, and so is having nothing but a date", () => {
    expect(shownBy({ result: "found", shown_by: "nonce" })).toMatch(/this very question/);
    expect(shownBy({ result: "not_found", shown_by: "number" })).toMatch(/number/);
    for (const result of ["found", "not_found"] as const) expect(shownBy({ result })).toMatch(/nothing but its date/);
  });

  it("is nobody's business when there is no usable answer", () => {
    for (const result of ["stale", "unverified", "unavailable"] as const) expect(shownBy({ result, shown_by: "nonce" })).toBeNull();
  });
});

describe("the comparison of a replay", () => {
  it("lists what happened then in a fixed order, with sums", () => {
    const compared = { denied: { allow: 0, require_approval: 0, deny: 2 }, ran: { allow: 5, require_approval: 1, deny: 0 } };
    expect(comparison({ compared }).map((r) => [r.before, r.total])).toEqual([["ran", 6], ["denied", 2]]);
  });

  it("shows first what the policy would let through although it was refused, and the other way round", () => {
    const entries = [
      entry("same", "ran", "allow"), entry("out", "ran", null), entry("asks-now", "ran", "require_approval"),
      entry("risky", "refused", "allow"), entry("lost", "approved", "deny"), entry("unsaid", "unknown", "deny"),
    ];
    expect(byInterest(entries).map((e) => e.id)).toEqual(["risky", "lost", "asks-now", "same", "unsaid", "out"]);
  });
});

describe("the credentials that a workflow needs", () => {
  const use = (name: string, host: string, reads: string | null, stored: boolean, hosts: string[]): NeededCredential => ({
    name, host, reads, stored, hosts, permission: "Read",
  });

  it("are listed once each, however many records they read", () => {
    const [crm] = byCredential([use("crm", "crm.example", "customer", true, ["crm.example"]), use("crm", "crm.example", "payment", true, ["crm.example"])]);
    expect(crm).toMatchObject({ hosts: ["crm.example"], stored: true, elsewhere: [] });
    expect(crm!.uses).toHaveLength(2);
  });

  it("count as stored only for every host that they go to", () => {
    const wide = byCredential([use("k", "a.example", "payment", true, ["a.example"]), use("k", "b.example", "ticket", true, ["a.example"])])[0]!;
    expect(wide.stored).toBe(false);
    expect(byCredential([use("k", "a.example", "payment", true, [])])[0]!.stored).toBe(false); // may go anywhere
    expect(byCredential([use("k", "a.example", "payment", false, [])])[0]!.stored).toBe(false);
  });

  it("name the hosts that would lose it", () => {
    expect(byCredential([use("k", "b.example", "ticket", true, ["a.example"])])[0]!.elsewhere).toEqual(["a.example"]);
  });

  it("have a state in words", () => {
    const stored = { name: "k", stored: true, hosts: ["a.example"] };
    expect(credentialState(stored, "a.example")).toEqual({ ok: true, text: "stored for this host only" });
    expect(credentialState(stored, "b.example").ok).toBe(false);
    expect(credentialState({ ...stored, hosts: [] }, "a.example")).toEqual({ ok: false, text: "may be sent to any host" });
    expect(credentialState({ ...stored, stored: false }, "a.example").ok).toBe(false);
  });
});
