import { describe, expect, it } from "vitest";
import { approvalProgress, decisionBy, decisionNotice, recordRows } from "@/lib/approvals";
import type { Approval, ApproverDecision } from "@/lib/types";

const decided = (user_email: string, decision: "approved" | "denied" = "approved"): ApproverDecision => ({
  user_email,
  decision,
  note: null,
  decided_at: "2026-12-24T10:00:00Z",
});
const approval = (over: Partial<Approval>): Approval =>
  ({ tool: "payments.delete_account", status: "pending", approvers_required: 2, decisions: [], execute_before: null, ...over }) as Approval;

describe("approvalProgress", () => {
  it("counts the people who approved, not those who denied", () => {
    expect(approvalProgress(approval({}))).toEqual({ approved: 0, required: 2, missing: 2 });
    expect(approvalProgress(approval({ decisions: [decided("a@x.test"), decided("b@x.test", "denied")] }))).toEqual({
      approved: 1,
      required: 2,
      missing: 1,
    });
    expect(approvalProgress(approval({ approvers_required: 1, decisions: [decided("a@x.test"), decided("b@x.test")] })).missing).toBe(0);
  });
  it("knows whether this person has decided", () => {
    const a = approval({ decisions: [decided("a@x.test")] });
    expect(decisionBy(a, "a@x.test")?.decision).toBe("approved");
    expect(decisionBy(a, "b@x.test")).toBeUndefined();
  });
});

describe("decisionNotice", () => {
  it("does not call an operation approved while people are missing", () => {
    expect(decisionNotice(approval({ decisions: [decided("a@x.test")] }), true)).toBe(
      "Your approval of payments.delete_account is recorded. It still needs 1 more person: until then the agent cannot run it.",
    );
    expect(decisionNotice(approval({ approvers_required: 3, decisions: [decided("a@x.test")] }), true)).toContain("2 more people");
  });
  it("says what has to happen next once it is approved, and when it is denied", () => {
    const done = approval({ status: "approved", execute_before: "2026-12-24T10:10:00Z", decisions: [decided("a@x.test"), decided("b@x.test")] });
    expect(decisionNotice(done, true)).toContain("Nothing has run yet");
    expect(decisionNotice(approval({ status: "denied" }), false)).toBe("Denied payments.delete_account.");
  });
});

describe("recordRows", () => {
  it("shows what the record says, and says so when there is none", () => {
    expect(recordRows({})).toEqual([]);
    expect(recordRows({ found: false })).toEqual([["record", "none found"]]);
    expect(recordRows({ found: true, request_status: "approved", open_amount: 40, may_receive: ["customer:c-1", "payment:p-1"], kinds: [] })).toEqual([
      ["request_status", "approved"],
      ["open_amount", "40"],
      ["may_receive", "customer:c-1, payment:p-1"],
      ["kinds", "none"],
    ]);
  });
  it("makes hidden characters visible", () => {
    expect(recordRows({ found: true, name: "a\u202Eb" })[0]?.[1]).not.toMatch(/\u202E/);
  });
});
