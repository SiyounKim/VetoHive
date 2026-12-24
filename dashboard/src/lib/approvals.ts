// What an approval still needs, and what the customer's own records say about the operation. The API
// decides who may approve and counts the people; the console only shows it.
import { fmtDateTime } from "./format";
import { revealInvisible } from "./text";
import type { Approval, ApproverDecision } from "./types";

export interface Progress {
  approved: number;
  required: number;
  missing: number;
}

export function approvalProgress(approval: Pick<Approval, "approvers_required" | "decisions">): Progress {
  const approved = approval.decisions.filter((d) => d.decision === "approved").length;
  return { approved, required: approval.approvers_required, missing: Math.max(0, approval.approvers_required - approved) };
}

export function decisionBy(approval: Pick<Approval, "decisions">, email: string): ApproverDecision | undefined {
  return approval.decisions.find((d) => d.user_email === email);
}

/** What the reviewer is told right after deciding: `approval` as the API returned it. */
export function decisionNotice(approval: Approval, approve: boolean): string {
  if (!approve) return `Denied ${approval.tool}.`;
  if (approval.status === "pending") {
    const { missing } = approvalProgress(approval);
    return `Your approval of ${approval.tool} is recorded. It still needs ${missing} more ${missing === 1 ? "person" : "people"}: until then the agent cannot run it.`;
  }
  return `Approved ${approval.tool}. Nothing has run yet: the agent must resubmit this exact operation before ${fmtDateTime(approval.execute_before)}, and the policy is evaluated again then.`;
}

/** The trusted record as name and value. Empty when the tool names no record. */
export function recordRows(facts: Record<string, unknown>): [string, string][] {
  if (!Object.keys(facts).length) return [];
  if (facts.found === false) return [["record", "none found"]];
  return Object.entries(facts)
    .filter(([name]) => name !== "found")
    .map(([name, value]) => [name, revealInvisible(Array.isArray(value) ? value.join(", ") || "none" : String(value))]);
}
