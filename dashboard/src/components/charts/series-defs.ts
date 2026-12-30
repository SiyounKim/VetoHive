import type { Verdict } from "@/lib/shadow";
import type { Decision } from "@/lib/types";
import type { ColumnSeries } from "./stacked-columns";

/** Decisions are identities: slot 1-3 in a fixed assignment, the same in every chart. */
export const DECISION_COLUMNS: ColumnSeries<Decision>[] = [
  { key: "allow", label: "Allowed", markClass: "viz-s1", keyClass: "key-s1" },
  { key: "deny", label: "Denied", markClass: "viz-s2", keyClass: "key-s2" },
  { key: "require_approval", label: "Needs approval", markClass: "viz-s3", keyClass: "key-s3" },
];

/** What a shadow evaluation finds: the colours of the decisions, and grey for what a file does not say. */
export const VERDICT_BARS: ColumnSeries<Verdict>[] = [
  { key: "runs", label: "Runs by itself", markClass: "viz-s1", keyClass: "key-s1" },
  { key: "person", label: "A person decides", markClass: "viz-s3", keyClass: "key-s3" },
  { key: "unsaid", label: "Your export does not say enough", markClass: "viz-st-info", keyClass: "key-st-info" },
  { key: "refused", label: "Refused", markClass: "viz-s2", keyClass: "key-s2" },
];

export type TokenKey = "input" | "output";

export const TOKEN_COLUMNS: ColumnSeries<TokenKey>[] = [
  { key: "input", label: "Input tokens", markClass: "viz-s1", keyClass: "key-s1" },
  { key: "output", label: "Output tokens", markClass: "viz-s2", keyClass: "key-s2" },
];
