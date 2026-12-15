import type { Decision } from "@/lib/types";
import type { ColumnSeries } from "./stacked-columns";

/** Decisions are identities: slot 1-3 in a fixed assignment, the same in every chart. */
export const DECISION_COLUMNS: ColumnSeries<Decision>[] = [
  { key: "allow", label: "Allowed", markClass: "viz-s1", keyClass: "key-s1" },
  { key: "deny", label: "Denied", markClass: "viz-s2", keyClass: "key-s2" },
  { key: "require_approval", label: "Needs approval", markClass: "viz-s3", keyClass: "key-s3" },
];

export type TokenKey = "input" | "output";

export const TOKEN_COLUMNS: ColumnSeries<TokenKey>[] = [
  { key: "input", label: "Input tokens", markClass: "viz-s1", keyClass: "key-s1" },
  { key: "output", label: "Output tokens", markClass: "viz-s2", keyClass: "key-s2" },
];
