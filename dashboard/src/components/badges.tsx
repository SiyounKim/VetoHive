import type { Decision, Severity } from "@/lib/types";
import { humanize } from "@/lib/format";
import { StatusGlyph, type Tone } from "./icons";

/** A state shown as glyph + label (never color alone). The label always wears the text ink. */
export function StatusBadge({ tone, label, title }: { tone: Tone; label: string; title?: string }) {
  return (
    <span
      className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border border-line bg-surface px-2 py-0.5 text-xs font-medium text-ink"
      title={title}
    >
      <StatusGlyph tone={tone} />
      {label}
    </span>
  );
}

export const SEVERITY_TONE: Record<Severity, Tone> = {
  critical: "critical",
  high: "serious",
  medium: "warning",
  low: "low",
  info: "info",
};

export function SeverityBadge({ severity, prefix }: { severity: Severity | string; prefix?: string }) {
  const tone = SEVERITY_TONE[severity as Severity] ?? "neutral";
  const name = humanize(severity);
  return <StatusBadge tone={tone} label={prefix ? `${prefix}: ${name.toLowerCase()}` : name} />;
}

const DECISION_LABEL: Record<Decision, string> = {
  allow: "Allowed",
  deny: "Denied",
  require_approval: "Needs approval",
};

/** Decisions are identities (series 1-3 in charts), shown here with a keyed swatch + label. */
export const DECISION_SERIES: Record<Decision, "s1" | "s2" | "s3"> = {
  allow: "s1",
  deny: "s2",
  require_approval: "s3",
};

export function DecisionBadge({ decision }: { decision: Decision | string }) {
  const series = DECISION_SERIES[decision as Decision];
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-xs font-medium text-ink">
      <span aria-hidden="true" className={`inline-block h-2.5 w-2.5 rounded-sm ${series ? `key-${series}` : "border border-line"}`} />
      {DECISION_LABEL[decision as Decision] ?? humanize(decision)}
    </span>
  );
}

const STATE_TONE: Record<string, Tone> = {
  // agents, keys, grants, users
  active: "good",
  suspended: "critical",
  restricted: "warning",
  quarantined: "critical",
  disabled: "neutral",
  revoked: "neutral",
  expired: "neutral",
  // approvals
  pending: "warning",
  approved: "good",
  denied: "neutral",
  consumed: "info",
  cancelled: "neutral",
  // events
  new: "warning",
  acknowledged: "info",
  resolved: "good",
  false_positive: "neutral",
  // incidents
  open: "serious",
  investigating: "warning",
  contained: "info",
  closed: "neutral",
  // tool calls
  executed: "good",
  executing: "info",
  unknown: "serious",
  pending_approval: "warning",
  authorized: "info",
  failed: "critical",
  error: "critical",
  // response actions
  proposed: "warning",
  rejected: "neutral",
  skipped: "neutral",
  // policies
  draft: "info",
  archived: "neutral",
};

/** Where the state's name alone would not say what is meant. */
const STATE_LABEL: Record<string, string> = {
  unknown: "Outcome unknown",
};

export function StateBadge({ state, label }: { state: string; label?: string }) {
  return <StatusBadge tone={STATE_TONE[state] ?? "neutral"} label={label ?? STATE_LABEL[state] ?? humanize(state)} />;
}
