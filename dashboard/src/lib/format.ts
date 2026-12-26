const INT = new Intl.NumberFormat("en-US", { maximumFractionDigits: 0 });
const COMPACT = new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 1 });
const DATE_TIME = new Intl.DateTimeFormat("en-US", {
  timeZone: "UTC",
  month: "short",
  day: "numeric",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hour12: false,
});
const DAY = new Intl.DateTimeFormat("en-US", { timeZone: "UTC", month: "short", day: "numeric" });
const HOUR = new Intl.DateTimeFormat("en-US", {
  timeZone: "UTC",
  hour: "2-digit",
  minute: "2-digit",
  hour12: false,
});

export function fmtInt(n: number | null | undefined): string {
  return n === null || n === undefined ? "–" : INT.format(n);
}

export function fmtCompact(n: number): string {
  return Math.abs(n) < 10_000 ? INT.format(n) : COMPACT.format(n);
}

export function fmtUsd(n: number | null | undefined): string {
  if (n === null || n === undefined) return "–";
  if (n === 0) return "$0.00";
  const digits = Math.abs(n) < 0.01 ? 6 : Math.abs(n) < 1 ? 4 : 2;
  return `$${n.toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: digits })}`;
}

export function fmtMs(n: number | null | undefined): string {
  if (n === null || n === undefined) return "–";
  return `${n < 10 ? n.toFixed(1) : Math.round(n)} ms`;
}

export function fmtPct(x: number | null | undefined, digits = 1): string {
  if (x === null || x === undefined || Number.isNaN(x)) return "–";
  return `${(x * 100).toFixed(digits)}%`;
}

/** Times are shown in UTC everywhere so analysts in different zones read the same clock. */
export function fmtDateTime(iso: string | null | undefined): string {
  if (!iso) return "–";
  const t = Date.parse(iso);
  return Number.isNaN(t) ? "–" : `${DATE_TIME.format(t)} UTC`;
}

export function fmtBucket(t: number, bucket: "hour" | "day"): string {
  return bucket === "hour" ? HOUR.format(t) : DAY.format(t);
}

export function fmtDay(iso: string): string {
  const t = Date.parse(iso.length === 10 ? `${iso}T00:00:00Z` : iso);
  return Number.isNaN(t) ? iso : DAY.format(t);
}

export function fmtRelative(iso: string | null | undefined, now: number = Date.now()): string {
  if (!iso) return "never";
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return "–";
  const s = Math.round((t - now) / 1000);
  const abs = Math.abs(s);
  const [value, unit] =
    abs < 60 ? [s, "second"] : abs < 3600 ? [Math.round(s / 60), "minute"]
      : abs < 86_400 ? [Math.round(s / 3600), "hour"] : [Math.round(s / 86_400), "day"];
  if (unit === "second" && abs < 10) return s <= 0 ? "just now" : "in a few seconds";
  return new Intl.RelativeTimeFormat("en-US", { numeric: "auto" }).format(value, unit as Intl.RelativeTimeFormatUnit);
}

/** A length of time in the largest unit that says it exactly. */
export function fmtDuration(seconds: number): string {
  const units: [number, string][] = [[86_400, "day"], [3600, "hour"], [60, "minute"]];
  const [size, name] = units.find(([s]) => seconds >= s && seconds % s === 0) ?? [1, "second"];
  return fmtCount(seconds / size, name);
}

/** "1 key", "2 keys". */
export function fmtCount(n: number, name: string): string {
  return `${INT.format(n)} ${name}${n === 1 ? "" : "s"}`;
}

/** The client certificate that a credential is bound to (honeybee.security.certificates). A fingerprint is
 *  cut to what a person compares; names are shown as they are. */
export function boundTo(certificate: string | null): string {
  if (certificate === null) return "none";
  const fingerprint = /^sha256:([0-9a-f]{64})$/.exec(certificate)?.[1];
  return fingerprint ? `SHA-256 ${fingerprint.slice(0, 16)}…` : certificate;
}

export function humanize(code: string | null | undefined): string {
  if (!code) return "–";
  const text = code.replace(/[_.:]+/g, " ").trim();
  return text.charAt(0).toUpperCase() + text.slice(1);
}

export function shortId(id: string | null | undefined): string {
  return id ? id.slice(0, 8) : "–";
}

/** What became of the resource's answer to a tool call: whether the agent ever saw it. */
export function answerLabel(call: {
  status: string;
  error_code: string | null;
  output_quarantined: boolean;
  reconciliation?: unknown;
}): string {
  if (call.output_quarantined) return "Quarantined (not returned to the agent as trusted content)";
  if (call.error_code === "output_withheld") return "Withheld: it could not be inspected";
  const returned = call.status === "executed" ? !call.error_code && !call.reconciliation : call.error_code === "upstream_rejected";
  return returned ? "Returned to the agent" : "None returned to the agent";
}
