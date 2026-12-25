"use client";

import { useState, type ChangeEvent } from "react";
import { DecisionBadge, StatusBadge } from "@/components/badges";
import { Evidence } from "@/components/evidence";
import { JsonBlock } from "@/components/untrusted";
import { Button, Card, EmptyState, ErrorBanner, Field, Input, Mono, Segmented, Select, Table, Td, TextLink } from "@/components/ui";
import { ValidationDetails } from "@/components/validation";
import { api } from "@/lib/api";
import { exampleCase, MAX_CASES, MAX_FILE_BYTES, parseCases } from "@/lib/cases";
import { fmtDateTime, fmtInt } from "@/lib/format";
import { BEFORE, byInterest, comparison, type Replay, type ReplayEntry } from "@/lib/integrations";
import type { Values } from "@/lib/schema";
import { revealInvisible } from "@/lib/text";
import type { Decision } from "@/lib/types";

const DECISIONS: { value: Decision; label: string }[] = [
  { value: "allow", label: "Would run" },
  { value: "require_approval", label: "Would wait" },
  { value: "deny", label: "Would be refused" },
];
const PERIODS = [
  { value: "7", label: "Last 7 days" },
  { value: "30", label: "Last 30 days" },
  { value: "90", label: "Last 90 days" },
];
const SHOWN = 50;
type Kind = "cases" | "calls";

/**
 * Past work against a policy that nobody has activated yet. `policy`: a document, or the number of a stored
 * version. `definition`: a tool that is not registered yet, from a preview.
 */
export function ReplayPanel({ policy, tool, definition }: {
  policy: { document: Values } | { version: number };
  tool?: string;
  definition?: Values;
}) {
  const [kind, setKind] = useState<Kind>("cases");
  const [toolName, setToolName] = useState(tool ?? "");
  const [file, setFile] = useState<{ name: string; items: Values[] } | null>(null);
  const [fileProblem, setFileProblem] = useState<string | null>(null);
  const [days, setDays] = useState("30");
  const [result, setResult] = useState<Replay | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  async function choose(e: ChangeEvent<HTMLInputElement>) {
    const chosen = e.target.files?.[0];
    setFile(null);
    setFileProblem(null);
    if (!chosen) return;
    if (chosen.size > MAX_FILE_BYTES) {
      setFileProblem("It is larger than 3.9 MB. Split it.");
      return;
    }
    const parsed = parseCases(await chosen.text());
    if (parsed.problem !== undefined) setFileProblem(parsed.problem);
    else setFile({ name: chosen.name, items: parsed.items });
  }

  async function run() {
    setBusy(true);
    setError(null);
    try {
      const since = new Date(Date.now() - Number(days) * 86_400_000).toISOString();
      const past =
        kind === "cases"
          ? { cases: { ...(definition ? { definition } : { tool: toolName }), items: file?.items ?? [] } }
          : { calls: { since, tools: toolName ? [toolName] : [], limit: 1000 } };
      setResult(await api.post<Replay>("/v1/admin/policies/replay", { ...policy, ...past }));
    } catch (err) {
      setResult(null);
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  const ready = kind === "calls" || (file !== null && (definition !== undefined || toolName !== ""));
  return (
    <div className="space-y-4">
      <p className="text-sm text-ink-2">
        What this policy would have allowed, held and refused, next to what happened then. No operation runs and no other system is asked.
      </p>
      <Segmented
        label="Past work"
        value={kind}
        options={[
          { value: "cases", label: "Cases from your own books" },
          { value: "calls", label: "Calls on record" },
        ]}
        onChange={(v) => {
          setKind(v);
          setResult(null);
          setError(null);
        }}
      />
      <div className="flex flex-wrap items-end gap-3">
        {!definition && (
          <Field label={kind === "calls" ? "Tool (empty: all)" : "Tool"}>
            <Input value={toolName} maxLength={128} placeholder="payments.refund" onChange={(e) => setToolName(e.target.value)} />
          </Field>
        )}
        {kind === "cases" ? (
          <Field
            label="File with cases"
            hint={`JSON, or one case per line, at most ${MAX_CASES}. Used for this one answer: neither the console nor the gateway keeps it.`}
          >
            <input
              type="file"
              accept=".json,.jsonl,.ndjson,application/json"
              className="text-sm text-ink file:mr-3 file:rounded-md file:border file:border-solid file:border-line file:bg-surface file:px-3 file:py-1.5 file:text-sm file:text-ink"
              onChange={choose}
            />
          </Field>
        ) : (
          <Field label="Period">
            <Select value={days} onChange={(e) => setDays(e.target.value)}>
              {PERIODS.map((p) => (
                <option key={p.value} value={p.value}>
                  {p.label}
                </option>
              ))}
            </Select>
          </Field>
        )}
        <Button variant="primary" disabled={!ready || busy} onClick={run}>
          {busy ? "Replaying…" : "Replay"}
        </Button>
      </div>
      {kind === "cases" && definition && (
        <details className="text-sm">
          <summary className="cursor-pointer text-ink-2">What a case looks like</summary>
          <div className="mt-2 space-y-2">
            <JsonBlock value={exampleCase(definition)} label="A case" untrusted={false} />
            <p className="text-ink-2">
              <Mono>at</Mono> is when somebody decided on it, and <Mono>outcome</Mono> what they decided: approved or refused. Leave the
              operation itself in the records, the replay takes them back to right before it. <Mono>null</Mono> instead of a record says that
              there was none.
            </p>
          </div>
        </details>
      )}
      {fileProblem && (
        <p role="alert" className="text-sm text-danger">
          This file cannot be used. {fileProblem}
        </p>
      )}
      {kind === "cases" && file && (
        <p className="text-sm text-ink-2">
          {file.items.length} {file.items.length === 1 ? "case" : "cases"} in {file.name}
        </p>
      )}
      <ErrorBanner error={error} title="The replay failed" />
      <ValidationDetails error={error} />
      {result && <ReplayResult replay={result} />}
    </div>
  );
}

function ReplayResult({ replay }: { replay: Replay }) {
  const [all, setAll] = useState(false);
  const entries = byInterest(replay.entries);
  const rows = comparison(replay);
  const leftOut = Object.entries(replay.left_out);
  return (
    <div className="space-y-4">
      <p role="status" className="text-sm text-ink">
        Of {fmtInt(replay.replayed)}: <strong>{fmtInt(replay.decisions.allow)}</strong> would run by themselves,{" "}
        <strong>{fmtInt(replay.decisions.require_approval)}</strong> would wait for a person,{" "}
        <strong>{fmtInt(replay.decisions.deny)}</strong> would be refused. Nothing was sent or changed.
      </p>
      {replay.remarks.length > 0 && (
        <ul className="space-y-2">
          {replay.remarks.map((r) => (
            <li key={r.code} className="flex flex-wrap items-start gap-2 text-sm">
              <StatusBadge tone={r.level === "warning" ? "warning" : "info"} label={r.level === "warning" ? "Look at these" : "Note"} />
              <span className="min-w-0 flex-1 text-ink">
                {fmtInt(r.count)} {r.text}.
              </span>
            </li>
          ))}
        </ul>
      )}
      {rows.length > 0 && (
        <Table label="What happened then, and what would happen now" headers={["What happened then", ...DECISIONS.map((d) => d.label), "All"]} numeric={[1, 2, 3, 4]}>
          {rows.map((row) => (
            <tr key={row.before}>
              <Td>{row.label}</Td>
              {DECISIONS.map((d) => (
                <Td key={d.value} numeric>
                  {fmtInt(row.counts[d.value])}
                </Td>
              ))}
              <Td numeric>{fmtInt(row.total)}</Td>
            </tr>
          ))}
        </Table>
      )}
      {leftOut.length > 0 && (
        <div className="text-sm">
          <h3 className="font-medium text-ink">Left out, because there is not enough on record</h3>
          <ul className="mt-1 list-disc space-y-1 pl-5 text-ink">
            {leftOut.map(([code, count]) => (
              <li key={code}>
                {fmtInt(count)}: {replay.explained[code] ?? code}.
              </li>
            ))}
          </ul>
        </div>
      )}
      {replay.next_before_seq !== null && (
        <p className="text-sm text-ink">There are more calls in this period: these are the latest {fmtInt(replay.entries.length)}.</p>
      )}
      {entries.length === 0 ? (
        <EmptyState>There was nothing to replay.</EmptyState>
      ) : (
        <Table label="Each case or call" headers={[replay.source === "calls" ? "Call" : "Case", "When", "Then", "Now", "Why"]}>
          {(all ? entries : entries.slice(0, SHOWN)).map((e) => (
            <ReplayRow key={e.id} entry={e} isCall={replay.source === "calls"} />
          ))}
        </Table>
      )}
      {!all && entries.length > SHOWN && (
        <Button size="sm" onClick={() => setAll(true)}>
          Show all {fmtInt(entries.length)}
        </Button>
      )}
      <details className="text-sm">
        <summary className="cursor-pointer font-medium text-ink">What a replay cannot show</summary>
        <ul className="mt-1 list-disc space-y-1 pl-5 text-ink-2">
          {replay.not_shown.map((line) => (
            <li key={line}>{line}</li>
          ))}
        </ul>
      </details>
    </div>
  );
}

function ReplayRow({ entry, isCall }: { entry: ReplayEntry; isCall: boolean }) {
  return (
    <tr>
      <Td>
        {isCall ? <TextLink href={`/tool-calls/${entry.id}`}>{entry.id.slice(0, 8)}</TextLink> : <Mono>{revealInvisible(entry.id)}</Mono>}
        {entry.agent && <span className="block text-xs text-ink-2">{entry.agent}</span>}
      </Td>
      <Td className="whitespace-nowrap">{fmtDateTime(entry.at)}</Td>
      <Td>{BEFORE[entry.before]}</Td>
      <Td>{entry.decision ? <DecisionBadge decision={entry.decision} /> : <span className="text-ink-2">Left out</span>}</Td>
      <Td>
        {entry.reasons.map((r, i) => (
          <span key={i} className="block">
            {r.message}
          </span>
        ))}
        {entry.notes.map((note) => (
          <span key={note} className="block text-xs text-ink-2">
            {revealInvisible(note)}
          </span>
        ))}
        {entry.evidence.length > 0 && (
          <details className="mt-1 text-xs">
            <summary className="cursor-pointer text-ink-2">What the records say</summary>
            <div className="mt-1">
              <Evidence reports={entry.evidence} />
            </div>
          </details>
        )}
        {entry.left_out && !entry.notes.length && <span className="text-ink-2">Not enough on record</span>}
      </Td>
    </tr>
  );
}

export function ReplayCard(props: Parameters<typeof ReplayPanel>[0]) {
  return (
    <Card title="Replay past work">
      <ReplayPanel {...props} />
    </Card>
  );
}
