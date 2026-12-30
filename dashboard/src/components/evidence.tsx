import { DecisionBadge, StatusBadge } from "./badges";
import type { Tone } from "./icons";
import { Mono } from "./ui";
import { fmtDateTime, fmtMs, humanize } from "@/lib/format";
import {
  QUESTION, recordFields, shownBy,
  type Confirmation, type EvidenceReport, type Finding, type Source, type Verdict, type Verdicts,
} from "@/lib/integrations";
import type { Values } from "@/lib/schema";
import { revealInvisible } from "@/lib/text";

const VERDICT: Record<Verdict, { tone: Tone; label: string }> = {
  confirmed: { tone: "good", label: "Confirmed" },
  refuted: { tone: "critical", label: "The records say otherwise" },
  unknown: { tone: "warning", label: "Not on record" },
};

const LEVEL: Record<Finding["level"], { tone: Tone; label: string }> = {
  problem: { tone: "critical", label: "Problem" },
  warning: { tone: "warning", label: "Warning" },
  note: { tone: "info", label: "Note" },
};

/** The questions of a workflow and what the company's records say to each (ADR-0019). */
export function Evidence({ reports }: { reports: EvidenceReport[] }) {
  return (
    <ul className="space-y-1.5">
      {reports.flatMap((report) =>
        report.answers.map((a) => (
          <li key={`${report.workflow}-${a.question}`}>
            <span className="flex items-start gap-2">
              <StatusBadge tone={VERDICT[a.verdict].tone} label={VERDICT[a.verdict].label} />
              <span className="min-w-0 flex-1 pt-0.5 text-ink">{QUESTION[a.question] ?? humanize(a.question)}</span>
            </span>
            {a.unmet.length > 0 && (
              <span className="mt-0.5 block font-mono text-[11px] text-ink-2">not met: {a.unmet.join("; ")}</span>
            )}
          </li>
        )),
      )}
    </ul>
  );
}

const RESULT: Record<Source["result"], { tone: Tone; label: string }> = {
  found: { tone: "good", label: "Found" },
  not_found: { tone: "neutral", label: "No such record" },
  stale: { tone: "critical", label: "Not from now" },
  unverified: { tone: "critical", label: "Not proven to be theirs" },
  unavailable: { tone: "critical", label: "No usable answer" },
};

/** What an answer that did not prove itself means for the person who has to decide without it. */
const UNVERIFIED = "Something answered in their name and could not prove it. Ask them yourself, in another way, before you approve.";

/** Which systems were asked, since when their answers hold, and what they say (`facts`, by kind of record). */
export function Sources({ sources, facts = {} }: { sources: Record<string, Source>; facts?: Values }) {
  return (
    <ul className="space-y-3">
      {Object.entries(sources).map(([kind, s]) => (
        <li key={kind}>
          <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <span className="font-medium text-ink">{humanize(kind)}</span>
            <StatusBadge tone={RESULT[s.result]?.tone ?? "neutral"} label={RESULT[s.result]?.label ?? humanize(s.result)} />
            {s.record && <Mono>{revealInvisible(s.record)}</Mono>}
          </span>
          <span className="block text-xs text-ink-2">
            {humanize(s.provider)}, {s.host}
            {s.as_of && ` · as of ${fmtDateTime(s.as_of)}`}
            {shownBy(s) && ` · ${shownBy(s)}`}
            {s.milliseconds !== undefined && ` · answered in ${fmtMs(s.milliseconds)}`}
          </span>
          {[...(s.problem ? [s.problem] : []), ...(s.result === "unverified" ? [UNVERIFIED] : []), ...(s.notes ?? [])].map((line) => (
            <span key={line} className="block text-xs text-ink">
              {revealInvisible(line)}
            </span>
          ))}
          {s.result === "found" && (
            <dl className="mt-1 flex flex-wrap gap-x-4 gap-y-1 text-xs">
              {recordFields((facts[kind] ?? {}) as Values).map(([name, value]) => (
                <div key={name} className="flex gap-1.5">
                  <dt className="font-mono text-ink-2">{name}</dt>
                  <dd className="break-all text-ink">{value}</dd>
                </div>
              ))}
            </dl>
          )}
        </li>
      ))}
    </ul>
  );
}

const CONFIRMED: Record<Confirmation["result"], { tone: Tone; label: string }> = {
  confirmed: { tone: "good", label: "Nothing had changed" },
  records_changed: { tone: "critical", label: "A record said something else" },
  facts_unavailable: { tone: "critical", label: "A record could not be read again" },
  decision_outdated: { tone: "critical", label: "No longer allowed" },
};

/** The second look, between the decision and the operation (ADR-0027). */
export function LastLook({ found }: { found: Confirmation }) {
  const { tone, label } = CONFIRMED[found.result] ?? { tone: "neutral", label: humanize(found.result) };
  return (
    <div className="space-y-2 text-sm">
      <p className="flex flex-wrap items-center gap-2">
        <StatusBadge tone={tone} label={label} />
        <span className="text-xs text-ink-2">asked again {fmtDateTime(found.at)}</span>
      </p>
      {found.detail && <p className="text-ink">{revealInvisible(humanize(found.detail))}</p>}
      {found.result !== "confirmed" && <p className="text-ink-2">The operation was not sent. The agent may call again, and is then answered by what holds at that time.</p>}
      <ul className="space-y-1 text-xs text-ink-2">
        {Object.entries(found.sources ?? {}).map(([kind, s]) => (
          <li key={kind}>
            <span className="font-medium text-ink">{humanize(kind)}</span> {(RESULT[s.result]?.label ?? humanize(s.result)).toLowerCase()}
            {shownBy(s) && ` · ${shownBy(s)}`}
            {s.problem && ` · ${revealInvisible(s.problem)}`}
          </li>
        ))}
      </ul>
    </div>
  );
}

export function Findings({ findings }: { findings: Finding[] }) {
  if (!findings.length) return null;
  return (
    <ul className="space-y-2">
      {findings.map((f) => (
        <li key={`${f.code}-${f.text}`} className="flex flex-wrap items-start gap-2 text-sm">
          <StatusBadge tone={LEVEL[f.level].tone} label={LEVEL[f.level].label} />
          <span className="min-w-0 flex-1 text-ink">{f.text}</span>
        </li>
      ))}
    </ul>
  );
}

/** A decision with its reasons, for something that did not run. */
export function DecisionView({ result }: { result: Verdicts }) {
  return (
    <div className="space-y-2 text-sm">
      <DecisionBadge decision={result.decision} />
      <ul className="space-y-1">
        {result.reasons.map((r, i) => (
          <li key={i} className="text-ink">
            <Mono>{r.code}</Mono> {r.message}
          </li>
        ))}
      </ul>
      {result.evidence.length > 0 && <Evidence reports={result.evidence} />}
    </div>
  );
}
