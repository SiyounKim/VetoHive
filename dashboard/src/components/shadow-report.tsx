"use client";

import { useState } from "react";
import { ChartFigure } from "@/components/charts/figure";
import { VERDICT_BARS } from "@/components/charts/series-defs";
import { StackedBars } from "@/components/charts/stacked-bars";
import { Card, EmptyState, Field, FilterBar, Mono, Select, Table, Td } from "@/components/ui";
import { fmtInt, fmtPct } from "@/lib/format";
import { money, moneyOf, range, VERDICTS, type Looks, type Report, type Stage, type Verdict } from "@/lib/shadow";

const THEN = { made: "Refund made", refused: "Refused", open: "Still open" } as const;
const LOOK_AT = {
  refused_though_made: {
    title: "Made then, and refused by these rules",
    about: "Look these up in your own file: either the refund was wrong, or the rule does not fit you.",
  },
  runs_though_refused: {
    title: "Refused then, and run by these rules",
    about: "Somebody at your company knew something that none of these records says.",
  },
} as const;

export function ShadowReport({ report }: { report: Report }) {
  const last = report.stages.at(-1)!;
  const [chosen, setChosen] = useState(last.id);
  const stage = report.stages.find((s) => s.id === chosen) ?? last;
  const { input, limits, decimals } = report;
  const count = (verdict: Verdict) => fmtInt(last.verdicts[verdict].lines);
  return (
    <div className="space-y-4">
      <div className="max-w-4xl space-y-2 text-sm text-ink">
        <p className="text-base">
          With all systems connected, <strong>{count("runs")}</strong> of {fmtInt(input.read)} refunds would have run without anybody looking.
          A person would have decided on <strong>{count("person")}</strong>, <strong>{count("refused")}</strong> would have been refused
          {last.verdicts.unsaid.lines > 0 && (
            <>
              , and for <strong>{count("unsaid")}</strong> your export does not say enough
            </>
          )}
          .
        </p>
        <p className="text-ink-2">
          {report.caveats[0]} A person looks at refunds above {money(limits.person_above, limits.currency, decimals)} and at those of
          payments older than {fmtInt(limits.refund_days)} days.
        </p>
      </div>
      <ChartFigure
        title="What would have happened, by what is connected"
        subtitle={`${fmtInt(input.read)} refunds. Each stage has the systems of the one before, and one more.`}
        legend={VERDICT_BARS.map(({ label, keyClass }) => ({ label, keyClass }))}
        table={{
          headers: ["Connected", ...VERDICT_BARS.map((s) => s.label)],
          rows: report.stages.map((s) => [
            s.title,
            ...VERDICT_BARS.map(({ key }) => `${fmtInt(s.verdicts[key].lines)} (${fmtPct(s.verdicts[key].lines / input.read)})`),
          ]),
          numeric: [1, 2, 3, 4],
        }}
      >
        <StackedBars
          ariaLabel="What would have happened, by what is connected"
          series={VERDICT_BARS}
          rows={report.stages.map((s) => ({
            key: s.id,
            label: s.title,
            values: Object.fromEntries(VERDICTS.map((v) => [v, s.verdicts[v].lines])) as Record<Verdict, number>,
          }))}
        />
      </ChartFigure>
      <FilterBar label="Stage">
        <Field label="The next three tables, with these connected">
          <Select value={stage.id} onChange={(e) => setChosen(e.target.value)}>
            {report.stages.map((s) => (
              <option key={s.id} value={s.id}>
                {s.title}
              </option>
            ))}
          </Select>
        </Field>
      </FilterBar>
      <Compared report={report} stage={stage} />
      <div className="grid gap-4 xl:grid-cols-2">
        <Card title="Why not by itself">
          {stage.why.length === 0 ? (
            <EmptyState>Nothing spoke against any of them.</EmptyState>
          ) : (
            <>
              <Table label="Why refunds would not have run by themselves" headers={["Reason", "Refunds", "Amount"]} numeric={[1, 2]}>
                {stage.why.map((why) => (
                  <tr key={why.code}>
                    <Td>{why.text}</Td>
                    <Td numeric>{fmtInt(why.lines)}</Td>
                    <Td numeric className="whitespace-nowrap">{moneyOf(why.amounts, decimals)}</Td>
                  </tr>
                ))}
              </Table>
              <p className="mt-3 text-sm text-ink-2">A refund can have several reasons.</p>
            </>
          )}
        </Card>
        <Card title="What your export does not say">
          {stage.lacks.length === 0 ? (
            <EmptyState>It says enough for every refund.</EmptyState>
          ) : (
            <Table label="Columns that would give more answers" headers={["Column", "Refunds"]} numeric={[1]}>
              {stage.lacks.map((lack) => (
                <tr key={lack.column}>
                  <Td>
                    {lack.text} <Mono>{lack.column}</Mono>
                  </Td>
                  <Td numeric>{fmtInt(lack.lines)}</Td>
                </tr>
              ))}
            </Table>
          )}
        </Card>
      </div>
      <Reviews report={report} />
      <ToLookAt report={report} which="refused_though_made" />
      <ToLookAt report={report} which="runs_though_refused" />
      {input.problems_by_kind.length > 0 && (
        <Card title={`Lines that were left out: ${fmtInt(input.left_out)} of ${fmtInt(input.lines)}`}>
          <Table label="Lines that were left out" headers={["Column", "What was wrong", "Lines"]} numeric={[2]}>
            {input.problems_by_kind.map((found) => (
              <tr key={`${found.column} ${found.why}`}>
                <Td>
                  <Mono>{found.column}</Mono>
                </Td>
                <Td>{found.why}</Td>
                <Td numeric>{fmtInt(found.lines)}</Td>
              </tr>
            ))}
          </Table>
          <p className="mt-3 text-sm text-ink-2">
            The first ones: {input.problems.slice(0, 20).map((p) => `line ${p.line} (${p.column})`).join(", ")}.
          </p>
        </Card>
      )}
      <div className="grid gap-4 xl:grid-cols-2">
        <Card title="What this does not show">
          <ul className="list-disc space-y-1.5 pl-5 text-sm text-ink">
            {Object.keys(input.for_all).length > 0 && (
              <li>
                Your company stated for every line that does not say otherwise:{" "}
                {Object.entries(input.for_all).map(([name, value]) => `${name} = ${value}`).join(", ")}.
              </li>
            )}
            {report.caveats.slice(1).map((text) => (
              <li key={text}>{text}</li>
            ))}
            {input.day_only > 0 && (
              <li>
                For {fmtInt(input.day_only)} refunds only the day is known. Whether another refund of the same payment came shortly before
                was not looked at for these.
              </li>
            )}
          </ul>
        </Card>
        <Card title="How to check it">
          <p className="mb-3 text-sm text-ink-2">
            The same file with the same settings gives the same numbers, here and with the command <Mono>honeybee shadow</Mono>. SHA-256 of:
          </p>
          <dl className="space-y-2 text-sm">
            {[
              ["The lines as they were read", input.sha256],
              ["All verdicts, and the rules", report.results_sha256],
              ...report.stages.map((s) => [`Rules: ${s.title}`, s.rules_sha256]),
            ].map(([what, digest]) => (
              <div key={what}>
                <dt className="text-ink-2">{what}</dt>
                <dd className="font-mono text-xs break-all text-ink">{digest}</dd>
              </div>
            ))}
          </dl>
          <p className="mt-3 text-sm text-ink-2">
            The rules are those of your active policy for a tool called <Mono>{report.tool}</Mono>, with the ready-made refund workflow
            and the limits of this evaluation.
          </p>
        </Card>
      </div>
    </div>
  );
}

function Compared({ report, stage }: { report: Report; stage: Stage }) {
  return (
    <Card title="Compared with what your company did">
      <Table
        label="What your company did, and what these rules say"
        headers={["What happened then", "Refunds", "Amount", ...VERDICT_BARS.map((s) => s.label)]}
        numeric={[1, 2, 3, 4, 5, 6]}
      >
        {(Object.keys(THEN) as (keyof typeof THEN)[])
          .filter((then) => report.at_the_time[then].lines > 0)
          .map((then) => (
            <tr key={then}>
              <Td>{THEN[then]}</Td>
              <Td numeric>{fmtInt(report.at_the_time[then].lines)}</Td>
              <Td numeric className="whitespace-nowrap">{moneyOf(report.at_the_time[then].amounts, report.decimals)}</Td>
              {VERDICT_BARS.map(({ key }) => (
                <Td key={key} numeric>
                  {fmtInt(stage.compared[then]?.[key] ?? 0)}
                </Td>
              ))}
            </tr>
          ))}
      </Table>
    </Card>
  );
}

function Reviews({ report }: { report: Report }) {
  const { reviews, stages } = report;
  const timed = reviews.minutes_each !== null;
  const priced = timed && reviews.cost_per_hour !== null;
  const titles = Object.fromEntries(stages.map((s) => [s.id, s.title]));
  const row = (title: string, least: Looks, most: Looks) => (
    <tr key={title}>
      <Td>{title}</Td>
      <Td numeric>{range(least.looks, most.looks, fmtInt)}</Td>
      {timed && <Td numeric>{range(least.minutes, most.minutes, (m) => (m / 60).toLocaleString("en-US", { minimumFractionDigits: 1, maximumFractionDigits: 1 }))}</Td>}
      {priced && (
        <Td numeric>{range(least.cost, most.cost, (c) => c.toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 }))}</Td>
      )}
    </tr>
  );
  return (
    <Card title="Time that people spend on it">
      <Table
        label="Time that people spend on it"
        headers={["", "Times a person looks", ...(timed ? ["Hours"] : []), ...(priced ? [`Cost, ${reviews.currency.toUpperCase()}`] : [])]}
        numeric={[1, 2, 3]}
      >
        {row("What your export says", reviews.at_the_time, reviews.at_the_time)}
        {reviews.stages.map((s) => row(titles[s.stage] ?? s.stage, s.least, s.most))}
      </Table>
      <div className="mt-3 space-y-1 text-sm text-ink-2">
        {reviews.not_stated > 0 && (
          <p>
            For {fmtInt(reviews.not_stated)} lines your export does not say whether a person decided. They are not counted in the first
            row, so it cannot be compared with the others.
          </p>
        )}
        {timed ? (
          <p>
            With {reviews.minutes_each!.toLocaleString("en-US", { maximumFractionDigits: 1 })} minutes for each look, from {reviews.minutes_from}
            {priced && `, and ${reviews.cost_per_hour!.toFixed(2)} an hour`}. A range where your export does not say enough.
          </p>
        ) : (
          <p>State how long a look takes, and what an hour costs, and this shows time and money as well. Nothing is assumed here.</p>
        )}
      </div>
    </Card>
  );
}

function ToLookAt({ report, which }: { report: Report; which: keyof typeof LOOK_AT }) {
  const found = report.to_look_at[which];
  const { title, about } = LOOK_AT[which];
  const reasons = Object.fromEntries(report.stages.flatMap((s) => s.why.map((why) => [why.code, why.text])));
  const explained = found.listed.some((line) => line.why.length > 0);
  const more = found.lines - found.listed.length;
  return (
    <Card title={`${title}: ${fmtInt(found.lines)}`}>
      {found.lines === 0 ? (
        <EmptyState>None.</EmptyState>
      ) : (
        <>
          <p className="mb-3 text-sm text-ink-2">
            With all systems connected. {about} Together {moneyOf(found.amounts, report.decimals)}.
          </p>
          <Table label={title} headers={["Line", "Day", "Amount", ...(explained ? ["Why"] : [])]} numeric={[0, 2]}>
            {found.listed.map((line) => (
              <tr key={line.line}>
                <Td numeric>{line.line}</Td>
                <Td className="whitespace-nowrap">{line.day}</Td>
                <Td numeric className="whitespace-nowrap">
                  {money(line.amount, line.currency, report.decimals)}
                </Td>
                {explained && <Td>{line.why.map((code) => reasons[code] ?? code).join("; ")}</Td>}
              </tr>
            ))}
          </Table>
          {more > 0 && <p className="mt-3 text-sm text-ink-2">And {fmtInt(more)} smaller ones: see the table of all lines.</p>}
        </>
      )}
    </Card>
  );
}
