"use client";

import { useState } from "react";
import { ChartFigure } from "@/components/charts/figure";
import { BarList } from "@/components/charts/bar-list";
import { StatTile } from "@/components/charts/stat-tile";
import { Card, EmptyState, ErrorBanner, FilterBar, Loading, PageHeader, Refetch, Segmented, Table, Td } from "@/components/ui";
import { useApi } from "@/lib/use-api";
import { fmtInt, fmtPct, humanize } from "@/lib/format";
import { wilson } from "@/lib/stats";
import type { DetectionMetrics, DetectorMetrics } from "@/lib/types";

const RANGES = [
  { value: "7", label: "Last 7 days" },
  { value: "30", label: "Last 30 days" },
  { value: "90", label: "Last 90 days" },
] as const;
type Range = (typeof RANGES)[number]["value"];

function Precision({ value, ci, n }: { value: number | null; ci: [number, number] | null; n: number }) {
  if (value === null || !ci) return <span className="text-ink-2">no labels</span>;
  return (
    <span title={`95% Wilson interval from ${n} labelled events`}>
      {fmtPct(value, 0)} <span className="text-ink-2">({fmtPct(ci[0], 0)}–{fmtPct(ci[1], 0)}, n={n})</span>
    </span>
  );
}

function SourceName({ source }: { source: DetectorMetrics }) {
  return (
    <span className="inline-flex flex-wrap items-baseline gap-x-1.5">
      <span className="font-mono text-xs">{source.detector}</span>
      {source.kind === "enforcement" && <span className="text-xs text-ink-2">deterministic control</span>}
    </span>
  );
}

function sourceText(source: DetectorMetrics): string {
  return source.kind === "enforcement" ? `${source.detector} (deterministic control)` : source.detector;
}

export default function DetectionPage() {
  const [days, setDays] = useState<Range>("30");
  const { data, error, loading } = useApi<DetectionMetrics>("/v1/admin/detection-metrics", { days });
  const label = RANGES.find((r) => r.value === days)?.label.toLowerCase() ?? "";
  const confirmed = data ? data.detectors.reduce((sum, d) => sum + d.by_status.resolved, 0) : 0;
  const overallCi = data && data.totals.labelled ? wilson(confirmed, data.totals.labelled) : null;
  const denyTotal = data ? data.deny_reasons.reduce((s, r) => s + r.count, 0) : 0;

  return (
    <>
      <PageHeader
        title="Detection"
        description="What the detectors flagged, how analysts labelled it, and why the gateway blocked tool calls."
      />
      <FilterBar label="Date range">
        <Segmented label="Date range" value={days} options={[...RANGES]} onChange={setDays} />
      </FilterBar>
      <ErrorBanner error={error} title="Could not load detection metrics" />
      {!data ? (
        !error && <Loading />
      ) : (
        <Refetch loading={loading}>
          <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
            <StatTile
              label="Findings"
              value={fmtInt(data.totals.events)}
              sub={
                data.totals.platform_actions_excluded
                  ? `${label}; ${fmtInt(data.totals.platform_actions_excluded)} platform actions not counted`
                  : label
              }
              href="/events"
            />
            <StatTile label="Labelled by analysts" value={fmtInt(data.totals.labelled)} sub="resolved or marked false positive" />
            <StatTile label="False positives" value={fmtInt(data.totals.false_positive)} sub="analyst-labelled" href="/events?status=false_positive" />
            <StatTile
              label="Labelled precision"
              value={data.totals.labelled ? fmtPct(confirmed / data.totals.labelled, 0) : "–"}
              sub={overallCi ? `95% CI ${fmtPct(overallCi[0], 0)}–${fmtPct(overallCi[1], 0)}, n=${data.totals.labelled}` : "no labelled events yet"}
            />
          </div>
          <div className="mt-4 grid gap-4 xl:grid-cols-2">
            <ChartFigure
              title="Findings by source"
              subtitle={`Detectors and deterministic controls, ${label}`}
              table={{ headers: ["Source", "Findings"], rows: data.detectors.map((d) => [sourceText(d), d.events]), numeric: [1] }}
            >
              <BarList
                ariaLabel="Findings by source"
                rows={data.detectors.map((d) => ({ key: d.detector, text: sourceText(d), label: <SourceName source={d} />, value: d.events }))}
                empty="No findings in this range."
              />
            </ChartFigure>
            <ChartFigure
              title="Why tool calls were denied"
              subtitle={`Reason codes on denied calls, ${label}; one call can carry several`}
              table={{ headers: ["Reason", "Denied calls"], rows: data.deny_reasons.map((r) => [r.reason, r.count]), numeric: [1] }}
            >
              <BarList
                ariaLabel="Deny reasons"
                total={denyTotal}
                rows={data.deny_reasons.map((r) => ({
                  key: r.reason,
                  text: humanize(r.reason),
                  label: humanize(r.reason),
                  value: r.count,
                }))}
                empty="No denied tool calls in this range."
              />
            </ChartFigure>
          </div>
          <div className="mt-4">
            <Card title="Detectors and controls">
              {data.detectors.length === 0 ? (
                <EmptyState>No findings in this range.</EmptyState>
              ) : (
                <Table
                  label="Detector and control metrics"
                  headers={["Source", "Findings", "Critical", "High", "Medium", "Low", "Info", "New", "Resolved", "False positive", "Labelled precision (95% CI)"]}
                  numeric={[1, 2, 3, 4, 5, 6, 7, 8, 9]}
                >
                  {data.detectors.map((d) => (
                    <tr key={d.detector}>
                      <Td>
                        <SourceName source={d} />
                      </Td>
                      <Td numeric>{fmtInt(d.events)}</Td>
                      <Td numeric>{fmtInt(d.by_severity.critical)}</Td>
                      <Td numeric>{fmtInt(d.by_severity.high)}</Td>
                      <Td numeric>{fmtInt(d.by_severity.medium)}</Td>
                      <Td numeric>{fmtInt(d.by_severity.low)}</Td>
                      <Td numeric>{fmtInt(d.by_severity.info)}</Td>
                      <Td numeric>{fmtInt(d.by_status.new)}</Td>
                      <Td numeric>{fmtInt(d.by_status.resolved)}</Td>
                      <Td numeric>{fmtInt(d.by_status.false_positive)}</Td>
                      <Td className="whitespace-nowrap">
                        <Precision value={d.precision} ci={d.precision_ci95} n={d.labelled} />
                      </Td>
                    </tr>
                  ))}
                </Table>
              )}
            </Card>
          </div>
          <div className="mt-4 grid gap-4 xl:grid-cols-2">
            <Card title="LLM proxy outcomes">
              {data.llm_outcomes.length === 0 ? (
                <EmptyState>No LLM requests in this range.</EmptyState>
              ) : (
                <Table label="LLM proxy outcomes" headers={["Outcome", "Requests"]} numeric={[1]}>
                  {data.llm_outcomes.map((o) => (
                    <tr key={o.outcome}>
                      <Td>{humanize(o.outcome)}</Td>
                      <Td numeric>{fmtInt(o.count)}</Td>
                    </tr>
                  ))}
                </Table>
              )}
            </Card>
            <Card title="How to read these numbers">
              <ul className="list-disc space-y-1.5 pl-5 text-sm text-ink-2">
                <li>
                  Labelled precision counts only events an analyst resolved (confirmed) or marked as a false positive. Events still
                  new or only acknowledged are left out.
                </li>
                <li>The interval is a 95% Wilson score interval: with few labels it is wide, and that is the honest answer.</li>
                <li>
                  A finding comes from a detector, or from a deterministic control (a policy decision, a budget) when no detector
                  was involved; a false positive there means a rule blocked something it should not have. The platform&apos;s own
                  response actions, such as suspending an agent, are not findings and are not counted.
                </li>
                <li>
                  This is operational feedback from your own traffic, not a benchmark. Detection and false-positive rates on
                  held-out datasets come from the evaluation suite.
                </li>
                <li>Detection findings are inputs to the policy engine. They never authorize anything on their own.</li>
              </ul>
            </Card>
          </div>
        </Refetch>
      )}
    </>
  );
}
