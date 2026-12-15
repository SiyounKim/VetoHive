"use client";

import { useEffect, useMemo, useState } from "react";
import { useRouter } from "next/navigation";
import { useAuth } from "@/components/auth";
import { firstAllowedPath } from "@/components/shell";
import { ErrorBanner, FilterBar, Loading, PageHeader, Refetch, Segmented, TextLink } from "@/components/ui";
import { ChartFigure } from "@/components/charts/figure";
import { StackedColumns } from "@/components/charts/stacked-columns";
import { DECISION_COLUMNS } from "@/components/charts/series-defs";
import { BarList } from "@/components/charts/bar-list";
import { StatTile } from "@/components/charts/stat-tile";
import { StatusGlyph } from "@/components/icons";
import { SEVERITY_TONE } from "@/components/badges";
import { useApi } from "@/lib/use-api";
import { denseBuckets } from "@/lib/series";
import { fmtBucket, fmtDateTime, fmtInt, fmtMs, fmtPct, humanize } from "@/lib/format";
import { DECISIONS, SEVERITIES, type Overview } from "@/lib/types";

const WINDOWS = [
  { value: "24", label: "Last 24 hours" },
  { value: "168", label: "Last 7 days" },
  { value: "720", label: "Last 30 days" },
] as const;
type WindowValue = (typeof WINDOWS)[number]["value"];


export default function OverviewPage() {
  const { can } = useAuth();
  const router = useRouter();
  const allowed = can("metrics:read");
  const [hours, setHours] = useState<WindowValue>("24");
  const { data, error, loading } = useApi<Overview>(allowed ? "/v1/admin/overview" : null, { hours }, { refreshMs: 30_000 });

  useEffect(() => {
    if (allowed) return;
    const target = firstAllowedPath(can);
    if (target && target !== "/") router.replace(target);
  }, [allowed, can, router]);

  const buckets = useMemo(
    () =>
      data
        ? denseBuckets(data.series.tool_calls, (r) => r.decision, DECISIONS, {
            unit: data.bucket,
            windowHours: data.window_hours,
            end: Date.parse(data.generated_at),
          })
        : [],
    [data],
  );

  if (!allowed) return <Loading label="Opening your workspace" />;

  const windowLabel = WINDOWS.find((w) => w.value === hours)?.label.toLowerCase() ?? "";
  const tc = data?.tool_calls;
  const severityTotal = data ? SEVERITIES.reduce((sum, s) => sum + data.events_by_severity[s], 0) : 0;

  return (
    <>
      <PageHeader
        title="Overview"
        description="What agents asked to do through the gateway, what was blocked, and what needs a human."
        meta={data && <span>Updated {fmtDateTime(data.generated_at)} · refreshes every 30 seconds</span>}
      />
      <FilterBar label="Time range">
        <Segmented label="Time range" value={hours} options={[...WINDOWS]} onChange={setHours} />
      </FilterBar>
      <ErrorBanner error={error} title="Could not load the overview" />
      {!data ? (
        !error && <Loading />
      ) : (
        <Refetch loading={loading}>
          <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
            <StatTile label="Tool calls" value={fmtInt(tc?.total)} sub={windowLabel} href="/tool-calls" />
            <StatTile
              label="Denied"
              value={fmtInt(tc?.deny)}
              sub={tc && tc.total ? `${fmtPct(tc.deny / tc.total)} of tool calls` : "no tool calls"}
              href="/tool-calls?decision=deny"
            />
            <StatTile
              label="Awaiting approval"
              value={fmtInt(data.pending_approvals)}
              sub="pending now"
              href="/approvals"
              tone={data.pending_approvals > 0 ? "warning" : "good"}
            />
            <StatTile
              label="Open incidents"
              value={fmtInt(data.open_incidents)}
              sub="open, investigating or contained"
              href="/incidents"
              tone={data.open_incidents > 0 ? "serious" : "good"}
            />
            <StatTile
              label="Untriaged high and critical"
              value={fmtInt(data.unresolved_high_events)}
              sub={windowLabel}
              href="/events?min_severity=high&status=new"
              tone={data.unresolved_high_events > 0 ? "critical" : "good"}
            />
            <StatTile
              label="Gateway overhead, median"
              value={fmtMs(data.gateway_latency_ms.p50)}
              sub={`p95 ${fmtMs(data.gateway_latency_ms.p95)}, excludes the tool itself`}
            />
          </div>

          <div className="mt-4 grid gap-4 xl:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
            <ChartFigure
              title="Tool-call decisions"
              subtitle={`Per ${data.bucket}, ${windowLabel} (UTC)`}
              legend={DECISION_COLUMNS.map((s) => ({ label: s.label, keyClass: s.keyClass }))}
              table={{
                headers: [data.bucket === "hour" ? "Hour (UTC)" : "Day (UTC)", ...DECISION_COLUMNS.map((s) => s.label), "Total"],
                rows: buckets.map((b) => [
                  fmtDateTime(new Date(b.t).toISOString()),
                  ...DECISION_COLUMNS.map((s) => b.values[s.key]),
                  b.total,
                ]),
                numeric: [1, 2, 3, 4],
              }}
            >
              <StackedColumns
                data={buckets}
                series={DECISION_COLUMNS}
                ariaLabel="Tool-call decisions over time, stacked by decision"
                formatX={(t) => fmtBucket(t, data.bucket)}
                formatTooltipX={(t) => fmtDateTime(new Date(t).toISOString())}
                emptyLabel="No tool calls in this window"
              />
            </ChartFigure>

            <ChartFigure
              title="Security events by severity"
              subtitle={`${fmtInt(severityTotal)} events, ${windowLabel}`}
              table={{
                headers: ["Severity", "Events"],
                rows: [...SEVERITIES].reverse().map((s) => [humanize(s), data.events_by_severity[s]]),
                numeric: [1],
              }}
            >
              <BarList
                ariaLabel="Security events by severity"
                total={severityTotal}
                rows={[...SEVERITIES].reverse().map((s) => ({
                  key: s,
                  text: humanize(s),
                  label: humanize(s),
                  leading: <StatusGlyph tone={SEVERITY_TONE[s]} />,
                  value: data.events_by_severity[s],
                  keyClass: `key-st-${SEVERITY_TONE[s]}`,
                  href: `/events?min_severity=${s}`,
                }))}
              />
            </ChartFigure>
          </div>

          <div className="mt-4 grid gap-4 lg:grid-cols-2">
            <ChartFigure
              title="Top event categories"
              subtitle={`Excluding informational events, ${windowLabel}`}
              table={{ headers: ["Category", "Events"], rows: data.top_categories.map((c) => [humanize(c.category), c.count]), numeric: [1] }}
            >
              <BarList
                ariaLabel="Top event categories"
                rows={data.top_categories.map((c) => ({
                  key: c.category,
                  text: humanize(c.category),
                  label: humanize(c.category),
                  value: c.count,
                  href: `/events?category=${encodeURIComponent(c.category)}`,
                }))}
                empty="No security events above informational in this window."
              />
            </ChartFigure>
            <ChartFigure
              title="Most denied agents"
              subtitle={`Denied tool calls per agent, ${windowLabel}`}
              table={{
                headers: ["Agent", "Denied"],
                rows: data.top_denied_agents.map((a) => [a.agent_slug ?? a.agent_id, a.denied]),
                numeric: [1],
              }}
            >
              <BarList
                ariaLabel="Most denied agents"
                rows={data.top_denied_agents.map((a) => ({
                  key: a.agent_id,
                  text: a.agent_slug ?? a.agent_id,
                  label: a.agent_slug ?? a.agent_id,
                  value: a.denied,
                  href: `/agents/${encodeURIComponent(a.agent_id)}`,
                }))}
                empty="No denied tool calls in this window."
              />
            </ChartFigure>
          </div>

          <p className="mt-4 text-sm text-ink-2">
            Agents: {Object.entries(data.agents).map(([state, n]) => `${fmtInt(n)} ${state}`).join(" · ") || "none"} ·{" "}
            <TextLink href="/agents">manage agents</TextLink>
            {data.kill_switch && <span className="ml-2 font-semibold text-danger">Kill switch engaged</span>}
          </p>
        </Refetch>
      )}
    </>
  );
}
