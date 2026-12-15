"use client";

import { useMemo, useState } from "react";
import { ChartFigure } from "@/components/charts/figure";
import { StackedColumns } from "@/components/charts/stacked-columns";
import { BarList } from "@/components/charts/bar-list";
import { StatTile } from "@/components/charts/stat-tile";
import { DECISION_COLUMNS, TOKEN_COLUMNS, type TokenKey } from "@/components/charts/series-defs";
import { Card, EmptyState, ErrorBanner, FilterBar, Loading, PageHeader, Refetch, Segmented, Table, Td, TextLink } from "@/components/ui";
import { useApi } from "@/lib/use-api";
import type { Bucketed } from "@/lib/series";
import { fmtDay, fmtInt, fmtUsd } from "@/lib/format";
import type { Decision, Usage, UsageRow } from "@/lib/types";

const RANGES = [
  { value: "7", label: "Last 7 days" },
  { value: "30", label: "Last 30 days" },
  { value: "90", label: "Last 90 days" },
] as const;
type Range = (typeof RANGES)[number]["value"];

const DAY = 86_400_000;

function denseDays(usage: Usage): (UsageRow & { t: number })[] {
  const start = Date.parse(`${usage.from}T00:00:00Z`);
  const byDay = new Map(usage.per_day.map((d) => [Date.parse(`${d.day}T00:00:00Z`), d]));
  const empty: UsageRow = {
    tool_calls: 0, allowed: 0, denied: 0, approvals_requested: 0, llm_requests: 0,
    llm_input_tokens: 0, llm_output_tokens: 0, llm_cost_micros: 0, classifier_tokens: 0,
  };
  return Array.from({ length: usage.days }, (_, i) => {
    const t = start + i * DAY;
    return { ...(byDay.get(t) ?? empty), t };
  });
}

export default function UsagePage() {
  const [days, setDays] = useState<Range>("30");
  const { data, error, loading } = useApi<Usage>("/v1/admin/usage", { days });
  const daily = useMemo(() => (data ? denseDays(data) : []), [data]);

  const decisions: Bucketed<Decision>[] = daily.map((d) => ({
    t: d.t,
    values: { allow: d.allowed, deny: d.denied, require_approval: d.approvals_requested },
    total: d.allowed + d.denied + d.approvals_requested,
  }));
  const tokens: Bucketed<TokenKey>[] = daily.map((d) => ({
    t: d.t,
    values: { input: d.llm_input_tokens, output: d.llm_output_tokens },
    total: d.llm_input_tokens + d.llm_output_tokens,
  }));
  const label = RANGES.find((r) => r.value === days)?.label.toLowerCase() ?? "";
  const costByAgent = data ? [...data.per_agent].sort((a, b) => b.llm_cost_micros - a.llm_cost_micros) : [];

  return (
    <>
      <PageHeader
        title="Usage and cost"
        description="Metered gateway and LLM-proxy usage per UTC day. LLM cost is estimated from the per-model prices in the active policy; it is not an invoice."
      />
      <FilterBar label="Date range">
        <Segmented label="Date range" value={days} options={[...RANGES]} onChange={setDays} />
      </FilterBar>
      <ErrorBanner error={error} title="Could not load usage" />
      {!data ? (
        !error && <Loading />
      ) : (
        <Refetch loading={loading}>
          <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-5">
            <StatTile label="Tool calls" value={fmtInt(data.totals.tool_calls)} sub={label} />
            <StatTile label="LLM requests" value={fmtInt(data.totals.llm_requests)} sub={label} />
            <StatTile
              label="LLM tokens"
              value={fmtInt(data.totals.llm_input_tokens + data.totals.llm_output_tokens)}
              sub={`${fmtInt(data.totals.llm_input_tokens)} in · ${fmtInt(data.totals.llm_output_tokens)} out`}
            />
            <StatTile label="Estimated LLM cost" value={fmtUsd(data.totals.llm_cost_usd)} sub={label} />
            <StatTile label="Classifier tokens" value={fmtInt(data.totals.classifier_tokens)} sub="optional AI detection" />
          </div>
          <div className="mt-4 grid gap-4 xl:grid-cols-2">
            <ChartFigure
              title="Tool calls per day"
              subtitle={`By decision, ${label} (UTC days)`}
              legend={DECISION_COLUMNS.map((s) => ({ label: s.label, keyClass: s.keyClass }))}
              table={{
                headers: ["Day (UTC)", ...DECISION_COLUMNS.map((s) => s.label), "Total"],
                rows: decisions.map((b) => [fmtDay(new Date(b.t).toISOString()), b.values.allow, b.values.deny, b.values.require_approval, b.total]),
                numeric: [1, 2, 3, 4],
              }}
            >
              <StackedColumns
                data={decisions}
                series={DECISION_COLUMNS}
                ariaLabel="Tool calls per day, stacked by decision"
                formatX={(t) => fmtDay(new Date(t).toISOString())}
                emptyLabel="No tool calls in this range"
              />
            </ChartFigure>
            <ChartFigure
              title="LLM tokens per day"
              subtitle={`Input and output tokens through the LLM proxy, ${label}`}
              legend={TOKEN_COLUMNS.map((s) => ({ label: s.label, keyClass: s.keyClass }))}
              table={{
                headers: ["Day (UTC)", "Input tokens", "Output tokens", "Total"],
                rows: tokens.map((b) => [fmtDay(new Date(b.t).toISOString()), b.values.input, b.values.output, b.total]),
                numeric: [1, 2, 3],
              }}
            >
              <StackedColumns
                data={tokens}
                series={TOKEN_COLUMNS}
                ariaLabel="LLM tokens per day, stacked by input and output"
                formatX={(t) => fmtDay(new Date(t).toISOString())}
                emptyLabel="No LLM requests in this range"
              />
            </ChartFigure>
          </div>
          <div className="mt-4 grid gap-4 xl:grid-cols-[minmax(0,1fr)_minmax(0,2fr)]">
            <ChartFigure
              title="Estimated LLM cost by agent"
              subtitle={label}
              table={{
                headers: ["Agent", "Cost (USD)"],
                rows: costByAgent.map((a) => [a.agent_slug ?? a.agent_id, fmtUsd(a.llm_cost_micros / 1_000_000)]),
                numeric: [1],
              }}
            >
              <BarList
                ariaLabel="Estimated LLM cost by agent"
                formatValue={(micros) => fmtUsd(micros / 1_000_000)}
                rows={costByAgent
                  .filter((a) => a.llm_requests > 0)
                  .map((a) => ({
                    key: a.agent_id,
                    text: a.agent_slug ?? a.agent_id,
                    label: a.agent_slug ?? a.agent_id,
                    value: a.llm_cost_micros,
                    href: `/agents/${a.agent_id}`,
                  }))}
                empty="No LLM usage in this range."
              />
            </ChartFigure>
            <Card title="By agent">
              {data.per_agent.length === 0 ? (
                <EmptyState>No usage in this range.</EmptyState>
              ) : (
                <Table
                  label="Usage by agent"
                  headers={["Agent", "Tool calls", "Denied", "Approvals", "LLM requests", "Input tokens", "Output tokens", "Est. cost"]}
                  numeric={[1, 2, 3, 4, 5, 6, 7]}
                >
                  {data.per_agent.map((a) => (
                    <tr key={a.agent_id}>
                      <Td>
                        <TextLink href={`/agents/${a.agent_id}`}>{a.agent_slug ?? a.agent_id}</TextLink>
                      </Td>
                      <Td numeric>{fmtInt(a.tool_calls)}</Td>
                      <Td numeric>{fmtInt(a.denied)}</Td>
                      <Td numeric>{fmtInt(a.approvals_requested)}</Td>
                      <Td numeric>{fmtInt(a.llm_requests)}</Td>
                      <Td numeric>{fmtInt(a.llm_input_tokens)}</Td>
                      <Td numeric>{fmtInt(a.llm_output_tokens)}</Td>
                      <Td numeric>{fmtUsd(a.llm_cost_micros / 1_000_000)}</Td>
                    </tr>
                  ))}
                </Table>
              )}
            </Card>
          </div>
          <div className="mt-4">
            <Card title="By model">
              {data.per_model.length === 0 ? (
                <EmptyState>No LLM requests in this range.</EmptyState>
              ) : (
                <Table label="Usage by model" headers={["Provider", "Model", "Requests", "Input tokens", "Output tokens", "Est. cost"]} numeric={[2, 3, 4, 5]}>
                  {data.per_model.map((m) => (
                    <tr key={`${m.provider}:${m.model}`}>
                      <Td>{m.provider}</Td>
                      <Td className="font-mono text-xs">{m.model}</Td>
                      <Td numeric>{fmtInt(m.requests)}</Td>
                      <Td numeric>{fmtInt(m.input_tokens)}</Td>
                      <Td numeric>{fmtInt(m.output_tokens)}</Td>
                      <Td numeric>{fmtUsd(m.cost_usd)}</Td>
                    </tr>
                  ))}
                </Table>
              )}
            </Card>
          </div>
        </Refetch>
      )}
    </>
  );
}
