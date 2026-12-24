"use client";

import { Suspense } from "react";
import { useAuth } from "@/components/auth";
import { DecisionBadge, SeverityBadge, StateBadge } from "@/components/badges";
import { Chips, EmptyState, ErrorBanner, Field, FilterBar, Input, Loading, LoadMore, PageHeader, Refetch, Select, Table, Td, TextLink } from "@/components/ui";
import { usePaged } from "@/lib/use-paged";
import { useApi } from "@/lib/use-api";
import { useSearchState } from "@/lib/use-search-state";
import { fmtDateTime, fmtMs } from "@/lib/format";
import type { AgentListItem, ToolCall } from "@/lib/types";

type Response = { tool_calls: ToolCall[]; next_before_seq: number | null };

function ToolCalls() {
  const { can } = useAuth();
  const [filters, set] = useSearchState(["decision", "status", "tool", "agent_id"] as const);
  const agents = useApi<{ agents: AgentListItem[] }>(can("agents:read") ? "/v1/admin/agents" : null);
  const list = usePaged<ToolCall, Response>("/v1/admin/tool-calls", { ...filters, limit: 50 }, {
    items: (r) => r.tool_calls,
    cursor: (r) => r.next_before_seq,
    cursorParam: "before_seq",
    refreshMs: 30_000,
  });

  return (
    <>
      <PageHeader
        title="Tool calls"
        description="Every operation an agent requested through the gateway, with the policy decision and the reasons for it."
      />
      <FilterBar>
        <Field label="Decision">
          <Select value={filters.decision} onChange={(e) => set("decision", e.target.value)}>
            <option value="">Any</option>
            <option value="allow">Allowed</option>
            <option value="deny">Denied</option>
            <option value="require_approval">Needs approval</option>
          </Select>
        </Field>
        <Field label="Status">
          <Select value={filters.status} onChange={(e) => set("status", e.target.value)}>
            <option value="">Any</option>
            <option value="executed">Executed</option>
            <option value="rejected">Rejected by the resource</option>
            <option value="failed">Failed</option>
            <option value="unknown">Outcome unknown</option>
            <option value="executing">Executing</option>
            <option value="denied">Denied</option>
            <option value="pending_approval">Pending approval</option>
            <option value="authorized">Authorized</option>
          </Select>
        </Field>
        <Field label="Tool">
          <Input
            defaultValue={filters.tool}
            placeholder="e.g. payments.refund"
            maxLength={128}
            onBlur={(e) => set("tool", e.target.value.trim())}
            onKeyDown={(e) => {
              if (e.key === "Enter") set("tool", e.currentTarget.value.trim());
            }}
          />
        </Field>
        {agents.data && (
          <Field label="Agent">
            <Select value={filters.agent_id} onChange={(e) => set("agent_id", e.target.value)}>
              <option value="">Any</option>
              {agents.data.agents.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.slug}
                </option>
              ))}
            </Select>
          </Field>
        )}
      </FilterBar>
      <ErrorBanner error={list.error} title="Could not load tool calls" />
      {!list.data ? (
        !list.error && <Loading />
      ) : list.items.length === 0 ? (
        <EmptyState>No tool calls match these filters.</EmptyState>
      ) : (
        <Refetch loading={list.loading}>
          <div className="rounded-lg border border-line bg-surface">
            <Table
              label="Tool calls"
              headers={["#", "Time (UTC)", "Agent", "Tool", "Decision", "Status", "Risk", "Reasons", "Overhead"]}
              numeric={[0, 8]}
            >
              {list.items.map((c) => (
                <tr key={c.id}>
                  <Td numeric>
                    <TextLink href={`/tool-calls/${c.id}`}>{c.seq}</TextLink>
                  </Td>
                  <Td className="whitespace-nowrap text-ink-2">{fmtDateTime(c.created_at)}</Td>
                  <Td className="whitespace-nowrap">{c.agent_slug ?? "–"}</Td>
                  <Td className="whitespace-nowrap font-mono text-xs">{c.tool}</Td>
                  <Td>
                    <DecisionBadge decision={c.decision} />
                  </Td>
                  <Td>
                    <StateBadge state={c.status} />
                    {c.output_quarantined && <span className="ml-1 text-xs text-ink-2">output quarantined</span>}
                  </Td>
                  <Td>
                    <SeverityBadge severity={c.risk_level} />
                  </Td>
                  <Td>
                    <Chips items={c.reason_codes.slice(0, 3)} />
                    {c.reason_codes.length > 3 && <span className="ml-1 text-xs text-ink-2">+{c.reason_codes.length - 3}</span>}
                  </Td>
                  <Td numeric className="whitespace-nowrap">
                    {fmtMs(c.gateway_latency_ms)}
                  </Td>
                </tr>
              ))}
            </Table>
          </div>
          {list.hasMore && <LoadMore onClick={() => void list.loadOlder()} loading={list.loadingOlder} />}
        </Refetch>
      )}
    </>
  );
}

export default function ToolCallsPage() {
  return (
    <Suspense fallback={<Loading />}>
      <ToolCalls />
    </Suspense>
  );
}
