"use client";

import { Suspense } from "react";
import { useAuth } from "@/components/auth";
import { SeverityBadge, StateBadge } from "@/components/badges";
import { EmptyState, ErrorBanner, Field, FilterBar, Input, Loading, LoadMore, PageHeader, Refetch, Select, Table, Td, TextLink } from "@/components/ui";
import { usePaged } from "@/lib/use-paged";
import { useApi } from "@/lib/use-api";
import { useSearchState } from "@/lib/use-search-state";
import { fmtDateTime, humanize } from "@/lib/format";
import { truncate } from "@/lib/text";
import { SEVERITIES, type AgentListItem, type SecurityEvent } from "@/lib/types";

type Response = { events: SecurityEvent[]; next_before_id: number | null };

function Events() {
  const { can } = useAuth();
  const [filters, set] = useSearchState(["min_severity", "status", "category", "agent_id"] as const);
  const agents = useApi<{ agents: AgentListItem[] }>(can("agents:read") ? "/v1/admin/agents" : null);
  const list = usePaged<SecurityEvent, Response>("/v1/admin/events", { ...filters, limit: 50 }, {
    items: (r) => r.events,
    cursor: (r) => r.next_before_id,
    cursorParam: "before_id",
    refreshMs: 30_000,
  });

  return (
    <>
      <PageHeader
        title="Security events"
        description="Findings from detection, policy and deception, newest first. Evidence is untrusted data under investigation."
      />
      <FilterBar>
        <Field label="Minimum severity">
          <Select value={filters.min_severity} onChange={(e) => set("min_severity", e.target.value)}>
            <option value="">Any</option>
            {[...SEVERITIES].reverse().map((s) => (
              <option key={s} value={s}>
                {humanize(s)}
              </option>
            ))}
          </Select>
        </Field>
        <Field label="Triage status">
          <Select value={filters.status} onChange={(e) => set("status", e.target.value)}>
            <option value="">Any</option>
            <option value="new">New</option>
            <option value="acknowledged">Acknowledged</option>
            <option value="resolved">Resolved</option>
            <option value="false_positive">False positive</option>
          </Select>
        </Field>
        <Field label="Category">
          <Input
            defaultValue={filters.category}
            placeholder="e.g. prompt_injection"
            maxLength={48}
            onBlur={(e) => set("category", e.target.value.trim())}
            onKeyDown={(e) => {
              if (e.key === "Enter") set("category", e.currentTarget.value.trim());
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
      <ErrorBanner error={list.error} title="Could not load events" />
      {!list.data ? (
        !list.error && <Loading />
      ) : list.items.length === 0 ? (
        <EmptyState>No events match these filters.</EmptyState>
      ) : (
        <Refetch loading={list.loading}>
          <div className="rounded-lg border border-line bg-surface">
            <Table label="Security events" headers={["Time (UTC)", "Severity", "Event", "Category", "Agent", "Detector", "Status"]}>
              {list.items.map((e) => (
                <tr key={e.id}>
                  <Td className="whitespace-nowrap text-ink-2">{fmtDateTime(e.time)}</Td>
                  <Td>
                    <SeverityBadge severity={e.severity} />
                  </Td>
                  <Td className="min-w-64">
                    <TextLink href={`/events/${e.id}`}>{truncate(e.title, 140)}</TextLink>
                  </Td>
                  <Td className="whitespace-nowrap">{humanize(e.category)}</Td>
                  <Td className="whitespace-nowrap">{e.agent_slug ?? "–"}</Td>
                  <Td className="whitespace-nowrap font-mono text-xs">{e.detector ?? "–"}</Td>
                  <Td>
                    <StateBadge state={e.status} />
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

export default function EventsPage() {
  return (
    <Suspense fallback={<Loading />}>
      <Events />
    </Suspense>
  );
}
