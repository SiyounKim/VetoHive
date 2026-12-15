"use client";

import { StateBadge } from "@/components/badges";
import { Chips, EmptyState, ErrorBanner, Loading, PageHeader, Refetch, Table, Td, TextLink } from "@/components/ui";
import { useApi } from "@/lib/use-api";
import { fmtInt, fmtRelative } from "@/lib/format";
import type { AgentListItem } from "@/lib/types";

export default function AgentsPage() {
  const { data, error, loading } = useApi<{ agents: AgentListItem[] }>("/v1/admin/agents", undefined, { refreshMs: 30_000 });

  return (
    <>
      <PageHeader
        title="Agents"
        description="Every AI agent registered with the gateway, its standing and its activity over the last 24 hours."
      />
      <ErrorBanner error={error} title="Could not load agents" />
      {!data ? (
        !error && <Loading />
      ) : data.agents.length === 0 ? (
        <EmptyState>No agents are registered yet.</EmptyState>
      ) : (
        <Refetch loading={loading}>
          <div className="rounded-lg border border-line bg-surface">
            <Table
              label="Agents"
              headers={["Agent", "Status", "Environment", "Roles", "Calls 24 h", "Denied 24 h", "Approvals 24 h", "Last activity"]}
              numeric={[4, 5, 6]}
            >
              {data.agents.map((a) => (
                <tr key={a.id}>
                  <Td>
                    <TextLink href={`/agents/${a.id}`}>{a.slug}</TextLink>
                    <div className="text-xs text-ink-2">{a.name}</div>
                  </Td>
                  <Td>
                    <span className="flex flex-wrap gap-1">
                      <StateBadge state={a.status} />
                      {a.restricted_mode && <StateBadge state="restricted" label="Restricted mode" />}
                    </span>
                  </Td>
                  <Td>{a.environment}</Td>
                  <Td>
                    <Chips items={a.roles} empty="no roles" />
                  </Td>
                  <Td numeric>{fmtInt(a.calls_24h)}</Td>
                  <Td numeric>{fmtInt(a.denied_24h)}</Td>
                  <Td numeric>{fmtInt(a.approvals_24h)}</Td>
                  <Td className="whitespace-nowrap text-ink-2">{fmtRelative(a.last_activity_at)}</Td>
                </tr>
              ))}
            </Table>
          </div>
        </Refetch>
      )}
      <p className="mt-3 text-xs text-ink-2">
        Agents and their API keys are provisioned through the admin API or the seed tooling; API keys are shown only once, at creation.
      </p>
    </>
  );
}
