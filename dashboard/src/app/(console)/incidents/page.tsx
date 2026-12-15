"use client";

import { Suspense } from "react";
import { SeverityBadge, StateBadge } from "@/components/badges";
import { EmptyState, ErrorBanner, Field, FilterBar, Loading, LoadMore, PageHeader, Refetch, Select, Table, Td, TextLink } from "@/components/ui";
import { usePaged } from "@/lib/use-paged";
import { useSearchState } from "@/lib/use-search-state";
import { fmtDateTime, fmtInt, fmtRelative, humanize } from "@/lib/format";
import { SEVERITIES, type Incident } from "@/lib/types";

const LIMIT = 50;
type Response = { incidents: Incident[] };

function Incidents() {
  const [filters, set] = useSearchState(["status", "min_severity"] as const);
  const list = usePaged<Incident, Response>("/v1/admin/incidents", { ...filters, limit: LIMIT }, {
    items: (r) => r.incidents,
    cursor: (r) => (r.incidents.length === LIMIT ? (r.incidents[r.incidents.length - 1]?.number ?? null) : null),
    cursorParam: "before_number",
    refreshMs: 30_000,
  });

  return (
    <>
      <PageHeader
        title="Incidents"
        description="Related security events grouped for response. Containment actions are internal only: Honeybee never acts against external systems."
      />
      <FilterBar>
        <Field label="Status">
          <Select value={filters.status} onChange={(e) => set("status", e.target.value)}>
            <option value="">Any</option>
            {["open", "investigating", "contained", "resolved", "closed"].map((s) => (
              <option key={s} value={s}>
                {humanize(s)}
              </option>
            ))}
          </Select>
        </Field>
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
      </FilterBar>
      <ErrorBanner error={list.error} title="Could not load incidents" />
      {!list.data ? (
        !list.error && <Loading />
      ) : list.items.length === 0 ? (
        <EmptyState>No incidents match these filters.</EmptyState>
      ) : (
        <Refetch loading={list.loading}>
          <div className="rounded-lg border border-line bg-surface">
            <Table label="Incidents" headers={["#", "Incident", "Severity", "Status", "Events", "Opened (UTC)", "Last update"]} numeric={[0, 4]}>
              {list.items.map((i) => (
                <tr key={i.id}>
                  <Td numeric>{i.number}</Td>
                  <Td className="min-w-64">
                    <TextLink href={`/incidents/${i.id}`}>{i.title}</TextLink>
                  </Td>
                  <Td>
                    <SeverityBadge severity={i.severity} />
                  </Td>
                  <Td>
                    <StateBadge state={i.status} />
                  </Td>
                  <Td numeric>{fmtInt(i.event_count)}</Td>
                  <Td className="whitespace-nowrap text-ink-2">{fmtDateTime(i.created_at)}</Td>
                  <Td className="whitespace-nowrap text-ink-2">{fmtRelative(i.updated_at)}</Td>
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

export default function IncidentsPage() {
  return (
    <Suspense fallback={<Loading />}>
      <Incidents />
    </Suspense>
  );
}
