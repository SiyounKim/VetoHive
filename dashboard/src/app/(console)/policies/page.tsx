"use client";

import { StateBadge } from "@/components/badges";
import { OutdatedParts } from "@/components/outdated";
import { EmptyState, ErrorBanner, Loading, Mono, PageHeader, Refetch, Table, Td, TextLink } from "@/components/ui";
import { useApi } from "@/lib/use-api";
import { fmtDateTime } from "@/lib/format";
import type { PolicyVersion } from "@/lib/types";

export default function PoliciesPage() {
  const { data, error, loading } = useApi<{ versions: PolicyVersion[] }>("/v1/admin/policies");
  const active = data?.versions.find((v) => v.status === "active");
  return (
    <>
      <PageHeader
        title="Policies"
        description="Versioned, deterministic authorization policy. Exactly one version is active; drafts are validated again when activated. AI findings feed the policy as facts, but only the policy engine decides."
      />
      <ErrorBanner error={error} title="Could not load policies" />
      {active?.outdated && active.outdated.length > 0 && (
        <OutdatedParts title={`Parts of the active policy, v${active.version}, have no effect`} parts={active.outdated} />
      )}
      {!data ? (
        !error && <Loading />
      ) : data.versions.length === 0 ? (
        <EmptyState>No policy versions yet: the gateway denies every tool call until one is active.</EmptyState>
      ) : (
        <Refetch loading={loading}>
          <div className="rounded-lg border border-line bg-surface">
            <Table label="Policy versions" headers={["Version", "Status", "Comment", "Document hash", "Created", "Activated"]} numeric={[0]}>
              {data.versions.map((v) => (
                <tr key={v.version}>
                  <Td numeric>
                    <TextLink href={`/policies/${v.version}`}>v{v.version}</TextLink>
                  </Td>
                  <Td>
                    <StateBadge state={v.status} />
                  </Td>
                  <Td className="max-w-md">{v.comment || "–"}</Td>
                  <Td>
                    <Mono title={v.document_hash}>{v.document_hash.slice(0, 16)}…</Mono>
                  </Td>
                  <Td className="whitespace-nowrap text-ink-2">
                    {fmtDateTime(v.created_at)}
                    <div className="text-xs">{v.created_by}</div>
                  </Td>
                  <Td className="whitespace-nowrap text-ink-2">
                    {v.activated_at ? fmtDateTime(v.activated_at) : "–"}
                    {v.activated_by && <div className="text-xs">{v.activated_by}</div>}
                  </Td>
                </tr>
              ))}
            </Table>
          </div>
        </Refetch>
      )}
    </>
  );
}
