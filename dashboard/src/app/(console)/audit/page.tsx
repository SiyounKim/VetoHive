"use client";

import { Fragment, Suspense, useState } from "react";
import { StatusBadge } from "@/components/badges";
import { JsonBlock } from "@/components/untrusted";
import { Button, Card, EmptyState, ErrorBanner, Field, FilterBar, Input, KeyValues, Loading, LoadMore, Mono, PageHeader, Refetch, Table, Td } from "@/components/ui";
import { api } from "@/lib/api";
import { verdict } from "@/lib/audit";
import { usePaged } from "@/lib/use-paged";
import { useSearchState } from "@/lib/use-search-state";
import { fmtDateTime, fmtInt } from "@/lib/format";
import type { AuditEntry, AuditVerification } from "@/lib/types";

type Response = { entries: AuditEntry[]; next_before_seq: number | null };

function Verify() {
  const [result, setResult] = useState<AuditVerification | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const found = result && verdict(result);

  async function verify() {
    setBusy(true);
    setError(null);
    try {
      setResult(await api.get<AuditVerification>("/v1/admin/audit/verify"));
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card
      title="Chain integrity"
      actions={
        <Button size="sm" variant="primary" onClick={() => void verify()} disabled={busy}>
          {busy ? "Verifying…" : "Verify now"}
        </Button>
      }
    >
      <p className="mb-3 text-sm text-ink-2">
        Every entry carries an HMAC over its content and the previous entry&apos;s MAC. Verification recomputes the whole chain
        on the server and detects modified, deleted or reordered entries.
      </p>
      <ErrorBanner error={error} title="Verification failed to run" />
      {result && found && (
        <div role="status" aria-live="polite">
          <KeyValues
            items={[
              ["Result", <StatusBadge key="result" tone={found.tone} label={found.label} />],
              ["Entries checked", fmtInt(result.checked)],
              ["Head sequence", result.head_seq ?? "–"],
              ...(result.ok ? [] : ([["At entry", result.failed_seq ?? "–"], ["Finding", result.error ?? "–"]] as [string, string | number][])),
              ...(result.key_versions.length > 0 ? ([["Versions of the key", result.key_versions.join(", ")]] as [string, string][]) : []),
              ["Verified", fmtDateTime(result.verified_at)],
            ]}
          />
          {found.meaning && <p className="mt-3 text-sm">{found.meaning}</p>}
        </div>
      )}
    </Card>
  );
}

function Audit() {
  const [filters, set] = useSearchState(["action", "actor_id"] as const);
  const [open, setOpen] = useState<number | null>(null);
  const list = usePaged<AuditEntry, Response>("/v1/admin/audit", { ...filters, limit: 100 }, {
    items: (r) => r.entries,
    cursor: (r) => r.next_before_seq,
    cursorParam: "before_seq",
  });

  return (
    <>
      <PageHeader
        title="Audit log"
        description="Tamper-evident record of every administrative action, decision and automated response in this tenant."
      />
      <div className="mb-4">
        <Verify />
      </div>
      <FilterBar>
        <Field label="Action prefix">
          <Input
            defaultValue={filters.action}
            placeholder="e.g. approval. or agent.suspend"
            maxLength={64}
            pattern="[a-z0-9_.]*"
            onBlur={(e) => set("action", e.target.value.trim())}
            onKeyDown={(e) => {
              if (e.key === "Enter") set("action", e.currentTarget.value.trim());
            }}
          />
        </Field>
        <Field label="Actor">
          <Input
            defaultValue={filters.actor_id}
            placeholder="actor id"
            maxLength={128}
            onBlur={(e) => set("actor_id", e.target.value.trim())}
            onKeyDown={(e) => {
              if (e.key === "Enter") set("actor_id", e.currentTarget.value.trim());
            }}
          />
        </Field>
      </FilterBar>
      <ErrorBanner error={list.error} title="Could not load the audit log" />
      {!list.data ? (
        !list.error && <Loading />
      ) : list.items.length === 0 ? (
        <EmptyState>No entries match these filters.</EmptyState>
      ) : (
        <Refetch loading={list.loading}>
          <div className="rounded-lg border border-line bg-surface">
            <Table label="Audit entries" headers={["Seq", "Time (UTC)", "Actor", "Action", "Target", "Outcome", "MAC", ""]} numeric={[0]}>
              {list.items.map((e) => (
                <Fragment key={e.seq}>
                  <tr>
                    <Td numeric>{e.seq}</Td>
                    <Td className="whitespace-nowrap text-ink-2">{fmtDateTime(e.occurred_at)}</Td>
                    <Td className="whitespace-nowrap">
                      <span className="text-ink-2">{e.actor_type}:</span>
                      {e.actor_id}
                    </Td>
                    <Td className="font-mono text-xs">{e.action}</Td>
                    <Td className="whitespace-nowrap text-ink-2">
                      {e.target_type ? `${e.target_type}:${(e.target_id ?? "").slice(0, 12)}` : "–"}
                    </Td>
                    <Td>
                      <StatusBadge tone={e.outcome === "success" ? "good" : e.outcome === "denied" ? "warning" : "neutral"} label={e.outcome} />
                    </Td>
                    <Td>
                      <Mono title={`key v${e.key_version}`}>{e.mac.slice(0, 10)}…</Mono>
                    </Td>
                    <Td>
                      {e.details && Object.keys(e.details).length > 0 && (
                        <Button size="sm" variant="ghost" aria-expanded={open === e.seq} onClick={() => setOpen(open === e.seq ? null : e.seq)}>
                          {open === e.seq ? "Hide" : "Details"}
                        </Button>
                      )}
                    </Td>
                  </tr>
                  {open === e.seq && (
                    <tr>
                      <td colSpan={8} className="px-3 pb-3">
                        <JsonBlock value={e.details} label={`Entry ${e.seq} details`} />
                      </td>
                    </tr>
                  )}
                </Fragment>
              ))}
            </Table>
          </div>
          {list.hasMore && <LoadMore onClick={() => void list.loadOlder()} loading={list.loadingOlder} />}
        </Refetch>
      )}
    </>
  );
}

export default function AuditPage() {
  return (
    <Suspense fallback={<Loading />}>
      <Audit />
    </Suspense>
  );
}
