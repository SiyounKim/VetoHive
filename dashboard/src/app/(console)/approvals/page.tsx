"use client";

import { Suspense, useState, type ReactNode } from "react";
import { useAuth } from "@/components/auth";
import { SeverityBadge, StateBadge, StatusBadge } from "@/components/badges";
import { ConfirmDialog } from "@/components/dialog";
import { Evidence, Sources } from "@/components/evidence";
import { useShell } from "@/components/shell";
import { JsonBlock, UntrustedText } from "@/components/untrusted";
import { Button, Chips, EmptyState, ErrorBanner, FilterBar, KeyValues, Loading, Mono, Notice, PageHeader, Refetch, Segmented, TextLink } from "@/components/ui";
import { api, apiPath } from "@/lib/api";
import { approvalProgress, decisionBy, decisionNotice, recordRows } from "@/lib/approvals";
import { useApi } from "@/lib/use-api";
import { useSearchState } from "@/lib/use-search-state";
import { fmtDateTime, fmtRelative } from "@/lib/format";
import type { Approval, ApproverDecision, EarlierCall, Severity } from "@/lib/types";

type Action = { kind: "approve" | "deny" | "cancel"; approval: Approval };

const FILTERS = [
  { value: "pending", label: "Pending" },
  { value: "approved", label: "Approved" },
  { value: "denied", label: "Denied" },
  { value: "expired", label: "Expired" },
  { value: "all", label: "All" },
] as const;
type FilterValue = (typeof FILTERS)[number]["value"];

interface Reason {
  code: string;
  message: string | null;
  rule: string | null;
}

function toReason(reason: unknown): Reason {
  if (reason && typeof reason === "object") {
    const r = reason as Record<string, unknown>;
    return {
      code: typeof r.code === "string" ? r.code : "reason",
      message: typeof r.message === "string" ? r.message : null,
      rule: typeof r.rule_id === "string" ? r.rule_id : null,
    };
  }
  return { code: String(reason), message: null, rule: null };
}

function Reasons({ reasons }: { reasons: unknown[] }) {
  if (!reasons.length) return <span className="text-ink-2">–</span>;
  return (
    <ul className="space-y-1">
      {reasons.map(toReason).map((r, i) => (
        <li key={i}>
          <Mono>{r.code}</Mono>
          {r.rule && !(r.message ?? "").includes(r.rule) && <span className="ml-1 text-xs text-ink-2">rule {r.rule}</span>}
          {r.message && <div className="text-xs text-ink-2">{r.message}</div>}
        </li>
      ))}
    </ul>
  );
}

/** The same operation was let through before: approving can repeat what it did. */
function EarlierCalls({ calls, agentId }: { calls: EarlierCall[]; agentId: string }) {
  return (
    <ul className="space-y-1">
      {calls.map((c) => (
        <li key={c.id} className="flex flex-wrap items-center gap-2">
          <TextLink href={`/tool-calls/${c.id}`}>Call {c.seq}</TextLink>
          <StateBadge state={c.status} />
          <span className="text-xs text-ink-2">
            {fmtRelative(c.created_at)}, by {c.agent_id === agentId ? "this agent" : "another agent"}
          </span>
        </li>
      ))}
    </ul>
  );
}

/** What the gateway read in the customer's own systems: the one part of the card that the agent did not supply. */
function RecordRows({ rows }: { rows: [string, string][] }) {
  return (
    <ul className="space-y-1">
      {rows.map(([name, value]) => (
        <li key={name}>
          <Mono>{name}</Mono> {value}
        </li>
      ))}
    </ul>
  );
}

function Decisions({ decisions }: { decisions: ApproverDecision[] }) {
  return (
    <ul className="space-y-1">
      {decisions.map((d) => (
        <li key={d.user_email}>
          {d.decision === "approved" ? "Approved" : "Denied"} by {d.user_email}, {fmtDateTime(d.decided_at)}
          {d.note && <div className="text-xs text-ink-2">{d.note}</div>}
        </li>
      ))}
    </ul>
  );
}

function ApprovalCard({ approval, onAct, canDecide, me }: { approval: Approval; onAct: (a: Action) => void; canDecide: boolean; me: string }) {
  const level = typeof approval.risk.level === "string" ? (approval.risk.level as Severity) : null;
  const signals = approval.justification.manipulation_signals.map((s) => (typeof s === "string" ? s : JSON.stringify(s)));
  const pending = approval.status === "pending";
  const { approved, required } = approvalProgress(approval);
  const mine = decisionBy(approval, me);
  const bySystem = Object.keys(approval.sources).length > 0;
  const record = bySystem ? [] : recordRows(approval.facts);
  return (
    <article className="rounded-lg border border-line bg-surface" aria-labelledby={`approval-${approval.id}`}>
      <header className="flex flex-wrap items-center gap-x-3 gap-y-1 border-b border-line px-4 py-3">
        <h2 id={`approval-${approval.id}`} className="font-mono text-sm font-semibold text-ink">
          {approval.tool}
        </h2>
        <StateBadge state={approval.status} />
        {required > 1 && <StatusBadge tone="neutral" label={`${approved} of ${required} people approved`} />}
        {level && <SeverityBadge severity={level} prefix="Risk" />}
        {signals.length > 0 && (
          <StatusBadge tone="warning" label={`${signals.length} manipulation signal${signals.length === 1 ? "" : "s"}`} />
        )}
        <span className="text-sm text-ink-2">
          by <TextLink href={`/agents/${approval.agent_id}`}>{approval.agent_slug ?? approval.agent_id}</TextLink>
        </span>
        <span className="text-sm text-ink-2">requested {fmtRelative(approval.requested_at)}</span>
        {pending && (
          <span className="text-sm font-medium text-ink">
            expires {fmtRelative(approval.expires_at)} <span className="text-ink-2">({fmtDateTime(approval.expires_at)})</span>
          </span>
        )}
        {canDecide && (pending || approval.status === "approved") && (
          <div className="ml-auto flex gap-2">
            {pending && mine && <span className="self-center text-sm text-ink-2">You approved this: another person has to as well</span>}
            {pending && !mine && (
              <>
                <Button size="sm" variant="primary" onClick={() => onAct({ kind: "approve", approval })}>
                  Approve…
                </Button>
                <Button size="sm" variant="danger" onClick={() => onAct({ kind: "deny", approval })}>
                  Deny…
                </Button>
              </>
            )}
            <Button size="sm" onClick={() => onAct({ kind: "cancel", approval })}>
              Withdraw…
            </Button>
          </div>
        )}
      </header>
      <div className="grid gap-4 p-4 lg:grid-cols-2">
        <div className="space-y-3">
          <JsonBlock value={approval.arguments_redacted} label="Exact operation (arguments, redacted)" />
          <div>
            <div className="mb-1 text-xs font-medium text-ink-2">Agent&apos;s justification</div>
            <UntrustedText text={approval.justification.text} label="Written by the agent: may be manipulated" />
            {signals.length > 0 && (
              <p className="mt-1 flex flex-wrap items-center gap-1 text-xs text-ink">
                <span className="font-semibold">Manipulation signals:</span> <Chips items={signals} />
              </p>
            )}
          </div>
        </div>
        <KeyValues
          items={[
            ["On behalf of", approval.user_subject ? <UntrustedText text={approval.user_subject} label="Delegated user" /> : "No end user"],
            ["Resource", approval.resource ? <Mono>{approval.resource}</Mono> : "–"],
            ["Why approval is needed", <Reasons key="r" reasons={approval.reasons} />],
            ...(approval.evidence.length
              ? ([["What the records confirm", <Evidence key="q" reports={approval.evidence} />]] as [string, ReactNode][])
              : []),
            ...(record.length ? ([["Your records say", <RecordRows key="f" rows={record} />]] as [string, ReactNode][]) : []),
            ...(bySystem
              ? ([["Your records say", <Sources key="s" sources={approval.sources} facts={approval.facts} />]] as [string, ReactNode][])
              : []),
            ...(approval.earlier_calls.length
              ? ([["Same operation before", <EarlierCalls key="e" calls={approval.earlier_calls} agentId={approval.agent_id} />]] as [string, ReactNode][])
              : []),
            [
              "Risk",
              <span key="risk" className="flex flex-wrap items-center gap-2">
                {level ? <SeverityBadge severity={level} /> : "–"}
                {Array.isArray(approval.risk.categories) && <Chips items={(approval.risk.categories as unknown[]).map(String)} empty="" />}
              </span>,
            ],
            ["Operation hash", <Mono key="h" title="The approval authorizes only this exact operation">{approval.operation_hash.slice(0, 20)}…</Mono>],
            ["Tool call", approval.tool_call_id ? <TextLink href={`/tool-calls/${approval.tool_call_id}`}>{approval.tool_call_id.slice(0, 8)}</TextLink> : "–"],
            ...(approval.decisions.length
              ? ([["Decisions", <Decisions key="d" decisions={approval.decisions} />]] as [string, ReactNode][])
              : []),
            ...(approval.decided_at && !approval.decided_by_email // cancelled: the note says why
              ? ([
                  ["Closed", fmtDateTime(approval.decided_at)],
                  ["Note", approval.decision_note ?? "–"],
                ] as [string, string][])
              : []),
            ...(approval.execute_before && approval.status === "approved"
              ? ([["Execute before", fmtDateTime(approval.execute_before)]] as [string, string][])
              : []),
            ...(approval.consumed_at ? ([["Used", fmtDateTime(approval.consumed_at)]] as [string, string][]) : []),
          ]}
        />
      </div>
    </article>
  );
}

function Approvals() {
  const { refreshApprovals } = useShell();
  const { can, user } = useAuth();
  const [search, setSearch] = useSearchState(["status", "id"] as const);
  const filter: FilterValue = (FILTERS.find((f) => f.value === search.status)?.value ?? "pending") as FilterValue;
  const single = useApi<Approval>(search.id ? apiPath`/v1/admin/approvals/${search.id}` : null);
  const list = useApi<{ approvals: Approval[] }>(
    search.id ? null : "/v1/admin/approvals",
    { status: filter === "all" ? undefined : filter, limit: 100 },
    { refreshMs: 15_000 },
  );
  const [action, setAction] = useState<Action | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const canDecide = can("approvals:decide");

  async function perform(reason: string) {
    if (!action) return;
    const { approval, kind } = action;
    if (kind === "cancel") {
      await api.post(apiPath`/v1/admin/approvals/${approval.id}/cancel`, { reason });
      setNotice(`Approval for ${approval.tool} withdrawn.`);
    } else {
      const result = await api.post<Approval>(apiPath`/v1/admin/approvals/${approval.id}/decision`, {
        approve: kind === "approve",
        note: reason,
      });
      setNotice(decisionNotice(result, kind === "approve"));
    }
    list.reload();
    single.reload();
    refreshApprovals();
  }

  const approvals = search.id ? (single.data ? [single.data] : []) : (list.data?.approvals ?? []);
  const loaded = search.id ? single.data !== undefined : list.data !== undefined;
  const error = search.id ? single.error : list.error;

  return (
    <>
      <PageHeader
        title="Approvals"
        description="Privileged and irreversible operations wait here for a person. An approval covers one exact operation, expires on its own, and is checked again by the policy engine when the agent executes it."
      />
      {search.id ? (
        <p className="mb-4 text-sm">
          Showing one approval. <TextLink href="/approvals">Show all</TextLink>
        </p>
      ) : (
        <FilterBar label="Approval status">
          <Segmented label="Approval status" value={filter} options={[...FILTERS]} onChange={(v) => setSearch("status", v === "pending" ? "" : v)} />
        </FilterBar>
      )}
      {notice && <Notice tone="success">{notice}</Notice>}
      <ErrorBanner error={error} title="Could not load approvals" />
      {!loaded ? (
        !error && <Loading />
      ) : approvals.length === 0 ? (
        <EmptyState>{filter === "pending" && !search.id ? "Nothing is waiting for approval." : "No approvals match this filter."}</EmptyState>
      ) : (
        <Refetch loading={list.loading}>
          <div className="space-y-4">
            {approvals.map((a) => (
              <ApprovalCard key={a.id} approval={a} canDecide={canDecide} me={user.email} onAct={setAction} />
            ))}
          </div>
        </Refetch>
      )}
      <ConfirmDialog
        open={action !== null}
        title={
          action?.kind === "approve"
            ? `Approve ${action.approval.tool}?`
            : action?.kind === "deny"
              ? `Deny ${action.approval.tool}?`
              : `Withdraw the approval for ${action?.approval.tool ?? ""}?`
        }
        confirmLabel={action?.kind === "approve" ? "Approve" : action?.kind === "deny" ? "Deny" : "Withdraw"}
        variant={action?.kind === "approve" ? "primary" : "danger"}
        reason={
          action?.kind === "cancel"
            ? { label: "Reason", minLength: 3, required: true }
            : { label: "Note", minLength: 0, required: false }
        }
        onConfirm={perform}
        onClose={() => setAction(null)}
      >
        {action?.kind === "approve" && (
          <>
            You are authorizing exactly the operation shown (operation hash{" "}
            <span className="font-mono">{action.approval.operation_hash.slice(0, 12)}…</span>) for agent{" "}
            {action.approval.agent_slug ?? action.approval.agent_id}. You cannot approve operations requested on your own behalf.
            {approvalProgress(action.approval).missing > 1 && ` ${action.approval.approvers_required} different people have to approve this one.`}
            {action.approval.earlier_calls.some((c) => c.status === "executed") && (
              <strong className="mt-2 block font-semibold text-ink">
                The same operation has already been carried out. Approving it means carrying it out again.
              </strong>
            )}
          </>
        )}
        {action?.kind === "cancel" && "The agent will not be able to use this approval."}
      </ConfirmDialog>
    </>
  );
}

export default function ApprovalsPage() {
  return (
    <Suspense fallback={<Loading />}>
      <Approvals />
    </Suspense>
  );
}
