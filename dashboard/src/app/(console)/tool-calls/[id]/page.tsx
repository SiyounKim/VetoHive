"use client";

import { useParams } from "next/navigation";
import { useEffect, useState } from "react";
import { useAuth } from "@/components/auth";
import { DecisionBadge, SeverityBadge, StateBadge } from "@/components/badges";
import { ConfirmDialog } from "@/components/dialog";
import { Evidence, LastLook, Sources } from "@/components/evidence";
import { JsonBlock, UntrustedText } from "@/components/untrusted";
import { Button, Card, Chips, EmptyState, ErrorBanner, KeyValues, Loading, Mono, Notice, PageHeader, Table, Td, TextLink } from "@/components/ui";
import { api, apiPath } from "@/lib/api";
import { useApi } from "@/lib/use-api";
import { answerLabel, fmtDateTime, fmtMs, fmtRelative, humanize } from "@/lib/format";
import type { Confirmation, EvidenceReport, Source } from "@/lib/integrations";
import type { Values } from "@/lib/schema";
import type { ToolCallDetail } from "@/lib/types";

type Finding = "executed" | "not_executed";
const REFRESH_MS = 15_000;

function nextLookup(call: ToolCallDetail): string {
  const asked = call.lookup_attempts ? `, asked ${call.lookup_attempts}× so far` : "";
  if (call.next_lookup_at) return `The gateway asks the resource ${fmtRelative(call.next_lookup_at)}${asked}`;
  if (call.lookup_attempts) return `The gateway asked the resource ${call.lookup_attempts}× without a conclusive answer, and has stopped`;
  return "None: this tool does not say how to ask its resource";
}

/** A call that may or may not have had its effect: what to look for, and where to note what was found. */
function OpenOutcome({ call, onRefresh, onSettle }: { call: ToolCallDetail; onRefresh: () => void; onSettle?: (f: Finding) => void }) {
  useEffect(() => {
    // The gateway may settle it meanwhile, when the resource can be asked.
    const id = window.setInterval(() => {
      if (document.visibilityState === "visible") onRefresh();
    }, REFRESH_MS);
    return () => window.clearInterval(id);
  }, [onRefresh]);

  return (
    <Card
      title="Did this call have its effect?"
      actions={
        onSettle && (
          <>
            <Button size="sm" onClick={() => onSettle("executed")}>
              It ran…
            </Button>
            <Button size="sm" onClick={() => onSettle("not_executed")}>
              It did not run…
            </Button>
          </>
        )
      }
    >
      <p className="mb-3 text-sm text-ink">
        The gateway let this call through and does not know whether the resource performed it. It does not send the call again, and it
        refuses the same operation until this is settled. Look the call up in the resource&apos;s own records and note what they show.
      </p>
      <KeyValues
        items={[
          ["Tool call id", <Mono key="t">{call.id}</Mono>],
          ["Idempotency key sent", call.resource_idempotency_key ? <Mono>{call.resource_idempotency_key}</Mono> : "–"],
          ["Automatic lookup", nextLookup(call)],
        ]}
      />
    </Card>
  );
}

export default function ToolCallDetailPage() {
  const { id } = useParams<{ id: string }>();
  const { can } = useAuth();
  const { data: call, error, reload } = useApi<ToolCallDetail>(apiPath`/v1/admin/tool-calls/${id}`);
  const [finding, setFinding] = useState<Finding | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  if (!call) return error ? <ErrorBanner error={error} title="Could not load the tool call" /> : <Loading />;
  const detail = (call.decision_detail ?? {}) as {
    policy?: { evidence?: EvidenceReport[] };
    sources?: Record<string, Source>;
    facts?: { values?: Values };
    confirmation?: Confirmation;
  };
  const evidence = detail.policy?.evidence ?? [];

  async function settle(note: string) {
    await api.post(apiPath`/v1/admin/tool-calls/${id}/reconcile`, { outcome: finding, note });
    setNotice(
      finding === "executed"
        ? "The call is recorded as executed."
        : "The call is recorded as having had no effect. The agent may send it again.",
    );
    reload();
  }

  return (
    <>
      <PageHeader
        title={`Tool call ${call.seq}`}
        meta={
          <>
            <span className="font-mono">{call.tool}</span>
            <DecisionBadge decision={call.decision} />
            <StateBadge state={call.status} />
            <span>· {fmtDateTime(call.created_at)}</span>
          </>
        }
      />
      <ErrorBanner error={error} title="Could not refresh the tool call" />
      {notice && <Notice tone="success">{notice}</Notice>}
      <div className="grid gap-4 xl:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
        <div className="space-y-4">
          {call.status === "unknown" && (
            <OpenOutcome call={call} onRefresh={reload} onSettle={can("tool_calls:reconcile") ? setFinding : undefined} />
          )}
          {call.reconciliation && (
            <Card title="How the outcome was settled">
              <KeyValues
                items={[
                  ["By", call.reconciliation.by === "system:lookup" ? "The gateway, by asking the resource" : (call.reconciliation.by ?? "–")],
                  ["When", fmtDateTime(call.reconciliation.at)],
                  ["The records show", call.reconciliation.note ?? "–"],
                ]}
              />
            </Card>
          )}
          <Card title="Decision">
            <KeyValues
              items={[
                ["Reason codes", <Chips key="r" items={call.reason_codes} />],
                ["Risk", <SeverityBadge key="s" severity={call.risk_level} />],
                ["Risk score", call.risk_score ?? "–"],
                ["Findings", `${call.findings_count} in the request, ${call.output_findings_count} in the output`],
                ["Policy version", call.policy_version ?? "–"],
                ["Resource answer", call.upstream_status != null ? `HTTP ${call.upstream_status}` : "–"],
                ["Error", call.error_code ? humanize(call.error_code) : "–"],
                ["Output", answerLabel(call)],
              ]}
            />
          </Card>
          {evidence.length > 0 && (
            <Card title="What the records confirmed">
              <Evidence reports={evidence} />
            </Card>
          )}
          {detail.sources && Object.keys(detail.sources).length > 0 && (
            <Card title="What the records said">
              <Sources sources={detail.sources} facts={detail.facts?.values} />
            </Card>
          )}
          {detail.confirmation && (
            <Card title="Right before it was to be sent">
              <LastLook found={detail.confirmation} />
            </Card>
          )}
          <Card title="Arguments">
            <p className="mb-2 text-xs text-ink-2">As stored: secrets and personal data are redacted before storage.</p>
            <JsonBlock value={call.arguments_redacted} label="Arguments (redacted)" />
          </Card>
          <Card title="Decision detail">
            <JsonBlock value={call.decision_detail} label="Policy and detection trace" />
          </Card>
        </div>
        <div className="space-y-4">
          <Card title="Context">
            <KeyValues
              items={[
                ["Agent", <TextLink key="a" href={`/agents/${call.agent_id}`}>{call.agent_slug ?? call.agent_id}</TextLink>],
                ["End user", call.user_subject ? <UntrustedText text={call.user_subject} label="Delegated user" /> : "–"],
                ["Resource", call.resource ? <Mono>{call.resource}</Mono> : "–"],
                ["Approval", call.approval_id ? <TextLink href={`/approvals?id=${call.approval_id}`}>{call.approval_id.slice(0, 8)}</TextLink> : "–"],
                ["Session", call.session_id ? <Mono>{call.session_id}</Mono> : "–"],
                ["API key", call.api_key_id ? <Mono>{call.api_key_id}</Mono> : "–"],
                ["Gateway overhead", fmtMs(call.gateway_latency_ms)],
                ["Tool latency", fmtMs(call.upstream_latency_ms)],
                ["Completed", fmtDateTime(call.completed_at)],
              ]}
            />
          </Card>
          <Card title="Integrity">
            <KeyValues
              items={[
                ["Operation hash", <Mono key="o" title="Approvals are bound to this exact operation">{call.operation_hash.slice(0, 24)}…</Mono>],
                ["Arguments SHA-256", <Mono key="a">{call.args_sha256.slice(0, 24)}…</Mono>],
                ["Output SHA-256", call.output_sha256 ? <Mono>{call.output_sha256.slice(0, 24)}…</Mono> : "–"],
                [
                  "Idempotency key SHA-256",
                  call.idempotency_key_sha256 ? (
                    <Mono title="A retry with the same key is answered from this call, never sent again">
                      {call.idempotency_key_sha256.slice(0, 24)}…
                    </Mono>
                  ) : (
                    "–"
                  ),
                ],
              ]}
            />
          </Card>
        </div>
      </div>
      <div className="mt-4">
        <Card title={`Security events (${call.events.length})`}>
          {call.events.length === 0 ? (
            <EmptyState>No security events were raised for this call.</EmptyState>
          ) : (
            <Table label="Events for this tool call" headers={["Severity", "Event", "Category", "Detector"]}>
              {call.events.map((e) => (
                <tr key={e.id}>
                  <Td>
                    <SeverityBadge severity={e.severity} />
                  </Td>
                  <Td>
                    <TextLink href={`/events/${e.id}`}>{e.title}</TextLink>
                  </Td>
                  <Td>{humanize(e.category)}</Td>
                  <Td className="font-mono text-xs">{e.detector ?? "–"}</Td>
                </tr>
              ))}
            </Table>
          )}
        </Card>
      </div>
      <ConfirmDialog
        open={finding !== null}
        title={finding === "not_executed" ? "Record that the call did not run?" : "Record that the call ran?"}
        confirmLabel="Record"
        variant={finding === "not_executed" ? "danger" : "primary"}
        reason={{ label: "What the resource's records show", minLength: 3, required: true }}
        onConfirm={settle}
        onClose={() => setFinding(null)}
      >
        {finding === "not_executed"
          ? "The agent may then send the operation again, with the same idempotency key and, while its time lasts, the same approval. Be sure that the resource has no record of this call: if it did run, the operation can happen twice."
          : "The operation is then no longer in doubt. Repeating it within the policy's time window still needs approval."}
      </ConfirmDialog>
    </>
  );
}
