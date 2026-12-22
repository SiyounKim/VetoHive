"use client";

import { useParams } from "next/navigation";
import { DecisionBadge, SeverityBadge, StateBadge } from "@/components/badges";
import { JsonBlock, UntrustedText } from "@/components/untrusted";
import { Card, Chips, EmptyState, ErrorBanner, KeyValues, Loading, Mono, PageHeader, Table, Td, TextLink } from "@/components/ui";
import { apiPath } from "@/lib/api";
import { useApi } from "@/lib/use-api";
import { fmtDateTime, fmtMs, humanize } from "@/lib/format";
import type { ToolCallDetail } from "@/lib/types";

export default function ToolCallDetailPage() {
  const { id } = useParams<{ id: string }>();
  const { data: call, error } = useApi<ToolCallDetail>(apiPath`/v1/admin/tool-calls/${id}`);

  if (error) return <ErrorBanner error={error} title="Could not load the tool call" />;
  if (!call) return <Loading />;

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
      <div className="grid gap-4 xl:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
        <div className="space-y-4">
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
                ["Output", call.output_quarantined ? "Quarantined (not returned to the agent as trusted content)" : "Returned"],
              ]}
            />
          </Card>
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
    </>
  );
}
