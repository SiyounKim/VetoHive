"use client";

import { useState } from "react";
import { useParams } from "next/navigation";
import { WorkloadsCard } from "@/components/agent-sign-in";
import { useAuth } from "@/components/auth";
import { DecisionBadge, StateBadge } from "@/components/badges";
import { ConfirmDialog } from "@/components/dialog";
import { Button, Card, Chips, EmptyState, ErrorBanner, KeyValues, Loading, Mono, Notice, PageHeader, Table, Td, TextLink } from "@/components/ui";
import { api, apiPath } from "@/lib/api";
import { useApi } from "@/lib/use-api";
import { boundTo, fmtDateTime, fmtInt, fmtRelative } from "@/lib/format";
import type { AgentDetail, AgentKey, AgentSessions, AgentWorkload, CarriedOver, Grant, ToolCall } from "@/lib/types";

type Pending =
  | { kind: "suspend" | "reactivate" }
  | { kind: "revoke-key"; key: AgentKey }
  | { kind: "revoke-workload"; workload: AgentWorkload }
  | { kind: "revoke-grant"; grant: Grant };

/** Why a call in a session that looks clean can still be held: labels outlive their session. */
function CarriedOverNote({ carried }: { carried: CarriedOver }) {
  if (carried.window_minutes === 0) {
    return <p className="mt-3 text-sm text-ink-2">The policy keeps labels in the session that raised them.</p>;
  }
  const items = [...carried.labels, ...carried.classifications.map((c) => ({ ...c, name: `${c.name} data` }))];
  const scope = carried.signed_sessions ? "all of this agent's sessions" : "every session this agent names itself";
  return (
    <div className="mt-3 text-sm text-ink-2">
      {items.length === 0 ? (
        <p>Nothing from earlier sessions counts in new ones now.</p>
      ) : (
        <>
          <p>Also counts in {scope}:</p>
          <ul className="mt-1 space-y-1">
            {items.map((item) => (
              <li key={item.name}>
                <Mono>{item.name}</Mono> until {fmtDateTime(item.until)}
              </li>
            ))}
          </ul>
        </>
      )}
    </div>
  );
}

export default function AgentDetailPage() {
  const { id } = useParams<{ id: string }>();
  const { can } = useAuth();
  const agent = useApi<AgentDetail>(apiPath`/v1/admin/agents/${id}`);
  const sessions = useApi<AgentSessions>(apiPath`/v1/admin/agents/${id}/sessions`, { limit: 20 });
  const calls = useApi<{ tool_calls: ToolCall[] }>(can("tool_calls:read") ? "/v1/admin/tool-calls" : null, { agent_id: id, limit: 15 });
  const [pending, setPending] = useState<Pending | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  async function perform(reason: string) {
    if (!pending || !agent.data) return;
    const a = agent.data;
    switch (pending.kind) {
      case "suspend":
        await api.post(apiPath`/v1/admin/agents/${a.id}/suspend`, { reason });
        setNotice(`${a.slug} is suspended: every tool call and LLM request it makes is denied.`);
        break;
      case "reactivate":
        await api.post(apiPath`/v1/admin/agents/${a.id}/reactivate`, { reason });
        setNotice(`${a.slug} is active again.`);
        break;
      case "revoke-key":
        await api.post(apiPath`/v1/admin/agents/${a.id}/keys/${pending.key.key_id}/revoke`, {});
        setNotice(`Key ${pending.key.key_id} revoked.`);
        break;
      case "revoke-workload":
        await api.post(apiPath`/v1/admin/agents/${a.id}/workloads/${pending.workload.workload_id}/revoke`, {});
        setNotice(`Workload ${pending.workload.workload_id} can no longer sign in.`);
        break;
      case "revoke-grant":
        await api.post(apiPath`/v1/admin/grants/${pending.grant.id}/revoke`, { reason });
        setNotice("Grant revoked.");
        break;
    }
    agent.reload();
  }

  if (agent.error) return <ErrorBanner error={agent.error} title="Could not load the agent" />;
  if (!agent.data) return <Loading />;
  const a = agent.data;
  const suspended = a.status === "suspended";

  return (
    <>
      <PageHeader
        title={a.slug}
        description={a.description || undefined}
        meta={
          <>
            <span>{a.name}</span>
            <StateBadge state={a.status} />
            {a.restricted_mode && <StateBadge state="restricted" label="Restricted mode" />}
          </>
        }
        actions={
          <>
            {!suspended && can("agents:suspend") && (
              <Button variant="danger" onClick={() => setPending({ kind: "suspend" })}>
                Suspend…
              </Button>
            )}
            {suspended && can("agents:reactivate") && (
              <Button variant="primary" onClick={() => setPending({ kind: "reactivate" })}>
                Reactivate…
              </Button>
            )}
          </>
        }
      />
      {notice && <Notice tone="success">{notice}</Notice>}
      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_minmax(0,2fr)]">
        <Card title="Configuration">
          <KeyValues
            items={[
              ["Environment", a.environment],
              ["Roles", <Chips key="r" items={a.roles} empty="no roles" />],
              ["Requires end-user context", a.requires_user_context ? "Yes" : "No"],
              ["An API key alone", a.static_keys_allowed ? "Is enough, unless the organization or whoever runs this installation says otherwise" : "Is not enough for this agent"],
              ["Restricted mode", a.restricted_mode ? "On: every write or irreversible operation needs approval" : "Off"],
              ["Rate limit", a.rate_limit_per_minute ? `${fmtInt(a.rate_limit_per_minute)} calls per minute` : "Tenant default"],
              ["Daily LLM token budget", a.daily_token_budget ? fmtInt(a.daily_token_budget) : "Policy default"],
              ["Labels", <Chips key="l" items={Object.entries(a.labels).map(([k, v]) => `${k}=${v}`)} empty="none" />],
              ["Status changed", a.status_changed_at ? `${fmtDateTime(a.status_changed_at)}${a.status_reason ? `: ${a.status_reason}` : ""}` : "–"],
              ["Registered", fmtDateTime(a.created_at)],
            ]}
          />
        </Card>
        <div className="space-y-4">
          <Card title="API keys">
            {a.keys.length === 0 ? (
              <EmptyState>No keys.</EmptyState>
            ) : (
              <Table label="API keys" headers={["Key", "Name", "Scopes", "Certificate", "State", "Last used", "Expires", ""]}>
                {a.keys.map((k) => (
                  <tr key={k.key_id}>
                    <Td>
                      <Mono>{k.key_id}</Mono>
                    </Td>
                    <Td>{k.name}</Td>
                    <Td>
                      <Chips items={k.scopes} />
                    </Td>
                    <Td className="break-all">{boundTo(k.certificate)}</Td>
                    <Td>
                      <StateBadge state={k.state} />
                    </Td>
                    <Td className="whitespace-nowrap text-ink-2">{fmtRelative(k.last_used_at)}</Td>
                    <Td className="whitespace-nowrap text-ink-2">{k.expires_at ? fmtDateTime(k.expires_at) : "never"}</Td>
                    <Td>
                      {k.state === "active" && can("keys:revoke") && (
                        <Button size="sm" variant="danger" onClick={() => setPending({ kind: "revoke-key", key: k })}>
                          Revoke…
                        </Button>
                      )}
                    </Td>
                  </tr>
                ))}
              </Table>
            )}
          </Card>
          <WorkloadsCard
            workloads={a.workloads}
            onRevoke={can("keys:revoke") ? (workload) => setPending({ kind: "revoke-workload", workload }) : undefined}
          />
          <Card title="Time-limited grants">
            {a.grants.length === 0 ? (
              <EmptyState>No grants. Grants add tools for a limited time on top of the agent&apos;s roles.</EmptyState>
            ) : (
              <Table label="Grants" headers={["Tools", "Resources", "Reason", "Granted by", "State", "Expires", ""]}>
                {a.grants.map((g) => (
                  <tr key={g.id}>
                    <Td>
                      <Chips items={g.tools} />
                    </Td>
                    <Td>
                      <Chips items={g.resources} />
                    </Td>
                    <Td>{g.reason}</Td>
                    <Td className="text-ink-2">{g.granted_by}</Td>
                    <Td>
                      <StateBadge state={g.state} />
                    </Td>
                    <Td className="whitespace-nowrap text-ink-2">{fmtDateTime(g.expires_at)}</Td>
                    <Td>
                      {g.state === "active" && can("grants:revoke") && (
                        <Button size="sm" variant="danger" onClick={() => setPending({ kind: "revoke-grant", grant: g })}>
                          Revoke…
                        </Button>
                      )}
                    </Td>
                  </tr>
                ))}
              </Table>
            )}
          </Card>
        </div>
      </div>
      <div className="mt-4 grid gap-4 xl:grid-cols-2">
        <Card title="Recent sessions">
          <ErrorBanner error={sessions.error} title="Could not load sessions" />
          {sessions.data && sessions.data.sessions.length === 0 && <EmptyState>No sessions yet.</EmptyState>}
          {sessions.data && sessions.data.sessions.length > 0 && (
            <Table label="Sessions" headers={["Session", "Labels", "Highest data class", "Calls", "Denied", "Last seen"]} numeric={[3, 4]}>
              {sessions.data.sessions.map((s) => (
                <tr key={s.id}>
                  <Td>
                    <Mono>{s.external_id ?? s.id.slice(0, 8)}</Mono>
                  </Td>
                  <Td>
                    <Chips items={s.labels} empty="clean" />
                  </Td>
                  <Td>{s.max_classification}</Td>
                  <Td numeric>{fmtInt(s.tool_call_count)}</Td>
                  <Td numeric>{fmtInt(s.denied_count)}</Td>
                  <Td className="whitespace-nowrap text-ink-2">{fmtRelative(s.last_seen_at)}</Td>
                </tr>
              ))}
            </Table>
          )}
          {sessions.data && sessions.data.sessions.length > 0 && <CarriedOverNote carried={sessions.data.carried_over} />}
        </Card>
        {calls.data && (
          <Card title="Recent tool calls" actions={<TextLink href={`/tool-calls?agent_id=${a.id}`}>All calls</TextLink>}>
            {calls.data.tool_calls.length === 0 ? (
              <EmptyState>No tool calls yet.</EmptyState>
            ) : (
              <Table label="Recent tool calls" headers={["#", "Tool", "Decision", "When"]} numeric={[0]}>
                {calls.data.tool_calls.map((c) => (
                  <tr key={c.id}>
                    <Td numeric>
                      <TextLink href={`/tool-calls/${c.id}`}>{c.seq}</TextLink>
                    </Td>
                    <Td className="font-mono text-xs">{c.tool}</Td>
                    <Td>
                      <DecisionBadge decision={c.decision} />
                    </Td>
                    <Td className="whitespace-nowrap text-ink-2">{fmtRelative(c.created_at)}</Td>
                  </tr>
                ))}
              </Table>
            )}
          </Card>
        )}
      </div>
      <ConfirmDialog
        open={pending !== null}
        title={
          pending?.kind === "suspend"
            ? `Suspend ${a.slug}?`
            : pending?.kind === "reactivate"
              ? `Reactivate ${a.slug}?`
              : pending?.kind === "revoke-key"
                ? `Revoke key ${pending.key.key_id}?`
                : pending?.kind === "revoke-workload"
                  ? `Revoke workload ${pending.workload.workload_id}?`
                  : "Revoke this grant?"
        }
        confirmLabel={pending?.kind === "reactivate" ? "Reactivate" : pending?.kind === "suspend" ? "Suspend" : "Revoke"}
        variant={pending?.kind === "reactivate" ? "primary" : "danger"}
        reason={
          pending?.kind === "revoke-key" || pending?.kind === "revoke-workload"
            ? undefined
            : { label: "Reason", minLength: 3, required: true }
        }
        onConfirm={perform}
        onClose={() => setPending(null)}
      >
        {pending?.kind === "suspend" && "The gateway denies every tool call and LLM request from this agent until it is reactivated. Its pending approvals are cancelled."}
        {pending?.kind === "reactivate" && "Only reactivate once the cause of the suspension is understood."}
        {pending?.kind === "revoke-key" && "Requests signed with this key are rejected immediately. This cannot be undone."}
        {pending?.kind === "revoke-workload" &&
          "Its tokens are refused immediately, also those that have not expired. The workload can be registered again."}
        {pending?.kind === "revoke-grant" && "The extra tools stop working for this agent immediately."}
      </ConfirmDialog>
    </>
  );
}
