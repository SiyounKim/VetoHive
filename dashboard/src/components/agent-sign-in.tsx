"use client";

import { useState } from "react";
import { useAuth } from "@/components/auth";
import { StateBadge, StatusBadge } from "@/components/badges";
import { ConfirmDialog } from "@/components/dialog";
import { Button, Card, Chips, EmptyState, ErrorBanner, KeyValues, Mono, Table, Td } from "@/components/ui";
import { api, apiPath } from "@/lib/api";
import { boundTo, fmtCount, fmtInt, fmtRelative } from "@/lib/format";
import type { AgentWorkload, IdentityIssuer, IdentityIssuers, Tenant } from "@/lib/types";
import { useApi } from "@/lib/use-api";

/** The workloads that sign in as an agent with the tokens of their platform (ADR-0022). */
export function WorkloadsCard({ workloads, onRevoke }: { workloads: AgentWorkload[]; onRevoke?: (w: AgentWorkload) => void }) {
  return (
    <Card title="Workloads">
      {workloads.length === 0 ? (
        <EmptyState>None. A workload signs in with a short-lived token of its platform, and stores no key.</EmptyState>
      ) : (
        <Table label="Workloads" headers={["Workload", "Subject", "Issuer", "Certificate", "State", "Last used", ""]}>
          {workloads.map((w) => (
            <tr key={w.workload_id}>
              <Td>
                <Mono>{w.workload_id}</Mono>
                {w.name && <div className="text-xs text-ink-2">{w.name}</div>}
              </Td>
              <Td className="break-all">
                <Mono>{w.subject}</Mono>
                <div className="mt-1">
                  <Chips items={w.scopes} />
                </div>
              </Td>
              <Td>{w.issuer_name}</Td>
              <Td className="break-all">{boundTo(w.certificate)}</Td>
              <Td>
                <StateBadge state={w.state} label={w.state === "issuer_off" ? "Issuer switched off" : undefined} />
              </Td>
              <Td className="whitespace-nowrap text-ink-2">{fmtRelative(w.last_used_at)}</Td>
              <Td>
                {w.state !== "revoked" && onRevoke && (
                  <Button size="sm" variant="danger" onClick={() => onRevoke(w)}>
                    Revoke…
                  </Button>
                )}
              </Td>
            </tr>
          ))}
        </Table>
      )}
    </Card>
  );
}

type Pending = { kind: "static-keys" } | { kind: "issuer"; issuer: IdentityIssuer };

/** How agents may show who they are: with a key alone or not, and with whose tokens. */
export function AgentSignIn({ tenant, onChanged }: { tenant: Tenant; onChanged: (message: string) => void }) {
  const { can } = useAuth();
  const { data, error, reload } = useApi<IdentityIssuers>(can("agents:read") ? "/v1/admin/identity-issuers" : null);
  const [pending, setPending] = useState<Pending | null>(null);
  const forbidden = !tenant.static_keys_allowed_by_operator;
  const allowed = tenant.static_keys_allowed && !forbidden;

  async function confirmed() {
    if (pending?.kind === "issuer") {
      const { id, name, enabled } = pending.issuer;
      await api.patch(apiPath`/v1/admin/identity-issuers/${id}`, { enabled: !enabled });
      reload();
      onChanged(enabled ? `Tokens of ${name} are no longer accepted.` : `Tokens of ${name} are accepted again.`);
      return;
    }
    const result = await api.put<{ static_keys_allowed: boolean; keys_refused: number }>("/v1/admin/tenant/static-keys", {
      allowed: !allowed,
    });
    onChanged(
      result.static_keys_allowed
        ? "An API key alone is enough again."
        : `An API key alone is no longer enough. ${fmtCount(result.keys_refused, "key")} stopped working.`,
    );
  }

  const issuer = pending?.kind === "issuer" ? pending.issuer : null;
  return (
    <Card
      title="Agent sign-in"
      className="xl:col-span-2"
      actions={
        can("tenant:manage") &&
        !forbidden && (
          <Button variant={allowed ? "primary" : "danger"} onClick={() => setPending({ kind: "static-keys" })}>
            {allowed ? "Stop accepting keys alone…" : "Accept keys alone…"}
          </Button>
        )
      }
    >
      <KeyValues
        items={[
          [
            "An API key alone",
            allowed ? (
              <StatusBadge key="on" tone="neutral" label="Is enough" />
            ) : (
              <StatusBadge key="off" tone="good" label="Is not enough" />
            ),
          ],
          ["Tokens have to be meant for", data ? <Mono key="a">{data.audience}</Mono> : "–"],
        ]}
      />
      {forbidden && (
        <p className="mt-3 text-sm">Whoever runs this installation accepts no API key alone, for any organization.</p>
      )}
      <p className="mt-3 text-sm text-ink-2">
        A stolen API key works for anybody. One that is bound to a client certificate does not, and neither do the short-lived
        tokens that a platform gives its workloads. Whoever controls an issuer can be every agent that is registered with it.
      </p>
      <ErrorBanner error={error} title="Could not load the issuers" />
      {data && data.issuers.length > 0 && (
        <div className="mt-3">
          <Table label="Issuers of agents' tokens" headers={["Issuer", "Keys", "Longest token", "Workloads", "State", ""]} numeric={[2, 3]}>
            {data.issuers.map((i) => (
              <tr key={i.id}>
                <Td className="break-all">
                  <div className="font-medium">{i.name}</div>
                  <Mono>{i.issuer}</Mono>
                </Td>
                <Td className="break-all">{i.jwks_url ? <Mono>{i.jwks_url}</Mono> : "Given by an administrator"}</Td>
                <Td numeric>{fmtInt(i.max_lifetime_minutes)} min</Td>
                <Td numeric>{fmtInt(i.workloads)}</Td>
                <Td>
                  <StatusBadge tone={i.enabled ? "good" : "neutral"} label={i.enabled ? "Accepted" : "Switched off"} />
                </Td>
                <Td>
                  {can("identity:write") && (
                    <Button size="sm" variant={i.enabled ? "danger" : "primary"} onClick={() => setPending({ kind: "issuer", issuer: i })}>
                      {i.enabled ? "Switch off…" : "Accept again…"}
                    </Button>
                  )}
                </Td>
              </tr>
            ))}
          </Table>
        </div>
      )}
      <ConfirmDialog
        open={pending !== null}
        title={
          issuer
            ? issuer.enabled
              ? `Stop accepting tokens of ${issuer.name}?`
              : `Accept tokens of ${issuer.name} again?`
            : allowed
              ? "Stop accepting API keys alone?"
              : "Accept API keys alone again?"
        }
        confirmLabel={(issuer ? issuer.enabled : allowed) ? "Stop accepting" : "Accept"}
        variant={(issuer ? issuer.enabled : !allowed) ? "danger" : "primary"}
        onConfirm={confirmed}
        onClose={() => setPending(null)}
      >
        {issuer
          ? issuer.enabled
            ? `${fmtCount(issuer.workloads, "workload")} can no longer sign in, at once, also with tokens that have not expired.`
            : `${fmtCount(issuer.workloads, "workload")} can sign in again.`
          : allowed
            ? "Agents whose key is not bound to a client certificate are refused at once. Give them a bound key or register their workload first."
            : "Whoever has a copy of an agent's key can use it. Security analysts see an event for this change."}
      </ConfirmDialog>
    </Card>
  );
}
