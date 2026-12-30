"use client";

import { useState, type FormEvent } from "react";
import { AgentSignIn } from "@/components/agent-sign-in";
import { useAuth } from "@/components/auth";
import { useShell } from "@/components/shell";
import { StatusBadge } from "@/components/badges";
import { ConfirmDialog } from "@/components/dialog";
import { SsoSettingsCard } from "@/components/sso-settings";
import { Button, Card, ErrorBanner, Input, KeyValues, Loading, Notice, PageHeader, Table, Td, TextLink } from "@/components/ui";
import { api } from "@/lib/api";
import { useApi } from "@/lib/use-api";
import { fmtDateTime, fmtInt } from "@/lib/format";
import { ACCOUNT_PATH } from "@/lib/account";
import { RETENTION_KINDS, type Retention, type RetentionKind, type RetentionWindows, type Tenant } from "@/lib/types";

const RETENTION_LABELS: Record<RetentionKind, [string, string]> = {
  decisions: ["Tool-call decisions", "Tool calls, approvals, and agent sessions that hold no security state"],
  events: ["Security events", "Except the events of incidents that are still kept"],
  incidents: ["Closed incidents", "Resolved and closed incidents, with their timeline and response actions"],
  llm_requests: ["LLM request records", "One record per request through the LLM proxy"],
  usage: ["Daily usage", "Token and cost counters per agent and day"],
  audit: ["Audit log", "Oldest entries first; a checkpoint keeps the chain verifiable"],
  sign_ins: ["Ended sign-ins", "Dashboard sessions that expired or were revoked"],
  shadow: ["Shadow evaluations", "Reports on past refunds, with their lines"],
};

function MfaRequirement({ required, onChanged }: { required: boolean; onChanged: (message: string) => void }) {
  const { user, can } = useAuth();
  const [confirm, setConfirm] = useState(false);
  const canManage = can("tenant:manage");
  const ownFactorMissing = !required && !user.mfa.verified;

  return (
    <Card
      title="Two-factor authentication"
      actions={
        canManage && (
          <Button variant={required ? "danger" : "primary"} disabled={ownFactorMissing} onClick={() => setConfirm(true)}>
            {required ? "Stop requiring…" : "Require for everyone…"}
          </Button>
        )
      }
    >
      <KeyValues
        items={[
          [
            "Requirement",
            required ? (
              <StatusBadge key="on" tone="good" label="Required for every user" />
            ) : (
              <StatusBadge key="off" tone="neutral" label="Optional" />
            ),
          ],
        ]}
      />
      <p className="mt-3 text-sm text-ink-2">
        When required, a session without a second factor can only set one up: every other request is refused until it has. An
        administrator can reset the factor of a user who lost their device.
      </p>
      {canManage && ownFactorMissing && (
        <p className="mt-2 text-sm text-ink">
          Turn on two-factor authentication for your own account first: <TextLink href={ACCOUNT_PATH}>Account security</TextLink>.
        </p>
      )}
      <ConfirmDialog
        open={confirm}
        title={required ? "Stop requiring two-factor authentication?" : "Require two-factor authentication?"}
        confirmLabel={required ? "Stop requiring" : "Require"}
        variant={required ? "danger" : "primary"}
        onConfirm={async () => {
          const result = await api.put<{ mfa_required: boolean; users_without_mfa: number }>("/v1/admin/tenant/mfa", {
            required: !required,
          });
          const n = result.users_without_mfa;
          onChanged(
            result.mfa_required
              ? `Two-factor authentication is required. ${n} active user${n === 1 ? " has" : "s have"} no second factor yet and must set one up.`
              : "Two-factor authentication is optional again.",
          );
        }}
        onClose={() => setConfirm(false)}
      >
        {required
          ? "Users without a second factor can use the console again. Security analysts see an event for this change."
          : "Users without a second factor, including those signed in now, can only set one up until they have."}
      </ConfirmDialog>
    </Card>
  );
}

function RetentionCard() {
  const { can } = useAuth();
  const { data, error, reload } = useApi<Retention>("/v1/admin/retention");
  const [draft, setDraft] = useState<RetentionWindows | null>(null);
  const [busy, setBusy] = useState(false);
  const [saveError, setSaveError] = useState<unknown>(null);
  const [notice, setNotice] = useState<string | null>(null);

  if (error) return <ErrorBanner error={error} title="Could not load the retention settings" />;
  if (!data) return <Loading />;
  const editing = draft !== null;

  async function save(event: FormEvent) {
    event.preventDefault();
    if (!draft || !data) return;
    setBusy(true);
    setSaveError(null);
    try {
      await api.put<Retention>("/v1/admin/retention", draft);
      const shorter = RETENTION_KINDS.filter((k) => draft[`${k}_days`] < data.windows[`${k}_days`]);
      setNotice(
        shorter.length
          ? `Saved. Records older than the shorter windows (${shorter.map((k) => RETENTION_LABELS[k][0].toLowerCase()).join(", ")}) are deleted at the next pruning run.`
          : "Saved.",
      );
      setDraft(null);
      reload();
    } catch (err) {
      setSaveError(err);
    } finally {
      setBusy(false);
    }
  }

  const deleted = data.last_pruned ? Object.values(data.last_pruned.deleted).reduce((a, b) => a + b, 0) : 0;
  return (
    <Card
      title="Data retention"
      className="xl:col-span-2"
      actions={
        can("tenant:manage") &&
        !editing && (
          <Button onClick={() => setDraft({ ...data.windows })}>Change…</Button>
        )
      }
    >
      {notice && <Notice tone="success">{notice}</Notice>}
      <form onSubmit={save}>
        <Table label="Retention windows" headers={["Records", "Kept for (days)", "Default", "Allowed"]} numeric={[1, 2]}>
          {RETENTION_KINDS.map((kind) => {
            const key = `${kind}_days` as const;
            const [label, help] = RETENTION_LABELS[kind];
            const bounds = data.bounds[key];
            return (
              <tr key={kind}>
                <Td>
                  <div className="font-medium">{label}</div>
                  <div className="text-xs text-ink-2">{help}</div>
                </Td>
                <Td numeric>
                  {editing ? (
                    <Input
                      type="number"
                      aria-label={`${label}: days kept`}
                      className="w-24 text-right"
                      required
                      min={bounds.min}
                      max={bounds.max}
                      value={draft[key]}
                      onChange={(e) => setDraft({ ...draft, [key]: Number(e.target.value) })}
                    />
                  ) : (
                    fmtInt(data.windows[key])
                  )}
                </Td>
                <Td numeric className="text-ink-2">
                  {fmtInt(data.defaults[key])}
                </Td>
                <Td className="whitespace-nowrap text-ink-2">
                  {fmtInt(bounds.min)}–{fmtInt(bounds.max)}
                </Td>
              </tr>
            );
          })}
        </Table>
        {editing && (
          <div className="mt-3 flex flex-col gap-3">
            <ErrorBanner error={saveError} title="Not saved" />
            <div className="flex gap-2">
              <Button type="submit" variant="primary" disabled={busy}>
                {busy ? "Saving…" : "Save windows"}
              </Button>
              <Button type="button" onClick={() => setDraft(null)} disabled={busy}>
                Cancel
              </Button>
            </div>
          </div>
        )}
      </form>
      <p className="mt-3 text-sm text-ink-2">
        {data.last_pruned
          ? `Last pruning run ${fmtDateTime(data.last_pruned.at)}: ${fmtInt(deleted)} record${deleted === 1 ? "" : "s"} deleted (audit entry ${data.last_pruned.audit_seq}).`
          : "No pruning run has deleted anything yet."}{" "}
        Operators run <code className="font-mono text-xs">honeybee prune</code> on a schedule; it deletes records older than these
        windows and records what it deleted in the audit log.
      </p>
    </Card>
  );
}

/** What an organization can set that has no agents: who gets in, and how long its evaluations are kept. */
function EvaluationTenant() {
  const { user, can, refresh } = useAuth();
  const [notice, setNotice] = useState<string | null>(null);
  return (
    <>
      <PageHeader title="Tenant" description="Settings of an organization that only evaluates." />
      {notice && <Notice tone="success">{notice}</Notice>}
      <div className="grid gap-4 xl:grid-cols-2">
        <MfaRequirement
          required={user.mfa.required}
          onChanged={(message) => {
            setNotice(message);
            void refresh();
          }}
        />
        {can("audit:read") && <RetentionCard />}
      </div>
    </>
  );
}

export default function TenantPage() {
  const { user } = useAuth();
  return user.evaluation_only ? <EvaluationTenant /> : <OperatingTenant />;
}

function OperatingTenant() {
  const { can } = useAuth();
  const { refreshTenant, refreshApprovals } = useShell();
  const { data, error, reload } = useApi<Tenant>("/v1/admin/tenant");
  const [confirm, setConfirm] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  if (error) return <ErrorBanner error={error} title="Could not load the tenant" />;
  if (!data) return <Loading />;
  const engaged = data.kill_switch;

  return (
    <>
      <PageHeader title="Tenant" description="Organization settings and the emergency stop." />
      {notice && <Notice tone="success">{notice}</Notice>}
      <div className="grid gap-4 xl:grid-cols-2">
        <Card
          title="Kill switch"
          actions={
            can("tenant:kill_switch") && (
              <Button variant={engaged ? "primary" : "danger"} onClick={() => setConfirm(true)}>
                {engaged ? "Release kill switch…" : "Engage kill switch…"}
              </Button>
            )
          }
        >
          <KeyValues
            items={[
              ["State", engaged ? <StatusBadge key="on" tone="critical" label="Engaged: all agent actions denied" /> : <StatusBadge key="off" tone="good" label="Not engaged" />],
              ["Reason", data.kill_switch_reason ?? "–"],
              ["Changed", fmtDateTime(data.kill_switch_changed_at)],
            ]}
          />
          <p className="mt-3 text-sm text-ink-2">
            While engaged, the gateway denies every tool call and LLM request of every agent in this tenant, and pending approvals
            are cancelled. It fails closed: nothing is executed until it is released.
          </p>
        </Card>
        <Card title="Organization">
          <KeyValues
            items={[
              ["Name", data.name],
              ["Identifier", data.slug],
              ["Plan", data.plan],
              ["Status", data.status],
              ["End-user delegation", data.delegation_configured ? "Configured (HS256 signing secret set)" : "Not configured"],
            ]}
          />
        </Card>
        <MfaRequirement
          required={data.mfa_required}
          onChanged={(message) => {
            setNotice(message);
            reload();
          }}
        />
        <SsoSettingsCard onChanged={setNotice} />
        <AgentSignIn
          tenant={data}
          onChanged={(message) => {
            setNotice(message);
            reload();
          }}
        />
        {can("audit:read") && <RetentionCard />}
      </div>
      <ConfirmDialog
        open={confirm}
        title={engaged ? "Release the kill switch?" : "Engage the kill switch?"}
        confirmLabel={engaged ? "Release" : "Engage"}
        variant={engaged ? "primary" : "danger"}
        reason={{ label: "Reason", minLength: 3, required: true }}
        onConfirm={async (reason) => {
          const result = await api.post<{ kill_switch: boolean; approvals_cancelled: number }>("/v1/admin/tenant/kill-switch", {
            enabled: !engaged,
            reason,
          });
          setNotice(
            result.kill_switch
              ? `Kill switch engaged. ${result.approvals_cancelled} pending approval${result.approvals_cancelled === 1 ? " was" : "s were"} cancelled.`
              : "Kill switch released. Agents are governed by the active policy again.",
          );
          reload();
          refreshTenant();
          refreshApprovals();
        }}
        onClose={() => setConfirm(false)}
      >
        {engaged
          ? "Agents resume under the active policy as soon as you confirm."
          : "Every agent in this tenant stops acting immediately: all tool calls and LLM requests are denied."}
      </ConfirmDialog>
    </>
  );
}
