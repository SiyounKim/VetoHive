"use client";

import { useState } from "react";
import { useAuth } from "@/components/auth";
import { useShell } from "@/components/shell";
import { StatusBadge } from "@/components/badges";
import { ConfirmDialog } from "@/components/dialog";
import { Button, Card, ErrorBanner, KeyValues, Loading, Notice, PageHeader } from "@/components/ui";
import { api } from "@/lib/api";
import { useApi } from "@/lib/use-api";
import { fmtDateTime } from "@/lib/format";
import type { Tenant } from "@/lib/types";

export default function TenantPage() {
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
