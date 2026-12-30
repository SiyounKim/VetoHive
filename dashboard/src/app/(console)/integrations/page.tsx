"use client";

import { useState } from "react";
import { useAuth } from "@/components/auth";
import { StateBadge, StatusBadge } from "@/components/badges";
import { ConfirmDialog } from "@/components/dialog";
import { Button, Card, Chips, EmptyState, ErrorBanner, KeyValues, Loading, Mono, Notice, PageHeader, Refetch, Table, Td, TextLink } from "@/components/ui";
import { api, apiPath } from "@/lib/api";
import { fmtInt, fmtRelative, humanize } from "@/lib/format";
import { credentialState, type Integration, type ShownBy, type StoredCredential, type Template } from "@/lib/integrations";
import { useApi } from "@/lib/use-api";

const ANSWERS: Record<string, string> = {
  found: "found",
  not_found: "no such record",
  stale: "not from now",
  unverified: "not proven to be theirs",
  unavailable: "no usable answer",
};

const OF_NOW: Record<ShownBy, string> = {
  nonce: "The value of each question, repeated",
  number: "A new number on each answer",
  name: "Its name",
};

function Credential({ credential, host }: { credential: StoredCredential | null; host: string | null }) {
  if (!credential) return <span className="text-ink-2">None</span>;
  const state = credentialState(credential, host);
  return (
    <span className="flex flex-wrap items-center gap-1.5">
      <Mono>{credential.name}</Mono>
      <StatusBadge tone={state.ok ? "good" : "critical"} label={state.text} />
    </span>
  );
}

function IntegrationCard({ integration, onSwitch }: { integration: Integration; onSwitch?: () => void }) {
  const { tool, enabled, workflows, outdated, acts_through, sources, problem } = integration;
  return (
    <Card
      title={<span className="font-mono">{tool}</span>}
      actions={
        <>
          <StateBadge state={enabled ? "active" : "disabled"} label={enabled ? "Switched on" : "Switched off"} />
          {onSwitch && (
            <Button size="sm" onClick={onSwitch}>
              {enabled ? "Switch off…" : "Switch on…"}
            </Button>
          )}
        </>
      }
    >
      {problem && (
        <p role="alert" className="mb-4 rounded-md border border-line bg-danger-wash px-3 py-2 text-sm text-ink">
          <strong className="font-semibold text-danger">The gateway refuses every call of this tool: </strong>
          {problem}
        </p>
      )}
      {outdated.length > 0 && (
        <div role="alert" className="mb-4 rounded-md border border-line px-3 py-2 text-sm text-ink">
          <StatusBadge tone="warning" label="A person decides on every call that is not refused" />
          <p className="mt-1">
            The workflow <Mono>{outdated.join(", ")}</Mono> takes a support ticket&apos;s word for who authorized it. A ticket authorizes nothing: whoever can
            write tickets could note an approval on one. Set it up again below with the records of your financial authority.
          </p>
        </div>
      )}
      <KeyValues
        items={[
          [
            "Decided by",
            workflows.length ? (
              <Chips items={workflows} />
            ) : (
              <StatusBadge tone="warning" label="No workflow in the active policy asks what these records say" />
            ),
          ],
          [
            "Carried out",
            acts_through ? (
              <span className="flex flex-wrap items-center gap-2">
                at {acts_through.host ?? "–"}, with <Credential credential={acts_through.credential} host={acts_through.host} />
              </span>
            ) : (
              "By your own runtime. The gateway only decides"
            ),
          ],
        ]}
      />
      {sources.length > 0 && (
        <div className="mt-4">
          <Table label={`Records for ${tool}`} headers={["Records", "From", "Read with", "Shown to be of now by", "Answers in 24 h"]}>
            {sources.map((s) => (
              <tr key={s.kind}>
                <Td>
                  {humanize(s.kind)}
                  <span className="block text-xs text-ink-2">
                    named by <span className="font-mono">{s.argument}</span>
                  </span>
                </Td>
                <Td>
                  {s.title}
                  <span className="block text-xs text-ink-2">{s.host}</span>
                </Td>
                <Td>
                  {s.credentials.length ? s.credentials.map((c) => <Credential key={c.name} credential={c} host={s.host} />) : "Nothing"}
                  {s.keys?.map((k) => (
                    <span key={k.kid} className="mt-1 block text-xs text-ink-2" title={`SHA-256 thumbprint of the key: ${k.thumbprint}`}>
                      counts if signed with <span className="font-mono text-ink">{k.kid}</span>
                    </span>
                  ))}
                </Td>
                <Td>{s.shown_by ? OF_NOW[s.shown_by] : <span className="font-medium text-danger">Nothing but a date, so a person decides</span>}</Td>
                <Td>
                  {Object.keys(s.last_24h).length === 0
                    ? "Not asked"
                    : Object.entries(s.last_24h).map(([answer, count]) => (
                        <span key={answer} className={answer === "found" || answer === "not_found" ? "block" : "block font-medium text-danger"}>
                          {fmtInt(count)} {ANSWERS[answer] ?? humanize(answer)}
                        </span>
                      ))}
                  {s.last_at && <span className="block text-xs text-ink-2">last {fmtRelative(s.last_at)}</span>}
                </Td>
              </tr>
            ))}
          </Table>
        </div>
      )}
    </Card>
  );
}

export default function IntegrationsPage() {
  const { can } = useAuth();
  const { data, error, loading, reload } = useApi<{ integrations: Integration[] }>("/v1/admin/integrations", undefined, { refreshMs: 30_000 });
  const templates = useApi<{ templates: Template[] }>("/v1/admin/integrations/templates");
  const [switching, setSwitching] = useState<Integration | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  async function confirm() {
    if (!switching) return;
    const { tool, enabled } = switching;
    await api.patch(apiPath`/v1/admin/tools/${tool}`, { enabled: !enabled });
    setNotice(enabled ? `${tool} is switched off.` : `${tool} is switched on.`);
    reload();
  }

  return (
    <>
      <PageHeader
        title="Integrations"
        description="Tools that are decided on with your own records: what your payment provider, support desk or CRM says, not what an agent says. None of these authorizes anything. Only your financial authority can, in a signed statement, or a person."
      />
      {notice && <Notice tone="success">{notice}</Notice>}
      <ErrorBanner error={error} title="Could not load the integrations" />
      {!data ? (
        !error && <Loading />
      ) : data.integrations.length === 0 ? (
        <Card>
          <EmptyState>No tool is decided on with records of your systems yet.</EmptyState>
        </Card>
      ) : (
        <Refetch loading={loading}>
          <div className="space-y-4">
            {data.integrations.map((i) => (
              <IntegrationCard key={i.tool} integration={i} onSwitch={can("tools:write") ? () => setSwitching(i) : undefined} />
            ))}
          </div>
        </Refetch>
      )}
      <h2 className="mb-3 mt-8 text-base font-semibold text-ink">Ready-made workflows</h2>
      <ErrorBanner error={templates.error} title="Could not load the workflows" />
      <div className="grid gap-4 lg:grid-cols-2">
        {(templates.data?.templates ?? []).map((t) => (
          <Card key={t.id} title={t.title}>
            <p className="text-sm text-ink">{t.description}</p>
            <p className="mt-3 text-sm">
              {can("policies:simulate") ? (
                <TextLink href={`/integrations/${t.id}`}>Set up {t.title.toLowerCase()}</TextLink>
              ) : (
                <span className="text-ink-2">An administrator can set it up.</span>
              )}
            </p>
          </Card>
        ))}
      </div>
      <ConfirmDialog
        open={switching !== null}
        title={switching?.enabled ? `Switch ${switching.tool} off?` : `Switch ${switching?.tool ?? ""} on?`}
        confirmLabel={switching?.enabled ? "Switch off" : "Switch on"}
        variant={switching?.enabled ? "danger" : "primary"}
        onConfirm={confirm}
        onClose={() => setSwitching(null)}
      >
        {switching?.enabled
          ? "The gateway refuses every call of it from now on, approved ones that have not run included."
          : switching && !switching.workflows.length
            ? "No workflow in the active policy asks what its records say. Activate the policy that you saved with it first."
            : "Agents that the active policy lets call this tool can do so from now on. The policy decides on every call."}
      </ConfirmDialog>
    </>
  );
}
