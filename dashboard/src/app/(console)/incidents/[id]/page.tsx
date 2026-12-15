"use client";

import { useState, type FormEvent } from "react";
import { useParams } from "next/navigation";
import { useAuth } from "@/components/auth";
import { SeverityBadge, StateBadge } from "@/components/badges";
import { ConfirmDialog } from "@/components/dialog";
import { JsonBlock } from "@/components/untrusted";
import { Button, Card, EmptyState, ErrorBanner, Field, KeyValues, Loading, Mono, Notice, PageHeader, Table, Td, Textarea, TextLink } from "@/components/ui";
import { api, apiPath } from "@/lib/api";
import { useApi } from "@/lib/use-api";
import { fmtDateTime, humanize } from "@/lib/format";
import type { IncidentDetail, IncidentStatus, ResponseAction } from "@/lib/types";

// Mirrors the API's allowed transitions (backend/src/honeybee/api/incidents.py); the API enforces them.
const TRANSITIONS: Record<IncidentStatus, IncidentStatus[]> = {
  open: ["investigating", "contained", "resolved", "closed"],
  investigating: ["contained", "resolved", "closed"],
  contained: ["investigating", "resolved", "closed"],
  resolved: ["investigating", "closed"],
  closed: [],
};

type Pending = { kind: "status"; to: IncidentStatus } | { kind: "action"; action: ResponseAction; approve: boolean };

export default function IncidentDetailPage() {
  const { id } = useParams<{ id: string }>();
  const { can } = useAuth();
  const incident = useApi<IncidentDetail>(apiPath`/v1/admin/incidents/${id}`, undefined, { refreshMs: 30_000 });
  const [pending, setPending] = useState<Pending | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [note, setNote] = useState("");
  const [noteBusy, setNoteBusy] = useState(false);
  const [noteError, setNoteError] = useState<unknown>(null);

  async function perform(text: string) {
    if (!pending || !incident.data) return;
    if (pending.kind === "status") {
      await api.patch(apiPath`/v1/admin/incidents/${incident.data.id}`, { status: pending.to, note: text });
      setNotice(`Incident moved to ${humanize(pending.to).toLowerCase()}.`);
    } else {
      const result = await api.post<ResponseAction>(apiPath`/v1/admin/response-actions/${pending.action.id}/decision`, {
        approve: pending.approve,
        note: text,
      });
      setNotice(`Response action ${humanize(result.action).toLowerCase()}: ${humanize(result.status).toLowerCase()}.`);
    }
    incident.reload();
  }

  async function addNote(e: FormEvent) {
    e.preventDefault();
    if (!incident.data || !note.trim()) return;
    setNoteBusy(true);
    setNoteError(null);
    try {
      await api.post(apiPath`/v1/admin/incidents/${incident.data.id}/notes`, { message: note.trim() });
      setNote("");
      incident.reload();
    } catch (err) {
      setNoteError(err);
    } finally {
      setNoteBusy(false);
    }
  }

  if (incident.error && !incident.data) return <ErrorBanner error={incident.error} title="Could not load the incident" />;
  if (!incident.data) return <Loading />;
  const i = incident.data;
  const canWrite = can("incidents:write");

  return (
    <>
      <PageHeader
        title={`#${i.number} ${i.title}`}
        docTitle={`Incident ${i.number}`}
        meta={
          <>
            <SeverityBadge severity={i.severity} />
            <StateBadge state={i.status} />
            <span>opened {fmtDateTime(i.created_at)}</span>
            {i.resolved_at && <span>· resolved {fmtDateTime(i.resolved_at)}</span>}
          </>
        }
        actions={
          canWrite &&
          TRANSITIONS[i.status].map((to) => (
            <Button key={to} size="sm" onClick={() => setPending({ kind: "status", to })}>
              Mark {humanize(to).toLowerCase()}…
            </Button>
          ))
        }
      />
      {notice && <Notice tone="success">{notice}</Notice>}
      <div className="grid gap-4 xl:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
        <div className="space-y-4">
          <Card title="Response actions">
            {i.response_actions.length === 0 ? (
              <EmptyState>No response actions.</EmptyState>
            ) : (
              <Table label="Response actions" headers={["Action", "Target", "Status", "Reason", "Proposed", ""]}>
                {i.response_actions.map((a) => (
                  <tr key={a.id}>
                    <Td>
                      {humanize(a.action)}
                      {a.automatic && <div className="text-xs text-ink-2">automatic</div>}
                    </Td>
                    <Td>{a.target_agent_id ? <TextLink href={`/agents/${a.target_agent_id}`}>{a.target_agent_id.slice(0, 8)}</TextLink> : "–"}</Td>
                    <Td>
                      <StateBadge state={a.status} />
                    </Td>
                    <Td className="max-w-md">{a.reason}</Td>
                    <Td className="whitespace-nowrap text-ink-2">{fmtDateTime(a.proposed_at)}</Td>
                    <Td>
                      {a.status === "proposed" && can("response:decide") && (
                        <span className="flex gap-1">
                          <Button size="sm" variant="primary" onClick={() => setPending({ kind: "action", action: a, approve: true })}>
                            Execute…
                          </Button>
                          <Button size="sm" onClick={() => setPending({ kind: "action", action: a, approve: false })}>
                            Reject…
                          </Button>
                        </span>
                      )}
                    </Td>
                  </tr>
                ))}
              </Table>
            )}
          </Card>
          <Card title={`Events (${i.events.length})`}>
            {i.events.length === 0 ? (
              <EmptyState>No linked events.</EmptyState>
            ) : (
              <Table label="Incident events" headers={["Time (UTC)", "Severity", "Event", "Detector"]}>
                {i.events.map((e) => (
                  <tr key={e.id}>
                    <Td className="whitespace-nowrap text-ink-2">{fmtDateTime(e.time)}</Td>
                    <Td>
                      <SeverityBadge severity={e.severity} />
                    </Td>
                    <Td>
                      <TextLink href={`/events/${e.id}`}>{e.title}</TextLink>
                    </Td>
                    <Td className="font-mono text-xs">{e.detector ?? "–"}</Td>
                  </tr>
                ))}
              </Table>
            )}
          </Card>
          <Card title="Evidence">
            <JsonBlock value={i.evidence} label="Evidence" />
          </Card>
        </div>
        <div className="space-y-4">
          <Card title="Summary">
            <KeyValues
              items={[
                ["Summary", i.summary || "–"],
                ["Agent", i.agent_id ? <TextLink href={`/agents/${i.agent_id}`}>{i.agent_id.slice(0, 8)}</TextLink> : "–"],
                ["Assignee", i.assignee_user_id ? <Mono>{i.assignee_user_id.slice(0, 8)}</Mono> : "Unassigned"],
                ["Events", i.event_count],
                ["Updated", fmtDateTime(i.updated_at)],
              ]}
            />
          </Card>
          <Card title="Timeline">
            {canWrite && (
              <form onSubmit={addNote} className="mb-4 flex flex-col gap-2">
                <Field label="Add a note">
                  <Textarea rows={2} maxLength={4000} value={note} onChange={(e) => setNote(e.target.value)} className="font-sans text-sm" />
                </Field>
                <ErrorBanner error={noteError} title="Could not add the note" />
                <Button type="submit" size="sm" disabled={noteBusy || !note.trim()}>
                  {noteBusy ? "Adding…" : "Add note"}
                </Button>
              </form>
            )}
            <ol className="space-y-3 border-l border-line pl-4">
              {[...i.timeline].reverse().map((t, n) => (
                <li key={n} className="text-sm">
                  <div className="text-xs text-ink-2">
                    {fmtDateTime(t.at)} · {humanize(t.kind)} · {t.actor_type}:{t.actor_id}
                  </div>
                  <div className="whitespace-pre-wrap text-ink">{t.message}</div>
                </li>
              ))}
            </ol>
          </Card>
        </div>
      </div>
      <ConfirmDialog
        open={pending !== null}
        title={
          pending?.kind === "status"
            ? `Mark incident #${i.number} ${humanize(pending.to).toLowerCase()}?`
            : pending?.kind === "action"
              ? `${pending.approve ? "Execute" : "Reject"} "${humanize(pending.action.action)}"?`
              : ""
        }
        confirmLabel={pending?.kind === "action" ? (pending.approve ? "Execute" : "Reject") : "Update"}
        variant={pending?.kind === "action" && pending.approve ? "danger" : "primary"}
        reason={{ label: "Note", minLength: 0, required: false }}
        onConfirm={perform}
        onClose={() => setPending(null)}
      >
        {pending?.kind === "action" &&
          pending.approve &&
          "Response actions only change Honeybee itself (for example suspending an agent). Nothing is sent to external systems."}
      </ConfirmDialog>
    </>
  );
}
