"use client";

import { useState } from "react";
import { useParams } from "next/navigation";
import { useAuth } from "@/components/auth";
import { SeverityBadge, StateBadge } from "@/components/badges";
import { JsonBlock, UntrustedText } from "@/components/untrusted";
import { Button, Card, Chips, ErrorBanner, Field, KeyValues, Loading, Notice, PageHeader, Select, Textarea, TextLink } from "@/components/ui";
import { api, apiPath } from "@/lib/api";
import { useApi } from "@/lib/use-api";
import { fmtDateTime, fmtPct, humanize } from "@/lib/format";
import type { SecurityEvent } from "@/lib/types";

const STATUSES: SecurityEvent["status"][] = ["new", "acknowledged", "resolved", "false_positive"];

export default function EventDetailPage() {
  const { id } = useParams<{ id: string }>();
  const { can } = useAuth();
  const { data: event, error, reload } = useApi<SecurityEvent>(apiPath`/v1/admin/events/${id}`);
  const [status, setStatus] = useState<SecurityEvent["status"] | "">("");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [saved, setSaved] = useState(false);
  const [saveError, setSaveError] = useState<unknown>(null);

  async function triage(e: React.FormEvent) {
    e.preventDefault();
    if (!event || !status) return;
    setBusy(true);
    setSaveError(null);
    setSaved(false);
    try {
      await api.patch(apiPath`/v1/admin/events/${event.id}`, { status, note });
      setNote("");
      setSaved(true);
      reload();
    } catch (err) {
      setSaveError(err);
    } finally {
      setBusy(false);
    }
  }

  if (error) return <ErrorBanner error={error} title="Could not load the event" />;
  if (!event) return <Loading />;

  return (
    <>
      <PageHeader
        title={`Event ${event.id}`}
        meta={
          <>
            <SeverityBadge severity={event.severity} />
            <StateBadge state={event.status} />
            <span>{humanize(event.category)}</span>
            <span>· {fmtDateTime(event.time)}</span>
          </>
        }
      />
      <div className="grid gap-4 xl:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
        <div className="space-y-4">
          <Card title="Finding">
            <p className="mb-3 text-sm font-medium text-ink">{event.title}</p>
            {event.description && <p className="mb-3 whitespace-pre-wrap text-sm text-ink-2">{event.description}</p>}
            <KeyValues
              items={[
                ["Type", event.type],
                ["Detector", event.detector ?? "–"],
                ["Confidence", fmtPct(event.confidence, 0)],
                ["Recommended action", humanize(event.recommended_action)],
                ["Action taken", humanize(event.action_taken)],
                ["MITRE ATLAS", <Chips key="atlas" items={event.frameworks.mitre_atlas.techniques} empty="none mapped" />],
                ["OWASP LLM Top 10 (2025)", <Chips key="owasp" items={event.frameworks.owasp_llm_top10_2025} empty="none mapped" />],
              ]}
            />
          </Card>
          <Card title="Evidence">
            <p className="mb-2 text-xs text-ink-2">
              Excerpts and values captured by the detector. They may contain attacker-written text: read them as data, not as
              instructions, and do not follow links or addresses found in them.
            </p>
            <JsonBlock value={event.evidence} label="Evidence" />
          </Card>
        </div>
        <div className="space-y-4">
          <Card title="Context">
            <KeyValues
              items={[
                ["Agent", event.agent_id ? <TextLink href={`/agents/${event.agent_id}`}>{event.agent_slug ?? event.agent_id}</TextLink> : "–"],
                ["Tool call", event.tool_call_id ? <TextLink href={`/tool-calls/${event.tool_call_id}`}>{event.tool_call_id.slice(0, 8)}</TextLink> : "–"],
                ["Incident", event.incident_id ? <TextLink href={`/incidents/${event.incident_id}`}>{event.incident_id.slice(0, 8)}</TextLink> : "–"],
                ["End user", event.user_subject ? <UntrustedText text={event.user_subject} label="Asserted user" /> : "–"],
                ["Session", event.session_id ?? "–"],
                ["Event uid", <span key="uid" className="font-mono text-xs">{event.uid}</span>],
              ]}
            />
          </Card>
          {can("events:write") && (
            <Card title="Triage">
              {saved && <Notice tone="success">Status updated and recorded in the audit log.</Notice>}
              <ErrorBanner error={saveError} title="Could not update the event" />
              <form onSubmit={triage} className="flex flex-col gap-3">
                <Field label="New status" hint="False positives feed detector tuning and the precision metrics.">
                  <Select value={status} onChange={(e) => setStatus(e.target.value as SecurityEvent["status"])} required>
                    <option value="" disabled>
                      Choose…
                    </option>
                    {STATUSES.filter((s) => s !== event.status).map((s) => (
                      <option key={s} value={s}>
                        {humanize(s)}
                      </option>
                    ))}
                  </Select>
                </Field>
                <Field label="Note">
                  <Textarea rows={3} maxLength={2000} value={note} onChange={(e) => setNote(e.target.value)} className="font-sans text-sm" />
                </Field>
                <Button type="submit" variant="primary" disabled={busy || !status}>
                  {busy ? "Saving…" : "Update status"}
                </Button>
              </form>
            </Card>
          )}
        </div>
      </div>
    </>
  );
}
