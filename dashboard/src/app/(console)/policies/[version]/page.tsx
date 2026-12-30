"use client";

import { useState, type FormEvent } from "react";
import { useParams, useRouter } from "next/navigation";
import { useAuth } from "@/components/auth";
import { DecisionBadge, StateBadge } from "@/components/badges";
import { ConfirmDialog } from "@/components/dialog";
import { OutdatedParts } from "@/components/outdated";
import { ReplayCard } from "@/components/replay";
import { JsonBlock } from "@/components/untrusted";
import { Button, Card, Chips, ErrorBanner, Field, Input, Loading, Mono, Notice, PageHeader, Select, Textarea } from "@/components/ui";
import { ValidationDetails } from "@/components/validation";
import { api, apiPath } from "@/lib/api";
import { useApi } from "@/lib/use-api";
import { fmtDateTime, humanize } from "@/lib/format";
import { prettyJson } from "@/lib/text";
import { SEVERITIES, type AgentListItem, type Decision, type PolicyVersion, type Severity } from "@/lib/types";

interface Simulation {
  decision: Decision;
  reasons: { layer: string; code: string; message: string; effect: string; rule_id: string | null }[];
  obligations: Record<string, unknown>;
  matched_rules: string[];
  would_execute: boolean;
}

function DraftEditor({ source, onCancel }: { source: PolicyVersion; onCancel: () => void }) {
  const router = useRouter();
  const [text, setText] = useState(() => prettyJson(source.document ?? {}));
  const [comment, setComment] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [parseError, setParseError] = useState<string | null>(null);

  async function save(e: FormEvent) {
    e.preventDefault();
    let document: unknown;
    try {
      document = JSON.parse(text);
    } catch (err) {
      setParseError(err instanceof Error ? err.message : "Invalid JSON");
      return;
    }
    setParseError(null);
    setBusy(true);
    setError(null);
    try {
      const created = await api.post<PolicyVersion>("/v1/admin/policies", { document, comment });
      router.push(`/policies/${created.version}`);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card title={`New draft based on v${source.version}`}>
      <form onSubmit={save} className="flex flex-col gap-3">
        <Field label="Policy document (JSON)" hint="Saved as a draft. Nothing changes until an administrator activates it.">
          <Textarea rows={24} spellCheck={false} value={text} onChange={(e) => setText(e.target.value)} />
        </Field>
        <Field label="Change comment">
          <Input value={comment} maxLength={2000} onChange={(e) => setComment(e.target.value)} placeholder="What changed and why" />
        </Field>
        {parseError && (
          <p role="alert" className="text-sm text-danger">
            Not valid JSON: {parseError}
          </p>
        )}
        <ErrorBanner error={error} title="The policy was rejected" />
        <ValidationDetails error={error} />
        <div className="flex gap-2">
          <Button type="submit" variant="primary" disabled={busy}>
            {busy ? "Validating…" : "Save draft"}
          </Button>
          <Button onClick={onCancel}>Cancel</Button>
        </div>
      </form>
    </Card>
  );
}

/** The text of an optional field as a JSON object: undefined when empty, null when it is something else. */
function jsonObject(text: string): Record<string, unknown> | null | undefined {
  if (!text.trim()) return undefined;
  try {
    const value: unknown = JSON.parse(text);
    return value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

function Simulator({ version }: { version: number }) {
  const agents = useApi<{ agents: AgentListItem[] }>("/v1/admin/agents");
  const [agentId, setAgentId] = useState("");
  const [tool, setTool] = useState("");
  const [args, setArgs] = useState("{}");
  const [subject, setSubject] = useState("");
  const [roles, setRoles] = useState("");
  const [risk, setRisk] = useState<Severity>("info");
  const [facts, setFacts] = useState("");
  const [resources, setResources] = useState("");
  const [tainted, setTainted] = useState(false);
  const [result, setResult] = useState<Simulation | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [parseError, setParseError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function run(e: FormEvent) {
    e.preventDefault();
    const [parsed, record, read] = [args, facts, resources].map(jsonObject);
    const wrong = !parsed ? "Arguments" : record === null ? "The trusted record" : read === null ? "The data read before" : null;
    if (wrong) {
      setParseError(`${wrong} must be a JSON object.`);
      return;
    }
    setParseError(null);
    setBusy(true);
    setError(null);
    try {
      setResult(
        await api.post<Simulation>("/v1/admin/policies/simulate", {
          version,
          agent_id: agentId,
          tool,
          arguments: parsed,
          user_subject: subject || null,
          user_roles: roles.split(",").map((r) => r.trim()).filter(Boolean),
          risk_level: risk,
          facts: record ?? null,
          session_labels: tainted ? ["untrusted_content"] : [],
          session_resources: read ?? {},
        }),
      );
    } catch (err) {
      setResult(null);
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card title={`Simulate a request against v${version}`}>
      <form onSubmit={run} className="grid gap-3 md:grid-cols-2">
        <Field label="Agent">
          <Select value={agentId} onChange={(e) => setAgentId(e.target.value)} required>
            <option value="" disabled>
              Choose…
            </option>
            {agents.data?.agents.map((a) => (
              <option key={a.id} value={a.id}>
                {a.slug}
              </option>
            ))}
          </Select>
        </Field>
        <Field label="Tool">
          <Input value={tool} onChange={(e) => setTool(e.target.value)} required maxLength={128} placeholder="payments.refund" />
        </Field>
        <Field label="Arguments (JSON object)" className="md:col-span-2">
          <Textarea rows={4} spellCheck={false} value={args} onChange={(e) => setArgs(e.target.value)} />
        </Field>
        <Field label="End user (optional)">
          <Input value={subject} onChange={(e) => setSubject(e.target.value)} maxLength={256} />
        </Field>
        <Field label="End-user roles (comma separated)">
          <Input value={roles} onChange={(e) => setRoles(e.target.value)} placeholder="finance_manager" />
        </Field>
        <Field label="Assumed detection risk">
          <Select value={risk} onChange={(e) => setRisk(e.target.value as Severity)}>
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>
                {humanize(s)}
              </option>
            ))}
          </Select>
        </Field>
        <label className="flex items-center gap-2 self-end pb-2 text-sm text-ink">
          <input type="checkbox" checked={tainted} onChange={(e) => setTainted(e.target.checked)} />
          The session has read untrusted content
        </label>
        <Field
          label="What the trusted record says (JSON object, optional)"
          hint="By the names the tool gives its facts. Nothing is looked up: without it, a tool that needs a record is judged as if it could not be read."
        >
          <Textarea rows={3} spellCheck={false} value={facts} onChange={(e) => setFacts(e.target.value)} placeholder='{"found": true, "request_status": "approved"}' />
        </Field>
        <Field label="Data the session has read (JSON object, optional)" hint="Resource and its classification.">
          <Textarea rows={3} spellCheck={false} value={resources} onChange={(e) => setResources(e.target.value)} placeholder='{"customer:c-1001": "confidential"}' />
        </Field>
        <div className="flex items-end">
          <Button type="submit" variant="primary" disabled={busy}>
            {busy ? "Evaluating…" : "Evaluate"}
          </Button>
        </div>
      </form>
      {parseError && (
        <p role="alert" className="mt-3 text-sm text-danger">
          {parseError}
        </p>
      )}
      <div className="mt-3">
        <ErrorBanner error={error} title="Simulation failed" />
      </div>
      {result && (
        <div className="mt-3 space-y-2 rounded-md border border-line p-3 text-sm" role="status">
          <div className="flex items-center gap-2">
            <DecisionBadge decision={result.decision} />
            <span className="text-ink-2">{result.would_execute ? "would execute" : "would not execute"} · nothing was run</span>
          </div>
          <ul className="space-y-1">
            {result.reasons.map((r, i) => (
              <li key={i}>
                <Mono>{r.code}</Mono> <span className="text-ink-2">({r.layer}{r.rule_id ? `, rule ${r.rule_id}` : ""})</span> {r.message}
              </li>
            ))}
          </ul>
          {result.matched_rules.length > 0 && (
            <div>
              Matched rules: <Chips items={result.matched_rules} />
            </div>
          )}
        </div>
      )}
    </Card>
  );
}

export default function PolicyVersionPage() {
  const { version } = useParams<{ version: string }>();
  const { can } = useAuth();
  const policy = useApi<PolicyVersion>(apiPath`/v1/admin/policies/${version}`);
  const [editing, setEditing] = useState(false);
  const [confirm, setConfirm] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  if (policy.error) return <ErrorBanner error={policy.error} title="Could not load the policy" />;
  if (!policy.data) return <Loading />;
  const p = policy.data;

  return (
    <>
      <PageHeader
        title={`Policy v${p.version}`}
        meta={
          <>
            <StateBadge state={p.status} />
            <span>
              created {fmtDateTime(p.created_at)} by {p.created_by}
            </span>
            {p.activated_at && <span>· activated {fmtDateTime(p.activated_at)}</span>}
          </>
        }
        description={p.comment || undefined}
        actions={
          <>
            {can("policies:write") && !editing && <Button onClick={() => setEditing(true)}>New draft from this version</Button>}
            {can("policies:activate") && p.status !== "active" && (
              <Button variant="primary" onClick={() => setConfirm(true)}>
                Activate…
              </Button>
            )}
          </>
        }
      />
      {notice && <Notice tone="success">{notice}</Notice>}
      {p.outdated && p.outdated.length > 0 && <OutdatedParts title="Parts of this policy have no effect" parts={p.outdated} />}
      <div className="grid gap-4 xl:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
        <div className="space-y-4">
          {editing ? (
            <DraftEditor source={p} onCancel={() => setEditing(false)} />
          ) : (
            <Card title="Document" actions={<Mono title={p.document_hash}>sha256 {p.document_hash.slice(0, 12)}…</Mono>}>
              <JsonBlock value={p.document} label="Policy document" untrusted={false} />
            </Card>
          )}
        </div>
        <div className="space-y-4">{can("policies:simulate") && <Simulator version={p.version} />}</div>
      </div>
      {can("policies:simulate") && can("tool_calls:read") && (
        <div className="mt-4">
          <ReplayCard policy={{ version: p.version }} />
        </div>
      )}
      <ConfirmDialog
        open={confirm}
        title={`Activate policy v${p.version}?`}
        confirmLabel="Activate"
        onConfirm={async () => {
          await api.post(apiPath`/v1/admin/policies/${p.version}/activate`, {});
          setNotice(`Policy v${p.version} is now active. The previous version was archived.`);
          policy.reload();
        }}
        onClose={() => setConfirm(false)}
      >
        It replaces the active policy for every agent in this tenant immediately. The document is validated again first.
        {p.outdated && p.outdated.length > 0 && " Parts of it have no effect: the page says which, and what happens instead."}
      </ConfirmDialog>
    </>
  );
}
