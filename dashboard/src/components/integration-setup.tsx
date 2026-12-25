"use client";

import { useId, useState, type FormEvent, type ReactNode } from "react";
import { DecisionBadge, StatusBadge } from "@/components/badges";
import { DecisionView, Evidence, Findings, Sources } from "@/components/evidence";
import { SchemaFields } from "@/components/schema-form";
import { JsonBlock } from "@/components/untrusted";
import { Button, ErrorBanner, Field, Input, KeyValues, Mono, Notice, Select, Table, Td, TextLink } from "@/components/ui";
import { ValidationDetails } from "@/components/validation";
import { api, apiPath } from "@/lib/api";
import { humanize } from "@/lib/format";
import {
  ANSWERED_BY,
  byCredential,
  type Applied,
  type Check,
  type Choices,
  type NeededCredential,
  type Preview,
  type Provider,
  type Template,
} from "@/lib/integrations";
import { startValues, type Values } from "@/lib/schema";

/** Where the records are and what the company decides. Everything in it can be changed until it is saved. */
export function ChoicesForm({ template, choices, start, onStart, onChange }: {
  template: Template;
  choices: Choices;
  start: string;
  onStart: (id: string) => void;
  onChange: (choices: Choices) => void;
}) {
  const name = useId();
  return (
    <div className="space-y-5">
      <fieldset>
        <legend className="text-sm font-medium text-ink">What do you have?</legend>
        <p className="mb-2 text-xs text-ink-2">Every further source leaves less for a person to decide. Choosing another one starts this form again.</p>
        <div className="grid gap-2 md:grid-cols-2">
          {template.starting_points.map((point) => (
            <label key={point.id} className="flex items-start gap-2 rounded-md border border-line p-3 text-sm has-[:checked]:border-accent">
              <input type="radio" name={name} className="mt-1" checked={start === point.id} onChange={() => onStart(point.id)} />
              <span>
                <span className="font-medium text-ink">{point.title}</span>
                <span className="block text-xs text-ink-2">{point.description}</span>
              </span>
            </label>
          ))}
        </div>
      </fieldset>
      {template.records.map((record) => (
        <SourceForm
          key={`${start}-${record.kind}`}
          record={record}
          values={choices.sources[record.kind]}
          onChange={(values) => {
            const sources = { ...choices.sources };
            if (values) sources[record.kind] = values;
            else delete sources[record.kind];
            onChange({ ...choices, sources });
          }}
        />
      ))}
      <fieldset className="rounded-md border border-line px-3 pb-3 pt-1">
        <legend className="px-1 text-sm font-semibold text-ink">Your rules</legend>
        <SchemaFields
          key={start}
          schema={template.settings}
          defs={template.settings.$defs ?? {}}
          values={choices.settings}
          onChange={(settings) => onChange({ ...choices, settings })}
        />
      </fieldset>
    </div>
  );
}

function SourceForm({ record, values, onChange }: { record: Template["records"][number]; values: Values | undefined; onChange: (values: Values | undefined) => void }) {
  const provider = record.providers.find((p) => p.provider === values?.provider);
  return (
    <fieldset className="rounded-md border border-line px-3 pb-3 pt-1">
      <legend className="px-1 text-sm font-semibold text-ink">{humanize(record.kind)} records</legend>
      <Field label="Provider" className="max-w-sm">
        <Select
          value={provider?.provider ?? ""}
          onChange={(e) => {
            const chosen = record.providers.find((p) => p.provider === e.target.value);
            onChange(chosen && startValues(chosen.settings));
          }}
        >
          {!record.required && <option value="">None</option>}
          {record.providers.map((p) => (
            <option key={p.provider} value={p.provider}>
              {p.title}
            </option>
          ))}
        </Select>
      </Field>
      {provider && values && (
        <>
          <AboutProvider provider={provider} />
          <SchemaFields key={provider.provider} schema={provider.settings} defs={provider.settings.$defs ?? {}} values={values} onChange={onChange} />
        </>
      )}
    </fieldset>
  );
}

function AboutProvider({ provider }: { provider: Provider }) {
  return (
    <details className="my-3 text-sm">
      <summary className="cursor-pointer text-ink-2">What the credential may do, and what this was checked against</summary>
      <div className="mt-2">
        <KeyValues
          items={[
            ["It needs", provider.read_permission],
            ["It must not have", provider.refuse_permission],
            ["Checked against", provider.checked_against],
            ...(provider.docs ? ([["Documentation", <Mono key="d">{provider.docs}</Mono>]] as [string, ReactNode][]) : []),
          ]}
        />
      </div>
    </details>
  );
}

/** What the choices come to: what is wrong or risky, who answers which question, and examples. */
export function PreviewView({ preview }: { preview: Preview }) {
  const { coverage, examples, tool, policy } = preview;
  return (
    <div className="space-y-5">
      <Findings findings={preview.findings} />
      <section>
        <h3 className="mb-2 text-sm font-semibold text-ink">Who answers each question</h3>
        <Table label="Who answers each question" headers={["Question", "Answered by", "Not on record"]}>
          {coverage.map((c) => (
            <tr key={c.question}>
              <Td>{c.title}</Td>
              <Td>
                <StatusBadge
                  tone={c.answered_by === "records" ? "good" : c.answered_by === "person" ? "warning" : "critical"}
                  label={ANSWERED_BY[c.answered_by]}
                />
              </Td>
              <Td className="font-mono text-xs">{c.missing.join(", ") || "–"}</Td>
            </tr>
          ))}
        </Table>
      </section>
      <section>
        <h3 className="mb-2 text-sm font-semibold text-ink">What the policy decides on examples</h3>
        <Table label="What the policy decides on examples" headers={["Example", "Decision", "Why"]}>
          {examples.map((e) => (
            <tr key={e.id}>
              <Td>{e.title}</Td>
              <Td>
                <DecisionBadge decision={e.decision} />
              </Td>
              <Td>
                {e.reasons.map((r, i) => (
                  <span key={i} className="block">
                    {r.message}
                  </span>
                ))}
                {e.evidence.length > 0 && (
                  <details className="mt-1 text-xs">
                    <summary className="cursor-pointer text-ink-2">Each question</summary>
                    <div className="mt-1">
                      <Evidence reports={e.evidence} />
                    </div>
                  </details>
                )}
              </Td>
            </tr>
          ))}
        </Table>
      </section>
      <details>
        <summary className="cursor-pointer text-sm font-medium text-ink">
          The tool {tool.unchanged ? "(as it is)" : tool.exists ? "(replaces the one there is)" : "(new)"}
        </summary>
        <div className="mt-2">
          <JsonBlock value={tool.definition} label="Tool definition" untrusted={false} />
        </div>
      </details>
      <details>
        <summary className="cursor-pointer text-sm font-medium text-ink">
          The policy{" "}
          {policy.unchanged ? "(as it is)" : `(based on ${policy.base_version === null ? "an empty one" : `v${policy.base_version}`})`}
        </summary>
        <div className="mt-2">
          <JsonBlock value={policy.document} label="Policy document" untrusted={false} />
        </div>
      </details>
    </div>
  );
}

export function CredentialsStep({ needed, canStore, onStored }: { needed: NeededCredential[]; canStore: boolean; onStored: () => void }) {
  return (
    <ul className="space-y-4">
      {byCredential(needed).map((c) => (
        <li key={c.name} className="rounded-md border border-line p-3">
          <CredentialForm credential={c} canStore={canStore} onStored={onStored} />
        </li>
      ))}
      {needed.length === 0 && <li className="text-sm text-ink-2">These choices need none.</li>}
    </ul>
  );
}

function CredentialForm({ credential, canStore, onStored }: { credential: ReturnType<typeof byCredential>[number]; canStore: boolean; onStored: () => void }) {
  const { name, hosts, uses, stored, elsewhere } = credential;
  const [value, setValue] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  async function store(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.put(apiPath`/v1/admin/connector-secrets/${name}`, { value, hosts });
      onStored();
    } catch (err) {
      setError(err);
    } finally {
      setValue(""); // whatever came of it, it does not stay on the page
      setBusy(false);
    }
  }

  return (
    <form onSubmit={store} className="space-y-3">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <Mono>{name}</Mono>
        <StatusBadge tone={stored ? "good" : "critical"} label={stored ? "Stored" : "Not stored for this host"} />
      </div>
      <KeyValues
        items={[
          ["Sent only to", hosts.join(", ")],
          ["Used for", uses.map((u) => (u.reads === null ? "making the change" : `reading ${u.reads} records`)).join(", ")],
          ["Permission", [...new Set(uses.map((u) => u.permission))].join(". ")],
        ]}
      />
      {elsewhere.length > 0 && (
        <p className="text-sm text-ink">
          It is stored for {elsewhere.join(", ")} now. Storing it here takes that away: tools that use it there will fail. Another name avoids it.
        </p>
      )}
      <ErrorBanner error={error} title="Could not store it" />
      {canStore && (
        <div className="flex flex-wrap items-end gap-2">
          <Field label={`${stored ? "New value" : "Value"} of ${name}`} hint="Encrypted, and never shown again.">
            <Input type="password" autoComplete="new-password" spellCheck={false} maxLength={8192} value={value} onChange={(e) => setValue(e.target.value)} className="w-80 max-w-full" />
          </Field>
          <Button type="submit" disabled={busy || !value} className="mb-5">
            {busy ? "Storing…" : stored ? "Replace" : "Store"}
          </Button>
        </div>
      )}
    </form>
  );
}

/** One real case, read from the company's systems and decided on, without doing anything. */
export function CheckStep({ template, choices, preview }: { template: Template; choices: Choices; preview: Preview }) {
  const [args, setArgs] = useState<Values>({});
  const [result, setResult] = useState<Check | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  async function run(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      setResult(await api.post<Check>(apiPath`/v1/admin/integrations/${template.id}/check`, { ...choices, arguments: args }));
    } catch (err) {
      setResult(null);
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={run} className="space-y-4">
      <p className="text-sm text-ink-2">
        The gateway reads these records from your systems, as it would before a decision, and says what the policy makes of them. No operation runs.
      </p>
      <SchemaFields schema={preview.tool.definition.input_schema} defs={{}} values={args} onChange={setArgs} />
      <Button type="submit" variant="primary" disabled={busy}>
        {busy ? "Asking your systems…" : "Read the records"}
      </Button>
      <ErrorBanner error={error} title="The check failed" />
      <ValidationDetails error={error} root="arguments" />
      {result && (
        <div className="grid gap-4 lg:grid-cols-2" role="status">
          <section>
            <h3 className="mb-2 text-sm font-semibold text-ink">What your systems answered</h3>
            <Sources
              sources={result.records}
              facts={Object.fromEntries(Object.entries(result.records).map(([kind, record]) => [kind, record.fields ?? {}]))}
            />
          </section>
          <section>
            <h3 className="mb-2 text-sm font-semibold text-ink">What the policy would decide</h3>
            <DecisionView result={result} />
          </section>
        </div>
      )}
    </form>
  );
}

export function SaveStep({ template, choices, preview }: { template: Template; choices: Choices; preview: Preview }) {
  const [comment, setComment] = useState("");
  const [applied, setApplied] = useState<Applied | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  async function save(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      setApplied(await api.post<Applied>(apiPath`/v1/admin/integrations/${template.id}/apply`, { ...choices, comment }));
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  if (applied) {
    return (
      <>
        <Notice tone="success">
          The tool <Mono>{applied.tool.name}</Mono> is saved, switched off
          {applied.policy.unchanged ? ", and the active policy already has the workflow." : `, and the policy as draft v${applied.policy.version}.`}
        </Notice>
        <ol className="list-decimal space-y-1 pl-5 text-sm text-ink">
          {!applied.policy.unchanged && applied.policy.version !== null && (
            <li>
              Look at <TextLink href={`/policies/${applied.policy.version}`}>policy v{applied.policy.version}</TextLink> and activate it. That can be another person.
            </li>
          )}
          <li>
            Then switch the tool on, under <TextLink href="/integrations">Integrations</TextLink>. Until then, every call of it is refused.
          </li>
        </ol>
      </>
    );
  }
  return (
    <form onSubmit={save} className="space-y-3">
      <Field label="Comment on the policy version" hint="Optional. Kept with the version.">
        <Input value={comment} maxLength={2000} onChange={(e) => setComment(e.target.value)} />
      </Field>
      <ErrorBanner error={error} title="Could not save it" />
      <ValidationDetails error={error} />
      <Button type="submit" variant="primary" disabled={busy || !preview.ready}>
        {busy ? "Saving…" : "Save the tool and a policy draft"}
      </Button>
      {!preview.ready && <p className="text-sm text-ink-2">Solve the problems named above first.</p>}
    </form>
  );
}

