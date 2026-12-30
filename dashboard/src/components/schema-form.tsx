"use client";

import { useState, type ReactNode } from "react";
import { complaint, fieldsOf, lines, startValues, variantOf, withValue, type Defs, type FieldSpec, type Schema, type Values } from "@/lib/schema";
import { prettyJson } from "@/lib/text";
import { Field, Input, Select, Textarea } from "./ui";

/**
 * A form made of a JSON Schema. Fields that have to be filled in, or that a starting point has filled in,
 * are shown first; the rest is behind "More settings", unless `flat`. The API checks everything again.
 */
export function SchemaFields({ schema, defs, values, onChange, flat = false }: {
  schema: Schema;
  defs: Defs;
  values: Values;
  onChange: (values: Values) => void;
  flat?: boolean;
}) {
  // Decided once: a field must not jump to another place while somebody types in it.
  const [first] = useState(() => new Set(Object.keys(values)));
  const fields = fieldsOf(schema, defs);
  const main = fields.filter((f) => flat || f.required || first.has(f.name));
  const more = fields.filter((f) => !main.includes(f));
  const controls = (list: FieldSpec[]) => (
    <div className="grid gap-3 md:grid-cols-2">
      {list.map((f) => (
        <SchemaField key={f.name} field={f} defs={defs} value={values[f.name]} onChange={(v) => onChange(withValue(values, f.name, v))} />
      ))}
    </div>
  );
  return (
    <div className="space-y-3">
      {controls(main)}
      {more.length > 0 && (
        <details className="rounded-md border border-line px-3 py-2">
          <summary className="cursor-pointer text-sm font-medium text-ink">More settings ({more.length})</summary>
          <div className="mt-3">{controls(more)}</div>
        </details>
      )}
    </div>
  );
}

function SchemaField({ field, defs, value, onChange }: { field: FieldSpec; defs: Defs; value: unknown; onChange: (value: unknown) => void }) {
  const { control, title, hint, schema, required, nullable, fallback } = field;
  switch (control) {
    case "boolean":
      return (
        <label className="flex flex-col gap-1 text-sm">
          <span className="flex items-center gap-2 font-medium text-ink">
            <input type="checkbox" checked={Boolean(value ?? fallback)} onChange={(e) => onChange(e.target.checked)} />
            {title}
          </span>
          {hint && <span className="text-xs text-ink-2">{hint}</span>}
        </label>
      );
    case "choice":
      return (
        <Field label={title} hint={hint}>
          <Select value={String(value ?? fallback ?? "")} required={required} onChange={(e) => onChange(e.target.value)}>
            {value === undefined && fallback === undefined && <option value="">Choose…</option>}
            {(schema.enum ?? []).map((option) => (
              <option key={option} value={option}>
                {option}
              </option>
            ))}
          </Select>
        </Field>
      );
    case "whole":
    case "number":
      return (
        <Field label={title} hint={hint}>
          <Input
            type="number"
            step={control === "whole" ? 1 : "any"}
            min={schema.minimum ?? schema.exclusiveMinimum}
            max={schema.maximum}
            required={required}
            value={typeof value === "number" ? value : ""}
            placeholder={typeof fallback === "number" ? String(fallback) : undefined}
            onChange={(e) => onChange(e.target.value === "" ? undefined : Number(e.target.value))}
          />
        </Field>
      );
    case "text":
      return (
        <Field label={title} hint={hint}>
          <Input
            value={typeof value === "string" ? value : ""}
            required={required}
            maxLength={schema.maxLength}
            placeholder={typeof fallback === "string" ? fallback : nullable ? "None" : undefined}
            spellCheck={false}
            autoComplete="off"
            onChange={(e) => {
              e.target.setCustomValidity(complaint(schema, e.target.value, hint));
              onChange(e.target.value);
            }}
          />
        </Field>
      );
    case "list":
      return <ListField title={title} hint={hint} required={required} value={value} onChange={onChange} />;
    case "json":
      return <JsonField title={title} hint={hint} required={required} value={value} onChange={onChange} />;
    case "fields":
      return (
        <Group title={title} hint={hint}>
          {nullable && (
            <label className="mb-3 flex items-center gap-2 text-sm text-ink">
              <input
                type="checkbox"
                checked={value !== undefined}
                onChange={(e) => onChange(e.target.checked ? startValues(schema) : undefined)}
              />
              Use this
            </label>
          )}
          {(value !== undefined || !nullable) && (
            <SchemaFields schema={schema} defs={defs} values={(value as Values | undefined) ?? {}} onChange={onChange} />
          )}
        </Group>
      );
    case "variants": {
      const chosen = variantOf(field.variants, value);
      const variant = field.variants[chosen];
      return (
        <Group title={title} hint={hint}>
          <Field label="Choice">
            <Select value={String(chosen)} onChange={(e) => onChange(Number(e.target.value) < 0 ? undefined : startValues(field.variants[Number(e.target.value)]!))}>
              {nullable && <option value="-1">None</option>}
              {field.variants.map((v, i) => (
                <option key={i} value={i}>
                  {v.title ?? `Kind ${i + 1}`}
                </option>
              ))}
            </Select>
          </Field>
          {variant && (
            <div className="mt-3">
              <SchemaFields key={chosen} schema={variant} defs={defs} values={value as Values} onChange={onChange} />
            </div>
          )}
        </Group>
      );
    }
  }
}

function Group({ title, hint, children }: { title: string; hint?: string; children: ReactNode }) {
  return (
    <fieldset className="rounded-md border border-line px-3 pb-3 pt-1 md:col-span-2">
      <legend className="px-1 text-sm font-medium text-ink">{title}</legend>
      {hint && <p className="mb-3 text-xs text-ink-2">{hint}</p>}
      {children}
    </fieldset>
  );
}

interface TextControl {
  title: string;
  hint?: string;
  required: boolean;
  value: unknown;
  onChange: (value: unknown) => void;
}

function ListField({ title, hint, required, value, onChange }: TextControl) {
  const [text, setText] = useState(() => (Array.isArray(value) ? value.join("\n") : ""));
  return (
    <Field label={title} hint={hint ? `${hint} One per line.` : "One per line."}>
      <Textarea
        rows={2}
        spellCheck={false}
        required={required}
        value={text}
        onChange={(e) => {
          setText(e.target.value);
          const entries = lines(e.target.value);
          onChange(entries.length ? entries : undefined);
        }}
      />
    </Field>
  );
}

/** What has no control of its own. Text that is no JSON is passed on as it is, and the API refuses it. */
function JsonField({ title, hint, required, value, onChange }: TextControl) {
  const [text, setText] = useState(() => (value === undefined ? "" : prettyJson(value)));
  const [valid, setValid] = useState(true);
  return (
    <Field label={title} hint={valid ? hint : <span className="text-danger">This is not valid JSON yet.</span>} className="md:col-span-2">
      <Textarea
        rows={Math.min(12, Math.max(3, text.split("\n").length))}
        spellCheck={false}
        required={required}
        aria-invalid={!valid}
        value={text}
        onChange={(e) => {
          setText(e.target.value);
          if (!e.target.value.trim()) {
            setValid(true);
            onChange(undefined);
            return;
          }
          try {
            onChange(JSON.parse(e.target.value));
            setValid(true);
          } catch {
            onChange(e.target.value);
            setValid(false);
          }
        }}
      />
    </Field>
  );
}
