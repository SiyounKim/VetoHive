"use client";

import { useRouter } from "next/navigation";
import { useMemo, useState, type ChangeEvent, type FormEvent } from "react";
import { SchemaFields } from "@/components/schema-form";
import { Button, Card, ErrorBanner, Field, Input, Notice, Select, Table, Td } from "@/components/ui";
import { ValidationDetails } from "@/components/validation";
import { api, apiPath, ApiError } from "@/lib/api";
import { fmtCount, fmtInt } from "@/lib/format";
import type { Schema, Values } from "@/lib/schema";
import {
  guessColumns, meaningOf, parseSheet, settingsFile, settingsFrom, tableToSend, textOf, titlesOf, UNREADABLE, usualMeaning, wordsIn,
  type Catalogue, type SentTable, type Settings, type ShadowColumn, type Sheet, type StudyView,
} from "@/lib/shadow";
import { revealInvisible } from "@/lib/text";

const MAX_FILE_BYTES = 50 * 1024 * 1024;
const SHOWN_WORDS = 30;
const SHOWN_LINES = 5;
const FOR_ALL = "="; // no title of a column: the select has it for "the same for every line"
const FILE_INPUT =
  "text-sm text-ink file:mr-3 file:rounded-md file:border file:border-solid file:border-line file:bg-surface file:px-3 file:py-1.5 file:text-sm file:text-ink";

const START: Settings = { mapping: {}, meanings: {}, study: { name: "Past refunds", limits: {}, writing: {}, reviews: {} } };

const GROUPS: { prefix: string; title: string; about: string }[] = [
  { prefix: "", title: "The refund", about: "When it was, how much, and what became of it." },
  { prefix: "payment.", title: "The payment", about: "What your payment provider had on record. Without it, nothing can be said." },
  { prefix: "ticket.", title: "The customer's request", about: "From your support desk." },
  { prefix: "authorization.", title: "The authorization", about: "What your finance decided. A refund that is not authorized never runs by itself." },
  { prefix: "customer.", title: "The customer", about: "From your own customer records." },
];

const groupOf = (column: ShadowColumn) => (column.name.includes(".") ? `${column.name.split(".")[0]}.` : "");

function without<T>(from: Record<string, T>, ...names: string[]): Record<string, T> {
  return Object.fromEntries(Object.entries(from).filter(([name]) => !names.includes(name)));
}

export function ShadowForm({ catalogue }: { catalogue: Catalogue }) {
  const router = useRouter();
  const [file, setFile] = useState<{ name: string; sheet: Sheet } | null>(null);
  const [settings, setSettings] = useState<Settings>(START);
  const [generation, setGeneration] = useState(0); // fields that keep a text of their own begin again
  const [problem, setProblem] = useState<string | null>(null);
  const [absent, setAbsent] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const { mapping, meanings, study } = settings;
  const forAll = (study.writing.for_all ?? {}) as Record<string, string>;
  const ready = useMemo(
    () => (file ? tableToSend(file.sheet, mapping, meanings, catalogue.columns) : null),
    [file, mapping, meanings, catalogue.columns],
  );

  function open(name: string, sheet: Sheet, given: Settings) {
    setError(null);
    setProblem(null);
    if (!sheet.rows.length) return setProblem("There is no line in it below the titles of its columns.");
    if (sheet.rows.length > catalogue.max_lines)
      return setProblem(
        `It has ${fmtInt(sheet.rows.length)} lines, and ${fmtInt(catalogue.max_lines)} is the most here. Take a shorter period, or evaluate it ` +
          "on your own machine with the command honeybee shadow.",
      );
    const titles = titlesOf(sheet);
    const wanted = Object.entries(given.mapping);
    setAbsent(wanted.filter(([, title]) => !titles.includes(title)).map(([, title]) => title));
    const known = Object.fromEntries(wanted.filter(([, title]) => titles.includes(title)));
    setSettings({ ...given, mapping: { ...guessColumns(sheet, catalogue.columns), ...known } });
    setGeneration((n) => n + 1);
    setFile({ name, sheet });
  }

  async function chooseFile(e: ChangeEvent<HTMLInputElement>) {
    const chosen = e.target.files?.[0];
    if (!chosen) return;
    setFile(null);
    if (chosen.size > MAX_FILE_BYTES) return setProblem("It is larger than 50 MB.");
    open(chosen.name, parseSheet(textOf(await chosen.arrayBuffer())), settings);
  }

  async function chooseSettings(e: ChangeEvent<HTMLInputElement>) {
    const chosen = e.target.files?.[0];
    if (!chosen) return;
    const given = settingsFrom(await chosen.text());
    e.target.value = ""; // the same file can be chosen again
    if (!given) return setProblem("These are no settings of a shadow evaluation.");
    if (file) return open(file.name, file.sheet, given);
    setProblem(null);
    setSettings(given);
    setGeneration((n) => n + 1);
  }

  async function takeExample() {
    setError(null);
    try {
      const example = await api.get<{ csv: string; map: unknown }>("/v1/admin/shadow/example");
      open("Made-up refunds", parseSheet(example.csv), settingsFrom(JSON.stringify(example.map)) ?? START);
    } catch (err) {
      setError(err);
    }
  }

  function saveSettings() {
    const link = document.createElement("a");
    link.href = URL.createObjectURL(new Blob([settingsFile(settings)], { type: "application/json" }));
    link.download = "shadow-settings.json";
    link.click();
    URL.revokeObjectURL(link.href);
  }

  async function evaluate(e: FormEvent) {
    e.preventDefault();
    if (!ready) return;
    setBusy(true);
    setError(null);
    try {
      const made = await api.post<StudyView>("/v1/admin/shadow/studies", { study, ...ready.table });
      router.push(apiPath`/shadow/${made.id}`);
    } catch (err) {
      setError(err);
      setBusy(false);
    }
  }

  const setStudy = (change: Partial<Settings["study"]>) => setSettings((s) => ({ ...s, study: { ...s.study, ...change } }));
  const setForAll = (next: Record<string, string>) => setStudy({ writing: { ...study.writing, for_all: next } });
  const setColumn = (name: string, chosen: string) => {
    const others = without(mapping, name);
    setSettings((s) => ({ ...s, mapping: chosen && chosen !== FOR_ALL ? { ...others, [name]: chosen } : others }));
    setForAll(chosen === FOR_ALL ? { ...forAll, [name]: "" } : without(forAll, name));
  };

  return (
    <form onSubmit={evaluate} className="space-y-4">
      <Card title="1. Your refunds">
        <p className="mb-3 max-w-3xl text-sm text-ink-2">
          An export from your books: a CSV file with one line for each refund that was made or refused. It is read in this browser and stays
          here. What is sent is a table of the columns that you choose below, with numbers in place of the names of payments and customers.
          You can look at it before it goes.
        </p>
        <div className="flex flex-wrap items-end gap-4">
          <Field label="File with refunds" hint={`CSV, at most ${fmtInt(catalogue.max_lines)} lines`}>
            <input type="file" accept=".csv,.tsv,.txt,text/csv" className={FILE_INPUT} onChange={chooseFile} />
          </Field>
          <Field label="Settings from another time (optional)" hint="Saved here, or used with the command honeybee shadow">
            <input type="file" accept=".json,application/json" className={FILE_INPUT} onChange={chooseSettings} />
          </Field>
          <Button onClick={takeExample}>Try it with made-up refunds</Button>
        </div>
        {problem && (
          <p role="alert" className="mt-3 text-sm text-danger">
            This file cannot be used. {problem}
          </p>
        )}
        {file && (
          <p role="status" className="mt-3 text-sm text-ink">
            {revealInvisible(file.name)}: {fmtCount(file.sheet.rows.length, "line")}, {fmtCount(file.sheet.headers.length, "column")}.
          </p>
        )}
        {absent.length > 0 && (
          <p role="alert" className="mt-2 text-sm text-ink">
            The settings name columns that this file does not have: {absent.map(revealInvisible).join(", ")}.
          </p>
        )}
      </Card>
      {file && ready && (
        <>
          <Card title="2. What its columns say">
            <div className="space-y-3">
              {GROUPS.map((group) => (
                <ColumnGroup
                  key={`${group.prefix}-${generation}`}
                  {...group}
                  columns={catalogue.columns.filter((column) => groupOf(column) === group.prefix)}
                  sheet={file.sheet}
                  settings={settings}
                  forAll={forAll}
                  onColumn={setColumn}
                  onForAll={(name, value) => setForAll({ ...forAll, [name]: value })}
                  onMeaning={(name, word, meaning) =>
                    setSettings((s) => {
                      const own = s.meanings[name] ?? {};
                      return { ...s, meanings: { ...s.meanings, [name]: meaning ? { ...own, [word]: meaning } : without(own, word) } };
                    })
                  }
                />
              ))}
            </div>
          </Card>
          <Card title="3. How it writes them, and your limits">
            <div key={generation} className="space-y-5">
              <Field label="Name of this evaluation" className="max-w-md">
                <Input required maxLength={200} value={study.name} onChange={(e) => setStudy({ name: e.target.value })} />
              </Field>
              <Part title="Your limits" schema={catalogue.limits} values={study.limits} onChange={(limits) => setStudy({ limits })} />
              <Part
                title="How your file writes numbers and dates"
                // The two that this page asks in a better way.
                schema={{ ...catalogue.writing, properties: without(catalogue.writing.properties ?? {}, "words", "for_all") }}
                values={study.writing}
                onChange={(writing) => setStudy({ writing })}
              />
              <Part title="What a person's look costs you" schema={catalogue.reviews} values={study.reviews} onChange={(reviews) => setStudy({ reviews })} />
            </div>
          </Card>
          <Card title="4. What is sent">
            <Sent table={ready.table} names={ready.names} columns={catalogue.columns} />
            <div className="mt-4">
              <ErrorBanner error={error} title="The evaluation failed" />
              <Problems error={error} />
            </div>
            <div className="mt-2 flex flex-wrap gap-2">
              <Button type="submit" variant="primary" disabled={busy}>
                {busy ? "Evaluating…" : "Evaluate"}
              </Button>
              <Button onClick={saveSettings}>Save these settings as a file</Button>
            </div>
          </Card>
        </>
      )}
      {!file && <ErrorBanner error={error} title="The example could not be loaded" />}
    </form>
  );
}

function Part({ title, schema, values, onChange }: { title: string; schema: Schema; values: Values; onChange: (values: Values) => void }) {
  return (
    <fieldset>
      <legend className="mb-1 text-sm font-semibold text-ink">{title}</legend>
      {schema.description && <p className="mb-3 text-xs text-ink-2">{schema.description}</p>}
      <SchemaFields schema={schema} defs={{}} values={values} onChange={onChange} flat />
    </fieldset>
  );
}

function ColumnGroup({ prefix, title, about, columns, sheet, settings, forAll, onColumn, onForAll, onMeaning }: {
  prefix: string;
  title: string;
  about: string;
  columns: ShadowColumn[];
  sheet: Sheet;
  settings: Settings;
  forAll: Record<string, string>;
  onColumn: (name: string, chosen: string) => void;
  onForAll: (name: string, value: string) => void;
  onMeaning: (name: string, word: string, meaning: string) => void;
}) {
  const stated = columns.filter((column) => settings.mapping[column.name] !== undefined || column.name in forAll).length;
  const [open] = useState(prefix === "" || prefix === "payment." || stated > 0);
  return (
    <details open={open} className="rounded-md border border-line px-3 py-2">
      <summary className="cursor-pointer text-sm font-semibold text-ink">
        {title} <span className="font-normal text-ink-2">({stated} of {columns.length} stated)</span>
      </summary>
      <p className="mb-2 mt-1 text-xs text-ink-2">{about}</p>
      <ul className="divide-y divide-line">
        {columns.map((column) => (
          <li key={column.name} className="grid gap-2 py-2.5 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
            <ColumnChoice column={column} sheet={sheet} chosen={settings.mapping[column.name]} forAll={forAll[column.name]} onColumn={onColumn} onForAll={onForAll} />
            {column.words.length > 0 && settings.mapping[column.name] !== undefined && (
              <Words column={column} title={settings.mapping[column.name]!} sheet={sheet} settings={settings} onMeaning={onMeaning} />
            )}
          </li>
        ))}
      </ul>
    </details>
  );
}

function ColumnChoice({ column, sheet, chosen, forAll, onColumn, onForAll }: {
  column: ShadowColumn;
  sheet: Sheet;
  chosen: string | undefined;
  forAll: string | undefined;
  onColumn: (name: string, chosen: string) => void;
  onForAll: (name: string, value: string) => void;
}) {
  // Every line has its own time, amount and names.
  const canHoldForAll = column.names === null && column.name !== "at" && column.name !== "amount";
  const same = chosen === undefined && forAll !== undefined;
  const label = `The same for every line: ${column.about}`;
  return (
    <div className="space-y-2">
      <Field label={column.required ? `${column.about} (needed)` : column.about}>
        <Select value={same ? FOR_ALL : (chosen ?? "")} required={column.required} onChange={(e) => onColumn(column.name, e.target.value)}>
          <option value="">{column.required ? "Choose a column…" : "Not in the file"}</option>
          {canHoldForAll && <option value={FOR_ALL}>The same for every line…</option>}
          {titlesOf(sheet).map((title) => (
            <option key={title} value={title}>
              {revealInvisible(title)}
            </option>
          ))}
        </Select>
      </Field>
      {same &&
        (column.words.length > 0 ? (
          <Select aria-label={label} required value={forAll} onChange={(e) => onForAll(column.name, e.target.value)}>
            <option value="">Choose…</option>
            {column.words.map((word) => (
              <option key={word} value={word}>
                {word}
              </option>
            ))}
          </Select>
        ) : (
          <Input aria-label={label} required maxLength={40} value={forAll} onChange={(e) => onForAll(column.name, e.target.value)} />
        ))}
    </div>
  );
}

/** The words that stand in a column of the file, and what each means. They are translated here and not sent. */
function Words({ column, title, sheet, settings, onMeaning }: {
  column: ShadowColumn;
  title: string;
  sheet: Sheet;
  settings: Settings;
  onMeaning: (name: string, word: string, meaning: string) => void;
}) {
  const words = useMemo(() => wordsIn(sheet, title), [sheet, title]);
  if (!words.length) return <p className="self-center text-sm text-ink-2">This column is empty.</p>;
  if (words.length > SHOWN_WORDS)
    return (
      <p className="self-center text-sm text-ink">
        This column has {fmtInt(words.length)} different values. Is it the right one? Known here: {column.words.join(", ")}.
      </p>
    );
  return (
    <table className="self-start text-left text-sm" aria-label={`What the words in ${revealInvisible(title)} mean`}>
      <thead>
        <tr className="text-xs text-ink-2">
          <th scope="col" className="pb-1 pr-3 font-semibold">Your word</th>
          <th scope="col" className="pb-1 pr-3 text-right font-semibold">Lines</th>
          <th scope="col" className="pb-1 font-semibold">What it means</th>
        </tr>
      </thead>
      <tbody>
        {words.map(({ word, lines }) => (
          <tr key={word}>
            <td className="break-all py-0.5 pr-3 text-ink">{revealInvisible(word)}</td>
            <td className="num-col py-0.5 pr-3 text-right text-ink-2">{fmtInt(lines)}</td>
            <td className="py-0.5">
              <Select
                aria-label={`What ${revealInvisible(word)} means`}
                value={meaningOf(column, word, settings.meanings) ?? ""}
                onChange={(e) => onMeaning(column.name, word.trim().toLowerCase(), e.target.value)}
              >
                {usualMeaning(column, word) === undefined && <option value="">Not known: these lines are left out</option>}
                {column.words.map((meaning) => (
                  <option key={meaning} value={meaning}>
                    {meaning}
                  </option>
                ))}
              </Select>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function Sent({ table, names, columns }: { table: SentTable; names: number; columns: ShadowColumn[] }) {
  const unread = table.columns
    .map((name, i) => ({ name, lines: table.lines.filter((line) => line[i + 1] === UNREADABLE).length }))
    .filter((found) => found.lines > 0);
  const about = Object.fromEntries(columns.map((column) => [column.name, column.about]));
  return (
    <div className="space-y-3 text-sm">
      <p className="text-ink">
        {fmtCount(table.lines.length, "line")} with {fmtCount(table.columns.length, "column")}.{" "}
        {names > 0 && <>{fmtInt(names)} names of payments and customers are numbers in it, and nobody here can turn them back. </>}
        Your settings go along. Nothing else leaves this browser: no other column, no word of your own, no file name.
      </p>
      {unread.length > 0 && (
        <div>
          <p className="text-ink">Some cells hold something else than their column should. They are sent as a question mark, and their lines are left out:</p>
          <ul className="mt-1 list-disc pl-5 text-ink">
            {unread.map(({ name, lines }) => (
              <li key={name}>
                {about[name]}: {fmtCount(lines, "line")}
              </li>
            ))}
          </ul>
        </div>
      )}
      <details>
        <summary className="cursor-pointer font-medium text-ink">The first {Math.min(SHOWN_LINES, table.lines.length)} lines, exactly as they are sent</summary>
        <div className="mt-2">
          <Table label="Lines as they are sent" headers={["Line", ...table.columns]}>
            {table.lines.slice(0, SHOWN_LINES).map((line) => (
              <tr key={line[0]}>
                {line.map((cell, i) => (
                  <Td key={i} className="whitespace-nowrap">
                    {cell === null ? <span className="text-ink-2">empty</span> : String(cell)}
                  </Td>
                ))}
              </tr>
            ))}
          </Table>
        </div>
      </details>
    </div>
  );
}

/** What the API could not read: the line, the column and why. It never repeats the value. */
function Problems({ error }: { error: unknown }) {
  if (!(error instanceof ApiError)) return null;
  if (error.code !== "nothing_readable" || !Array.isArray(error.details)) return <ValidationDetails error={error} root="settings" />;
  return (
    <Notice>
      <ul className="list-disc space-y-1 pl-5">
        {(error.details as { line: number; column: string; why: string }[]).map((found, i) => (
          <li key={i}>
            Line {fmtInt(found.line)}, {found.column}: {found.why}
          </li>
        ))}
      </ul>
    </Notice>
  );
}
