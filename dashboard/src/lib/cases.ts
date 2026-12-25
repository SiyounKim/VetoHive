// Past cases that a person hands in for a replay (docs/integrations.md). They are read in the browser and
// sent for one answer. Neither the console nor the API keeps them.

import type { Schema, Values } from "./schema";

export const MAX_CASES = 200;
/** The API takes 4 MB with everything else in the request. */
export const MAX_FILE_BYTES = 3_900_000;

export type ParsedCases = { items: Values[]; problem?: undefined } | { items?: undefined; problem: string };

/** One case as a file has to hold it, with the arguments of this tool and the systems that it asks. */
export function exampleCase(definition?: Values): Values {
  const { properties = {} } = (definition?.input_schema ?? {}) as Schema;
  const { records = {} } = (definition?.facts ?? {}) as { records?: Record<string, { provider?: string }> };
  const values = Object.entries(properties).map(([name, s]) => [name, s.type === "integer" ? 4900 : "…"]);
  const answers = Object.entries(records).map(([kind, s]) => [kind, { "…": `the ${kind} as ${s.provider} returns it, unchanged` }]);
  return {
    id: "case-17",
    at: "2026-11-03T14:05:00Z",
    arguments: Object.fromEntries(values),
    records: Object.fromEntries(answers),
    outcome: "approved",
  };
}

function isObject(value: unknown): value is Values {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function checked(items: unknown[]): ParsedCases {
  if (items.length === 0) return { problem: "There is no case in it." };
  if (items.length > MAX_CASES) {
    return { problem: `A replay takes at most ${MAX_CASES} cases, and these are ${items.length}. Split them.` };
  }
  const wrong = items.findIndex((item) => !isObject(item));
  return wrong >= 0 ? { problem: `Case ${wrong + 1} is not a JSON object.` } : { items: items as Values[] };
}

/** A JSON list of cases, `{"items": [...]}`, a single case, or one case per line. */
export function parseCases(text: string): ParsedCases {
  const trimmed = text.replace(/^\uFEFF/, "").trim();
  if (!trimmed) return { problem: "It is empty." };
  try {
    const value: unknown = JSON.parse(trimmed);
    if (Array.isArray(value)) return checked(value);
    if (isObject(value)) return checked(Array.isArray(value.items) ? value.items : [value]);
    return { problem: "It holds no list of cases." };
  } catch {
    // not one JSON value: one per line, perhaps
  }
  const items: unknown[] = [];
  for (const [index, line] of trimmed.split("\n").entries()) {
    if (!line.trim()) continue;
    try {
      items.push(JSON.parse(line));
    } catch {
      return { problem: `Line ${index + 1} is not valid JSON.` };
    }
  }
  return checked(items);
}
