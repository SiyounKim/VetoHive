// Untrusted text (event evidence, agent justifications, tool arguments, document excerpts) is
// rendered by React as text, never as markup. On top of that, invisible and direction-changing
// characters are made visible, so attacker-supplied text cannot visually reorder itself
// ("Trojan Source"-style bidi overrides) or hide content from the analyst reading it.

// Everything that renders as nothing or moves other text, written as escapes so the list itself
// can be reviewed (a raw invisible character in source code is exactly the problem it solves):
//   C0 controls except tab and newline, DEL and C1 controls, soft hyphen, Arabic letter mark,
//   Hangul and Khmer fillers, Mongolian variation selectors, zero-width space/joiners and the
//   LRM/RLM marks, line/paragraph separators, bidi embeddings and overrides (U+202A-202E), word
//   joiner, invisible operators and bidi isolates (U+2060-206F), Hangul filler, variation
//   selectors (U+FE00-FE0F), the BOM, the halfwidth Hangul filler, interlinear annotation marks,
//   tag characters (U+E0000-E007F, "ASCII smuggling") and supplementary variation selectors
//   (U+E0100-E01EF, used to hide bytes after an emoji).
const INVISIBLE = new RegExp(
  "[\\u0000-\\u0008\\u000B-\\u001F\\u007F-\\u009F\\u00AD\\u061C\\u115F\\u1160\\u17B4\\u17B5" +
    "\\u180B-\\u180F\\u200B-\\u200F\\u2028-\\u202E\\u2060-\\u206F\\u3164\\uFE00-\\uFE0F\\uFEFF\\uFFA0" +
    "\\uFFF9-\\uFFFB\\u{E0000}-\\u{E007F}\\u{E0100}-\\u{E01EF}]",
  "gu",
);

export function revealInvisible(text: string): string {
  return text.replace(INVISIBLE, (ch) => {
    const cp = ch.codePointAt(0) ?? 0;
    return `⟨U+${cp.toString(16).toUpperCase().padStart(4, "0")}⟩`;
  });
}

export function countInvisible(text: string): number {
  return text.match(INVISIBLE)?.length ?? 0;
}

export function truncate(text: string, max: number): string {
  if (text.length <= max) return text;
  return `${text.slice(0, Math.max(0, max - 1))}…`;
}

/** Stable, readable JSON for evidence and arguments (rendered as text). */
export function prettyJson(value: unknown): string {
  try {
    return JSON.stringify(value, null, 2) ?? "null";
  } catch {
    return String(value);
  }
}
