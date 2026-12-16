import path from "node:path";
import { ESLint } from "eslint";
import { describe, expect, it } from "vitest";

// The dashboard's guard against cross-site scripting (threat T32) relies on these lint rules.
// A clean lint run shows only that the code breaks none of them. This test shows that they still
// fire, so an ESLint or plugin upgrade cannot switch them off unnoticed. (In H2, ESLint 10 ran
// with plugins whose declared peer range ends at ESLint 9.)
const PROBE = `
export function Probe({ html }: { html: string }) {
  const el = document.createElement("div");
  el.innerHTML = html;
  el.outerHTML = html;
  eval(html);
  const make = new Function(html);
  const loose: any = make;
  return <div dangerouslySetInnerHTML={{ __html: html }} data-x={String(loose)} />;
}
`;

describe("lint rules that keep untrusted text out of markup", () => {
  it("reports every forbidden construct as an error", async () => {
    const eslint = new ESLint({ cwd: path.resolve(__dirname, "../..") });
    const results = await eslint.lintText(PROBE, { filePath: "src/lint-probe.tsx" });
    const errors = results
      .flatMap((r) => r.messages)
      .filter((m) => m.severity === 2)
      .map((m) => m.ruleId)
      .sort();
    expect(errors).toEqual([
      "@typescript-eslint/no-explicit-any",
      "no-restricted-properties", // innerHTML
      "no-restricted-properties", // outerHTML
      "no-restricted-syntax", // eval
      "no-restricted-syntax", // new Function
      "react/no-danger", // dangerouslySetInnerHTML
    ]);
  }, 60_000);
});
