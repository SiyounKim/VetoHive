import { countInvisible, prettyJson, revealInvisible } from "@/lib/text";
import { keyboardScrollable } from "./ui";

/**
 * Text written by an agent, a tool, a document or an end user. React renders it as text (never
 * markup); invisible and bidi-control characters are made visible; it is never turned into a
 * link. The dashed frame tells the analyst it is data under investigation, not an instruction.
 */
export function UntrustedText({ text, label = "Untrusted content" }: { text: string | null | undefined; label?: string }) {
  if (text === null || text === undefined || text === "") {
    return <span className="text-sm text-ink-2">None provided</span>;
  }
  const hidden = countInvisible(text);
  return (
    <div className="rounded-md border border-dashed border-line p-2">
      <div className="mb-1 text-[11px] font-medium uppercase tracking-wide text-ink-2">
        {label}
        {hidden > 0 && ` · ${hidden} hidden or direction-control character${hidden === 1 ? "" : "s"} shown as ⟨U+…⟩`}
      </div>
      <p dir="ltr" className="whitespace-pre-wrap break-words font-mono text-xs text-ink [unicode-bidi:isolate]">
        {revealInvisible(text)}
      </p>
    </div>
  );
}

export function JsonBlock({ value, label, untrusted = true }: { value: unknown; label?: string; untrusted?: boolean }) {
  const text = revealInvisible(prettyJson(value));
  return (
    <div className={untrusted ? "rounded-md border border-dashed border-line" : "rounded-md border border-line"}>
      {(label || untrusted) && (
        <div className="border-b border-line px-2 py-1 text-[11px] font-medium uppercase tracking-wide text-ink-2">
          {label ?? "Data"}
          {untrusted && " · untrusted"}
        </div>
      )}
      <pre
        dir="ltr"
        ref={keyboardScrollable(label ?? "Data")}
        className="max-h-96 overflow-auto whitespace-pre-wrap break-words p-2 font-mono text-xs text-ink [unicode-bidi:isolate]"
      >
        {text}
      </pre>
    </div>
  );
}
