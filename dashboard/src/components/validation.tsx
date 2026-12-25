import { ApiError } from "@/lib/api";
import { Mono } from "./ui";

/** What exactly the API found wrong with a document or with settings: where, and why. */
export function ValidationDetails({ error, root = "document" }: { error: unknown; root?: string }) {
  if (!(error instanceof ApiError) || !Array.isArray(error.details)) return null;
  return (
    <ul className="mb-3 list-disc space-y-1 pl-5 text-xs text-ink">
      {(error.details as ({ loc?: string[]; message?: string; type?: string; text?: string } | string)[]).map((d, i) => (
        <li key={i}>
          {typeof d === "string" ? (
            d
          ) : d.text ? (
            d.text
          ) : (
            <>
              <Mono>{(d.loc ?? []).join(".") || root}</Mono> {d.message ?? d.type}
            </>
          )}
        </li>
      ))}
    </ul>
  );
}
