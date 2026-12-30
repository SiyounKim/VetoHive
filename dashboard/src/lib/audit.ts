import type { AuditVerification } from "./types";

/** What each finding of `GET /v1/admin/audit/verify` means to somebody who has to act on it (docs/api.md). */
export const FINDINGS: Record<string, string> = {
  sequence_gap: "Entries are missing at this place, and no retention run says that it deleted them.",
  broken_link: "This entry does not follow the one before it. One of the two has been changed since.",
  mac_mismatch: "This entry has been changed since it was written, or was not written by Honeybee.",
  head_mismatch: "The trail does not end where it should. Its newest entries have been taken away or replaced.",
  unknown_key_version:
    "This entry is under a version of the audit key that the server does not have. Whoever runs it has to put that version back.",
  key_went_back: "This entry is under an older version of the audit key than the one before it. Honeybee never goes back.",
  older_key:
    "Every entry is in order, but the last ones are under an older version of the audit key than the newest. If the key has just been changed, honeybee rotate-audit-key is still to be run. If it has been run, whatever was recorded since has been taken away.",
};

/** How to say it: whole, broken, or in order with something left to do or to look into. */
export function verdict(result: AuditVerification): { tone: "good" | "warning" | "critical"; label: string; meaning: string | null } {
  if (result.ok) return { tone: "good", label: "Intact", meaning: null };
  const meaning = FINDINGS[result.error ?? ""] ?? null;
  return result.error === "older_key"
    ? { tone: "warning", label: "Not under the newest key", meaning }
    : { tone: "critical", label: "Broken", meaning };
}
