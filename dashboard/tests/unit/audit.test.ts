import { describe, expect, it } from "vitest";
import { FINDINGS, verdict } from "@/lib/audit";
import type { AuditVerification } from "@/lib/types";

const result = (error: string | null): AuditVerification => ({
  ok: error === null,
  checked: 3,
  head_seq: 3,
  key_versions: [1],
  error,
  failed_seq: error === null ? null : 2,
  verified_at: "2026-12-30T00:00:00Z",
});

describe("what a verification of the audit trail has found", () => {
  it("says that a whole trail is whole", () => {
    expect(verdict(result(null))).toEqual({ tone: "good", label: "Intact", meaning: null });
  });

  it("explains every other finding, and calls it broken", () => {
    for (const error of Object.keys(FINDINGS).filter((name) => name !== "older_key")) {
      expect(verdict(result(error))).toEqual({ tone: "critical", label: "Broken", meaning: FINDINGS[error] });
    }
  });

  it("does not call a trail broken that waits for the newest key, nor call it intact", () => {
    const { tone, label, meaning } = verdict(result("older_key"));
    expect([tone, label]).toEqual(["warning", "Not under the newest key"]);
    expect(meaning).toContain("has been taken away");
  });

  it("does not hide a finding that it does not know", () => {
    expect(verdict(result("something_new"))).toEqual({ tone: "critical", label: "Broken", meaning: null });
  });
});
