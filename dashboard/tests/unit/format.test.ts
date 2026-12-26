import { describe, expect, it } from "vitest";
import {
  answerLabel,
  boundTo,
  fmtCompact,
  fmtCount,
  fmtDateTime,
  fmtDuration,
  fmtPct,
  fmtRelative,
  fmtUsd,
  humanize,
  shortId,
} from "@/lib/format";

describe("formatting", () => {
  it("shows times in UTC", () => {
    expect(fmtDateTime("2026-12-15T23:59:58+09:00")).toBe("Dec 15, 14:59:58 UTC");
    expect(fmtDateTime(null)).toBe("–");
    expect(fmtDateTime("garbage")).toBe("–");
  });
  it("formats money for tiny per-request costs", () => {
    expect(fmtUsd(0)).toBe("$0.00");
    expect(fmtUsd(0.000123)).toBe("$0.000123");
    expect(fmtUsd(0.5)).toBe("$0.50");
    expect(fmtUsd(1234.5)).toBe("$1,234.50");
  });
  it("formats counts, percentages and codes", () => {
    expect(fmtCompact(9_999)).toBe("9,999");
    expect(fmtCompact(12_345)).toBe("12.3K");
    expect(fmtPct(0.1234)).toBe("12.3%");
    expect(fmtPct(Number.NaN)).toBe("–");
    expect([1, 45, 60, 90, 300, 3600, 5400, 86_400, 172_800].map(fmtDuration)).toEqual([
      "1 second", "45 seconds", "1 minute", "90 seconds", "5 minutes", "1 hour", "90 minutes", "1 day", "2 days",
    ]);
    expect(humanize("require_approval")).toBe("Require approval");
    expect(humanize("tenant.kill_switch")).toBe("Tenant kill switch");
    expect(shortId("7f3c2a10-aaaa")).toBe("7f3c2a10");
  });
  it("describes relative times", () => {
    const now = Date.parse("2026-12-15T12:00:00Z");
    expect(fmtRelative("2026-12-15T11:59:58Z", now)).toBe("just now");
    expect(fmtRelative("2026-12-15T11:00:00Z", now)).toBe("1 hour ago");
    expect(fmtRelative("2026-12-17T12:00:00Z", now)).toBe("in 2 days");
    expect(fmtRelative(null, now)).toBe("never");
  });
});

describe("answerLabel", () => {
  const call = { status: "executed", error_code: null, output_quarantined: false, reconciliation: null };
  it.each([
    [call, "Returned to the agent"],
    [{ ...call, output_quarantined: true }, "Quarantined (not returned to the agent as trusted content)"],
    [{ ...call, error_code: "output_withheld" }, "Withheld: it could not be inspected"],
    [{ ...call, error_code: "response_too_large" }, "None returned to the agent"],
    [{ ...call, reconciliation: { by: "system:lookup" } }, "None returned to the agent"], // it ran, unanswered
    [{ ...call, status: "rejected", error_code: "upstream_rejected" }, "Returned to the agent"],
    [{ ...call, status: "rejected", error_code: "upstream_unauthorized" }, "None returned to the agent"],
    [{ ...call, status: "unknown", error_code: "upstream_timeout" }, "None returned to the agent"],
    [{ ...call, status: "denied" }, "None returned to the agent"],
  ])("%j", (c, label) => {
    expect(answerLabel(c)).toBe(label);
  });
});

describe("boundTo", () => {
  it("names the certificate that a credential needs", () => {
    expect(boundTo(null)).toBe("none");
    expect(boundTo("uri:spiffe://shop.example/agents/refunds")).toBe("uri:spiffe://shop.example/agents/refunds");
    expect(boundTo(`sha256:${"ab".repeat(32)}`)).toBe("SHA-256 abababababababab…");
  });
});

describe("fmtCount", () => {
  it("counts one and many", () => {
    expect([fmtCount(0, "key"), fmtCount(1, "key"), fmtCount(1200, "key")]).toEqual(["0 keys", "1 key", "1,200 keys"]);
  });
});
