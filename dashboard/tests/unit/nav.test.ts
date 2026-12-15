import { describe, expect, it } from "vitest";
import { safeNextPath } from "@/lib/nav";

describe("safeNextPath (post-login redirect)", () => {
  it.each([
    ["/events?min_severity=high", "/events?min_severity=high"],
    ["/approvals?id=7f3c#top", "/approvals?id=7f3c#top"],
    ["/agents/123", "/agents/123"],
    ["/", "/"],
  ])("keeps same-origin path %s", (raw, expected) => {
    expect(safeNextPath(raw)).toBe(expected);
  });

  it.each([
    null,
    undefined,
    "",
    "https://evil.example/",
    "//evil.example/path",
    "/\\evil.example",
    "\\\\evil.example",
    "/%5C%5Cevil.example", // stays on this origin, so it is allowed only as a harmless path
    "javascript:alert(1)",
    "evil.example",
    "/login",
    "/login?next=//evil.example",
    "/v1/admin/tenant/kill-switch",
    "/\tjavascript:alert(1)",
    "/\n//evil.example",
    "/" + "a".repeat(3000),
  ])("rejects %j", (raw) => {
    const out = safeNextPath(raw as string | null | undefined);
    expect(out.startsWith("/")).toBe(true);
    expect(out.startsWith("//")).toBe(false);
    expect(new URL(out, "https://dashboard.invalid").origin).toBe("https://dashboard.invalid");
    if (raw !== "/%5C%5Cevil.example") expect(out).toBe("/");
  });
});
