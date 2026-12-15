import { describe, expect, it } from "vitest";
import { linear, niceTicks } from "@/lib/scale";
import { bucketStart, denseBuckets } from "@/lib/series";

describe("niceTicks", () => {
  it.each([
    [0, [0, 1]],
    [-5, [0, 1]],
    [Number.NaN, [0, 1]],
    [1, [0, 0.5, 1]],
    [7, [0, 2, 4, 6, 8]],
    [10, [0, 5, 10]],
    [97, [0, 50, 100]],
    [1234, [0, 500, 1000, 1500]],
    [0.03, [0, 0.01, 0.02, 0.03]],
  ])("max %d -> %j", (max, ticks) => {
    expect(niceTicks(max)).toEqual(ticks);
  });
  it("always covers the maximum with at most count+1 ticks", () => {
    for (let max = 1; max < 5000; max += 37) {
      const ticks = niceTicks(max);
      expect(ticks.at(-1)).toBeGreaterThanOrEqual(max);
      expect(ticks.length).toBeLessThanOrEqual(5);
    }
  });
  it("linear never maps below zero", () => {
    const y = linear(10, 200);
    expect([y(-3), y(5), y(10)]).toEqual([0, 100, 200]);
    expect(linear(0, 100)(0)).toBe(0);
  });
});

describe("denseBuckets", () => {
  const end = Date.parse("2026-12-15T10:20:00Z");
  const rows = [
    { t: "2026-12-15T08:00:00+00:00", decision: "allow", count: 3 },
    { t: "2026-12-15T08:00:00+00:00", decision: "deny", count: 1 },
    { t: "2026-12-15T10:00:00+00:00", decision: "require_approval", count: 2 },
    { t: "2026-12-15T10:00:00+00:00", decision: "unknown", count: 99 },
    { t: "not a time", decision: "allow", count: 5 },
  ];

  it("zero-fills quiet hours and ignores unknown keys", () => {
    const keys = ["allow", "deny", "require_approval"] as const;
    const out = denseBuckets(rows, (r) => r.decision, keys, { unit: "hour", windowHours: 3, end });
    expect(out.map((b) => new Date(b.t).toISOString())).toEqual([
      "2026-12-15T07:00:00.000Z",
      "2026-12-15T08:00:00.000Z",
      "2026-12-15T09:00:00.000Z",
      "2026-12-15T10:00:00.000Z",
    ]);
    expect(out.map((b) => b.total)).toEqual([0, 4, 0, 2]);
    expect(out[1]?.values).toEqual({ allow: 3, deny: 1, require_approval: 0 });
  });

  it("buckets by UTC day", () => {
    expect(new Date(bucketStart(end, "day")).toISOString()).toBe("2026-12-15T00:00:00.000Z");
    const out = denseBuckets(rows, (r) => r.decision, ["allow"] as const, { unit: "day", windowHours: 72, end });
    expect(out).toHaveLength(4);
    expect(out.at(-1)?.values.allow).toBe(3);
  });
});
