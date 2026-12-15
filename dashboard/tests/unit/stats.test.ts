import { describe, expect, it } from "vitest";
import { wilson } from "@/lib/stats";

// Same reference values as backend/tests/unit/test_stats.py, so the dashboard and the API agree.
describe("wilson", () => {
  it.each([
    [5, 10, 0.2366, 0.7634],
    [0, 10, 0, 0.2775],
    [10, 10, 0.7225, 1],
    [1, 1, 0.2065, 1],
    [950, 1000, 0.9347, 0.9619],
  ])("%d/%d", (k, n, low, high) => {
    const ci = wilson(k, n);
    expect(ci).not.toBeNull();
    expect(ci?.[0]).toBeCloseTo(low, 4);
    expect(ci?.[1]).toBeCloseTo(high, 4);
  });

  it("is undefined without observations and rejects impossible counts", () => {
    expect(wilson(0, 0)).toBeNull();
    expect(() => wilson(3, 2)).toThrow(RangeError);
    expect(() => wilson(-1, 2)).toThrow(RangeError);
    expect(() => wilson(1.5, 2)).toThrow(RangeError);
  });

  it("always contains the point estimate", () => {
    for (let n = 1; n < 60; n++) {
      for (let k = 0; k <= n; k++) {
        const [low, high] = wilson(k, n) ?? [Number.NaN, Number.NaN];
        expect(low).toBeLessThanOrEqual(k / n);
        expect(high).toBeGreaterThanOrEqual(k / n);
      }
    }
  });
});
