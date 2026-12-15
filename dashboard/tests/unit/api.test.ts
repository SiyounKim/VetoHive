import { describe, expect, it } from "vitest";
import { ApiError, apiPath, errorMessage, parseError, withQuery } from "@/lib/api";

describe("apiPath", () => {
  it("encodes every interpolated value as exactly one segment", () => {
    const id = "../../gateway/tool-calls?x=1#y";
    const path = apiPath`/v1/admin/agents/${id}/suspend`;
    expect(path).toBe("/v1/admin/agents/..%2F..%2Fgateway%2Ftool-calls%3Fx%3D1%23y/suspend");
    expect(path.split("/")).toHaveLength(6);
  });
  it("accepts numbers", () => {
    expect(apiPath`/v1/admin/policies/${7}/activate`).toBe("/v1/admin/policies/7/activate");
  });
});

describe("withQuery", () => {
  it("drops empty values and encodes the rest", () => {
    expect(withQuery("/v1/admin/events", { min_severity: "high", category: "", agent_id: undefined, limit: 50 })).toBe(
      "/v1/admin/events?min_severity=high&limit=50",
    );
    expect(withQuery("/v1/admin/tool-calls", { tool: "a&b=c" })).toBe("/v1/admin/tool-calls?tool=a%26b%3Dc");
  });
  it("refuses anything outside the admin and auth APIs", () => {
    for (const bad of ["/v1/gateway/tool-calls", "https://evil.example/v1/admin/x", "//evil.example", "/v1/llm/chat"]) {
      expect(() => withQuery(bad)).toThrow(/Not an admin API path/);
    }
  });
});

describe("parseError", () => {
  it("reads the error envelope", () => {
    const err = parseError(409, {
      error: { code: "separation_of_duties", message: "Requester cannot approve", request_id: "r-1", details: [1] },
    });
    expect(err).toBeInstanceOf(ApiError);
    expect([err.status, err.code, err.message, err.requestId, err.details]).toEqual([
      409,
      "separation_of_duties",
      "Requester cannot approve",
      "r-1",
      [1],
    ]);
  });
  it("falls back for bodies that are not envelopes", () => {
    expect(parseError(502, "<html>").code).toBe("http_error");
    expect(parseError(0, null).code).toBe("network_error");
    expect(parseError(500, { error: { code: 5 } }).message).toBe("Request failed (500)");
  });
  it("words permission errors without echoing internals", () => {
    expect(errorMessage(new ApiError(403, "forbidden", "Missing permission users:manage", "r-2"))).toBe(
      "You do not have permission for this action (request r-2).",
    );
  });
});
