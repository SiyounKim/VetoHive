import { NextRequest } from "next/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import { contentSecurityPolicy, forwardedRequestHeaders, isForwardedApiPath, proxy } from "@/proxy";

afterEach(() => {
  vi.unstubAllEnvs();
});

describe("API forwarding allowlist", () => {
  it.each(["/v1/auth/login", "/v1/auth/me", "/v1/admin/events", "/v1/admin/agents/7f3c/suspend"])(
    "forwards %s",
    (path) => expect(isForwardedApiPath(path)).toBe(true),
  );

  it.each([
    "/v1/gateway/tool-calls",
    "/v1/llm/chat",
    "/v1/mcp",
    "/v1/admin", // no trailing slash: not an admin resource
    "/v1/adminx/events",
    "/v1/admin/..%2Fgateway/tool-calls",
    "/v1/admin/%2e%2e/gateway",
    "/v1/admin/x%5Cy",
    "/v1/admin/x%00",
    "/v1/admin\\..\\gateway",
    "/metrics",
  ])("does not forward %s", (path) => expect(isForwardedApiPath(path)).toBe(false));

  it("answers non-admin API paths itself with 404", async () => {
    const res = proxy(new NextRequest("http://dashboard.test/v1/gateway/tool-calls", { method: "POST" }));
    expect(res.status).toBe(404);
    expect(await res.json()).toMatchObject({ error: { code: "not_found" } });
    expect(res.headers.get("x-middleware-rewrite")).toBeNull();
  });

  it("rewrites admin paths to the configured API origin only", () => {
    vi.stubEnv("HONEYBEE_API_URL", "http://api.internal:8000");
    const res = proxy(new NextRequest("http://dashboard.test/v1/admin/events?min_severity=high"));
    expect(res.headers.get("x-middleware-rewrite")).toBe("http://api.internal:8000/v1/admin/events?min_severity=high");
  });
});

describe("client address headers", () => {
  const incoming = new Headers({
    "x-forwarded-for": "203.0.113.9",
    forwarded: "for=203.0.113.9",
    "x-real-ip": "203.0.113.9",
    cookie: "hb_session=abc",
    "x-csrf-token": "t",
  });

  it("are dropped unless a trusted proxy sets them", () => {
    const out = forwardedRequestHeaders(incoming, false);
    expect(out.has("x-forwarded-for") || out.has("forwarded") || out.has("x-real-ip")).toBe(false);
    expect(out.get("cookie")).toBe("hb_session=abc");
    expect(out.get("x-csrf-token")).toBe("t");
  });

  it("are kept when DASHBOARD_TRUST_PROXY_HEADERS=true", () => {
    expect(forwardedRequestHeaders(incoming, true).get("x-forwarded-for")).toBe("203.0.113.9");
  });

  it("are not part of the rewritten request by default", () => {
    const req = new NextRequest("http://dashboard.test/v1/auth/login", {
      method: "POST",
      headers: { "x-forwarded-for": "198.51.100.7", "content-type": "application/json" },
    });
    const overridden = (proxy(req).headers.get("x-middleware-override-headers") ?? "").split(",");
    expect(overridden).toContain("content-type");
    expect(overridden).not.toContain("x-forwarded-for");
  });
});

describe("content security policy", () => {
  it("is strict in production", () => {
    const csp = contentSecurityPolicy("abc", { dev: false, tls: true });
    expect(csp).toContain("script-src 'self' 'nonce-abc' 'strict-dynamic'");
    expect(csp).toContain("frame-ancestors 'none'");
    expect(csp).toContain("object-src 'none'");
    expect(csp).toContain("base-uri 'none'");
    expect(csp).toContain("upgrade-insecure-requests");
    expect(csp).not.toContain("unsafe-inline");
    expect(csp).not.toContain("unsafe-eval");
  });

  it("allows eval only in development, for React's dev tooling", () => {
    expect(contentSecurityPolicy("abc", { dev: true, tls: false })).toContain("'unsafe-eval'");
  });

  it("uses a fresh nonce per page request and passes it to the renderer", () => {
    const nonces = new Set<string>();
    for (let i = 0; i < 5; i++) {
      const res = proxy(new NextRequest("http://dashboard.test/events"));
      const csp = res.headers.get("content-security-policy") ?? "";
      const nonce = /'nonce-([^']+)'/.exec(csp)?.[1];
      expect(nonce).toBeTruthy();
      expect(res.headers.get("x-middleware-request-x-nonce")).toBe(nonce);
      expect(res.headers.get("cache-control")).toBe("no-store");
      nonces.add(nonce ?? "");
    }
    expect(nonces.size).toBe(5);
  });
});
