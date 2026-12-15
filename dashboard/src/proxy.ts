import { NextResponse, type NextRequest } from "next/server";

/**
 * Runs in front of every request the dashboard serves.
 *
 * 1. `/v1/auth/*` and `/v1/admin/*` are forwarded to the Honeybee admin API, so the session
 *    cookie stays first-party (SameSite=Strict, HttpOnly) and the browser never talks to the
 *    API origin directly. Nothing else under `/v1/` is forwarded: the agent gateway, LLM proxy
 *    and MCP endpoint are not reachable through the dashboard origin.
 * 2. Pages get a strict, nonce-based Content-Security-Policy with a fresh nonce per request.
 */

const FORWARDED_PREFIXES = ["/v1/auth/", "/v1/admin/"] as const;

function apiOrigin(): URL {
  // Read per request so one build can be pointed at different backends at deploy time.
  return new URL(process.env.HONEYBEE_API_URL ?? "http://127.0.0.1:8000");
}

// Encoded separators, dots and NULs have no place in an admin API path (ids are UUIDs or numbers
// and the client encodes every segment). Refusing them means the API never has to decide whether
// `/v1/admin/..%2Fgateway` is one segment or two.
const SUSPICIOUS_PATH = /%(?:2f|5c|2e|00)|\\/i;

export function isForwardedApiPath(pathname: string): boolean {
  if (SUSPICIOUS_PATH.test(pathname)) return false;
  return FORWARDED_PREFIXES.some((prefix) => pathname.startsWith(prefix));
}

// Client-address headers are only worth anything if a reverse proxy we trust set them. Next passes
// request headers through a rewrite unchanged, so without such a proxy they are whatever the
// browser (or an attacker's script) chose, and the API's per-IP login limit would read a forged
// address. They are dropped unless DASHBOARD_TRUST_PROXY_HEADERS=true says a trusted proxy in
// front of the dashboard overwrites them (pair it with HONEYBEE_TRUSTED_PROXY_COUNT=1 on the API).
const CLIENT_ADDRESS_HEADERS = ["x-forwarded-for", "forwarded", "x-real-ip"] as const;

export function forwardedRequestHeaders(incoming: Headers, trustProxyHeaders: boolean): Headers {
  const headers = new Headers(incoming);
  if (!trustProxyHeaders) for (const name of CLIENT_ADDRESS_HEADERS) headers.delete(name);
  return headers;
}

function nonce(): string {
  const bytes = new Uint8Array(18);
  crypto.getRandomValues(bytes);
  return btoa(String.fromCharCode(...bytes));
}

export function contentSecurityPolicy(value: string, opts: { dev: boolean; tls: boolean }): string {
  const directives = [
    "default-src 'self'",
    `script-src 'self' 'nonce-${value}' 'strict-dynamic'${opts.dev ? " 'unsafe-eval'" : ""}`,
    `style-src 'self' 'nonce-${value}'`,
    "img-src 'self' data:",
    "font-src 'self'",
    "connect-src 'self'",
    "manifest-src 'self'",
    "worker-src 'self'",
    "frame-src 'none'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ];
  if (opts.tls) directives.push("upgrade-insecure-requests");
  return directives.join("; ");
}

export function proxy(request: NextRequest) {
  const { pathname, search } = request.nextUrl;

  if (pathname === "/v1" || pathname.startsWith("/v1/")) {
    if (!isForwardedApiPath(pathname)) {
      return NextResponse.json(
        { error: { code: "not_found", message: "Not found", request_id: "" } },
        { status: 404 },
      );
    }
    // Only the path and query are taken from the request; the origin is fixed configuration.
    const target = apiOrigin();
    target.pathname = pathname;
    target.search = search;
    const headers = forwardedRequestHeaders(request.headers, process.env.DASHBOARD_TRUST_PROXY_HEADERS === "true");
    return NextResponse.rewrite(target, { request: { headers } });
  }

  const value = nonce();
  const csp = contentSecurityPolicy(value, {
    dev: process.env.NODE_ENV === "development",
    tls: process.env.DASHBOARD_TLS === "true",
  });
  const requestHeaders = new Headers(request.headers);
  requestHeaders.set("x-nonce", value);
  requestHeaders.set("Content-Security-Policy", csp);
  const response = NextResponse.next({ request: { headers: requestHeaders } });
  response.headers.set("Content-Security-Policy", csp);
  response.headers.set("Cache-Control", "no-store");
  if (process.env.DASHBOARD_TLS === "true") {
    response.headers.set("Strict-Transport-Security", "max-age=63072000; includeSubDomains");
  }
  return response;
}

export const config = {
  matcher: [
    {
      source: "/((?!_next/static|_next/image|favicon.ico|icon.svg).*)",
      missing: [
        { type: "header", key: "next-router-prefetch" },
        { type: "header", key: "purpose", value: "prefetch" },
      ],
    },
  ],
};
