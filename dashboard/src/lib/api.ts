// Same-origin client for the Honeybee admin API. The session cookie is HttpOnly and SameSite=Strict
// (set by the API, forwarded by src/proxy.ts); state-changing requests also carry the CSRF token,
// which is held in memory only.

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly requestId: string | null = null,
    readonly details: unknown = undefined,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

export type QueryValue = string | number | boolean | null | undefined;
export type Query = Record<string, QueryValue>;

let csrfToken: string | null = null;
const unauthorizedListeners = new Set<() => void>();
const heldBackListeners = new Set<() => void>();

export function setCsrfToken(token: string | null): void {
  csrfToken = token;
}

export function onUnauthorized(listener: () => void): () => void {
  unauthorizedListeners.add(listener);
  return () => unauthorizedListeners.delete(listener);
}

/** The API has started to hold this session back, until its user changes something (lib/account.ts). */
export function onHeldBack(listener: () => void): () => void {
  heldBackListeners.add(listener);
  return () => heldBackListeners.delete(listener);
}

/** Encodes every interpolated value as one path segment: ids can never add or climb segments. */
export function apiPath(strings: TemplateStringsArray, ...values: (string | number)[]): string {
  let out = strings[0] ?? "";
  values.forEach((value, i) => {
    out += encodeURIComponent(String(value)) + (strings[i + 1] ?? "");
  });
  return out;
}

export function withQuery(path: string, query?: Query): string {
  if (!path.startsWith("/v1/auth/") && !path.startsWith("/v1/admin/")) {
    throw new Error(`Not an admin API path: ${path}`);
  }
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(query ?? {})) {
    if (value !== undefined && value !== null && value !== "") params.set(key, String(value));
  }
  const qs = params.toString();
  return qs ? `${path}?${qs}` : path;
}

export function parseError(status: number, body: unknown): ApiError {
  const envelope =
    body && typeof body === "object" && "error" in body ? (body as { error: unknown }).error : null;
  if (envelope && typeof envelope === "object") {
    const e = envelope as Record<string, unknown>;
    const code = typeof e.code === "string" ? e.code : "http_error";
    const message = typeof e.message === "string" ? e.message : `Request failed (${status})`;
    const requestId = typeof e.request_id === "string" && e.request_id ? e.request_id : null;
    return new ApiError(status, code, message, requestId, e.details);
  }
  return new ApiError(status, status === 0 ? "network_error" : "http_error", `Request failed (${status})`);
}

type Method = "GET" | "POST" | "PATCH" | "PUT" | "DELETE";

async function request<T>(method: Method, path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (method !== "GET" && csrfToken) headers["X-CSRF-Token"] = csrfToken;
  let response: Response;
  try {
    response = await fetch(path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: "same-origin",
      cache: "no-store",
      redirect: "error",
      signal,
    });
  } catch (err) {
    if (err instanceof DOMException && err.name === "AbortError") throw err;
    throw new ApiError(0, "network_error", "The dashboard could not reach the Honeybee API.");
  }
  const text = await response.text();
  let data: unknown = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = null;
    }
  }
  if (!response.ok) {
    const error = parseError(response.status, data);
    // A wrong password or code is not a lost session: only other 401s sign the console out.
    if (response.status === 401 && path !== "/v1/auth/login" && path !== "/v1/auth/login/code") {
      unauthorizedListeners.forEach((listener) => listener());
    }
    if (error.code === "password_change_required" || error.code === "mfa_required") {
      heldBackListeners.forEach((listener) => listener());
    }
    throw error;
  }
  return data as T;
}

export const api = {
  get: <T>(path: string, query?: Query, signal?: AbortSignal) =>
    request<T>("GET", withQuery(path, query), undefined, signal),
  post: <T>(path: string, body: unknown = {}) => request<T>("POST", withQuery(path), body),
  patch: <T>(path: string, body: unknown) => request<T>("PATCH", withQuery(path), body),
  put: <T>(path: string, body: unknown) => request<T>("PUT", withQuery(path), body),
  delete: <T>(path: string) => request<T>("DELETE", withQuery(path)),
};

export function errorMessage(err: unknown): string {
  if (err instanceof ApiError) {
    const id = err.requestId ? ` (request ${err.requestId})` : "";
    if (err.status === 403 && err.code === "forbidden") return `You do not have permission for this action${id}.`;
    return `${err.message}${id}`;
  }
  return "Unexpected error.";
}
