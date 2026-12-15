# ADR-0009: Provider-independent LLM proxy and MCP endpoint

**Status:** Accepted · **Date:** 2026-12-15

## Context
F6 and F10; threats T36–T40 and T51–T57. Agents send prompts to LLM providers and discover
and call tools over the Model Context Protocol. Both are channels for data leakage (prompts
reach third parties), denial of wallet, injected content (completions) and capability
abuse. The controls have to stay deterministic and effective when the model, the agent or a
provider response is compromised.

## Decision

### LLM proxy (`POST /v1/llm/chat`, key scope `llm:proxy`)
- **One interface, several adapters** (`honeybee.llm`): OpenAI and OpenAI-compatible local
  servers (Chat Completions over `httpx`), Gemini (`generateContent` over `httpx`),
  Anthropic (the official SDK) and a deterministic `mock` that is off in production. A
  provider exists only when the operator has configured its key (or, for `local`, its URL).
  Base URLs are operator configuration; tenants and agents cannot choose a destination.
- **Opt-in tenant policy** (`llm` section, disabled by default): a model allowlist of
  `provider:model` globs, the agent roles that may use it, caps on `max_tokens`, message
  count and prompt size, daily token budgets per agent and per tenant, extra data types to
  redact from prompts and completions, the completion quarantine threshold, a maximum data
  classification per provider, and prices for cost accounting.
- **Pipeline.** (A) Load tenant, agent, policy and session state; run the deterministic
  checks. (B) Redact credentials (always) and any types the policy adds, then scan every
  message. A per-session cache keeps resent history from being reported again, but its risk
  still counts toward the decision. (C) Under the session lock: authorize (`authorize()`,
  where the first failing check decides), reserve the budget (estimated input plus
  `max_tokens`), then commit the request row, events and one audit entry **before** the
  provider is called. (D) Call the provider under an overall deadline. (E) Scan the
  completion. At or above the threshold it is quarantined (content withheld); otherwise
  redacted. Reconcile usage and cost; taint the session when injection was seen.
- **No prompt or completion text is stored**: only SHA-256 digests of the forwarded
  (redacted) prompt and of the completion.
- **Budget accounting follows what the provider may have processed.** An error status, or
  a request that never left the process, releases the reservation. A timeout or an exchange
  that broke after sending keeps it. Only never-sent requests and retryable error statuses
  are retried (`with_retries`), so a retry cannot be billed twice. The Anthropic SDK's own
  retries, which include timeouts, are turned off for this reason.
- **Separate rate-limit buckets** (`llm-` prefix) from tool calls.
- **Full-length scanning.** Detectors read a bounded window (50,000 characters from at most
  10,000 strings). Redaction covers up to 8 M characters in overlapping windows, and the
  gateway's scans run the deterministic detectors over whatever the window did not reach, so
  padding cannot hide a secret or an injection.
- **Exfiltration through rendering.** In a completion, a remote image link carrying a query
  string is a high-severity finding: a client that renders the answer sends the data with no
  user action. With the default threshold such completions are quarantined.

### Anthropic adapter
- Credentials, base URL and tracing options are passed explicitly. When they are, the SDK
  ignores credential environment variables, `ANTHROPIC_BASE_URL` and its tracing
  environment variables. Tracing records metadata only and propagates no trace context.
- The SDK's loggers are held at WARNING (its DEBUG output includes request bodies, i.e.
  prompts). The adapter refuses to start while `ANTHROPIC_CUSTOM_HEADERS` is set, because
  the SDK would add those headers to every proxied request.
- No sampling parameters are sent; `effort` maps to `output_config.effort`; only text blocks
  form the answer.
- **Server-side refusal fallbacks are deliberately not enabled.** A fallback would answer
  with a model the tenant's allowlist never approved. A refusal is returned to the agent as
  `finish_reason: "refusal"`.

### MCP endpoint (`POST /v1/mcp`, key scope `mcp`)
- Streamable HTTP transport with JSON responses only (no SSE stream). Protocol versions
  2025-11-25, 2025-06-18 and 2025-03-26. Methods: `initialize`, `ping`, `tools/list` and
  `tools/call`. Notifications and client responses are acknowledged with 202.
- `tools/list` returns exactly the tools the REST gateway shows this agent. Decoys are listed
  like any other tool. Annotations (`readOnlyHint`, `destructiveHint`, `openWorldHint`) come
  from registry metadata.
- `tools/call` runs the same `GatewayService.call_tool` pipeline as the REST gateway (policy,
  approvals, detection, audit, rate limits). Policy outcomes are tool results with
  `isError: true`, so the model sees why. Rate limiting is JSON-RPC error -32001 with HTTP
  429. An approval is presented as `_meta["honeybee/approval_id"]` and re-validated like any
  other.
- Session ids have the form `nonce.mac`: an HMAC keyed from the API-key pepper binds each id
  to the agent it was issued to, so the server keeps no MCP session state. One MCP session is
  one information-flow session (`mcp:<nonce>`).
- A request carrying an `Origin` header is refused unless the operator allowlisted that
  origin (`mcp_allowed_origins`), which blocks DNS-rebinding attacks from browsers.

### Policy documents across schema versions
Integrity of a stored policy is checked against the JSON exactly as stored. Adding a
defaulted section (here `llm`) must not change the hash of documents written before it,
which would otherwise fail every existing tenant closed.

## Consequences
- Nothing changes for tenants that do not enable `llm`.
- The adapters are tested against mocked transports only. Compatibility with the live
  provider APIs has not been verified in this repository (no keys were available).
  Operators should smoke-test each provider before enabling it for tenants.
- No streaming yet. `llm_timeout_seconds` (default 120 s, per attempt) has to cover a whole
  completion, and a timed-out call keeps its reservation.
- The scan cache and the budget-event deduplication are per process.
- A tenant-wide budget serializes that tenant's LLM decisions on an advisory lock.
- The default quarantine threshold also withholds some legitimate completions that embed
  remote images with query strings; tenants can raise it.
- `json_output` is a hint: OpenAI's `response_format` and Gemini's `responseMimeType`;
  nothing is sent to Anthropic. The OpenAI-compatible adapters ignore `effort`.
- The optional LLM classifier uses the same provider registry, runs only on content surfaces
  and refuses to start if its provider is not configured.
