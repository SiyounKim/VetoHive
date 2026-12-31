# API reference

This page lists every HTTP route the Honeybee API serves, with the credential, scope or
permission each one needs. `backend/tests/unit/test_docs.py` builds the application and fails
when a route is missing from this page, or when this page names a route or permission the code
does not have. Request and response models are in the OpenAPI schema, which a development
server publishes (see [OpenAPI schema](#openapi-schema)).

Related references: [policy-language.md](policy-language.md) (the policy document sent to
`/v1/admin/policies`), [database.md](database.md) (what each call writes),
[configuration.md](configuration.md) (the `HONEYBEE_*` settings named below) and
[architecture.md](architecture.md) (how a request travels through the system).

## Contents

- [Conventions](#conventions)
- [Agent-facing API (gateway surface)](#agent-facing-api-gateway-surface)
- [Dashboard sign-in](#dashboard-sign-in)
- [Administration](#administration)
- [Shadow evaluation](#shadow-evaluation)
- [Operations](#operations)
- [Incidents and response](#incidents-and-response)
- [Webhooks](#webhooks)
- [Deception](#deception)
- [Health and metrics](#health-and-metrics)
- [Role permissions](#role-permissions)
- [OpenAPI schema](#openapi-schema)

## Conventions

### Surfaces

One process serves one of three surfaces, chosen with `HONEYBEE_API_SURFACE`:

| Surface | Routes | Reference deployment |
|---|---|---|
| `gateway` | `/v1/gateway/*`, `/v1/llm/*`, `/v1/mcp` | `api-gateway`, on the `agents` and `resources` networks, HTTPS on port 8000 ([deployment.md](deployment.md)) |
| `admin` | `/v1/auth/*`, `/v1/admin/*` | `api-admin`, reachable only from the dashboard over the internal `admin` network |
| `all` | both | development and tests |

`/healthz`, `/readyz` and `/metrics` are served on every surface. With `HONEYBEE_DECEPTION_ENABLED=false`
the deception routes are not mounted at all.

### Credentials

| Caller | Credential | Checked by |
|---|---|---|
| Agent | `Authorization: Bearer hb_ak_…` API key. The key carries scopes, chosen when it is created: `gateway:call`, `gateway:read`, `llm:proxy`, `mcp` (default `gateway:call` and `gateway:read`) | keyed hash (HMAC-SHA256 with a pepper) compared in constant time; the key's agent must exist, the key must not be expired or revoked |
| Agent, without a stored secret | `Authorization: Bearer <JWT>`: a short-lived token of the platform that the agent runs on, issued for the audience `honeybee/<tenant>` ([Agents that prove who they are](#agents-that-prove-who-they-are)). The registered workload carries the scopes | the signature, with the keys that the tenant's issuer publishes; issuer, audience, times; the subject is registered for the agent |
| Agent, in addition | Its client certificate, in the TLS handshake, if the key or the workload is bound to one | the CA in `HONEYBEE_TLS_CLIENT_CA_FILE`; the certificate's fingerprint, or a name in it |
| Person (dashboard) | `hb_session` cookie (HttpOnly, SameSite=Strict; in production `Secure` and named `__Host-hb_session`) and, on `POST`, `PUT`, `PATCH` and `DELETE`, the `X-CSRF-Token` header returned by sign-in | server-side session with idle (30 min) and absolute (12 h) timeouts; the permission named per route below, through the person's roles |
| End user an agent acts for | `X-Honeybee-User-Context` header (or the `user_context` body field): an HS256 token signed by the customer's backend with the tenant's delegation secret, bound to the agent (`agt`), at most 15 minutes long. An optional `sid` claim names the session, and the agent cannot change it. A session named this way is judged on its own labels ([policy-language.md](policy-language.md#information-flow-across-sessions)) | the gateway; never taken from arguments or model output (T02 in [threat-model.md](threat-model.md)) |
| Prometheus | `Authorization: Bearer <metrics token>` | constant-time comparison |

The tenant is always derived from the credential. A tenant id in a body, query or header is
never used to choose the tenant.

In the tables below, **Scope** is a scope of the agent's key or workload, **Permission** is a dashboard
permission (see [Role permissions](#role-permissions)), and **public** means no credential.

### Errors

Every error has one shape:

```json
{"error": {"code": "forbidden", "message": "Missing permission policies:activate", "request_id": "3f0c…"}}
```

Validation errors (`422 validation_error`) add `details`, a list of `{"loc", "type"}` entries;
submitted values are never echoed, since they may hold secrets. An unexpected failure returns
`500 internal_error` with the message "Check the tool-call log before retrying", because the
operation may already have run. A tool call sent with an idempotency key can instead be sent
again with the same key: the retry does not reach the resource while the first call may have run
([Idempotency](#idempotency), RR-25 in [threat-model.md](threat-model.md)).

While PostgreSQL cannot be used, every route that needs it answers `503 temporarily_unavailable`
with `Retry-After: 5`. A tool call answered this way was not sent to its resource. Send it again, with
the same idempotency key if it had one. Before you repeat a change to the configuration, look whether
it was saved: the connection may have broken just after that.

An agent whose credential is not accepted gets `401 unauthorized`, whatever is wrong with it; the reason is
in the tenant's security events. `503 identity_unavailable` with `Retry-After: 30` means that nobody can
tell now whether its token is genuine, because the issuer's keys cannot be read. Nothing was executed.

Gateway decisions are not errors: a denied tool call is `403` with a decision body (below).

### Request ids, caching and headers

- Every response carries `X-Request-ID`. A caller may send its own (8 to 64 characters from
  `A-Z a-z 0-9 _ -`); anything else is replaced by a random id.
- Every response is `Cache-Control: no-store` and carries `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` and a `default-src 'none'` content
  security policy.
- CORS is off unless `HONEYBEE_CORS_ORIGINS` lists origins. The reference deployment does not
  need it: the dashboard calls the API from its own server.

### Limits

| Limit | Default | Setting |
|---|---|---|
| Request body, all routes except the LLM proxy | 256 KiB | `HONEYBEE_MAX_REQUEST_BYTES` |
| Request body, `POST /v1/llm/chat` | 4 MiB | `HONEYBEE_LLM_MAX_REQUEST_BYTES` |
| Request body, `POST /v1/admin/policies/replay` and `POST /v1/admin/shadow/studies` | 4 MiB | — |
| JSON nesting depth (gateway) | 32 | `HONEYBEE_MAX_JSON_DEPTH` |
| Tool calls per agent per minute | 120 (or the agent's `rate_limit_per_minute`) | `HONEYBEE_DEFAULT_AGENT_RATE_PER_MINUTE` |
| Tool calls per tenant per minute | 2,400 | `HONEYBEE_DEFAULT_TENANT_RATE_PER_MINUTE` |
| Pending approvals per agent | 20 | `HONEYBEE_MAX_PENDING_APPROVALS_PER_AGENT` |

The LLM proxy has rate-limit buckets of its own (`llm-agent`, `llm-tenant`) with the same
limits, so model calls do not use up the tool-call budget. A limited request gets `429` with
`Retry-After`.

Gateway request bodies are parsed strictly: duplicate keys, invalid UTF-8, lone surrogates and
over-deep nesting are refused (`400 invalid_json`), and tool arguments may not contain control,
bidirectional or tag characters (T03).

### Pagination

List endpoints return newest first and take `limit` plus a cursor: `before` (approvals),
`before_id` (events), `before_seq` (tool calls, LLM requests, audit log) or `before_number`
(incidents). The response names the next cursor (`next_before`, `next_before_id`,
`next_before_seq`). The SIEM export (`GET /v1/admin/events/export`) runs oldest first from
`after_id` and returns the next cursor in the `X-Honeybee-Next-After-Id` header.

### Production behaviour

With `HONEYBEE_ENV=production`:

- `/docs` and `/openapi.json` are not served.
- Agents get coarse denials (`{"code": "denied"}`), with no rule ids, risk levels or
  categories. The dashboard still shows the full reasons. Set
  `HONEYBEE_VERBOSE_AGENT_ERRORS=true` to change this (RR-14).
- `/metrics` answers 404 unless a metrics token is configured.
- The process refuses to start with development keys or settings ([configuration.md](configuration.md#production-checks)).

## Agent-facing API (gateway surface)

| Route | Credential | Purpose |
|---|---|---|
| `POST /v1/gateway/tool-calls` | Scope `gateway:call` | Ask for a tool call. The gateway authorizes it, then executes it, holds it for approval, or denies it |
| `GET /v1/gateway/tools` | Scope `gateway:read` | The tools this agent's roles and live grants cover (and decoys, when deception is on). 403 while the agent is suspended, its tenant is suspended or the kill switch is engaged (T66) |
| `GET /v1/gateway/approvals/{approval_id}` | Scope `gateway:call` | Poll an approval created for one of this agent's calls |
| `GET /v1/gateway/receipt-keys` | public | The Ed25519 public key (JWK) that verifies decision receipts |
| `POST /v1/llm/chat` | Scope `llm:proxy` | A chat completion through the LLM proxy |
| `POST /v1/mcp` | Scope `mcp` | Model Context Protocol, Streamable HTTP transport, JSON responses |
| `GET /v1/mcp` | none | `405` with `Allow: POST`: no server-to-client stream |
| `DELETE /v1/mcp` | none | `405` with `Allow: POST`: sessions are stateless, there is nothing to end |

### `POST /v1/gateway/tool-calls`

`Content-Type: application/json` is required. An `Idempotency-Key` header makes a retry safe
(see [Idempotency](#idempotency)).

```json
{
  "tool": "payments.refund",
  "arguments": {"order_id": "A-1001", "amount": 20},
  "session_id": "conversation-42",
  "approval_id": null,
  "justification": "Customer asked for a refund of a damaged item",
  "user_context": null
}
```

| Field | Rules |
|---|---|
| `tool` | Registered tool name: lowercase dotted segments, at most 128 characters |
| `arguments` | Object, validated against the tool's JSON Schema |
| `session_id` | Optional, 1 to 128 of `A-Z a-z 0-9 . _ : -`. Calls with the same id share information-flow labels, and an agent's calls without one share its default session. For a time window, what the agent took in through its other sessions counts as well ([policy-language.md](policy-language.md#information-flow-across-sessions)). The `sid` claim of a user token takes precedence |
| `approval_id` | Set when retrying a call a person approved. Valid only for the exact operation (tenant, agent, delegated user, tool, tool definition and canonical arguments: the operation hash), once, before `execute_before`, and only if the call is still allowed when it is evaluated again |
| `justification` | Optional, at most 2,000 characters. Shown to approvers as untrusted text, with secrets masked |
| `user_context` | Alternative to the `X-Honeybee-User-Context` header (the header wins) |

Responses:

| Status | `decision` / `status` | Body adds |
|---|---|---|
| `200` | `allow` / `executed` | The resource answered 2xx: it performed the call. `result` (its answer, after inspection and redaction), `content_trust` (`trusted_source` or `untrusted`), `quarantined`, `redactions`, `truncated`; for a memory tool also `memory`, how many entries are trusted, untrusted, without a valid label and left out ([Memory that carries its provenance](#memory-that-carries-its-provenance)). If the answer could not be read or inspected, `result` is missing and `error` says why (below) |
| `200` | `allow` / `rejected` | The resource answered 3xx or 4xx: it reports that it did not perform the call. `error.code` is `upstream_unauthorized` for 401 and 403 (no `result`: see [Refusals](#refusals-and-answers-that-cannot-be-read)) and `upstream_rejected` otherwise, with the answer inspected like a result |
| `200` | `allow` / `authorized` | For tools registered with `execution_mode: authorize_only`: `receipt` (signed, 120 s) and `operation_hash`. The agent runs the operation itself and the resource verifies the receipt |
| `202` | `require_approval` / `pending_approval` | `approval`: `id`, `expires_at`, `poll` (the URL to poll) |
| `400` | — | `error.code` `invalid_idempotency_key` |
| `400` | `deny` / `denied` | `error.code` `idempotency_key_required`: this tool is only called with a key ([Idempotency](#idempotency)) |
| `403` | `deny` / `denied` | `reasons` (coarse in production). With an approval that no longer fits, `error.code` says what to do about it: `approval_outdated`, `approval_context_changed` or `approval_insufficient` ask for the same call again without `approval_id`, which opens a new approval |
| `409` | `allow` / `executing` | A retry whose idempotency key belongs to a call that has not finished, and `Retry-After` |
| `409` | `deny` / `denied` | `error.code` `operation_in_doubt` (with `Retry-After: 30`) or `duplicate_operation`: the same operation is running, may have run or has run ([The same operation twice](#the-same-operation-twice)). Also when a policy rule denies the repeat: the agent has to learn that the first call was made |
| `409` | `allow` / `failed` | `error.code` `records_changed` or `decision_outdated`: the policy had let the call through, and [right before sending](#right-before-a-call-is-sent) a record said something else, or the policy did not allow it any more. Nothing was sent and nothing is used up. Send the same call again to have it decided anew |
| `503` | `deny` / `denied` | `error.code` `facts_unavailable`, with `Retry-After: 30`: the [records](#trusted-records) that the decision depends on cannot be read. Nothing was sent. When a record is missing that a person can stand in for (all but the payment), the call is not denied: it waits for a person (`202`, reason `records_unconfirmed`) |
| `503` | `allow` / `failed` | `error.code` `facts_unavailable` or `decision_not_confirmed`, with `Retry-After: 30`: right before sending, a record could not be read again, or the gateway could not check its decision. Nothing was sent and nothing is used up |
| `503` | — | `error.code` `temporarily_unavailable`, with `Retry-After: 5`: PostgreSQL cannot be used, so nothing was decided and nothing was sent ([Errors](#errors)) |
| `422` | — | `error.code` `idempotency_key_reused`: the key belongs to another operation |
| `429` | — | `error.code` `rate_limited` (with `scope`) or `approval_queue_full`, and `Retry-After` |
| `502` | `allow` / `failed` | The call certainly had no effect: it never reached the resource, or it could not have changed anything (a read without an answer). `error.code` says why (for example `upstream_unreachable`). It may be sent again, with the same idempotency key |
| `502` | `allow` / `unknown` | The call was sent and may or may not have had its effect: the resource answered 5xx, gave no answer in time or broke off (`upstream_error`, `upstream_timeout`, `upstream_connection_lost`). With `Retry-After: 30`. The gateway finds out what happened and does not send it again until then ([Outcomes nobody knows](#outcomes-nobody-knows)) |

Every response carries `request_id`, and every answer about a call its `tool_call_id`; a
request turned away before any decision (`400`, `422`, a `rate_limited` `429`) has none.
Outside production, `reasons` and `risk` are detailed. When a resource is called, the gateway
attaches `X-Honeybee-Receipt`: what it authorized, signed and bound to the request it sends
([Decision receipts](#decision-receipts)). Whenever the resource answered, `error` carries its
HTTP status as `upstream_status`, and the tool-call log keeps it.

To use an approval, poll `GET /v1/gateway/approvals/{approval_id}` until `status` is
`approved`, then send the same request again with `approval_id` set. Approval statuses:
`pending`, `approved`, `denied`, `expired`, `consumed`, `cancelled`. Where the policy asks for
several people (`approvers_required`), it stays `pending` until the last of them has approved.

#### Refusals and answers that cannot be read

The resource's HTTP status decides what the gateway records, even when the body of the answer
cannot be read (RR-24):

| The resource | Recorded as | The agent gets |
|---|---|---|
| answered 2xx, and the answer was read and inspected | `executed` | `200` with `result` |
| answered 2xx, but the answer is not valid JSON although its content type says it is (`upstream_invalid_response`), is over 1 MiB (`upstream_response_too_large`), stopped arriving (`upstream_timeout`) or broke off (`upstream_invalid_response`) | `executed`, with that `error_code` | `200` with no `result`: the call ran, so it must not be repeated |
| answered 2xx, but inspecting the answer failed | `executed`, with `error_code` `output_withheld` | `200` with no `result`: an answer that was not inspected is never handed over. A `MEDIUM` event is raised |
| answered 401 or 403 | `rejected`, `upstream_unauthorized` | `200` with no `result`, and a `MEDIUM` `authentication_failure` event: the resource no longer accepts the gateway's credential or receipts, or a request was altered on the way |
| answered another 3xx or 4xx | `rejected`, `upstream_rejected` | `200` with the answer, when it can be read, as `result`, inspected like any tool output (a refusal can carry an injection) |
| is another company's (`third_party`), answered 3xx or 4xx, and says that somebody there has to approve the operation first | `unknown`, `upstream_held_back` | `502`: it may still be performed, days later and without another question. A `MEDIUM` event is raised |
| is another company's, answered 3xx or 4xx, and the answer cannot be read, or says that the same request has arrived before | `unknown`, with the code of the reason | `502`: nothing says that the operation is off |
| answered 5xx, gave no answer in time or broke off, for a tool that can change something | `unknown` | `502`: whether the call ran is not known |
| did the same, for a tool with `side_effect` `none` or `read` | `failed` | `502`: nothing can have changed |
| refused the request because it had seen its receipt before (the header `X-Honeybee-Receipt-Error: receipt_replayed`) | `unknown`, `upstream_duplicate_delivery` | `502`: the network delivered the request twice, and the first delivery may have been carried out |
| was never reached (no connection, no TLS handshake) | `failed` | `502` |

`202 Accepted` counts as 2xx: the resource took the operation on, and `upstream_status` keeps the
202. Whether it finishes it is the resource's to say.

Status `executing` means the call was let through and its outcome is not recorded yet. Each
outcome is written in its own transaction as soon as the resource answers, before the answer is
inspected, so a failure while inspecting it does not turn an operation that happened into an
error. When it cannot be recorded, even after up to three more attempts, the agent gets the resource's
status with `error.code` `outcome_not_recorded` and without `result`. The gateway process keeps the
outcome and records it once PostgreSQL takes it. If the process stops before that, the call becomes
`unknown` after five minutes.

When the connection breaks while the decision is being saved, nothing is sent and the agent gets
`503 temporarily_unavailable`. The decision may be on record all the same. The call is then recorded
as `failed` with `error_code` `decision_not_confirmed`, and gives back its key and approval. A retry that
comes before that is told `409 idempotency_key_in_progress`.

#### Outcomes nobody knows

The gateway never sends a call again on its own, and cannot promise that a resource performs an
operation exactly once. For a call of status `unknown` it does two things instead: it refuses the
same operation until the question is settled, and it finds out (RR-25,
[ADR-0014](adr/0014-unknown-outcomes-are-reconciled.md)):

1. A tool can say how to ask its resource (`outcome_lookup` in the `connector`, see
   [Tool registration](#tool-registration)). The gateway asks after 5 seconds, and then at growing
   intervals for a little over a day. "It ran" settles the call as `executed`. "It did not run"
   settles it as `failed`, but only 210 seconds after the decision, when the request can no
   longer arrive and be accepted.
2. Every other call waits for a person: a `MEDIUM` event (`HIGH` for an irreversible tool) of
   category `outcome_unknown` says so, and `POST /v1/admin/tool-calls/{call_id}/reconcile`
   records what the resource's own records show.

A call settled as not executed gives back its idempotency key and, while its execution window
lasts, its approval. The agent may then send it again.

### Idempotency

An agent that did not get an answer (a timeout, a dropped connection, a `500`) cannot know
whether its call ran. To make the retry safe, it sends a key of its own with the call and the
same key with every retry:

- REST: the `Idempotency-Key` header. MCP: `_meta["honeybee/idempotency_key"]` on
  `tools/call`.
- A key is 1 to 128 characters from `A-Z a-z 0-9 . _ ~ : + / = -` (a UUID, a ULID, base64);
  the quoted form `"…"` of the IETF draft is accepted. Anything else is refused with `400
  invalid_idempotency_key` (MCP: `-32602`).
- A key belongs to one agent. It is bound to the first call with it that the policy lets
  through, and stays bound as long as that tool call is kept. A call that was denied, held for
  approval or rate limited does not bind its key: nothing reached the resource, so the agent
  may repeat it with the same key. Held calls bind the key once they are retried with their
  approval and let through.
- A tool registered with `requires_idempotency_key` refuses calls without one (`400
  idempotency_key_required`). `tools/list` and `GET /v1/gateway/tools` say which tools do.
- Only the key's SHA-256 is stored (`tool_calls.idempotency_key_sha256`).
- The resource gets an `Idempotency-Key` header with every call that can change something. It is
  derived from the agent's key (the same for every retry, different for every other agent and
  tenant, and it does not reveal the agent's key) or, without one, the tool call's id. A resource
  that performs each key once makes even a request that the network delivered twice harmless.

A call whose key is already bound is not inspected, decided or sent again. It is answered with
`"replayed": true` and the header `Idempotent-Replayed: true`:

| The bound call | Answer |
|---|---|
| is another operation (another tool, other arguments or another delegated user: the operation hash differs) | `422 idempotency_key_reused`. Use a new key for a new call |
| has not finished, or its process stopped before the outcome was recorded | `409 idempotency_key_in_progress` with status `executing` and `Retry-After: 5`. It is not sent again |
| `unknown` | `502` with status `unknown`, its `error` and `Retry-After: 30`, until it is settled |
| `executed` or `authorized` | `200` with that status, its `tool_call_id` and a `notice`. Its output or receipt is not kept, so it is not returned again |
| `rejected` | `200` with status `rejected` and its `error` |

Two concurrent calls with one key are serialized: the key is checked again in the decision
transaction, under a lock on the agent and the key, and a unique index backs it, so only one of
them reaches the resource. While the agent or its tenant is suspended, or the tenant's kill
switch is engaged, a call with a bound key is not answered from the key: it goes to the
policy and is denied. A call that certainly had no effect (`failed`) gives its key back, so the
same key can be used to try again. Without a key, a retry is a new call with a new
`tool_call_id`.

#### The same operation twice

An idempotency key protects only an agent that sends it, and sends the same one again. A model
that is told of a timeout tends to call the tool again as if nothing had happened, two agents may
pick up the same ticket, and planted text can ask for a payment to be repeated. So for every tool
that can change something, the gateway also recognizes the operation itself: the tool and its
arguments (or those named in `identity_arguments`), across all agents, users, sessions and keys
of the tenant.

| An earlier call of the same operation | The new call |
|---|---|
| is running, or its outcome is unknown | is denied: `409 operation_in_doubt`. An approval does not change that |
| was carried out, and this became known within `duplicate_operation_window_minutes` (60 by default) | is held for approval with the reason `duplicate_operation`, or refused with `409`, as the policy's `duplicate_operation_action` says ([policy-language.md](policy-language.md#settings)). The approver sees the earlier calls. An approval given before the operation was carried out no longer counts (`403 approval_outdated`) |
| was refused by the resource, or had no effect | is decided as if the earlier one had not been made |

A tool whose operations are meant to be repeated turns this off with `duplicate_protection:
false`.

### Decision receipts

With every call it sends, the gateway sends a receipt in `X-Honeybee-Receipt`: Ed25519-signed
claims that state what it authorized. A resource that checks it does not have to trust the
network, its own service credential or the agent. The claims (version 2,
[ADR-0013](adr/0013-receipts-state-the-whole-decision.md)):

| Claims | State |
|---|---|
| `tid`, `agt`, `usr` | Tenant, agent, and the delegated user as a SHA-256 digest |
| `tool`, `res`, `arg`, `op` | Tool, and digests of the resource name, of the arguments (over their RFC 8785 form) and of the operation |
| `pol`, `poh`, `apr` | The policy version that decided and its digest, and the approval used |
| `fct` | The digest of the [trusted record](#trusted-records) the decision rests on (over its RFC 8785 form) |
| `ori`, `mth`, `pth`, `bdy`, `key` | The request itself: scheme, host and port; method; digests of path and query and of the body; the idempotency key sent along |
| `tc`, `iat`, `exp` | The tool call, and the time during which the receipt is valid: as long as the request may take, plus 30 seconds for clocks that differ, at most 120 seconds |
| `v`, `kid`, `jti`, `mod` | Format version, signing key, an identifier that no other receipt has, and what the receipt is for: `execute`, `authorize_only`, `lookup` (the gateway's own question about an outcome) or `facts` (its question about a trusted record). The last two authorize that question and nothing else |

Every claim is always present, `null` where it does not apply. The resource gets the clear values
in headers next to the receipt: `X-Honeybee-Agent`, `X-Honeybee-Tool-Call`, `X-Honeybee-User`
(percent-encoded where needed) and `Idempotency-Key`. They count only once they match the claims.

The resource verifies the signature with the key from `GET /v1/gateway/receipt-keys`, compares
every claim with the request it received and with what it is about to do, and accepts each receipt
once, also when it runs in several copies or has been restarted
([deployment.md](deployment.md#protected-resources)). For an operation that rests on a record of its own,
it computes the digest of that record in
the transaction that performs the operation, and refuses when `fct` is another: the record has
changed since the decision. `backend/src/honeybee_demo/receipts.py` is a complete verifier without Honeybee code. When a
resource refuses a receipt it should answer 401 or 403 with the header
`X-Honeybee-Receipt-Error`, set to the reason: with `receipt_replayed` the gateway knows that its
request arrived twice, and does not record the call as refused.

### `POST /v1/llm/chat`

```json
{
  "provider": "anthropic",
  "model": "example-model",
  "system": "You are a support assistant.",
  "messages": [{"role": "user", "content": "Summarise this ticket: …"}],
  "max_tokens": 1024,
  "temperature": null,
  "effort": null,
  "json_output": false,
  "session_id": "conversation-42",
  "user_context": null
}
```

`provider` is one of `openai`, `anthropic`, `gemini`, `local`, `mock`; a provider works only
when the operator configured it. `provider:model` must match the tenant policy's
`llm.allowed_models`. The deployment, not the caller, decides where each provider's requests
go. `session_id` and the user token (the `X-Honeybee-User-Context` header, or `user_context`)
work as for tool calls: a `sid` claim names the session, so a prompt shares the labels of the
tool calls made for the same user.

On success (`200`) the body has `status` (`completed` or `quarantined`), `provider`, `model`,
`content`, `finish_reason`, `quarantined`, `usage` (`input_tokens`, `output_tokens`,
`cost_usd`, from the tenant's own `llm.pricing`), `redactions` (`prompt`, `completion`) and
`content_trust`: `untrusted` when an injection was found in the completion or a detector could not
look at it, `model_output` otherwise. A quarantined completion has `content` withheld and a
`quarantine.reason`.

Refusals use the error envelope: `403` (tenant or agent inactive, kill switch, invalid user
token, LLM proxy disabled, missing role, model not allowed, session classification too high for
the provider, prompt blocked as an attack), `413` (prompt too long), `422` (`max_tokens` above the
policy cap, too many messages),
`429` (rate limit, with `Retry-After`, or daily token budget), `503` (provider not configured, or the prompt could not be fully inspected), `502` or `504` (provider error or timeout).
Prompts and completions are never stored; `llm_requests` keeps SHA-256 digests
([database.md](database.md#llm_requests)).

### `POST /v1/mcp`

JSON-RPC 2.0 over the MCP Streamable HTTP transport, with JSON responses (no event stream).

- Protocol versions: `2025-11-25`, `2025-06-18`, `2025-03-26`.
- Methods: `initialize`, `ping`, `tools/list`, `tools/call`; notifications get `202`.
- `initialize` returns an `Mcp-Session-Id`. The id is bound to the agent by an HMAC; another
  agent's id or a forged id gets `404` (T55). One MCP session is one information-flow session.
- A request with an `Origin` header is refused unless the origin is in
  `HONEYBEE_MCP_ALLOWED_ORIGINS` (DNS-rebinding protection, T56).
- `tools/list` returns exactly what `GET /v1/gateway/tools` returns.
- `tools/call` runs the gateway pipeline of `POST /v1/gateway/tool-calls`. A held call
  returns `isError: true` with the approval id in `_meta["honeybee/approval_id"]`; repeat the
  call with the same arguments and that `_meta` key once a person approves it. A justification
  goes in `_meta["honeybee/justification"]`, an idempotency key in
  `_meta["honeybee/idempotency_key"]` ([Idempotency](#idempotency)); a listed tool that needs one
  says so in `_meta["honeybee/requires_idempotency_key"]`. Every result names the
  decision in `_meta` (`honeybee/tool_call_id`, `honeybee/decision`, `honeybee/status`,
  `honeybee/content_trust`, `honeybee/memory`, `honeybee/upstream_status`, `honeybee/replayed` and so on); an
  object result is also returned as `structuredContent`. Denials, refusals by the resource
  (status `rejected`) and failures are results with `isError: true` that the model can read; a
  call that ran but whose answer is withheld, or a replay of one that ran, has `isError: false`
  and says so in its text, so the model does not try it again. A rate limit is JSON-RPC error
  `-32001`.

## Dashboard sign-in

| Route | Credential | Purpose |
|---|---|---|
| `POST /v1/auth/login` | public | `{"tenant", "email", "password"}`. For a user without a second factor, sets the `hb_session` cookie and returns `csrf_token` and the user. For a user with one, sets no cookie and returns `{"code_required": true, "factor": "totp", "challenge", "expires_in": 300}` for the next route. Five failures lock the account for 15 minutes; sign-ins are also limited per client address (T29, T65). A temporary password that was not replaced in time is `401 password_expired`; anything else that is wrong is `401 invalid_credentials` |
| `POST /v1/auth/login/code` | public | `{"tenant", "challenge", "code"}`: the challenge from the password step and a code from the user's authenticator app. Signs in like a password-only sign-in. A wrong code counts toward the same lockout as a wrong password (`401 invalid_credentials`), and five wrong codes raise a high-severity event. An unknown, expired or used challenge, or one for another tenant, is `401 challenge_invalid`: start again with the password. Limited per client address and per challenge |
| `POST /v1/auth/sso/start` | public | `{"tenant", "next"}`: begins a sign-in at the organization's identity provider ([Single sign-on](#single-sign-on)). Returns the `url` to send the browser to, and sets a cookie that this one sign-in needs. `404 sso_unavailable` without a provider, for an organization that does not exist as well |
| `GET /v1/auth/sso/{tenant}/callback` | public | Where the provider sends the browser back to. Always answers `303` with a page of the console, and with the `hb_session` cookie if the sign-in succeeded |
| `POST /v1/auth/sso/connect` | session | `{"password"}`: like `start`, for a signed-in user who connects their account with their identity at the provider. A wrong password is `403 reauthentication_failed` and counts toward the lockout |
| `POST /v1/auth/logout` | session | Revokes the session server-side and clears the cookie |
| `GET /v1/auth/me` | session | The signed-in user, with `password_change_required`, `mfa` (`enabled`, `verified`, `required`, `setup_required`), `signed_in_with` (`password` or `sso`), `evaluation_only` (the organization [only evaluates](#shadow-evaluation)), `has_password` and `sso` (`available`, `connected`), and a fresh `csrf_token` |
| `POST /v1/auth/password` | session | `{"current_password", "new_password"}`: replaces the user's own password and signs out their other sessions (`sessions_revoked`). A wrong current password is `403 reauthentication_failed` and counts toward the lockout. The new one is refused if it is easy to guess (`422 weak_password`, with the reason) or the same as the current one (`422 password_unchanged`). At most 10 calls a minute per user |
| `POST /v1/auth/mfa/setup` | session | A new TOTP secret for the signed-in user: `secret` (base32), `otpauth_uri` and `qr_svg` (an SVG data URI). Shown once, and nothing changes until `/v1/auth/mfa/enable`; calling again replaces it. `409 mfa_already_enabled` if the user already has a second factor |
| `POST /v1/auth/mfa/enable` | session | `{"password", "code"}`: turns the second factor on when the password and a code from the new secret match. The current session counts as verified and the user's other sessions are signed out (`sessions_revoked`). A wrong password is `403 reauthentication_failed` and counts toward the lockout; a wrong code is `422 invalid_code` |
| `POST /v1/auth/mfa/disable` | session | `{"password", "code"}`: turns the user's own second factor off. Both must match, and a wrong one counts toward the lockout (`403 reauthentication_failed`). Refused with `409 mfa_required_by_tenant` while the tenant requires a second factor. Raises a medium `authentication_weakened` event |

Codes are six-digit TOTP codes (RFC 6238: HMAC-SHA1, 30-second steps), accepted one step
early or late for clock drift. A code is accepted once: after a sign-in with the code for one
step, that code and every earlier one are refused. The secret is stored encrypted, bound to
the tenant and user ([database.md](database.md#users)). The `/v1/auth/mfa/*` routes share a
limit of 10 calls a minute per user.

**Passwords that someone else chose.** While `password_change_required` is true, a session reaches
only the `/v1/auth/*` routes: every `/v1/admin/*` route answers `403 password_change_required` until
the user has replaced the password. That is the case after an administrator created the user or reset
the password, after `honeybee create-tenant` and `reset-password`, and for every user who existed
before H3. A new password needs 12 characters, 6 different ones, and to be hard to guess for someone
who knows the user's name and e-mail address. Design and residual risks:
[ADR-0012](adr/0012-temporary-passwords.md).

While the tenant requires a second factor (`PUT /v1/admin/tenant/mfa`), a session without a
verified one reaches only the `/v1/auth/*` routes: every `/v1/admin/*` route answers
`403 mfa_required` until the user sets one up and turns it on. Design and residual risks:
[ADR-0010](adr/0010-totp-second-factor.md).

A user who has no password here, because they come through the identity provider, gets `409 no_password`
from the routes that ask for it (`/v1/auth/password`, `/v1/auth/mfa/setup`, `/v1/auth/mfa/enable`,
`/v1/auth/sso/connect`).

### Single sign-on

People can sign in at their organization's identity provider (OpenID Connect, authorization code with PKCE,
[ADR-0023](adr/0023-people-sign-in-at-their-company.md)). How to set up the usual ones is in
[deployment.md](deployment.md#single-sign-on).

`PUT /v1/admin/sso` says who that is. It replaces the whole set-up:

```json
{
  "name": "Acme SSO", "issuer": "https://login.acme.example", "client_id": "honeybee", "client_secret": "…",
  "email_domains": ["acme.example"], "scopes": ["groups"], "required_claims": {},
  "role_claim": "groups", "roles": {"secops": ["security_analyst", "approver"], "platform": ["admin"]},
  "create_users": true, "asks_second_factor": false, "enabled": true
}
```

| Field | Meaning |
|---|---|
| `issuer`, `client_id`, `client_secret` | As registered at the provider. The secret is stored encrypted and never returned. Leave it out to keep the stored one, for the same issuer and client only (`422 client_secret_required`) |
| `email_domains` | A user whose address is in one of these domains, and verified by the provider (`email_verified`), is connected at the first sign-in. Without it, users connect their accounts themselves |
| `required_claims` | Claims that every ID token has to have, with exactly this value. Google signs for everybody, so for `https://accounts.google.com` the claim `hd` is demanded here |
| `role_claim`, `roles` | The claim that brings the roles, and the roles for each of its values. They are set at every sign-in; somebody without any does not get in. While they come from there, a connected user's roles cannot be changed here (`409 roles_from_provider`) |
| `create_users` | People whom the claim gives a role get an account at their first sign-in |
| `asks_second_factor` | The administrator's word that the provider asks everybody for a second factor. Otherwise it counts if the token says so (`mfa` in `amr`), and if not, the user's own is asked for |

The provider is asked before anything is saved. If it cannot be used, the `422` says why: one of the codes
[below](#agents-that-prove-who-they-are) for its address, description and keys, or

| Code | What is wrong |
|---|---|
| `client_refused` | It does not take this client id and secret |
| `client_secret_not_supported` | It accepts neither `client_secret_basic` nor `client_secret_post` |
| `pkce_not_supported` | It lists methods for PKCE, and S256 is not among them |

**What came of a sign-in** is in the address of the page that the browser is sent to. `/login?sso=<word>`, or
`/settings/account?sso=<word>` for somebody who was connecting their account:

| Word | What happened | In the tenant's events |
|---|---|---|
| `expired` | More than ten minutes ago, begun in another browser, or the provider was changed meanwhile | |
| `refused` | The provider did not sign the person in | |
| `unavailable` | The provider does not answer | (metric and alert) |
| `rejected` | What it answered does not verify | Medium |
| `account_exists` | The address belongs to an account that is not connected with this identity | Medium |
| `last_admin` | The claim would take the role from the last administrator. Nothing was changed | Medium |
| `no_account`, `no_role`, `disabled` | Nobody has let this person in, or not any more | Low |
| `second_factor` | The tenant requires one, and the provider did not say that it asked for one | Low |
| `too_many` | More than 60 of these requests in a minute from one address | |
| `connected` | The account is connected with this identity | (audit log) |

If the user's own code is still missing, the address is `/login#tenant=…&challenge=…&next=…`, and
`POST /v1/auth/login/code` goes on from there. The part after `#` stays in the browser.

**A session is good for as long as its way in is open.** One that came through the provider ends when the
provider is switched off or replaced, or the account disconnected. One that began with a password ends when
the tenant refuses passwords. Nobody hears from the provider when somebody leaves the company: until the
session ends, or the user is disabled here, it goes on (RR-7).

## Administration

Tenant configuration: agents, how they sign in, grants, tools, connector secrets, policies, users.

| Route | Permission | Purpose |
|---|---|---|
| `GET /v1/admin/tenant` | `metrics:read` | Tenant name, status (`active`, `suspended`, or `evaluation`), plan, kill-switch state, whether a second factor is required (`mfa_required`), and whether an API key alone is enough for agents (`static_keys_allowed`). It is not if `static_keys_allowed_by_operator` is false, whatever the tenant says |
| `PUT /v1/admin/tenant/mfa` | `tenant:manage` | `{"required"}`: require a second factor from every user of the tenant. Turning it on needs a verified second factor on the caller's own session (`409 mfa_not_enabled`); the answer counts the active users who have none yet (`users_without_mfa`). Turning it off raises a medium `authentication_weakened` event. Audited with the old and new value |
| `POST /v1/admin/tenant/kill-switch` | `tenant:kill_switch` | Engage or release the tenant-wide emergency stop (`{"enabled", "reason"}`). Engaging denies every tool call and cancels pending approvals |
| `POST /v1/admin/tenant/delegation-secret` | `tenant:manage` | Create or rotate the HS256 secret the customer's backend signs user-context tokens with. Shown once; tokens signed with the previous secret stop working |
| `GET /v1/admin/retention` | `audit:read` | How many days each kind of record is kept (`windows`), the `defaults` and `bounds`, who changed them last, and what the last pruning run deleted (`last_pruned`) ([database.md](database.md#retention)) |
| `PUT /v1/admin/retention` | `tenant:manage` | Set every window at once (`decisions_days`, `events_days`, `incidents_days`, `llm_requests_days`, `usage_days`, `audit_days`, `sign_ins_days`, and `shadow_days`, which stays as it is where it is left out). A window outside its bounds is a 422. Audited with the old and new windows and which ones got shorter. Records are deleted later, by `honeybee prune` |
| `GET /v1/admin/users` | `users:manage` | Dashboard users, with whether each has a second factor (`mfa_enabled`), a password (`has_password`) and an identity at the provider (`sso_connected`), and whether they still have to replace their password (`password_change_required`, `password_expires_at`) |
| `POST /v1/admin/users` | `users:manage` | Create a user with roles and a temporary password, which expires (`password_expires_at`) and which the user has to replace at the first sign-in. `422 weak_password` if it is easy to guess. Without a password only where there is an identity provider (`422 password_required`), and with one only where passwords are accepted (`409 passwords_refused`) |
| `PATCH /v1/admin/users/{user_id}` | `users:manage` | Change roles, name, status or `external_subject`, the name that your user tokens have for this person (an empty string removes it; without one, only the address tells that they would approve their own request). A disabled user's sessions stop working at once. Administrators cannot disable themselves or drop their own `admin` role, and somebody always stays one (`409 last_admin`) |
| `POST /v1/admin/users/{user_id}/password/reset` | `users:manage` | `{"password"}`: give a user another temporary password, for a forgotten one; returns the user. Signs out their sessions and lifts a lockout; a second factor stays on. Not for one's own account (`409 self_reset`). Raises a medium `authentication_weakened` event. Audited, with how many sessions ended |
| `POST /v1/admin/users/{user_id}/mfa/reset` | `users:manage` | Remove a user's second factor, for a lost device, and sign out their sessions; returns the user. Until they set one up again the password alone signs them in, so confirm who is asking first. Not for one's own account (`409 self_reset`); `409 mfa_not_enabled` if there is nothing to remove. Raises a medium `authentication_weakened` event if the factor was on (not for an unfinished set-up). Audited, with how many sessions ended |
| `POST /v1/admin/users/{user_id}/sso/disconnect` | `users:manage` | The account no longer belongs to the identity that it is connected with, and its sessions end. For an address that somebody else has now. Not for one's own account (`409 self_lockout`); `409 not_connected` if there is nothing to undo |
| `GET /v1/admin/sso` | `users:manage` | Who signs people in (`provider`, null if nobody), the `redirect_uri` to register there (null while `HONEYBEE_CONSOLE_URL` is not set), and how many active users are connected and are not |
| `PUT /v1/admin/sso` | `identity:write` | Say who signs people in ([Single sign-on](#single-sign-on)). The provider is asked first. A provider that was not there before raises a medium `authentication_weakened` event and ends the sessions of the last one. `409 console_url_missing` while `HONEYBEE_CONSOLE_URL` is not set, and `409 passwords_refused` for a change after which nobody could sign in |
| `PUT /v1/admin/sso/passwords` | `identity:write` | `{"allowed"}`: whether people can also sign in with a password. If not, sessions that began with one end at once (`sessions_revoked`). Only somebody who has come through the provider can refuse passwords (`409 sign_in_through_it_first`). Accepting them again raises a medium `authentication_weakened` event; the operator can do it as well (`honeybee allow-passwords`) |
| `GET /v1/admin/agents` | `agents:read` | Agents |
| `POST /v1/admin/agents` | `agents:write` | Register an agent: slug, roles, environment, labels, limits, and whether an API key alone is enough for it (`static_keys_allowed`, true unless set) |
| `GET /v1/admin/agents/{agent_id}` | `agents:read` | One agent, its keys (never the secrets), workloads and grants |
| `PATCH /v1/admin/agents/{agent_id}` | `agents:write` | Change roles, restricted mode, limits, labels, `static_keys_allowed` |
| `POST /v1/admin/agents/{agent_id}/suspend` | `agents:suspend` | Quarantine an agent: every call is denied and its pending approvals are cancelled |
| `POST /v1/admin/agents/{agent_id}/reactivate` | `agents:reactivate` | Lift a suspension (administrators only) |
| `POST /v1/admin/agents/{agent_id}/keys` | `keys:write` | Issue an API key with scopes and an expiry, and with `certificate` bound to a client certificate. The secret is shown once. `409 static_keys_not_allowed` for a key without a certificate where a key alone is not enough |
| `POST /v1/admin/agents/{agent_id}/keys/{key_id}/revoke` | `keys:revoke` | Revoke a key |
| `POST /v1/admin/agents/{agent_id}/workloads` | `keys:write` | `{"issuer_id", "subject", "name", "scopes", "certificate"}`: from now on, whoever has a token of this issuer for this subject is this agent. `409 conflict` if the workload is an agent already |
| `POST /v1/admin/agents/{agent_id}/workloads/{workload_id}/revoke` | `keys:revoke` | Its tokens are refused at once, also those that have not expired. The same subject can be registered again |
| `GET /v1/admin/identity-issuers` | `agents:read` | The issuers whose tokens the tenant accepts from its agents, with the number of workloads of each, and the `audience` that the tokens have to be issued for |
| `POST /v1/admin/identity-issuers` | `identity:write` | Accept an issuer's tokens (administrators only). Its keys are read once before it is saved ([below](#agents-that-prove-who-they-are)) |
| `PATCH /v1/admin/identity-issuers/{issuer_id}` | `identity:write` | `{"enabled", "name", "max_lifetime_minutes", "jwks"}`: switch an issuer off, and with it every workload that it vouches for, or on again; or replace its keys, if they were given (`409 keys_are_read` if it publishes them). The issuer itself cannot be changed: add another |
| `PUT /v1/admin/tenant/static-keys` | `tenant:manage` | `{"allowed"}`: whether an API key alone is enough for the tenant's agents. If not, keys that are bound to no certificate stop working at once; the answer counts them (`keys_refused`). Allowing them again raises a medium `authentication_weakened` event, and is `409 static_keys_not_allowed` where [whoever runs the installation](configuration.md#gateway) accepts none |
| `POST /v1/admin/agents/{agent_id}/grants` | `grants:write` | Time-limited extra capability (tools × resources) for `duration_minutes`, at most the policy's `max_grant_duration_hours`, with a reason |
| `POST /v1/admin/grants/{grant_id}/revoke` | `grants:revoke` | Revoke a grant |
| `GET /v1/admin/tools` | `tools:read` | Registered tools |
| `POST /v1/admin/tools` | `tools:write` | Register a tool: JSON Schema, side effect, data classification, egress, connector. The description is scanned for hidden instructions: at medium risk or above the tool is registered disabled unless the findings are acknowledged (T39). One that names a financial authority also takes `authorities:write`; `409 authority_writable` if it could change something where such an authority answers, or names one at an address that another tool changes ([below](#who-may-name-the-financial-authority)) |
| `GET /v1/admin/tools/{name}` | `tools:read` | One tool, its definition hash and description findings |
| `PATCH /v1/admin/tools/{name}` | `tools:write` | Change a tool. It also takes `authorities:write` if the tool names a financial authority, or will. A changed definition gets a new hash and version, so approvals for the old definition no longer match. A `null` empties `connector`, `facts`, `memory`, `resource_template` and `required_user_permission`, and is refused for every other field. Switching a tool off works even if today's checks would refuse its definition, and without `authorities:write` |
| `GET /v1/admin/connector-secrets` | `tools:read` | Connector secret names, hints and the `hosts` each is meant for (never values) |
| `PUT /v1/admin/connector-secrets/{name}` | `tools:write` | Store or rotate a connector credential, encrypted with AES-256-GCM (write only): `{"value", "hosts"}`. The gateway sends it to these `hosts` and to no other, whatever a tool's definition says. They change only together with the value. Left out: they stay as they are. `[]`: any host that a tool names, as for credentials stored before C1 |
| `GET /v1/admin/integrations` | `tools:read` | The tools that are decided on with records of other systems: the sources, the hosts, the credentials (by name), the keys of a financial authority with their thumbprints, the workflows of the active policy that cover them, which parts of that policy have no effect (`outdated`), and what the sources answered in the last 24 hours |
| `GET /v1/admin/integrations/templates` | `tools:read` | The ready-made workflows, the providers of their records, and the settings of both as JSON Schema ([Setting up a workflow](#setting-up-a-workflow)) |
| `POST /v1/admin/integrations/{template}/preview` | `policies:simulate` | What a choice of sources and settings comes to: the tool, the policy, what is wrong or risky, which questions the records answer, and the decision on each example. Nothing is sent, saved or activated |
| `POST /v1/admin/integrations/{template}/check` | `tools:write` | Read one real record of each system, as the gateway does before a decision, and say what the policy would decide. Only read requests, and each credential only to hosts that it is stored for (`409 credential_unbound`). Audited with the records looked at |
| `POST /v1/admin/integrations/{template}/apply` | `tools:write` and `policies:write` | With a financial authority among the sources, `authorities:write` too. Save the tool, switched off, and the policy as a draft, or neither (`409 integration_not_ready`, with the problems). Nothing is activated |
| `GET /v1/admin/policies` | `policies:read` | Policy versions |
| `POST /v1/admin/policies` | `policies:write` | Create a draft version ([policy-language.md](policy-language.md)). `422 outdated_policy` if a part of it would have no effect, such as an authorization that rests on a support ticket: `details` says which |
| `GET /v1/admin/policies/{version}` | `policies:read` | One version and its document. `outdated` lists the parts of an older one that have no effect any more, each with what to do about it |
| `POST /v1/admin/policies/{version}/activate` | `policies:activate` | Make a version active (administrators only, separate from writing, T09) |
| `POST /v1/admin/policies/simulate` | `policies:simulate` | Evaluate a draft document (or a stored version) for one hypothetical call: agent, tool, arguments, delegated user, risk, the session labels and classification that count, carried over or not, whose data the session has read (`session_resources`, for example `{"customer:c-1": "confidential"}`) and what the trusted records would say (`facts`, by the names the tool gives them) and which detectors are down (`failed_detectors`). Nothing is looked up, executed or activated: without `facts`, a tool that needs them is judged as if the records could not be read |
| `POST /v1/admin/policies/replay` | `policies:simulate` and `tool_calls:read` | What a draft document, a stored version or the active policy would have decided on past work: calls on record, or cases with the records as the providers give them ([Replaying past work](#replaying-past-work)). Nothing is sent, looked up, stored or activated. Audited with counts only |

### Agents that prove who they are

An API key is a secret that somebody has to hand out, keep and replace. The platform that an agent runs on
can vouch for it instead, and a client certificate can make a copied key worthless
([ADR-0022](adr/0022-agents-prove-who-they-are.md)). How to set up Kubernetes, SPIRE and certificates is in
[deployment.md](deployment.md#agent-identity).

**An issuer**, whose tokens count:

```json
{"name": "Production cluster", "issuer": "https://oidc.cluster-1.example", "max_lifetime_minutes": 60}
```

- `issuer` is what the tokens say in `iss`, character by character.
- Its public keys are read from `jwks_url`, or, without one, from where the issuer's own description
  (`<issuer>/.well-known/openid-configuration`) says that they are. For an issuer that the gateway cannot
  reach, give them in `jwks`, a JSON Web Key Set, and replace them when the issuer changes them.
- They are read when the issuer is added. If that does not work, nothing is saved, and the `422` says why:

| Code | What is wrong |
|---|---|
| `address_not_allowed` | Not `https://`, or a private address that is not in `HONEYBEE_ISSUER_PRIVATE_HOSTS` |
| `issuer_unreachable` | No answer within 3 seconds, no such host, or a certificate that does not verify |
| `issuer_refused` | An answer other than 200, a redirect for example |
| `issuer_unreadable` | Not JSON, over 256 KB, or a description without the address of the keys |
| `issuer_differs` | Its description names another issuer |
| `keys_unreadable` | Not a key set, or no key in it that verifies signatures: RSA from 2,048 bits, P-256, P-384, P-521 and Ed25519 count |
| `keys_private` | The set contains a secret or private key. Whoever published it has to replace it |

- A token has to have `iss`, `sub`, `aud`, `iat` and `exp`. Its whole life may be at most
  `max_lifetime_minutes` (1 to 1,440, 60 unless set). Clocks may differ by a minute.

**A certificate**, in `certificate` of a key or a workload, is named in one of three ways: `sha256:` and its
fingerprint (as `openssl x509 -fingerprint -sha256` prints it, too), `uri:` or `dns:` and one of its subject
alternative names. There are no wildcards. The credential then works on connections whose client shows that
certificate, until the certificate ends, and on no other.

What the tenant's security events say, always in the category `authentication_failure`:

| Event | Severity |
|---|---|
| Bound agent API key (or workload token) used without its client certificate, or with another one | High: unless the agent is set up wrong, somebody has copied the credential |
| Workload token not accepted (`signature`, `algorithm`, `unknown_key`, `lifetime` …) | Medium; low for `expired` |
| Revoked workload identity used; agent API key used where a key alone is not enough | Medium |
| Genuine token of a workload that is registered for no agent; workload token of an issuer that is switched off | Low |

### Tool registration

The body of `POST /v1/admin/tools`:

| Field | Meaning |
|---|---|
| `name`, `description`, `input_schema` | What agents see. The schema is a restricted JSON Schema; unknown arguments are refused |
| `side_effect` | `none`, `read`, `write` or `irreversible`. Irreversible operations need approval by default |
| `data_classification` | `public`, `internal`, `confidential` (default) or `restricted`: what the output may contain. Raises the session's classification |
| `egress` | The tool sends data outside the organisation (e-mail, HTTP posts), or opens an address that the agent chooses, such as a web page: the address itself can carry data out. Subject to the information-flow rule |
| `ingests_untrusted` | The output contains third-party content (documents, web pages, e-mail). Taints the session |
| `category` | A label (`general` by default) that policy conditions can use. Three values have a meaning of their own: `memory_write`, for tools that store what the agent reads back in later sessions (Honeybee looks for planted instructions in their arguments, and holds them for approval in a session that read untrusted content); `memory_read`, for tools that read it back (without `memory`, all they return is untrusted); and `identity`, for tools that change users or permissions (their writes are privileged) |
| `facts` | Where the gateway looks up what your own records say about a call, before each decision: one address ([Trusted records](#trusted-records)), or several systems ([Records of several systems](#records-of-several-systems)) |
| `privileged` | `true`: what the tool writes is trusted or followed later (standing instructions, configuration, permissions). Such writes need a person, and are denied after untrusted content ([policy-language.md](policy-language.md#settings)) |
| `memory` | The memory store behind the tool keeps and returns the gateway's labels ([Memory that carries its provenance](#memory-that-carries-its-provenance)) |
| `required_user_permission` | A user permission (from `user_roles`) the delegated end user must hold |
| `resource_template` | How to name the resource from the arguments, for resource patterns, e.g. `customer:{customer_id}` |
| `execution_mode` | `execute` (the gateway calls the resource) or `authorize_only` (the gateway returns a receipt) |
| `connector` | `{"type": "http", "method", "url", "query", "body", "names", "constants", "auth": {"type": "bearer" \| "header", "secret"}, "headers", "third_party", "outcome_lookup"}`. Placeholders are allowed only in the URL path and must be declared arguments; credentials only through connector secrets, and only to the hosts these are stored for (the call is then `failed` with `credential_refused`); redirects are not followed. Also `mock` and `builtin` for tests and demos |
| `connector.body` | `arguments`: the arguments that are not in the URL are sent as a JSON body. `form`: as form fields (`application/x-www-form-urlencoded`). `none`: no body, the default for `GET` and `DELETE`. **Every argument needs a place in the path, in `query` or in the body**, so that the resource gets everything that was decided on. A definition that leaves one out is refused, and a call with an argument that would not be sent (or a list or an object for `query`) is denied with `invalid_arguments` before anybody is asked. That also applies to tools registered before this rule, until their definition is corrected (T108) |
| `connector.names`, `connector.constants` | For `body: form`: what the resource calls the arguments (`{"payment_id": "payment_intent", "ticket_id": "metadata[ticket_id]"}`), and up to 20 fields that go along with every call. A constant can name the call with `{tool_call_id}` |
| `connector.third_party` | `true`: another company's API. It gets the request that its documentation describes, and nothing of ours: no receipt, and none of the `X-Honeybee-*` headers, which name the tenant, the agent and the user. Such a resource cannot check what was decided; what protects the operation there are its own limits, the idempotency key, and that nobody else has the credential. Required for the hosts of known providers (`api.stripe.com`, `api.intercom.io`, …) |
| `connector.outcome_lookup` | How the gateway asks the resource what became of a call without an answer: `url` (same scheme, host and port as the connector's, with `{idempotency_key}` or `{tool_call_id}` in it), `field` (a field of the JSON answer), `executed` and `not_executed` (its values that mean yes and no), and `not_found`: what a 404 means, `unknown` (default) or `not_executed`. Use `not_executed` only for a resource that records every operation when it performs it, and checks the receipt's expiry. For a resource that can only list its operations: `list` (the path of the list in the answer), `match` (fields of an entry and what they have to say, at least one of them naming the call, as `{"metadata.honeybee_call": "{tool_call_id}"}`) and `more` (a field that is `true` when there are further pages: then "not in the list" means nothing). The URL may name `{decided_at}`, in seconds since 1970, so that the list starts there |
| `requires_idempotency_key` | `true`: calls without an idempotency key are refused. For payments and other operations that must not happen twice |
| `duplicate_protection` | `true` (default): the same operation is not carried out twice by mistake ([The same operation twice](#the-same-operation-twice)). Only for tools that can change something |
| `identity_arguments` | The arguments that make two calls the same operation; empty (default): all of them. Name them when others only describe it, such as a `reason` |
| `egress_allowed_domains` | Expected destination domains (`*.example.com` allowed). A destination outside them raises a data-exfiltration finding, medium in a tainted session. This is a detection signal; to block, write a `deny` rule with `domain_not_in` ([policy-language.md](policy-language.md)) |
| `is_decoy` | Marks a decoy. Use `POST /v1/admin/deception/decoy-tools` instead, which also generates the definition |
| `acknowledge_description_findings` | Without it, a tool is registered disabled when the scan of its description reaches medium risk, or when a detector could not look at it |

All of it is part of the tool's definition hash, `facts`, `privileged` and `memory` included, so
changing them voids the approvals given for the old definition.

### Trusted records

`facts` of a tool name the record that settles whether a call is wanted
([ADR-0015](adr/0015-trusted-records-and-release-rules.md)):

```json
"facts": {
  "url": "https://payments.internal/v1/refund-requests/{payment_id}",
  "auth": {"type": "bearer", "secret": "payments-read"},
  "fields": {"request_status": "status", "open_amount": "request.open_amount"},
  "timeout_seconds": 3
}
```

| Field | Rules |
|---|---|
| `url` | An absolute URL. Placeholders in its path and query are required arguments of the tool that are plain values. The same address rules as for connectors apply (no internal addresses unless allowed, no redirects) |
| `auth` | Like the connector's, with a connector secret. Give it a credential that can only read |
| `fields` | Up to 20 names, each with the path of a field in the JSON answer. Conditions read them as `facts.<name>`. Plain values (strings up to 1,000 characters) and lists of up to 100 plain values; anything else is left out |
| `echo` | The path of the field in which the service repeats the header `Honeybee-Nonce` of the question, to show that the answer is of now. Needed only when somebody else performs the operation. A service that performs it itself compares the digest in the receipt instead |
| `timeout_seconds` | 3 by default, at most 10 |

- The gateway sends a `GET` for every decision about a call that the agent may make at all, with a
  receipt of kind `facts`, and never repeats the answer to the agent. An approver sees it, with
  sensitive values masked.
- It asks again [right before the call is sent](#right-before-a-call-is-sent).
- `200` with a JSON object is the record. `404` means that there is none (`facts.found` is
  `false`). Anything else, a page that is not JSON included, means that the records cannot be read:
  the call is denied with `503 facts_unavailable`.
- **The answer must depend on the record only**, not on the time of the question. Its digest is bound
  into the approval and into the receipt (`fct`), so a field that always changes would void every
  approval.
- What the rules do with it: [policy-language.md](policy-language.md#trusted-records-and-release-rules).

### Records of several systems

A tool can name a source for each of four kinds of record, `payment`, `ticket`, `customer`
([ADR-0019](adr/0019-evidence-from-several-systems.md)) and `authorization`
([ADR-0026](adr/0026-only-finance-authorizes.md)):

```json
"facts": {"records": {
  "payment": {"provider": "stripe", "id": "payment_id", "secret": "stripe-read",
              "objects": "payment_intent", "mode": "live"},
  "ticket": {"provider": "intercom", "id": "ticket_id", "secret": "intercom-read",
             "request": {"attribute": "Request type", "refund": ["Refund"]}, "payment": "Payment ID"},
  "authorization": {"provider": "authority", "id": "payment_id",
                    "url": "https://finance.example.com/v1/refund-authorizations/{id}",
                    "auth": {"type": "bearer", "secret": "finance-read"},
                    "issuer": "https://finance.example.com", "audience": "honeybee",
                    "keys": [{"kty": "OKP", "crv": "Ed25519", "x": "…", "kid": "finance-2027-1"}]}
}}
```

- `provider` is `stripe`, `intercom` or `json` (any system that answers with JSON), and `authority` for an
  authorization, which no other provider can give. `id` names the
  argument that holds the record's identifier: that is all the agent supplies. The settings of each
  provider: [integrations.md](integrations.md#providers).
- Whatever the provider, conditions read the same fields, such as `facts.payment.remaining_amount` or
  `facts.ticket.request` ([policy-language.md](policy-language.md#records-of-several-systems)).
- The systems are asked at the same time, each with `GET` and nothing about the call. If one does not answer,
  answers with something else, or with something that was made before the question, there is no record. Without the
  payment's, the call is denied with `503 facts_unavailable`. For the others a person can stand in, so the call
  waits for one (`records_unconfirmed`).
- An answer whose only sign of being current is its date does not let anything run either: a person decides
  (`records_not_current`). What each provider shows: [integrations.md](integrations.md#records-of-now).
- The decision log and the approval say where each answer came from (`sources`: provider, host, record,
  time, digest), and the approval shows the answer to each question (`evidence`). `facts.missing` names the
  records that had no usable answer, and `proofs` keeps what the financial authority signed, so that somebody
  else can check it ([financial-authority.md](financial-authority.md#the-statement)).

#### Right before a call is sent

The policy has let a call through, and the decision is on record. If the call rests on records and can change
something, the gateway reads them all again before it sends anything, and before it hands out a receipt in
`authorize_only` mode ([ADR-0027](adr/0027-records-are-of-now.md)). It sends the call only if they say the same as
before and the policy, asked again, still allows it. Otherwise the call ends as `failed`, with nothing sent:

| `error.code` | |
|---|---|
| `409 records_changed` | A record that the rules can see says something else |
| `409 decision_outdated` | The policy, the tool, the agent, a grant or the time do not allow the call any more |
| `503 facts_unavailable` | A record that was there cannot be read |
| `503 decision_not_confirmed` | The gateway could not check: its database, or a defect |
| `502 decision_expired` | It was confirmed, and could not leave within the time limit of the records plus two seconds |

Neither the idempotency key nor an approval is used up: the same call can be sent again, and is decided anew. The
decision log says what the second look found (`decision_detail.confirmation`: when, the result, which records differed).

#### Who may name the financial authority

Whoever could enter a key of their own as the authority's could authorize refunds. So it takes `authorities:write`,
which only administrators have, to register a tool with such a source, to change one, and to save a set-up with
one. No tool can write to the address where an authority answers, in whichever order the two are registered
(`409 authority_writable`).

### Setting up a workflow

The console's page **Integrations** uses these routes ([integrations.md](integrations.md)). Preview,
check and apply take the same choices:

```json
{
  "sources": {"payment": {"provider": "stripe", "…": "…"}, "ticket": {"provider": "intercom", "…": "…"}},
  "settings": {"currency": "usd", "person_above": 10000, "refund_days": 90,
               "execution": {"provider": "stripe", "secret": "stripe-refunds"}},
  "base_version": 7
}
```

`base_version` is the policy version to build on; without it, the active one. `check` also takes the
`arguments` of a call, and `apply` a `comment` for the policy version. Choices that do not go
together are `422 invalid_integration`, with the settings at fault in `details`.

The preview answers with:

| Field | Meaning |
|---|---|
| `ready` | `true` when `findings` has no `problem`. `apply` refuses otherwise |
| `findings` | `level` (`problem`, `warning`, `note`), `code` and `text`: a credential that is missing, all-powerful, the same for reading and acting, or not tied to its host; a financial authority that shares a credential with another system or that a tool can write to, and the thumbprints of its keys to compare; another tool that can write the evidence, or that does the same without the questions; an agent role that is missing |
| `credentials` | Each credential that the choices name: its `host`, whose records it `reads` (`null` for the one that makes the change), the `permission` it needs, whether it is `stored`, and for which `hosts`. Never the value |
| `coverage` | For each question of the workflow, who answers it: the `records`, a `person`, or `nobody` (then every call is refused), and which fields are `missing` |
| `examples` | The decision on each of the template's examples, with the reasons and the evidence. The first has everything in order; each other differs from it in one respect |
| `tool` | The `definition`, and whether a tool of this name `exists` or is `unchanged` |
| `policy` | The `document`, its `base_version` and the workflow's `new_rules`. Everything else in the policy stays as it is |

Two people can share the work: an `agent_manager` registers the previewed tool with
`POST /v1/admin/tools` (an administrator, if it names a financial authority), and a `policy_author` saves the
previewed policy with `POST /v1/admin/policies`. Only an administrator can activate it.

### Replaying past work

`POST /v1/admin/policies/replay` takes a policy as `simulate` does (`document`, or `version`, or neither for
the active one), and one of two kinds of past work. The body may have 4 MB.

```json
{"version": 8, "calls": {"since": "2026-12-01T00:00:00Z", "tools": ["payments.refund"], "limit": 200}}
```

```json
{
  "document": {"…": "…"},
  "cases": {
    "tool": "payments.refund",
    "items": [
      {"id": "case-17", "at": "2026-11-03T14:05:00Z", "outcome": "approved",
       "arguments": {"payment_id": "pi_…", "ticket_id": "631", "amount": 4900},
       "records": {"payment": {"id": "pi_…", "…": "…"}, "ticket": null}}
    ]
  }
}
```

| Field | Meaning |
|---|---|
| `calls` | `since`, `until`, `tools`, `before_seq` and `limit` (200, at most 1,000): the newest first. `next_before_seq` of the answer continues |
| `cases.tool` or `cases.definition` | A tool that is registered, or the definition from a preview. Its sources say how the records are read |
| `cases.agent_id`, `cases.user_roles` | Who calls, for whom. Without them, somebody who may |
| `cases.items` | 1 to 200. `at`: when it was decided on. `records`: by kind, the provider's answer as it is today, or `null` for "no such record"; for `authorization`, what a statement would say (`payment` and `authorization`), without a signature. Instead of them, `facts`: what the rules see. `outcome`: `approved`, `refused`, or left out |

The answer:

| Field | Meaning |
|---|---|
| `decisions` | How many would be `allow`, `require_approval` and `deny`, of `replayed` |
| `compared` | The same for each thing that happened at the time: `ran`, `approved`, `refused`, `open` (held, and nobody decided), `denied` (by the policy of the time), `unknown` |
| `remarks` | What to look at: `level`, `code`, `count`, `text`. For example `runs_refused`, a warning: these would run by themselves although a person refused them |
| `left_out` | How many could not be decided on, by reason: `not_on_record`, `same_request` (a held call counts once, not again when it comes back with its approval), `not_reproduced`, `hidden`, `no_records`, `unusable_record`. `explained` has a sentence for each |
| `entries` | Each call or case: `before`, `decision`, `reasons`, `evidence`, `left_out`, and `notes` on what was missing |
| `not_shown` | What this replay cannot tell |

### Memory that carries its provenance

For tools of category `memory_write` and `memory_read`, `memory` says that the store keeps the
gateway's labels ([ADR-0016](adr/0016-memory-carries-its-provenance.md)):

```json
"memory": {"store": "notes", "content": ["text"]}
"memory": {"store": "notes", "content": ["text"], "entries": "entries", "label": "provenance",
           "plain": ["note_id", "written_at"], "untrusted": "label"}
```

| Field | Tools | Meaning |
|---|---|---|
| `store` | both | Name of the store. An entry with a label from another store is untrusted |
| `content` | both | The fields the label covers: arguments of the writing tool, and the same names in each entry the reading tool returns. List the argument that says whom or what an entry is about, too: otherwise a trusted entry can be filed under somebody else in the store |
| `entries` | `memory_read` | Path of the entries in the answer. Without it, the answer is the entry, or the list of entries |
| `label` | `memory_read` | The field of an entry that holds its label |
| `plain` | `memory_read` | Up to 20 other fields to pass on, of a trusted entry and next to the entries. Each is dropped unless it holds a number, a date or an identifier (at most one word before the digits, such as `note-42`, or a UUID) |
| `untrusted` | `memory_read` | `label` (default): untrusted entries are passed on, marked, and taint the session. `omit`: they are left out |

- **Writing.** The gateway sends the label in the header `X-Honeybee-Provenance`. The store saves it
  with the entry, unchanged.
- **Reading.** The agent gets each entry with `"trust": "trusted"` or `"trust": "untrusted"` in place of
  the label. An entry without a valid label (written around the gateway, changed, moved) is
  untrusted and raises a `memory_provenance` event. Whatever is neither covered nor listed in
  `plain` is dropped from a trusted entry and from the rest of the answer: nothing vouches for it.

## Shadow evaluation

What the policy would have decided on refunds of the past, from an export of the company's books
([shadow-mode.md](shadow-mode.md)). Nothing is asked, sent or executed.

| Route | Permission | Purpose |
|---|---|---|
| `GET /v1/admin/shadow/fields` | `shadow:read` | What an export can say about a refund (`columns`, with their words), the settings as JSON Schema, the stages, the words for each reason, and how many lines are taken (`max_lines`) |
| `GET /v1/admin/shadow/example` | `shadow:read` | Made-up refunds to try it with (`csv`), and how to read them (`map`) |
| `GET /v1/admin/shadow/studies` | `shadow:read` | The evaluations that are still kept, the newest first, each with its report |
| `POST /v1/admin/shadow/studies` | `shadow:write` | Evaluate refunds against the active policy with the ready-made workflow in it, and keep the result (`201`). At most 5,000 lines and 10 evaluations a minute. `422 names_not_replaced` if a column for names has anything but whole numbers, `422 nothing_readable` if no line could be read, `409 too_many_studies` if 50 are kept. Audited with counts and digests |
| `GET /v1/admin/shadow/studies/{study_id}` | `shadow:read` | One evaluation, with its settings (`study`) and when it ends (`expires_at`) |
| `GET /v1/admin/shadow/studies/{study_id}/export` | `shadow:read` | `format`: `html` (a page without scripts), `csv` (every line with its verdicts), `json` (both). Always a file to keep. Audited |
| `DELETE /v1/admin/shadow/studies/{study_id}` | `shadow:write` | Delete it at once, with its lines. Audited |

The body of `POST` is a table: the columns once, then each refund with its line number in the company's own file.

```json
{
  "study": {"name": "Refunds of the spring", "limits": {"currency": "usd", "person_above": 50000}},
  "columns": ["at", "amount", "outcome", "payment.id", "payment.captured_amount", "authorization.status"],
  "lines": [[2, 1772524800, "49.00", "made", 0, "49.00", "approved"],
            [3, 1772528400, "75.50", "refused", 1, "120.00", null]]
}
```

A cell is a text of at most 200 characters, a number, `true`, `false` or `null` (not known). Times are texts or seconds
since 1970. `study` has the parts that the [settings file](shadow-mode.md#the-settings-file) describes. In `payment.id`,
`payment.customer`, `ticket.customer`, `ticket.payment`, `authorization.customer` and `authorization.payment`, equal names
have to have the same number, one count for payments and one for customers.

The report has a format of its own (`format` 1): `input` (how many lines, how many could be read, what was wrong with
the others, the digest), `tool`, `stages` (verdicts in lines and money, reasons, what is missing, comparison with what
happened, time and money), `caveats`, and the digest of all results.

**Organizations that only evaluate.** Where `status` is `evaluation`, only `shadow:read`, `shadow:write`,
`users:manage`, `tenant:manage` and `audit:read` are granted, to administrators as well. Every other route answers
`403 evaluation_only`, and `GET /v1/auth/me` names only what is left. Agents of such an organization are not accepted.
`honeybee create-tenant --evaluation` makes one, and `honeybee activate-tenant` lifts it.

## Operations

Investigation, approvals and reporting for the dashboard and the SOC.

| Route | Permission | Purpose |
|---|---|---|
| `GET /v1/admin/approvals` | `approvals:read` | Approvals; filters `status`, `agent_id` |
| `GET /v1/admin/approvals/{approval_id}` | `approvals:read` | One approval, with the operation, the evidence, the untrusted justification, what the trusted records say about it (`facts`), where each came from and as of when (`sources`), the answer to each question of a workflow (`evidence`), who has decided what so far (`decisions`, `approvers_required`) and the recent calls of the same operation (`earlier_calls`). Secrets are masked. The e-mail addresses and telephone numbers among the arguments are not: whoever decides has to see where a message goes and leads |
| `POST /v1/admin/approvals/{approval_id}/decision` | `approvals:decide` | Approve or deny (`{"approve": true, "note"}`). Approving opens the execution window (`approval_execute_window_seconds`). Where `approvers_required` is above 1, the approval stays `pending` until that many different people have approved, one denial is enough to deny it, and nobody decides twice (`409 already_decided`; to withdraw an approval, cancel the request). A person cannot approve an operation requested on their own behalf unless the policy sets `allow_self_approval` (T22). The subject of the user token is compared with the approver's address and with the `external_subject` on their account; capitals do not matter |
| `POST /v1/admin/approvals/{approval_id}/cancel` | `approvals:decide` | Cancel a pending approval, with a reason |
| `GET /v1/admin/events` | `events:read` | Security events; filters `min_severity`, `category`, `event_type`, `agent_id`, `status`, `since`, `until` |
| `GET /v1/admin/events/export` | `events:read` | SIEM export from a cursor: `format=json` (NDJSON, `application/x-ndjson`) or `format=cef` (`text/plain`); redacted, schema-versioned records |
| `GET /v1/admin/events/{event_id}` | `events:read` | One event with its masked evidence |
| `PATCH /v1/admin/events/{event_id}` | `events:write` | Triage status (`new`, `acknowledged`, `resolved`, `false_positive`) and a note |
| `GET /v1/admin/tool-calls` | `tool_calls:read` | Decision log; filters `agent_id`, `decision`, `status`, `tool` |
| `GET /v1/admin/tool-calls/{call_id}` | `tool_calls:read` | One decision: reasons, rule ids, risk, redacted arguments, latency; for a call without a known outcome also the key the resource was sent (`resource_idempotency_key`) and the next lookup, and afterwards who settled it and how (`reconciliation`). `decision_detail.sources` and `decision_detail.evidence` say what a decision on records of other systems rested on. `decision_detail.inputs` holds what else the decision rested on, for a [replay](#replaying-past-work): roles, session labels, the earlier call; as masked as the rest |
| `POST /v1/admin/tool-calls/{call_id}/reconcile` | `tool_calls:reconcile` | Settle a call of status `unknown` with what the resource's own records show: `{"outcome": "executed" \| "not_executed", "note"}`. Nothing is sent. `409 outcome_not_open` for any other call; `409 outcome_not_settled` for `not_executed` in the first 210 seconds, while the request could still arrive |
| `GET /v1/admin/llm-requests` | `llm_requests:read` | LLM proxy log; filters `agent_id`, `outcome`, `provider` |
| `GET /v1/admin/agents/{agent_id}/sessions` | `agents:read` | An agent's information-flow sessions and their labels, and `carried_over`: which labels and classifications count in its other sessions now, each with `until`, under the active policy's window (`window_minutes`, `signed_sessions`) |
| `GET /v1/admin/audit` | `audit:read` | The tamper-evident audit log; filters `action`, `actor_id` |
| `GET /v1/admin/audit/verify` | `audit:read` | Recompute the tenant's HMAC chain up to the stored chain head, from one snapshot: `ok`, entries checked, the first sequence number checked (`first_seq`, above 1 once pruning has deleted the oldest entries), the versions of the audit key that the kept entries are under (`key_versions`), and, if it is not `ok`, what was found (`error`) at which entry (`failed_seq`). [recovery.md](recovery.md#when-an-audit-trail-does-not-verify) says what each finding means and what to do |
| `GET /v1/admin/overview` | `metrics:read` | Dashboard counters for the last `hours` |
| `GET /v1/admin/usage` | `metrics:read` | Daily usage per agent: tool calls, decisions, LLM tokens and cost |
| `GET /v1/admin/detection-metrics` | `metrics:read` | Detection counts by category and detector, and triage outcomes (false-positive share) |

## Incidents and response

| Route | Permission | Purpose |
|---|---|---|
| `GET /v1/admin/incidents` | `incidents:read` | Incidents; filters `status`, `min_severity` |
| `GET /v1/admin/incidents/{incident_id}` | `incidents:read` | One incident with its events, timeline and response actions |
| `PATCH /v1/admin/incidents/{incident_id}` | `incidents:write` | Status (`open`, `investigating`, `contained`, `resolved`, `closed`), assignee, summary, with a note. `409 another_incident_open`: a resolved incident is not reopened beside an open one about the same agent |
| `POST /v1/admin/incidents/{incident_id}/notes` | `incidents:write` | Add a timeline note |
| `GET /v1/admin/response-actions` | `incidents:read` | Automatic and proposed response actions |
| `POST /v1/admin/response-actions/{action_id}/decision` | `response:decide` | Carry out or reject a proposed action (`{"approve": true, "note"}`), for example a suspension the circuit breaker turned into a proposal (T41) |

Response actions act only on Honeybee's own objects: restrict or suspend an agent, revoke its
grants or keys, notify. Nothing is ever sent against an external system.

## Webhooks

| Route | Permission | Purpose |
|---|---|---|
| `GET /v1/admin/webhooks` | `webhooks:manage` | Webhook endpoints and delivery status: `last_status`, `failure_count` (failed attempts in a row), `retry_at` (a receiver that is down is left alone until then), how many notifications are `waiting` and since when (`oldest_waiting_at`) |
| `POST /v1/admin/webhooks` | `webhooks:manage` | Add an endpoint: URL (https in production), minimum severity, event types. Returns the signing secret once. At most 20 per tenant |
| `PATCH /v1/admin/webhooks/{webhook_id}` | `webhooks:manage` | Change or disable an endpoint. A new URL makes what is waiting due at once; disabling drops it |
| `DELETE /v1/admin/webhooks/{webhook_id}` | `webhooks:manage` | Remove an endpoint and what is waiting for it |
| `POST /v1/admin/webhooks/{webhook_id}/rotate-secret` | `webhooks:manage` | New signing secret, shown once |
| `POST /v1/admin/webhooks/{webhook_id}/test` | `webhooks:manage` | Send a test notification now, once, and report the result. If it arrives, what is waiting follows at once |

Deliveries are `POST` requests with the JSON body `{"id", "type", "created_at", "tenant_id",
"data"}` and these headers:

| Header | Content |
|---|---|
| `X-Honeybee-Signature` | `t=<unix seconds>,v1=<hex HMAC-SHA256(secret, "<t>." + body)>` |
| `X-Honeybee-Delivery-Id` | Unique per notification and the same at every attempt: use it to drop duplicates |
| `X-Honeybee-Webhook-Id`, `X-Honeybee-Notification` | Endpoint id and notification type |

Receivers should recompute the signature and refuse timestamps more than 300 seconds old;
`honeybee.webhooks.verify_signature` is a reference implementation.

**Types.** `security_event` (an event of the export API), `incident.opened`, `incident.notify`
(a response rule with the `notify` action, sent whatever the minimum severity says),
`response_action.proposed`, `response_action.executed`, `webhook.test`, and `approval.requested`.
`event_types` filters by these types, and for events also by event type or category; empty means
all of them. `approval.requested` is the exception. It is sent only to webhooks that name it,
whatever their minimum severity, and holds the approval, the tool, the agent, the reasons, the
number of approvers and the deadline, but not the arguments.

**Delivery** is at least once, in no promised order (RR-12,
[ADR-0007](adr/0007-post-commit-event-bus.md#amendment-p4-notifications-wait-in-the-database)).
A notification waits in the database until the receiver answers with 2xx within 10 seconds.

- After a timeout, a broken connection, 408, 425, 429 or 5xx, nothing more is sent to the
  receiver for 5 seconds, then for twice as long each time, up to 15 minutes. Then it gets
  everything that waits.
- Any other answer, a redirect included, refuses that notification. It is sent again after 1
  minute, then after twice as long each time, up to 6 hours, while the others go on. After three
  refusals in a row the receiver is left alone as above.
- What nobody took within three days is dropped, as is what goes beyond 10,000 notifications
  waiting for one webhook. The export API still has the events.

## Deception

Mounted when `HONEYBEE_DECEPTION_ENABLED` is true (the default). See
[ADR-0008](adr/0008-optional-isolated-deception-module.md).

| Route | Permission | Purpose |
|---|---|---|
| `GET /v1/admin/deception/assets` | `deception:manage` | Honeytokens, decoy documents and decoy tools, with hints and trigger counts (never token values) |
| `POST /v1/admin/deception/honeytokens` | `deception:manage` | Generate a honeytoken of a given type, with a label and a note on where it will be planted. The value comes from a CSPRNG and is returned once; only an HMAC and a hint are stored |
| `POST /v1/admin/deception/decoy-documents` | `deception:manage` | Generate a synthetic decoy document (`finance`, `it` or `hr` theme) with one embedded honeytoken, returned once for planting |
| `POST /v1/admin/deception/decoy-tools` | `deception:manage` | Register a decoy tool: any call to it is denied as `no_capability` and raises a critical event |
| `POST /v1/admin/deception/assets/{asset_id}/deactivate` | `deception:manage` | Retire an asset |

## Health and metrics

| Route | Credential | Purpose |
|---|---|---|
| `GET /healthz` | public | Liveness: `{"status": "ok"}` |
| `GET /readyz` | public | Readiness: `{"status", "checks": {"database", "schema", "redis"}}`. `200` when PostgreSQL can be used and its schema fits this version (`ok`, or `ahead` after going back to an older version); `503` when it cannot, or when the schema is `behind` or `incompatible`. Redis or Valkey being down is reported as `degraded` and does not fail readiness (rate limits continue per process) |
| `GET /metrics` | metrics token | Prometheus metrics ([observability.md](observability.md)). Without a token configured: served outside production, `404` in production |

## Role permissions

Dashboard users hold one or more roles. Every route above checks one permission on the server;
the dashboard hiding a control is a convenience only.

| Role | Permissions |
|---|---|
| `admin` | All permissions (`*`) |
| `security_analyst` | Read access, plus `events:write`, `incidents:write`, `audit:read`, `agents:suspend`, `keys:revoke`, `grants:revoke`, `tenant:kill_switch`, `response:decide`, `tool_calls:reconcile` |
| `approver` | `approvals:read`, `approvals:decide`, `agents:read`, `tools:read`, `events:read` |
| `policy_author` | Read access, plus `policies:write`, `policies:simulate`, `shadow:read`, `shadow:write` |
| `agent_manager` | Read access, plus `agents:write`, `keys:write`, `keys:revoke`, `tools:write`, `grants:write`, `grants:revoke` |
| `viewer` | Read access |
| `shadow_analyst` | `shadow:read`, `shadow:write` |

Read access is `agents:read`, `tools:read`, `policies:read`, `approvals:read`, `events:read`,
`incidents:read`, `tool_calls:read`, `llm_requests:read` and `metrics:read`.

Shadow evaluations are not part of read access, because they hold a company's business figures. A `shadow_analyst` can
see and make them, and nothing else.

Only `admin` holds `tenant:manage`, `users:manage`, `identity:write`, `authorities:write`, `agents:reactivate`,
`policies:activate`, `webhooks:manage` and `deception:manage`. Separation of duties follows from this: whoever writes
a policy cannot activate it unless they are an administrator, whoever registers tools cannot name who authorizes
refunds, and a suspension by an analyst is lifted by an administrator.

## OpenAPI schema

A development server publishes the schema at `/openapi.json` and an interactive view at
`/docs`. To write the schema to a file without a database:

```bash
cd backend
HONEYBEE_ENV=development HONEYBEE_API_SURFACE=all uv run python -c \
  'import json; from honeybee.app import create_app; print(json.dumps(create_app().openapi(), indent=1))' > openapi.json
```

`GET /v1/mcp`, `DELETE /v1/mcp`, `/healthz`, `/readyz` and `/metrics` are left out of the
schema. The gateway, LLM and MCP routes parse their bodies themselves (strict JSON, size
limits), so their request bodies are described on this page instead of in the schema.
