# Observability

Each API process exposes Prometheus metrics, can send OpenTelemetry traces, and writes
structured logs. One rule applies to all three: **telemetry carries identifiers, decisions and
timings, never content**. Prompts, completions, tool arguments and outputs, user identities,
raw paths and query strings stay out. Telemetry leaves the gateway for systems with their own
access control and retention (boundary TB10 in the [threat model](threat-model.md)), and an
agent controls much of the content it would otherwise carry.

The Compose observability overlay runs Prometheus, Grafana and Jaeger with this configuration
([deployment.md](deployment.md#observability-overlay)).

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `HONEYBEE_METRICS_ENABLED` | `true` | Serve `GET /metrics` |
| `HONEYBEE_METRICS_TOKEN` (or `_FILE`) | unset | Bearer token for `/metrics`. In production, `/metrics` answers 404 until a token is set |
| `HONEYBEE_OTEL_ENDPOINT` | unset | OTLP/HTTP collector base URL; `/v1/traces` is appended. Tracing is off while unset |
| `HONEYBEE_OTEL_SAMPLE_RATIO` | `1.0` | Share of traces recorded (0 to 1) |
| `HONEYBEE_OTEL_TRUST_INCOMING_CONTEXT` | `false` | Continue a caller's trace from its `traceparent` header |
| `HONEYBEE_LOG_FORMAT` | `text` (`json` in the images) | `json` writes one object per line |
| `HONEYBEE_LOG_LEVEL` | `INFO` | Level for Honeybee's and the server's loggers |
| `HONEYBEE_ACCESS_LOG` | `true` | One line per request (below) |

FastAPI's own OpenTelemetry support is switched off in the application, even when a global
provider exists (for example one installed by an auto-instrumentation agent). It would record
raw paths, query strings, server addresses and exception messages, and it trusts incoming
trace context.

## Metrics

`GET /metrics` serves the Prometheus text format for the process that answers. Each API
container runs one worker, so one scrape covers it.

**Access.** The counters add up activity across all tenants, so the endpoint is for operators
only:

- With a token configured, a request needs `Authorization: Bearer <token>`. The comparison
  takes constant time.
- In production with no token, `/metrics` answers 404.
- The gateway's port is reachable from the agents network, so agents can reach `/metrics`
  too. The token is what keeps them out.

Prometheus scrapes the gateway over HTTPS, verifying its certificate against the deployment's
CA (`tls_config` in `prometheus.yml`), and the admin API over plain HTTP on the internal
`telemetry` network (RR-35).

**Labels.** Every label value comes from a fixed vocabulary: decisions, reason codes, finding
categories, severities, detector and consumer names, route templates, HTTP methods and status
codes. Anything else becomes `other` (`honeybee.metrics.label`). Unknown paths are counted under
the route `unmatched`, and unknown HTTP methods as `OTHER`. No metric carries a tenant, agent,
user, tool-call id or any request content. So an agent cannot create new series, and a scrape
reveals nothing about a single tenant.

| Metric | Labels | What it counts |
|---|---|---|
| `honeybee_build_info` | `version`, `surface` | Constant 1, for the running version and API surface |
| `honeybee_http_requests_total` | `route`, `method`, `status` | HTTP requests |
| `honeybee_http_request_duration_seconds` | `route`, `method` | Request duration (histogram) |
| `honeybee_http_requests_in_flight` | | Requests being processed |
| `honeybee_tool_calls_total` | `decision` | Tool-call decisions |
| `honeybee_decision_reasons_total` | `decision`, `reason` | Reason codes behind decisions (a decision can have several) |
| `honeybee_gateway_overhead_seconds` | | Time the gateway adds to a tool call, excluding the resource (histogram) |
| `honeybee_phase_seconds` | `pipeline`, `phase` | Each pipeline phase (histogram). Tool calls: `rate_limit`, `load`, `inspect`, `facts` (reading the trusted record, at the same time as `inspect`), `decide`, `execute`, `settle`, `record` |
| `honeybee_upstream_seconds` | | Connector execution time (histogram) |
| `honeybee_upstream_refusals_total` | `status` (`401`, `403`) | Calls a protected resource refused because it did not accept the gateway's credential, receipt or authority for them (RR-24) |
| `honeybee_tool_output_withheld_total` | `reason` (`unreadable`, `inspection_failed`, `not_recorded`) | Answers the agent did not get: the gateway could not read them, inspecting them failed, or the call's outcome could not be recorded (RR-25) |
| `honeybee_tool_call_outcomes_total` | `status` (`executed`, `rejected`, `failed`, `unknown`) | Calls sent to a resource, by what became of them (RR-25) |
| `honeybee_outcome_lookups_total` | `result` (`executed`, `not_executed`, `inconclusive`, `error`) | The gateway's own questions to a resource about a call of unknown outcome |
| `honeybee_facts_lookups_total` | `result` (`found`, `not_found`, `incomplete`, `unavailable`) | The gateway's questions to your own records before a decision. While they are `unavailable`, every call that needs them is denied. `incomplete`: a record is missing that a person can stand in for (the ticket, the customer or the financial authority's), and a person decides |
| `honeybee_confirmations_total` | `result` (`confirmed`, `records_changed`, `facts_unavailable`, `decision_outdated`) | Calls let through that rest on records, by what came of the second look right before sending. Only `confirmed` ones are sent |
| `honeybee_record_lookups_total` | `kind` (`payment`, `ticket`, `customer`, `authorization`), `provider` (`stripe`, `intercom`, `json`, `authority`), `result` (`found`, `not_found`, `stale`, `unverified`, `unavailable`) | Records read at a payment provider, a support desk, a CRM or the company's financial authority before a decision and right before a call is sent. `stale` is an answer that was made before its question, or does not say when. `unverified` is one that came in the name of the financial authority and could not prove it: look at it at once. After any of the three the call is denied, or waits for a person if it was the authority's |
| `honeybee_memory_entries_total` | `trust` (`trusted`, `untrusted`) | Entries read from memory stores that keep the gateway's labels. A missing or wrong label counts as `untrusted` |
| `honeybee_tool_calls_overdue` | | Calls, all tenants, let through more than five minutes ago without a recorded outcome, as the job that marks them last found them. Set by processes with background tasks. Above 0 for longer means that marking them fails |
| `honeybee_tool_call_outcomes_kept` | | Outcomes that this process knows and PostgreSQL has not taken yet. They are lost if the process stops now, and the calls then need a lookup or a person (RR-25). Look at it before you restart a process during a database outage |
| `honeybee_idempotent_replays_total` | `outcome` (`replayed`, `in_progress`, `key_reused`) | Calls answered from the earlier call their idempotency key is bound to, without reaching the resource |
| `honeybee_findings_total` | `category`, `severity` | Detector findings |
| `honeybee_detector_errors_total` | `detector` | Detector failures |
| `honeybee_rate_limited_total` | `scope` | Requests refused by rate limits |
| `honeybee_rate_limit_fallback_total` | | Checks answered per process because Valkey was unreachable |
| `honeybee_auth_failures_total` | `kind` | Failed authentications. For agents: `agent_malformed`, `agent_unknown`, `agent_rejected`, and `agent_issuer_unavailable` for a token that nobody can check, because its issuer's keys cannot be read. For people: `user_login` (a password or a code), `user_sso` (a sign-in through the identity provider that did not succeed), and `user_issuer_unavailable` while that provider does not answer |
| `honeybee_approvals_total` | `event` | Approval lifecycle events: `requested`, `partly_approved` (more people have to), `approved`, `denied`, `cancelled`, `consumed`, `replaced` (the record or the number of approvers changed, so a new approval took its place) |
| `honeybee_security_events_total` | `category`, `severity` | Committed security events |
| `honeybee_event_consumer_failures_total` | `consumer` | Event batches a consumer failed to process; the outbox delivers them again |
| `honeybee_event_redeliveries_total` | | Events the outbox worker delivered, rather than the delivery right after commit: a consumer had failed, the process had stopped, or the event came from the CLI |
| `honeybee_event_outbox_pending` | | Committed events, all tenants, that not every consumer has handled yet. Normally 0 |
| `honeybee_event_outbox_oldest_seconds` | | Age of the oldest of them, by the database clock (0 when none wait) |
| `honeybee_webhook_deliveries_total` | `outcome` (`delivered`, `refused`, `unavailable`) | Attempts to deliver a webhook notification: taken, refused by the receiver, or the receiver was down |
| `honeybee_webhook_dropped_total` | `reason` (`expired`, `backlog_full`) | Notifications given up: not taken within three days, or 10,000 others were waiting for the same webhook |
| `honeybee_webhook_pending` | | Notifications, all tenants, that an enabled webhook has not taken yet |
| `honeybee_webhook_oldest_seconds` | | Age of the oldest of them, by the database clock (0 when none wait) |
| `honeybee_worker_last_pass_timestamp_seconds` | `worker` (`event-outbox`, `open-calls`, `webhooks`, `maintenance`) | When a background worker of this process last finished a pass without an error (Unix time). Absent until then, and in a process without background tasks |
| `honeybee_maintenance_last_success_timestamp_seconds` | `task` (`backup`, `prune`, `audit`) | When the deployment's last [backup](recovery.md) was made, when what is past its [retention](deployment.md#retention) was last deleted, and when every audit trail was last verified (Unix time; 0 if never). Read from the database once a minute by processes with background tasks |
| `honeybee_audit_trails_broken` | | How many audit trails were not whole when all of them were last verified. Read at the same time |
| `honeybee_response_actions_total` | `action`, `status` | Automated response actions |
| `honeybee_llm_requests_total` | `outcome` | Proxied LLM requests |
| `honeybee_llm_tokens_total` | `provider`, `direction` | Tokens reported by providers |
| `honeybee_llm_upstream_seconds` | `provider` | Provider call duration (histogram) |
| `honeybee_mcp_requests_total` | `method` | MCP JSON-RPC requests |
| `honeybee_db_pool_connections` | `state` (`in_use`, `idle`) | Database connections held, read at scrape time |
| `honeybee_db_pool_max_connections` | | Pool size plus allowed overflow |
| `honeybee_tls_certificate_expiry_timestamp_seconds` | `surface` | When the served TLS certificate expires (Unix time). Exported only by a process that serves HTTPS, so no alert can fire for one that does not |
| `honeybee_store_certificate_expiry_timestamp_seconds` | `store` (`database`, `redis`) | When the certificate expires that PostgreSQL or Valkey showed at this process's last new connection (Unix time). Exported once the process has verified one |
| `process_*`, `python_*` | | CPU, memory, file descriptors, garbage collection |

**Series that start at zero.** prometheus-client creates a labelled series at its first
increment, so Prometheus would first see it at 1. Alerts that use `increase()` then have no
earlier sample to compare with, and the first event would never alert. The API therefore
exports these series at 0 from start-up (`Metrics.start_at_zero`):

- security events, for every category and severity;
- detector errors, for every configured detector;
- consumer failures, for every event consumer;
- refusals by resources, for 401 and 403, and withheld answers, for every reason;
- outcomes of calls, for every status, and lookups, for every result;
- notifications given up, for both reasons.

This was found on the running stack: the critical-event alert stayed silent after the demo's
decoy and honeytoken events, and fires since the fix. A small gap remains (RR-31).

**Backlog gauges.** The two `honeybee_event_outbox_*` gauges come from the database, through
`hb_auth.outbox_backlog()`, which returns counts only; `honeybee_webhook_pending` and
`honeybee_webhook_oldest_seconds` come from `hb_auth.webhook_backlog()` in the same way. The
workers refresh them every 5 to 10 seconds, so only processes with
`HONEYBEE_BACKGROUND_TASKS_ENABLED` report them, and every such process reports the same
values: alert on `max()`. A process without background tasks exports them at 0, whatever the
backlog. If no process runs the workers, `HoneybeeBackgroundJobStopped` says so.

**Probes.** `/healthz` reports that the process is alive. `/readyz` also asks the database, and
answers 503 when it cannot be used, and when its schema does not fit the version that runs: `behind`,
because migrations are missing, or `incompatible`, because it belongs to a later generation. A schema
that is `ahead` is what [going back](recovery.md#updating-and-going-back) to the version before leaves,
and is ready. The answer names the state, and the process log says more. Valkey being unreachable shows
as `degraded` but does not fail readiness, because rate limits fall back to per-process buckets. Probes
and scrapes are counted in the HTTP metrics, but not traced, and the access log records them only when
they fail. The health checks of the containers ask `/readyz`, so `docker compose up --wait` and
`update.sh` wait for a process that can do its work.

## Alerts

`deploy/observability/prometheus/rules/honeybee.yml` holds 30 rules. Severity `critical`
means act now; `warning` means a control is degraded or a limit is close. The RR references
point to the residual risks in the [threat model](threat-model.md) that an alert watches.

| Alert | Severity | Fires when | Watches |
|---|---|---|---|
| `HoneybeeApiDown` | critical | An API cannot be scraped for 2 minutes | Availability |
| `HoneybeeServerErrors` | warning | More than 5% of an API's requests fail with 5xx, for 10 minutes | RR-25 |
| `HoneybeeGatewayOverheadHigh` | warning | p95 gateway overhead is above 250 ms, for 15 minutes | Latency |
| `HoneybeeDatabasePoolSaturated` | warning | More than 90% of an API's database connections are in use, for 5 minutes | Capacity |
| `HoneybeeTLSCertificateExpiresSoon` | warning | The gateway's TLS certificate expires within 30 days | Availability (T81) |
| `HoneybeeStoreCertificateExpiresSoon` | warning | The certificate that PostgreSQL or Valkey showed last expires within 30 days | Availability (T81) |
| `HoneybeeDetectorFailing` | warning | Any detector failed in the last 10 minutes | RR-26 |
| `HoneybeeRateLimiterFallback` | warning | Valkey was unreachable in the last 5 minutes | Rate limits |
| `HoneybeeEventConsumerFailing` | critical | Any event consumer failed in the last 10 minutes; the outbox delivers the events again | RR-11 |
| `HoneybeeEventDeliveryBacklog` | critical | A committed event has waited more than 5 minutes for a consumer, for 5 minutes | RR-11 |
| `HoneybeeToolOutputWithheld` | warning | In the last 10 minutes, a call ran but its answer was withheld from the agent: it could not be read, or inspecting it failed | RR-25, RR-26 |
| `HoneybeeRecordsUnavailable` | warning | In the last 15 minutes, at least three lookups of trusted records got no usable answer, and that was more than half of them: the calls that needed them were denied | T118 |
| `HoneybeeRecordNotProven` | critical | Something answered in the place of the financial authority and could not prove that it is the authority: another key, another gateway's audience, an answer to another question or about another payment. Nothing was done on its word | T126 |
| `HoneybeeRecordsIncomplete` | warning | In the last 15 minutes, at least three operations, and more than half of those that rest on your records, had no answer that counts from the financial authority, the support desk or the CRM: people decide on them | T118, T126, RR-45 |
| `HoneybeeRecordsNotCurrent` | warning | At least three answers of a system in 15 minutes were made before their question, or do not say when they were made: they count for nothing. Something on the way keeps answers, a clock is off, or the system reads from a copy that lags | T127, RR-46 |
| `HoneybeeCallsNotConfirmed` | warning | In the last 15 minutes, at least three operations that the policy had let through, and more than half of them, were stopped right before they were sent. If it goes on, a record has a field that changes with every question, so that nothing can ever run | T127 |
| `HoneybeeCallOutcomeUnknown` | warning | In the last 15 minutes, a call got no conclusive answer, or its outcome could not be recorded: it may or may not have had its effect | RR-25 |
| `HoneybeeToolCallsOverdue` | critical | Calls without a recorded outcome have not been marked as such for 10 minutes: the job that does it keeps failing | RR-25 |
| `HoneybeeWebhookReceiverNotAnswering` | warning | A notification has waited for a webhook's receiver for more than 6 hours | RR-12 |
| `HoneybeeWebhookNotificationsDropped` | warning | Any notification was given up in the last 15 minutes | RR-12 |
| `HoneybeeBackgroundJobStopped` | critical | No API process has finished a pass of a background job for 5 minutes, or none runs it, for 2 minutes | RR-11, RR-12, RR-25 |
| `HoneybeeBackupOverdue` | warning | No backup of the database has been put on record for 26 hours, or ever | RR-33 |
| `HoneybeePruneOverdue` | warning | What is past its retention has not been deleted for two days, or ever | RR-36 |
| `HoneybeeAuditTrailBroken` | critical | An audit trail was not whole when all of them were last verified: entries were changed or taken away ([what to do](recovery.md#when-an-audit-trail-does-not-verify)) | T25, T132 |
| `HoneybeeAuditTrailsUnverified` | warning | The audit trails have not been verified for two days, or ever | RR-43 |
| `HoneybeeCriticalSecurityEvent` | critical | Any critical security event in the last 5 minutes, such as decoy or honeytoken use | Attacks |
| `HoneybeeResourceRefusedGateway` | warning | In the last 10 minutes, a protected resource refused the gateway's authorization (401 or 403): usually a signing key or credential out of step after a rotation, or a request altered on its way | RR-24, T70 |
| `HoneybeeAuthenticationFailuresHigh` | warning | More than one failed authentication per second, for 10 minutes | Credential guessing |
| `HoneybeeTokenIssuerUnavailable` | critical | In the last 5 minutes, an agent was turned away because the keys of its token's issuer could not be read, for an hour or since the process started | Availability (T121) |
| `HoneybeeIdentityProviderUnavailable` | warning | In the last 15 minutes, at least two people could not sign in to the console, because the identity provider did not answer | Availability (T122) |

Each alert's description says what the condition means for enforcement and what to do.

The Compose stack has no Alertmanager. Firing alerts show in Prometheus and in Grafana's
"Firing alerts" tile, which counts the firing `Honeybee*` alerts. To send notifications, add Alertmanager and an `alerting` section to
`prometheus.yml`.

**Rule tests.** `deploy/observability/prometheus/tests/honeybee.test.yml` holds 34 `promtool`
test groups that cover all 30 alerts. Each alert is tested both firing and staying silent.
One group shows the zero-start problem: a counter first scraped at 1 raises no alert. Run the
tests from `deploy/`, with the observability overlay in `COMPOSE_FILE`:

```bash
docker compose run --rm -T --no-deps --entrypoint promtool --workdir /etc/prometheus/tests prometheus test rules honeybee.test.yml
```

They passed with promtool 2.45.3 here, most recently in C9 with all 34 groups. CI runs them
with Prometheus 3.17.0, and also checks that the critical-event alert fires on the demo stack.

## Grafana dashboard

"Honeybee overview" (`deploy/observability/grafana/dashboards/honeybee-overview.json`, uid
`honeybee-overview`) is Grafana's home dashboard. It is provisioned read-only into the folder
"Honeybee", with Prometheus as its only data source, also read-only. It has 29 panels in five
rows:

| Row | Panels |
|---|---|
| Selected time range | Tool calls, denied, held for approval, critical security events, p95 gateway overhead, firing alerts |
| Decisions | Decisions per minute; why calls were denied or held (reason codes, most frequent first) |
| Gateway performance | Gateway overhead (median and p95); p95 time per pipeline phase; requests per minute by API surface; server errors per minute |
| Degraded controls | Detector failures, rate-limit fallbacks, event consumer failures, dropped notifications, events awaiting delivery and the oldest one's age (both current values), calls a resource refused, answers withheld, records that could not be read; current values for webhook notifications waiting and the oldest one's age, calls without a recorded outcome, and the background job that has gone longest without a pass; security events by severity; database connections in use, with the 90% threshold |
| LLM proxy | Tokens per minute; requests by outcome |

Colours match the console: allowed, denied and held use the console's three categorical
colours, and severities use its status colours. Every chart names its series in a legend.

The count tiles are estimates. `increase()` extrapolates from samples taken every 15 seconds,
and each tile says so. The console's audit log has the exact counts.

**Verified.**

- Every expression in the dashboard ran without error against a live Prometheus (the local
  stand-in, 2.45.3) scraping the demo stack.
- The layout was checked by script: unique panel ids, no overlapping panels, and every panel
  on the provisioned Prometheus data source.
- Grafana itself was not available here (the Docker Hub pull limit). In CI on 2026-12-16,
  Grafana 13.4.0 was healthy, the dashboard had its 20 panels, and the Prometheus data source
  passed Grafana's health check. The smoke test checks every data source Grafana provisions.

Grafana has no Jaeger data source. Its Jaeger plugin (version 13.0.9 in Grafana 13.4.0) still
calls Jaeger's older `/api/services`, which Jaeger 2.23.0 no longer serves. Its health check
failed with 404 in CI, so it is not provisioned; read traces in Jaeger's own UI.

## Traces

Tracing is off until `HONEYBEE_OTEL_ENDPOINT` is set and the `otel` extra is installed (the
API image includes it). Spans go over OTLP/HTTP to `<endpoint>/v1/traces`, exported in
batches by a background thread. The service name is `honeybee-<surface>`, for example
`honeybee-gateway`.

**A private tracer provider.** Honeybee's tracer provider belongs to the service container
and is not installed globally. Libraries that instrument themselves through the global
provider, such as HTTP clients and database drivers, therefore export nothing. No upstream
URL, SQL statement or LLM payload reaches a span that way either.

**Span tree.** A tool call, over REST or MCP:

```text
POST /v1/gateway/tool-calls        server span (POST /v1/mcp for MCP tools/call)
└── gateway.tool_call
    ├── tool_call.rate_limit
    ├── tool_call.load
    ├── tool_call.inspect
    ├── tool_call.decide
    ├── tool_call.execute          only when the call runs
    ├── tool_call.settle           only when the call runs: its outcome is committed
    └── tool_call.record           only when there is an answer to inspect
```

A call answered from its idempotency key ends after `tool_call.load` (or `tool_call.decide`,
when a concurrent call bound the key meanwhile), with `honeybee.idempotency.replayed` set.

An LLM request: `POST /v1/llm/chat`, then `llm.chat` with `llm.rate_limit`, `llm.load`,
`llm.inspect`, `llm.decide`, `llm.provider` and `llm.record`.

**What a span may carry:**

- identifiers: request, tenant, agent, tool call and LLM request ids;
- the registered tool name and its side-effect class (never a name an agent made up), and the
  LLM provider's name;
- the decision, its reason codes, the policy version, the risk level and score;
- finding categories and their count, and the number of detector errors;
- the tool call's final status, the HTTP status, and whether it was an idempotent replay;
- route templates, methods, the URL scheme, status codes, durations;
- on failure, `error.type`: the exception's type, `connector.<code>` or `provider.<kind>`.

**What it never carries:** arguments, outputs, prompts, completions, headers, raw paths, query
strings, client addresses, user identities, or exception messages, which can quote request
content. Spans record no events.

**Incoming trace context is ignored by default.** Callers are untrusted agents. Honouring
their `traceparent` would let them force sampling (cost), switch it off, or attach their own
spans to Honeybee traces. Every server span starts a new trace unless
`HONEYBEE_OTEL_TRUST_INCOMING_CONTEXT=true`. Set that only when a trusted proxy strips the
header from outside requests.

**Sampling.** `HONEYBEE_OTEL_SAMPLE_RATIO` keeps that share of traces, chosen by trace id.

**Cost.** In a microbenchmark of one tool call's instrumentation (a parent span, six phase
spans and their histogram samples), the work took 38.2 µs per call with tracing off and
112.6 µs with the SDK recording spans, without export. That was 20,000 iterations, best of 5,
on the development machine. For comparison, the gateway's median overhead per call in the demo
was 11 to 19 ms ([demo-scenario.md](demo-scenario.md#recorded-runs)).

**Verified.**

- The integration tests put a canary string everywhere an agent controls content: tool
  arguments, the tool output, an unknown tool name, invalid arguments, an LLM prompt and its
  completion, a raw path, a query string and a header. It appears in no span, no metric label
  and no access-log line (`test_spans_carry_identifiers_and_decisions_never_content`).
- On the Compose stack, every span the local OTLP receiver got (1,288 in one run, 270 in a
  later one) had only these attribute keys and no events.
- In CI on 2026-12-16, Jaeger 2.23.0, read through its API v3, had traces from both APIs.
  There were 208 gateway spans, with all three decisions and none of the demo's tool
  arguments.

## Logs

Logs go to standard output. The images use JSON, one object per line:

```json
{"time": "2026-12-16T11:20:31.512+00:00", "level": "info", "logger": "honeybee.access", "message": "POST /v1/gateway/tool-calls 200 14.2ms", "request_id": "9b2e61f0c4d84f1fa3e7d5c2b8a60417", "trace_id": "5f0c3e8a9d2b47e1b6a4c7d9e2f1a3b5", "span_id": "a1b2c3d4e5f60718", "method": "POST", "route": "/v1/gateway/tool-calls", "status": "200", "duration_ms": 14.2}
```

- Lines written while a request is handled carry its request id, and with tracing on, the
  trace and span ids, so logs and traces can be joined. The request id is the caller's
  `X-Request-ID` when that is 8 to 64 letters, digits, `_` or `-`, and a random one otherwise.
- JSON output escapes line breaks, other control characters and every non-ASCII character.
  Text that came from a request therefore cannot forge log lines or reorder what a terminal
  shows (bidirectional controls). The `text` format does not escape anything: use `json` in
  production.
- The access log records the method, route template, status, duration and request id. It never
  records the raw path, query string, client address or user agent. Probes and scrapes are
  logged only when they fail.
- `honeybee serve` passes the same configuration to uvicorn, so the server's own log lines
  use the same format.

Docker rotates the logs (3 × 10 MB per container). Ship them to your log platform from there.
