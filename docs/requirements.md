# MVP Requirements

Each security requirement (SR) traces to a weakness in the
[design review](security-design-review.md) or a threat in the [threat model](threat-model.md),
and names how it is verified. Status values come from actual test runs recorded in
[milestones.md](milestones.md).

## Functional scope (MVP)

| # | Capability | In MVP |
|---|---|---|
| F1 | AI agent authentication (API keys, workload tokens, client certificates; scopes, expiry, revocation) | Yes |
| F2 | Security gateway for tool calls (execute mode + authorize-only mode) | Yes |
| F3 | Deterministic policy enforcement (RBAC, ABAC, grants, delegation, approvals, kill switch) | Yes |
| F4 | Sensitive data leakage prevention (DLP on egress arguments, outputs and LLM prompts; redaction) | Yes |
| F5 | Prompt-injection risk detection (rules + statistical classifier; optional LLM classifier) | Yes |
| F6 | Tool-call authorization incl. MCP `tools/list` / `tools/call` | Yes |
| F7 | Human approval workflow | Yes |
| F8 | Security dashboard and audit logs | Yes |
| F9 | Reproducible security evaluation | Yes |
| F10 | Provider-independent LLM proxy (OpenAI, Anthropic, Gemini, OpenAI-compatible local, mock) | Yes (live providers not exercised in CI) |
| F11 | Incident response playbooks, webhooks | Yes |
| F12 | Deception module (honeytokens, decoy tools) | Yes, optional |
| — | Multi-agent orchestration security, large-scale deception, custom model training, SCIM, SIEM-specific connectors | Deferred ([roadmap.md](roadmap.md)) |

## Security requirements

### Identity and access

| ID | Requirement | Traces to | Verification |
|---|---|---|---|
| SR-01 | Agents authenticate with credentials of their own: an API key (≥256-bit secret, keyed-hash storage, constant-time verification, optional expiry, revocation, scopes), or a token of the platform that they run on (SR-60) | T01, T121 | `test_auth_agent_keys.py`, `test_agent_identity.py` |
| SR-02 | Tenant context comes only from the authenticated credential and is enforced by PostgreSQL RLS (`FORCE`) in addition to application filters | W12, T04, T33 | `test_tenant_isolation.py` |
| SR-03 | Dashboard users: Argon2id passwords, server-side revocable sessions in HttpOnly SameSite=Strict cookies, CSRF token on state-changing requests, lockout after repeated failures. Since H2, an optional TOTP second factor: single-use codes, an encrypted secret, wrong codes counted toward the lockout, and an event whenever a factor is removed. A tenant can require it; while it does, the API refuses every admin route to a session without one ([ADR-0010](adr/0010-totp-second-factor.md)). Since H3, a password that someone else chose expires and opens nothing until its owner has replaced it, and one that is easy to guess is refused ([ADR-0012](adr/0012-temporary-passwords.md)) | T29, T30, T83, T84, T92 | `test_auth_users.py`, `test_mfa.py`, `test_totp.py`, `test_passwords.py` |
| SR-04 | Admin RBAC with least-privilege built-in roles; every admin endpoint declares a permission | T31 | `test_admin_rbac.py` |

### Gateway and policy

| ID | Requirement | Traces to | Verification |
|---|---|---|---|
| SR-05 | Deny by default: no tool executes without an explicit capability (role or unexpired grant) | T08 | `test_engine.py`, `test_invariants.py` |
| SR-06 | Suspended agents, revoked keys, disabled tenants and the tenant kill switch deny all requests immediately, tool listing included (status is not cached) | AC-11, T66 | `test_engine.py`, `test_gateway_flows.py`, `test_mcp.py` |
| SR-07 | Arguments are validated against strict JSON Schema; duplicate keys, oversize payloads, excessive depth and control/bidi/tag characters are rejected; the canonical form is executed, with every argument in it | W13, T03, T108 | `test_canonical.py`, `test_connectors.py` |
| SR-08 | Delegated requests require a valid signed user-context token; effective permission = agent ∩ user | W5, T02 | `test_delegation.py` |
| SR-09 | Policy rules: deny-overrides; indeterminate conditions make deny/approval rules apply | W13, T10 | `test_conditions.py`, `test_invariants.py` |
| SR-10 | Risk signals can only escalate decisions (monotonicity) | W3, T13 | `test_invariants.py` |
| SR-11 | Irreversible operations require human approval by default | W6 | `test_engine.py` |
| SR-12 | Approvals: bound to an operation hash, time-limited, single-use (atomic), re-evaluated at execution, never override deny, no self-approval, capped per agent | W6, T20–T23 | `test_approvals.py` |
| SR-13 | Session information-flow control: egress after untrusted ingestion + confidential access requires approval (configurable to deny), and so does any write to long-term memory after untrusted ingestion. What an agent took in through one session counts in its others for a time window | W7 | `test_engine.py`, `test_flow.py`, `test_invariants.py` (I11, I12), `test_gateway_flows.py`, `test_label_carryover.py` |
| SR-14 | Agents never receive resource credentials; connector targets are administrator-fixed; path parameters are encoded | W1, T16 | `test_connectors.py` |
| SR-15 | Decisions are recorded before execution; if recording fails the operation is not executed | W15, T26 | `test_gateway_flows.py` |
| SR-16 | Per-agent and per-tenant rate limits; per-agent and per-tenant daily LLM token budgets reserved before the provider call | W17, T07, T37 | `test_rate_limit.py`, `test_llm_proxy.py` |
| SR-40 | A tool call's outcome is recorded from the resource's HTTP status as soon as it answers, before the answer is inspected: 2xx executed, 3xx and 4xx rejected. A call that ran is never reported as one that did not, and an answer that could not be inspected is withheld. Only a call that certainly had no effect is recorded as failed (SR-42). A resource's 401 or 403 raises an event and an alert | RR-24, RR-25, T70, T89 | `test_tool_call_outcomes.py`, `tests/unit/gateway/test_connectors.py`; `promtool` rule tests; reliability evaluation (faults `resource_rejects_receipts`, `output_inspection_fails`) |
| SR-41 | An operation with a side effect is not carried out twice by accident. An agent may send an idempotency key, and a tool may require one: a later call from that agent with the key never reaches the resource, but gets the first call's outcome, `409` while that is not known, or `422` for another operation. Without the key, the gateway recognizes the operation itself, whoever asks: it is denied while an earlier call of it is open or unknown, and needs a person (or is denied) for a time after it ran. The agent learns which, also when a rule denies the repeat. Concurrent calls execute at most once. Only the key's SHA-256 is stored, and a stopped agent or tenant gets the policy's denial, not a replay | RR-25, T87, T88, T93 | `test_idempotency.py`, `test_duplicates.py`, `test_invariants.py` (I13–I15); reliability evaluation (retries), evaluation (payments under failures) |
| SR-42 | A call that was sent and got no conclusive answer, or whose outcome could not be recorded, is `unknown`: never reported as done or not done, never sent again, reported in an event and an alert, and settled with the resource's own records, by the gateway's question where the tool declares one or by a person with a note. "It did not run" is accepted only once the request can no longer arrive | RR-25, T94, T95 | `test_unknown_outcomes.py`, `test_outcome_lookups.py`; `promtool` rule tests; reliability evaluation (faults `answers_lost`, `outcome_not_recorded`), evaluation (payments under failures) |
| SR-43 | A sensitive write never runs on the agent's permission alone: it needs a trusted record that a policy rule compares it with, or a person. The gateway reads the record itself before each decision, only for calls the agent may make at all; while it cannot be read, the call is denied. The decision is bound to that state of the record: an approval is void once it has changed, and the resource can compare the record's digest with its own in the transaction that has the effect ([ADR-0015](adr/0015-trusted-records-and-release-rules.md)) | RR-1, RR-3, T96–T100 | `tests/integration/test_trusted_records.py`, `test_invariants.py` (I16–I18, I20), `tests/unit/policy/test_trusted_records.py`, `tests/unit/gateway/test_trusted.py`, `tests/unit/demo/test_receipts.py`, `test_evaluation_harness.py`, `test_demo_scenario.py` |
| SR-44 | Egress after untrusted content is let through without a person only when a trusted record says that the recipient may have all the sensitive data the session has read, and the text leads its reader nowhere that the policy does not name: no link, address, account name or telephone number. No rule that rests on the agent's own statements can release anything | RR-1, W7, T100, T101 | `tests/unit/gateway/test_links.py`, `tests/integration/test_trusted_records.py`, `test_invariants.py` (I17, I18), `test_evaluation_harness.py`, `test_demo_scenario.py` |
| SR-45 | What an agent writes to a memory store that keeps the gateway's labels stays marked with where it came from: authenticated, checked against the text at every reading, and untrusted when the label is missing or wrong. Reading an untrusted entry taints the session. An approval does not make a text trusted ([ADR-0016](adr/0016-memory-carries-its-provenance.md)) | RR-28, T90, T102 | `test_memory.py`, `tests/unit/gateway/test_provenance.py`, `test_demo_scenario.py` |
| SR-46 | Writes to what is trusted or followed later (standing instructions, configuration, permissions) always need a person and are denied, or held, after untrusted content | RR-28, T103 | `test_memory.py`, `test_invariants.py` (I19), `test_demo_scenario.py` |
| SR-47 | A policy can demand that several different people approve an operation. One denial ends it, nobody counts twice, and the number is checked again when the call runs ([ADR-0017](adr/0017-approval-by-several-people.md)) | RR-9, W6, T104 | `test_approvals.py`, `test_invariants.py` (I21), `test_demo_scenario.py` |

### Evidence from other systems

| ID | Requirement | Traces to | Verification |
|---|---|---|---|
| SR-51 | A refund runs without a person only when records confirm each of six things on its own: that the payment exists, that the customer who paid asked, that the payment may be refunded, that this amount was authorized, that it is time, and that enough is left. A payment record alone never authorizes one. No profile, release rule or approval on record replaces a missing answer, and as soon as more goes back on one payment than the company's limit, in one refund or in several, it needs a person even then ([ADR-0019](adr/0019-evidence-from-several-systems.md)) | T109, T110, T111, T119, AC-16 | `test_workflows.py` (I23–I27), `test_record_sources.py`, `test_demo_scenario.py` |
| SR-52 | What is not known is never a yes. A record that is missing, old, undated, incomplete, of another payment or contradictory confirms nothing: the call waits for a person or is refused, and is refused when nobody can tell what is left of the payment | T113, T118 | `test_workflows.py` (`test_a_field_that_is_missing_never_lets_a_refund_run`), `test_record_sources.py`, `tests/unit/records/` |
| SR-53 | Only attributes that the company has named, with values it has listed, count as evidence. What an agent says, what somebody has written on a ticket, and what a machine has filed does not. What a colleague has noted about an approval authorizes nothing (SR-66) | T112, T126 | `tests/unit/records/test_intercom.py`, `test_workflows.py` (`test_no_other_rule_makes_up_for_evidence`) |
| SR-54 | Each decision keeps which system said what, for which record, and as of when. A person who approves sees it. The approval holds for exactly these records and is void when one of them changes | T97, T110, AS-5 | `test_record_sources.py` (`test_an_approval_is_void_when_a_record_changes`), `test_integrations.py`, `dashboard/tests/e2e/integrations.spec.ts` |
| SR-66 | Only the company's financial authority can authorize a refund, with a statement that it has signed for this very question, about this payment, customer, amount and currency, and for this time. Nothing on a ticket authorizes, in whoever's name. What the authority has rejected or revoked is refused, whoever approves it in the console. Naming the authority, or changing a tool that rests on it, takes a permission that only administrators have, and no tool of an agent can write to it ([ADR-0026](adr/0026-only-finance-authorizes.md)) | T126, AC-17, RR-39 | `test_authority.py`, `test_authority_guide.py`, `test_financial_authority.py`, `test_workflows.py` (I28), `test_outdated_policies.py`; demo scenario |
| SR-67 | While the authority does not answer, or cannot prove what it says, no refund runs by itself and none is refused for it: a person decides. That approval is void as soon as the authority's word arrives. An answer that somebody else has signed is a high event and raises an alert | T126, T118, RR-45 | `test_financial_authority.py`, `test_refund_study.py`; `promtool` rule tests; demo scenario |
| SR-68 | A record is of now, and shows it. An answer from before its question counts for nothing. One whose only sign is a date can speak against an operation and cannot let it run: a person decides. No setting allows an age ([ADR-0027](adr/0027-records-are-of-now.md)) | T127, RR-46 | `test_lookups.py`, `test_evidence_freshness.py` (`test_an_old_copy_does_not_pass_for_the_record`, `test_answers_that_show_nothing_but_a_date_leave_it_to_a_person`), `test_refund_study.py` |
| SR-69 | Right before a call that rests on records is sent, or its receipt handed out, every record is read again and the policy decides again, on the tool, the agent, its grants and the time as they are then. If anything differs, cannot be read or cannot be checked, nothing is sent and nothing is used up | T127, T97, AC-18, RR-42 | `test_evidence_freshness.py`, `test_trusted_records.py` |
| SR-70 | A confirmed call leaves within a set time or not at all | T127, RR-42 | `test_evidence_freshness.py` (`test_a_refund_that_does_not_leave_in_time_does_not_leave`), `test_connectors.py` |
| SR-71 | One operation at a time on a payment, whichever tool and whichever of the payment's names it comes with. While the outcome of one is not known, no other one on this payment is let through | T127, T111, RR-25 | `test_evidence_freshness.py` (`test_two_tools_do_not_work_on_one_payment_at_the_same_time`, `test_an_operation_in_doubt_holds_up_every_other_one_on_its_payment`), `test_lookups.py` |
| SR-55 | Credentials for another company's API have the least rights that will do and are used only for that: one for reading and one for acting, never a key that can do everything, each sent only to the hosts it is stored for, and each tenant's only for its own calls. That company is told nothing about ours | T114, T115, RR-40 | `test_record_sources.py`, `test_integrations.py`, `tests/unit/records/test_stripe.py` |
| SR-56 | Setting up a workflow sends and activates nothing by itself. The preview works without any other system. A check reads the records that a person names, and nothing else. Saving stores the tool switched off and the policy as a draft, both or neither, and needs the permissions for both | T114, T116 | `test_integrations.py`, `dashboard/tests/e2e/integrations.spec.ts` |
| SR-57 | What would weaken a workflow is found before it is saved: missing or too powerful credentials, one key for two purposes, tools that write the evidence, a second way to the same operation, amounts in a currency that has no decimals. Problems block the saving, risks are named | T112, T114, T116 | `test_onboarding.py`, `test_integrations.py` |
| SR-58 | Before a policy is activated, a company can see what it would have allowed, held and refused of past work, next to what became of it. The replay acts on nothing, asks no other system and stores no imported case. It comes to the gateway's own decisions, or leaves a case out and says why | T117 | `tests/unit/test_replay.py`, `tests/integration/test_replay.py`, `test_snapshot.py`, `test_record_before.py` |

### Detection and data protection

| ID | Requirement | Traces to | Verification |
|---|---|---|---|
| SR-17 | Detect direct/indirect prompt injection in arguments, tool outputs and LLM traffic. Every finding carries severity, confidence, evidence and a recommended action | F5 | `test_injection.py` |
| SR-18 | Detect secrets and PII (incl. Luhn-valid cards, Korean RRN, IBAN, cloud/API keys, private keys) and redact according to obligations | F4 | `test_dlp.py`, `test_output.py` |
| SR-19 | Per-agent behavioural anomaly detection (rate, novelty, breadth, denial bursts) | — | `test_anomaly.py` |
| SR-20 | Memory-write poisoning detection | — | `test_memory_poisoning.py` |
| SR-21 | Optional AI classifier: structured output, budgets, timeouts, monotonic influence, fail-safe | W4 | `test_llm_classifier.py` |
| SR-49 | While a detector is down, no sensitive operation runs without a person, and what could not be inspected counts as untrusted: arguments, tool outputs, prompts, completions and tool descriptions. A policy can let ordinary work go on only while nothing but a trained classifier has failed ([ADR-0004](adr/0004-monotonic-risk-escalation.md)) | RR-26, RR-27, W15, T68, T106 | `test_invariants.py` (I10, I22), `test_detector_failures.py`, `test_llm_classifier.py` |
| SR-50 | While its database cannot be used, the gateway decides nothing and sends nothing, and says so (`503`). Every wait for the database, Redis or a resource has a limit, and a process that vanishes holds its locks for at most 10 seconds. What a process learnt about a call and could not record is recorded when the database is back. After a broken connection, the call log, the audit trail and the resource's books agree ([ADR-0018](adr/0018-connections-fail-and-outcomes-are-kept.md)) | RR-11, RR-25, T107 | `test_partial_failures.py`, `test_unknown_outcomes.py`, `test_db_session.py`, `test_rate_limit.py`; evaluation (connections that break) |
| SR-22 | Stored secrets encrypted with AES-256-GCM (versioned key); no secrets or raw prompts in logs; redacted + hashed decision records; per-tenant retention windows with minimums, and an audited pruning job (RR-36) | W18, T15, T27, T34, T82 | `test_crypto.py`, `test_gateway_flows.py`, `test_stored_secrets.py`, `test_retention.py` |

### Audit, events and response

| ID | Requirement | Traces to | Verification |
|---|---|---|---|
| SR-23 | Tamper-evident per-tenant HMAC chain; DB-level append-only; verification API; the oldest entries deleted only after a checkpoint | W11, T25 | `test_audit_chain.py`, `test_retention.py` |
| SR-24 | Security events in a structured, SIEM-compatible schema with ATLAS/OWASP tags | — | `test_events.py` |
| SR-25 | Configurable automated responses. High-impact actions are proposed for approval by default; auto-suspension circuit breaker; responses never trigger responses; no retaliatory external actions | W9, T41, T47 | `test_response.py` |
| SR-39 | Every committed security event reaches every event consumer at least once, also after a crash between commit and delivery or a consumer failure. The automated response and the deception bookkeeping take effect once per event. An event that waits more than five minutes raises an alert | RR-11, T85, T86 | `test_outbox.py`; `promtool` rule tests; reliability evaluation (`response_engine_down`) |
| SR-26 | Webhooks signed (HMAC + timestamp), secrets shown once and encrypted at rest, SSRF-guarded at creation and at every delivery, delivered off the request path | T42, T43, T48, T49 | `test_webhooks.py`, `test_webhook_signature.py` |
| SR-48 | A notification is written in the transaction of what it reports, so no incident is opened without it. It is sent until the receiver takes it, or for three days. What is given up is counted and raises an alert, and so does a background job that no process gets done ([ADR-0007](adr/0007-post-commit-event-bus.md#amendment-p4-notifications-wait-in-the-database)) | RR-11, RR-12, T49, T85, T105 | `test_webhooks.py`, `test_outbox.py`, `test_worker.py`, `promtool` tests |
| SR-27 | Deception module optional, isolated and synthetic-only; honeytokens stored as keyed hashes; decoy interaction emits a critical event; agents are not told what tripped; core works without it | W10, T44–T46, T50 | `test_deception.py`, `test_honeytokens.py`, `test_module_isolation.py` |

### LLM proxy and MCP

| ID | Requirement | Traces to | Verification |
|---|---|---|---|
| SR-29 | LLM proxy is opt-in per tenant; models allowlisted; credentials always redacted from prompts and completions, more types per policy; per-provider data-classification ceiling; completions quarantined at a policy threshold; only digests of prompts and completions stored; decision and budget reservation committed before the provider call | F10, T36–T38, T52, T54 | `test_llm_proxy.py`, `tests/unit/llm/` |
| SR-30 | Padding cannot hide content from detection or redaction: full-length scans beyond the detector window | T51 | `tests/unit/detection/test_full_scan.py` |
| SR-31 | MCP `tools/list` and `tools/call` enforce exactly the REST gateway's controls; sessions bound to the agent; browser origins allowlisted | F6, T40, T55–T57 | `test_mcp.py` |

### Protected resources and the demo

| ID | Requirement | Traces to | Verification |
|---|---|---|---|
| SR-32 | A resource can verify on its own that the call before it is the one that was decided. A receipt is signed, lives at most 120 s, is accepted once (by all copies of the resource together, and across restarts, where they share a durable memory: [ADR-0020](adr/0020-copies-share-the-memory-of-used-receipts.md)), and states the whole decision (tenant, agent, user, tool, resource, arguments, policy version and hash, approval, tool call) and the whole request (service, method, digests of the target and the body as sent, idempotency key). The reference verifier compares all of it, first with the bytes it received and then with the values the service is about to use, and refuses a receipt that lacks a claim. The demo's services use it, contain only synthetic data and deliver nothing outside the process | RR-21, RR-23, T19, T58, T59, T69 | `tests/unit/demo/test_receipts.py`, `test_used_receipts.py` (unit, and integration with killed processes), `tests/unit/demo/test_services.py`, `tests/unit/demo/test_ledger.py`, `tests/unit/gateway/test_connectors.py`, `test_demo_scenario.py`, `tests/unit/test_module_isolation.py`; reliability evaluation (bypass probe) |

### Dashboard

| ID | Requirement | Traces to | Verification |
|---|---|---|---|
| SR-33 | The dashboard has the following controls ([dashboard.md](dashboard.md)):<br>• It forwards only `/v1/auth/*` and `/v1/admin/*` to a fixed API origin.<br>• It renders agent-written text as inert, framed, untrusted text, with hidden and bidi characters made visible.<br>• It uses a per-request nonce CSP without `unsafe-inline` and forbids framing.<br>• It keeps the CSRF token in memory only, caches nothing (`no-store`) and redirects after sign-in to same-origin paths only.<br>• It drops client-supplied address headers unless a trusted proxy is configured.<br>• Every page meets WCAG 2.2 A and AA as checked by axe, in light and dark mode | F8, T24, T30, T32, T60–T67 | `dashboard/tests/unit/`, `dashboard/tests/e2e/` |

### Deployment and operations

| ID | Requirement | Traces to | Verification |
|---|---|---|---|
| SR-34 | The reference deployment enforces SA-1: agents reach only the gateway, only the gateway reaches protected resources, only the dashboard reaches the admin API, and state sits on an internal network. Containers run unprivileged with read-only root filesystems and no capabilities, and each gets only the secret files it needs. Agent containers cannot open raw sockets ([deployment.md](deployment.md#agent-containers)) | W1, SA-1, T19, T74, T75, T77 | `deploy/smoke-test.sh` (`netcheck`, with `--no-raw-sockets`), in CI |
| SR-35 | Telemetry carries no content: span attributes from an allowlist, bounded metric label values, no exception messages. `/metrics` needs a token (404 in production without one), and incoming trace context is ignored unless trusted ([observability.md](observability.md)) | T71–T73 | `test_observability.py`, `test_telemetry.py`, `test_logs.py`, smoke test |
| SR-36 | Builds install exactly the lockfiles (hashes), with build tools checked against pinned checksums. Every third-party image, bases and services alike, is pinned by digest to a multi-platform index. CI rejects any other reference, and a weekly job reports pins whose tag has moved. CI uses no third-party actions and a read-only token. It audits dependencies and scans the built images on every push, and scans the third-party images weekly. A known vulnerability that is exploited, or rated high or critical with a fix available, fails the run unless an unexpired exception covers it | T76, RR-29 | `.github/workflows/ci.yml`, `.github/ci/image_pins.py` (`test_image_pins.py`), `.github/ci/image_scan.py` (`test_image_scan.py`), `.github/workflows/image-pins.yml` |
| SR-37 | Degraded controls and critical security events raise alerts, and each alert rule has tests that show it firing and staying silent | T79, T118, RR-11, RR-26 | `promtool` rule tests; smoke test (the critical-event alert fires) |
| SR-38 | In the reference deployment, agents reach the gateway over TLS only, and so does the gateway's traffic to protected resources: TLS 1.3, or TLS 1.2 with ECDHE and AEAD ciphers. Every client verifies the server's certificate by name, against the deployment's CA; the gateway also trusts the public roots. No setting turns verification off. Pinned outbound requests never reuse a connection. The served certificate's expiry is exported, and an alert fires 30 days ahead ([deployment.md](deployment.md#tls)) | T69, T75, T80, T81, RR-30 | `test_tls.py`, `tests/unit/demo/test_cli.py`; smoke test (plain HTTP refused, expiry metric); `promtool` rule tests |
| SR-59 | In production, Honeybee uses a PostgreSQL or Valkey server only after that server has shown a valid certificate for its name from the CA that the operator names, whichever Honeybee process or command connects. Before that it sends no user name, password or query. No setting asks for encryption without verification, and contradictory settings stop the process at its start. In the reference deployment both servers refuse connections without TLS | T120, T81, RR-35 | `test_store_tls.py`, `test_tls.py`, `test_gen_secrets.py`; smoke test; `promtool` rule tests |
| SR-60 | An agent can sign in with a short-lived token of the platform that it runs on, and stores no secret. The token counts only if an issuer that the tenant's administrator has named signed it with a public-key algorithm, if it was issued for this tenant, within its times and with a short life, and if its subject is registered for exactly one agent. While nobody can tell whether it is genuine, it is not accepted | T121, RR-30 | `test_issuers.py`, `test_agent_identity.py`; demo scenario |
| SR-61 | An API key or workload can be bound to a client certificate. It is then refused on every connection whose client has not proven to hold the certificate's private key, and the attempt is a high event. A tenant can refuse keys that are bound to none, for one agent or for all | T01, T121, RR-30 | `test_client_certificates.py`, `test_agent_identity.py` (real connections to `honeybee serve`), `test_gen_secrets.py`; demo scenario; smoke test |
| SR-62 | A tenant's people can sign in at the identity provider that its administrator has named. It counts only in the browser that began the sign-in, with a token that this provider has signed for Honeybee and for this very sign-in. An account belongs to the provider's lasting name for a person, not to an e-mail address. What somebody may do stays the decision of Honeybee's roles. A tenant can refuse passwords, and a session ends when the way it came in through is closed | T122, RR-7 | `tests/unit/test_sso.py`, `tests/integration/test_sso.py`, `dashboard/tests/unit/sso.test.ts`, `dashboard/tests/e2e/sso.spec.ts` |
| SR-63 | A backup can be read only with a key that is not on the server that makes it, and a restore uses nothing that this server has not signed. Nobody needs more rights for a backup than to read. When none is made, somebody is told | T123, RR-33 | `test_backup_encryption.py`, `test_backup.py`; `promtool` rule tests; recovery test |
| SR-64 | A restored database is checked before it is used: tenants walled off from each other, the application's rights, every audit chain, the stored secrets. In it no agent acts, nobody is signed in and nothing is approved until a person has released it, and the audit trail says so | T124, RR-33 | `test_backup.py`; recovery test |
| SR-65 | An update that does not become healthy is taken back without a person and without touching the data. Nobody goes back to an older version without being told which protections in use it does not know | T125 | `test_schema_version.py`, `test_rollback.py`, `test_update_script.py`; recovery test |

### Evaluation

| ID | Requirement | Verification |
|---|---|---|
| SR-28 | Reproducible evaluation (fixed seeds, versioned datasets) of every configuration on the same held-out data, which is never used for training or tuning, with Wilson/bootstrap confidence intervals and documented limitations. Guarantees, simulations and the empirical performance of detectors are reported apart, and so is what the system does alone and what people decide. Reported numbers come only from actual runs | `evaluation/` + [evaluation.md](evaluation.md) |

## Non-functional targets (MVP)

| Target | Value | How measured | Measured in C2 ([evaluation.md](evaluation.md)) |
|---|---|---|---|
| Policy decision latency (in-process) | p99 < 2 ms | Evaluation harness | Met: p99 0.0070–0.1596 ms over 11 decision paths |
| Gateway overhead per tool call (excluding connector time, local Postgres) | p95 < 50 ms | HTTP benchmark | Not met on the machine of C2, which the database, the demo's services and the load share: 88.0 ms from end to end with one connection (`balanced`, upstream included), and 69.9 ms as the gateway records it while three processes are busy. P5's machine was faster and missed it too: 71.2 ms, and 55.8 with H3's code. On the machine of M9 it was met below saturation: 24.41–26.17 ms as the gateway recorded it, and 35.5–40.4 ms from end to end |
| Fail-closed coverage | 100% of protected-operation error paths deny | Fault-injection tests | Met for the 20 injected faults: 0 of 760 protected attempts executed (3 of 234 before the M9 fix), and none when a connection breaks in the middle of a call |
| Policy invariant violations under fuzzing | 0 observed | Property tests + reliability run | Met: the property tests pass, and 0 of 1,127 allowed randomized calls violated one (95% upper bound on the share: 0.0034) |
