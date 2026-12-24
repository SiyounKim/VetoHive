# Threat Model: Honeybee Security

**Method:** Data-flow diagram + STRIDE per element, plus attacker models and abuse cases.
**Companion documents:** [security-design-review.md](security-design-review.md) (structural
weaknesses W1–W18), [threat-mappings.md](threat-mappings.md) (OWASP / MITRE ATLAS),
[known-limitations.md](known-limitations.md), [deployment.md](deployment.md) and
[observability.md](observability.md) (the reference deployment, TB10 and TB11).

---

## 1. System overview

Honeybee sits between enterprise AI agents and the resources those agents act on. Agents
send **tool-call intents** and **LLM requests** to the gateway. The gateway authenticates the
agent, verifies any delegated user identity, runs detectors and asks a deterministic policy
engine for a decision. Allowed operations are executed by server-side connectors that hold
the resource credentials; everything is recorded in a tamper-evident audit log.

```mermaid
flowchart LR
  subgraph Z0["Z0 · Agent zone (untrusted)"]
    AG["AI agent runtime<br/>(LLM + orchestrator)"]
  end
  subgraph Z1["Z1 · Customer trusted backend"]
    CB["Customer application<br/>issues user-context tokens"]
  end
  subgraph Z2["Z2 · Honeybee trust zone"]
    GW["Gateway API<br/>(agent surface)"]
    PE["Policy engine<br/>(pure, deterministic)"]
    DE["Detection engine"]
    CN["Connectors<br/>(credential broker)"]
    SV["Approvals · Audit · Events · Response"]
    ADM["Admin API<br/>(admin surface)"]
  end
  subgraph Z3["Z3 · Data zone"]
    PG[("PostgreSQL<br/>RLS forced")]
    RD[("Redis<br/>rate limits")]
  end
  subgraph Z4["Z4 · Protected resources (internal network)"]
    RS["Enterprise services<br/>CRM · payments · email · docs"]
  end
  subgraph Z5["Z5 · Deception zone (optional)"]
    DC["Decoy tools · honeytokens<br/>synthetic only"]
  end
  subgraph Z6["Z6 · External"]
    LLM["LLM providers"]
    WH["Webhook / SIEM receivers"]
  end
  HU["SOC analyst / approver<br/>(browser)"] --> DASH["Dashboard"] --> ADM
  CB -- "signed user-context token" --> AG
  AG -- "tool-call intents · LLM requests" --> GW
  GW --> PE
  GW --> DE
  GW --> CN --> RS
  GW --> DC
  GW -- "redacted prompts" --> LLM
  SV -- "signed events" --> WH
  GW --> PG
  ADM --> PG
  GW --> RD
```

## 2. Assets

| ID | Asset | Why it matters |
|---|---|---|
| AS-1 | Protected resources and their data (customer PII, financial operations) | The thing being protected; abuse causes direct business harm |
| AS-2 | Resource credentials held by connectors | Allow direct resource access outside policy |
| AS-3 | Policy documents, roles, grants | Whoever controls policy controls authorization |
| AS-4 | Approval records | Turn a `require_approval` into execution |
| AS-5 | Audit log and decision log integrity | Forensics, accountability, compliance evidence |
| AS-6 | Tenant data separation | Multi-tenant SaaS trust |
| AS-7 | Agent API keys, user sessions and second factors, delegation secrets | Identity of every actor |
| AS-8 | Prompts, tool arguments and outputs in transit | May contain secrets and PII |
| AS-9 | Honeytoken secrecy (which tokens are decoys) | Value of deception depends on it |
| AS-10 | Availability of agents and gateway; LLM budget | Business continuity, cost |

## 3. Trust boundaries

| ID | Boundary | Crossing data | Main control |
|---|---|---|---|
| TB1 | Agent runtime → Gateway | Tool intents, LLM requests, session IDs, user-context tokens, justification text | API-key auth, schema validation, policy engine, detection |
| TB2 | Gateway → Protected resources (and back) | Executed operations; **tool outputs are untrusted on the way back** | Connectors with admin-fixed targets; output scanning and taint |
| TB3 | Gateway → LLM providers (and back) | Redacted prompts; completions (untrusted) | DLP redaction, budgets, output scanning |
| TB4 | Browser → Dashboard → Admin API | Admin actions, approvals; agent-written text shown to people | Sessions, CSRF tokens, RBAC, SoD; dashboard path allowlist, nonce CSP, inert rendering of untrusted text ([dashboard.md](dashboard.md)) |
| TB5 | Application → PostgreSQL / Redis | All state | Least-privileged DB role, RLS, encrypted secrets |
| TB6 | Tenant ↔ tenant | — (logical) | Credential-derived tenant context, RLS |
| TB7 | Honeybee → Webhook / SIEM receivers | Security events | HMAC signatures, SSRF guard |
| TB8 | Deception zone ↔ production | — | Isolated module, synthetic-only artefacts |
| TB9 | Customer backend → agent → gateway (delegation) | Who the agent acts for | Signed, agent-bound, short-lived tokens |
| TB10 | Honeybee → telemetry backends (Prometheus, Jaeger, Grafana, log storage) | Aggregate counters, spans, log lines | Content-free telemetry (span attribute allowlist, bounded label values), metrics token, private tracer provider, internal `telemetry` network ([observability.md](observability.md)) |
| TB11 | Source and dependencies → build and CI → images | Code, packages, base images, build tools | Lockfiles with hashes, every third-party image pinned by digest (checked in CI, re-checked weekly), checksummed build tools, no third-party CI actions, read-only CI token, dependency audit, Dependabot ([deployment.md](deployment.md)) |

## 4. Attacker models

| ID | Attacker | Capabilities | Primary defenses |
|---|---|---|---|
| **A1** | **Manipulated model** (direct/indirect prompt injection, jailbreak, poisoned memory or RAG content) | Controls the *content* of the agent's requests: which tool, which arguments, text. The orchestrator code is honest: it relays session IDs and user tokens faithfully | Deny-by-default capabilities, delegation intersection, session information-flow labels, approvals, DLP, detection, honeytokens |
| **A2** | **Compromised agent runtime** (RCE on agent host, stolen agent API key) | Sends arbitrary requests with the agent's credential; can rotate session IDs; holds any user tokens currently in memory | Least privilege, approvals for irreversible actions, delegation tokens (cannot mint users), rate limits, anomaly detection, honeytokens, key revocation, emergency suspension. *Session taint is not a defense against A2* |
| **A3** | **Malicious or careless insider** with dashboard access | Valid user session with some admin roles | RBAC, separation of duties, policy versioning, tamper-evident audit |
| **A4** | **External attacker against the SaaS** | Internet access to public endpoints; possibly a tenant account of their own | Authentication hardening, tenant isolation (RLS), input validation, SSRF guards |
| **A5** | **Malicious or compromised data source / tool provider** (poisoned documents, web pages, MCP tool descriptions) | Controls tool outputs or tool metadata | Output scanning and taint, quarantine, pinned tool definitions, description scanning |
| **A6** | **Compromised Honeybee operator or host** | Database, secrets, process memory | Out of scope for prevention. Tamper *evidence* (HMAC key outside DB, external anchoring) and secret encryption raise the bar |

## 5. Security assumptions

| ID | Assumption | If violated |
|---|---|---|
| SA-1 | Agents cannot reach protected resources except through the gateway (network segmentation, no resource credentials in agent runtimes) | Gateway becomes advisory (W1). The reference Compose deployment enforces it; customer deployments must too |
| SA-2 | Tool metadata (side effect, data classification, egress, `ingests_untrusted`) is accurate | Approvals and information-flow rules misfire |
| SA-3 | User-context signing secrets are held by the customer's backend, not by agent runtimes | A2 can impersonate arbitrary users |
| SA-4 | Agent orchestrators propagate session IDs honestly (A1 model) | A new session starts without labels of its own. What the agent took in through its other sessions still counts there for a time window (H3a); after it, taint is reset and agent-level controls remain |
| SA-5 | Gateway hosts, KEK and audit HMAC key are protected by the operator | A6 applies |
| SA-6 | Clocks are synchronized (NTP) | Expiry checks for approvals, grants and tokens drift; second-factor codes are refused once the API's clock is more than about 30 seconds off |
| SA-7 | Agents reach the gateway, and the gateway reaches protected resources, over TLS: the reference deployment serves it itself (H1); otherwise a trusted ingress terminates it | Credentials and receipts exposed in transit |
| SA-8 | Approvers are trained and review the evidence shown | Social engineering of approvers succeeds (residual risk) |

## 6. STRIDE analysis

Legend: **S**poofing, **T**ampering, **R**epudiation, **I**nformation disclosure,
**D**enial of service, **E**levation of privilege. "Verified by" names the automated test that
exercises the mitigation (see `backend/tests/`).

### 6.1 Agent-facing gateway API (TB1)

| ID | STRIDE | Threat | Mitigation | Verified by |
|---|---|---|---|---|
| T01 | S | Stolen/guessed agent API key | 256-bit random secrets, keyed-hash (HMAC-SHA256 + pepper) storage, constant-time compare, expiry, revocation, scopes, last-used tracking | `test_auth_agent_keys.py` |
| T02 | S | Agent claims to act for a privileged user | User identity only from a signed user-context token (HS256 per-tenant secret, agent-bound `agt` claim, `exp` ≤ 15 min, `aud` check); never from arguments or LLM text | `test_delegation.py`, `test_gateway_flows.py` |
| T03 | T | Parser differentials (duplicate keys, Unicode tricks) | Duplicate-key rejection, depth/size limits, strict JSON Schema, control/bidi/tag character rejection, NFC; the canonical form is what is executed and hashed | `test_canonical.py` |
| T04 | T/E | Tenant ID smuggled in body or header | Tenant derived from credential only; RLS | `test_tenant_isolation.py` |
| T05 | R | Agent disputes an action | Write-ahead decision log + hash-chained audit entry with key ID and operation hash | `test_audit_chain.py`, `test_gateway_flows.py` |
| T06 | I | Detailed denial reasons leak policy structure | Production mode returns coarse reason codes to agents; details only in dashboard | `test_gateway_flows.py` |
| T07 | D | Request floods, denial of wallet | Per-agent and per-tenant rate limits, payload limits, approval-queue caps, token budgets | `test_rate_limit.py` |
| T08 | E | Calling unregistered or unauthorized tools | Deny-by-default capabilities; agent keys carry no admin scopes; grants are admin-issued and time-limited | `test_engine.py` |
| T87 | T/R | A retry reaches the resource twice: the agent lost the answer (a timeout, a dropped connection, a 500) and sends the call again, or sends it twice at once | Idempotency keys (H2e, [ADR-0011](adr/0011-outcome-before-answer-and-idempotency-keys.md)). A key binds to the first call with it that the policy lets through; a later call with the key is answered from that call without being inspected, decided or sent, for as long as that call may have run. The key is checked again in the decision transaction under a lock on the agent and key, backed by a unique index. A tool can refuse calls without a key. The resource gets a key derived from it, so it can recognize the operation too | `test_idempotency.py`, `test_duplicates.py` (`test_a_tool_can_insist_on_an_idempotency_key`), reliability evaluation (retries) |
| T93 | T/R | The same operation is carried out twice by calls that do not look like a retry: an agent sends no key, or a new one for every attempt, two agents work on the same ticket, or planted text asks for a payment to be repeated | The gateway recognizes the operation itself (tenant, tool, identifying arguments) across agents, users, sessions and keys ([ADR-0014](adr/0014-unknown-outcomes-are-reconciled.md)). While an earlier call of it is open or unknown, another is denied, and no approval overrides that. For an hour after it ran, a repetition needs a person, who sees the earlier calls, or is refused. An approval given before the operation last ran does not count. Decisions about one operation wait for each other, and a unique index admits one open call. Residual: RR-25 | `test_duplicates.py`, `test_outcome_lookups.py` (`test_the_window_starts_when_it_became_known_that_the_operation_ran`), `test_invariants.py` (I13–I15), evaluation (payments under failures; retries without a key) |
| T88 | S/I/E | An idempotency key used to get around a control: another agent's key, a key reused for another operation, a replay to get an answer or receipt without inspection, or a replay by a stopped agent | Keys belong to one agent. A replay needs the same operation hash, otherwise `422`. It returns the outcome only: outputs and receipts are not kept. For a suspended agent or tenant, or under the kill switch, the call goes to the policy and is denied. Denied, held and limited calls bind nothing. Only the key's SHA-256 is stored | `test_idempotency.py` |

### 6.2 Policy engine

| ID | STRIDE | Threat | Mitigation | Verified by |
|---|---|---|---|---|
| T09 | T | Insider weakens policy | `policies:write` vs `policies:activate` permissions, immutable versions, audit, simulation before activation | `test_policy_api.py` |
| T10 | E | Logic bypass: missing attributes, rule ordering, glob tricks | Tri-state conditions (indeterminate → deny/approval rules apply), deny-overrides, linear-time glob matcher, property-based invariants | `test_invariants.py`, `test_conditions.py` |
| T11 | D | Pathological patterns | No regex in policies, bounded document size and rule count, linear matching | `test_policy_document.py` |

### 6.3 Detection engine

| ID | STRIDE | Threat | Mitigation | Verified by |
|---|---|---|---|---|
| T12 | E | Evasion via obfuscation (encoding, homoglyphs, zero-width, tag chars, other languages) | NFKC normalization, invisible-character stripping, bounded base64 decoding, English + Korean rule sets, multiple independent detectors | `test_injection.py`, evaluation held-out set |
| T13 | E | Steering a detector to say "benign" | Monotonic risk: detectors can only escalate | `test_invariants.py` |
| T14 | D | ReDoS, expensive classifier calls | Input length caps, simple non-nested patterns, LLM timeouts and token budgets | `test_dlp.py` (timing guard) |
| T15 | I | Evidence leaks secrets into events | Evidence snippets masked before storage | `test_dlp.py` |
| T68 | E | Crafted input that makes a detector raise or time out, so the content goes uninspected | An incomplete inspection is an escalation fact: side-effecting and egress calls are held (or refused, per policy), output is marked untrusted and taints the session, and the LLM proxy keeps the prompt. Detector errors raise events ([ADR-0004](adr/0004-monotonic-risk-escalation.md)) | `test_invariants.py` (I10), `test_gateway_flows.py`, `test_llm_proxy.py`, reliability evaluation (fault injection) |

### 6.4 Connectors and protected resources (TB2)

| ID | STRIDE | Threat | Mitigation | Verified by |
|---|---|---|---|---|
| T16 | E | SSRF / path traversal through arguments | Admin-fixed base URL and method; path params percent-encoded with no safe characters; redirects disabled; destination resolved once and the connection pinned to the validated address (no DNS-rebinding window); link-local/metadata addresses always refused, private ranges only for allowlisted hosts | `test_connectors.py`, `tests/unit/gateway/test_connectors.py` |
| T17 | I | Over-broad data returned to the agent | Output obligations (redaction by data type), classification labels | `test_gateway_flows.py` |
| T18 | T | Indirect prompt injection in tool output | Output scanning, session taint, quarantine above threshold | `test_gateway_flows.py` |
| T90 | T/E | Text planted in a document or record is saved to long-term memory and steers later sessions, long after any taint label has stopped counting | Information-flow rule (H2f): after untrusted content, a call to a tool of category `memory_write` needs approval or is refused, whatever the text says ([ADR-0006](adr/0006-session-information-flow-labels.md)). In any session, the memory detector raises the risk of instruction-like text. Residual: RR-28 | `test_engine.py`, `test_invariants.py` (I11), `test_gateway_flows.py`, `test_memory_poisoning.py` |
| T91 | E | An agent whose own code is compromised reads untrusted content or confidential data in one session and acts in a new one, which starts without labels. The same happens when an orchestrator keeps the model's context across sessions | What an agent took in through any session counts in its other sessions for `label_carryover_minutes` (H3a, default 60). A session named by a signed user token, which the agent cannot open, is judged on its own ([ADR-0006](adr/0006-session-information-flow-labels.md)) | `test_label_carryover.py`, `test_flow.py`, `test_invariants.py` (I12), evaluation (sessions) |
| T19 | S | Direct access to resources bypassing gateway | Credential brokering + network segmentation (SA-1). Resources can also verify the decision receipt the gateway attaches to every executed call (reference verifier: `honeybee_demo.receipts`): the call needs the gateway-held credential and a fresh receipt for that tool, tool call, agent and exact request (method, target and body, H1) | `tests/unit/demo/test_services.py`, `test_demo_scenario.py`; network segmentation: `netcheck` in the Compose smoke test, on every CI run ([deployment.md](deployment.md#network-segmentation)) |
| T58 | S/R | Captured request or receipt replayed at a resource | A receipt lives as long as its request may take, plus 30 s, at most 120 s; the verifier accepts each tool call once and refuses new receipts when its replay memory is full (fails closed). The payment service also performs each idempotency key once, on a durable record | `tests/unit/demo/test_receipts.py`, `test_ledger.py`, reliability evaluation (bypass probe) |
| T59 | E | A receipt issued for one tenant's agent is accepted by another tenant's resource (one signing key serves all tenants) | Receipts carry the tenant id; verifiers pin the tenant (`tenant_id`, `DEMO_TENANT_ID` in the demo) | `tests/unit/demo/test_receipts.py` |
| T69 | T/S | A request intercepted between the gateway and a resource is delivered with other arguments, in another user's name, at another service or under another idempotency key, with its valid receipt | The receipt states the whole request and the whole decision (version 2, [ADR-0013](adr/0013-receipts-state-the-whole-decision.md)): service address, method, digests of the request target and body as sent, idempotency key, tenant, agent, user, tool, resource, arguments, policy version and approval. The resource compares all of it, first with the bytes it received and then with the values it is about to use, and refuses a receipt that lacks a claim. TLS between gateway and resources, the resource's certificate verified by name. Residual: RR-23 | `test_receipts.py`, `test_services.py` (`test_every_endpoint_compares_what_it_parsed_with_the_receipt`), `test_connectors.py` (`test_the_receipt_is_signed_for_the_request_exactly_as_sent`), `test_tls.py`; reliability evaluation (bypass probe) |
| T70 | R | A resource refuses a call (for example, it no longer trusts the gateway's receipts), but the gateway records the call as executed | Since H2e the resource's HTTP status decides the record, even when its answer cannot be read: 3xx and 4xx are `rejected`, with the status kept. A 401 or 403 also raises a medium `authentication_failure` event, a metric and an alert. Before H2e the refusal was recorded as executed, with no event (RR-24) | `test_tool_call_outcomes.py`, `tests/unit/gateway/test_connectors.py`, reliability evaluation (fault `resource_rejects_receipts`) |
| T89 | R | A failure after the resource answered, such as the output inspection raising, makes a call that ran look like one that did not, so the agent repeats it | Phase D2 commits the outcome as soon as the resource answers, before anything touches the answer ([ADR-0011](adr/0011-outcome-before-answer-and-idempotency-keys.md)). If inspection then fails, the agent gets `200` with the recorded status and no result (an answer that was not inspected is never handed over), and a medium event and an alert report it. If the outcome itself cannot be recorded, even after three more attempts, the agent is told the status and the call becomes `unknown` (T94) | `test_tool_call_outcomes.py`, `test_unknown_outcomes.py`, reliability evaluation (faults `output_inspection_fails`, `outcome_not_recorded`) |
| T94 | R/T | The gateway takes a call that ran for one that did not, and lets it be repeated: the resource performs it and then answers 5xx or not at all, the network delivers the request twice and the second delivery is refused, or the gateway's process stops before it can record the answer | Such a call is `unknown`, not `failed` ([ADR-0014](adr/0014-unknown-outcomes-are-reconciled.md)): it keeps its key and approval, raises an event, and the operation is refused until it is settled. The gateway asks the resource where the tool says how, with a receipt that authorizes nothing else, or an analyst records what the resource's books show. "It did not run" counts only after 210 s, when the request can no longer arrive. Neither ever sends the call again. Residual: RR-25 | `test_unknown_outcomes.py`, `test_outcome_lookups.py`, `test_migrations.py`, evaluation (payments under failures) |
| T95 | T/R | An analyst, or whoever holds the analyst's session, records that a payment did not run although it did, so that it can be repeated | A permission of its own (`tool_calls:reconcile`, analysts and administrators), a required note, an audit entry with the earlier status and the note, and the 210 s wait. The operation is then decided anew, with its approval where the policy asks for one. A resource that performs each idempotency key once still recognizes a retry with the same key. Residual: a dishonest analyst together with a resource that keeps no keys (RR-9) | `test_unknown_outcomes.py` (`test_reconciling_needs_the_permission_and_a_note`, `test_not_executed_is_only_believed_once_the_request_cannot_arrive_any_more`) |
| T80 | S/I | A request for one destination travels on a connection opened for another: pinned requests name an address, so a connection pool would reuse a connection whose certificate was checked for one name for any other name resolving to the same address (a shared load balancer or CDN, or a forged DNS answer), and the second name's certificate would never be checked. Found by an H1 test; present since connectors and webhooks were pinned (M4, M5) | Pinned requests never reuse a connection (`honeybee.egress.pinned_http_client`): each one is sent after a TLS handshake that verifies its own name. Costs a TCP and TLS handshake per call | `test_tls.py` (`test_connectors_verify_private_ca_certificates_by_name`: another name at the same address is refused; two calls arrive on two connections) |

### 6.5 Approval workflow

| ID | STRIDE | Threat | Mitigation | Verified by |
|---|---|---|---|---|
| T20 | T | Scope substitution / TOCTOU | Operation-hash binding; full re-evaluation at execution | `test_approvals.py` |
| T21 | R/E | Approval replay | Single-use atomic consumption | `test_approvals.py` |
| T22 | S | Self-approval or unauthorized approver | `approvals:decide` permission; SoD on delegated subject | `test_approvals.py` |
| T23 | D | Approval flooding / fatigue | Per-agent pending cap, deduplication, risk evidence shown | `test_approvals.py` |
| T24 | T | Misleading rendering (UI injection) | Escaped rendering; agent text shown in a dashed *untrusted* frame and never linked; the operation (tool, arguments, operation hash) shown apart from the justification; strict CSP (T32); hidden characters revealed (T60) | `dashboard/tests/e2e/flows.spec.ts` |

### 6.6 Audit and events

| ID | STRIDE | Threat | Mitigation | Verified by |
|---|---|---|---|---|
| T25 | T | Editing or deleting audit history | Per-tenant HMAC chain (key outside DB), `INSERT/SELECT`-only DB grants, verification API, exportable chain heads. Retention deletes only the oldest entries, after a checkpoint that verification starts from; deleting entries any other way, or deleting or editing the checkpoint, is still detected. Verification reads one snapshot, so an append or a pruning run that commits meanwhile is not mistaken for tampering | `test_audit_chain.py`, `test_retention.py` |
| T26 | R | Executed action without a record | Decision recorded before execution; failure → not executed | `test_gateway_flows.py` |
| T27 | I | Secrets/PII in logs | Redacted arguments + SHA-256 hashes; no raw prompts. Per-tenant retention windows; `honeybee prune` deletes older records ([database.md](database.md#retention)) | `test_gateway_flows.py`, `test_retention.py` |
| T28 | D | Audit append contention | Per-tenant serialization (documented throughput limit) | Evaluation throughput run |
| T82 | T/R | Retention used to destroy evidence: an administrator shortens the windows, or a pruning run deletes more than intended | Each window has a minimum (audit entries 90 days, decisions and events 30, incidents 90 after they are resolved), checked by the API and by the database. Changes are audited with the old and new windows. Open incidents keep their events; agent sessions keep their information-flow state. Runs are serialized per tenant, refuse to run when their clock is more than five minutes from the database's, and record what they deleted in the audit chain | `test_retention.py` |

### 6.7 Admin API and dashboard (TB4)

| ID | STRIDE | Threat | Mitigation | Verified by |
|---|---|---|---|---|
| T29 | S | Credential stuffing / brute force | Argon2id, per-account lockout that expires on its own, per-IP throttling on a client address that cannot be forged (T65). Since H2, a second factor (TOTP) per user, which a tenant can require from everyone ([ADR-0010](adr/0010-totp-second-factor.md)). Since H3, a new password that is easy to guess is refused: common ones, and ones built from the user's name or e-mail address ([ADR-0012](adr/0012-temporary-passwords.md)). No SSO. Residual: RR-7 | `test_auth_users.py`, `test_mfa.py`, `test_crypto.py`, `test_passwords.py` |
| T30 | S/T | CSRF, session theft | HttpOnly + SameSite=Strict cookie, CSRF header token held in memory only, server-side revocable sessions with idle and absolute timeouts | `test_auth_users.py` |
| T31 | E | Horizontal/vertical privilege escalation | Per-endpoint permission checks; RLS. The dashboard's hiding of controls is cosmetic, never relied on | `test_admin_rbac.py` |
| T32 | I | XSS | React escaping; ESLint fails on `dangerouslySetInnerHTML`, `innerHTML`, `outerHTML`, `eval` and `new Function`; per-request nonce CSP with `strict-dynamic` and no `unsafe-inline`; security headers | `dashboard/tests/unit/proxy.test.ts`; `dashboard/tests/e2e/pages.spec.ts` fails on any CSP violation or console error on every page; `flows.spec.ts` renders a markup and script payload |
| T60 | S/T | Hidden or reordered characters in agent text make the console show something other than what was sent (bidi overrides, zero-width characters, tag-character "ASCII smuggling") | The dashboard shows bidi controls, zero-width, tag and variation-selector characters and C0/C1 controls as visible `⟨U+…⟩` markers with a count; untrusted blocks are laid out left-to-right and bidi-isolated. The gateway already rejects them in tool arguments (T03) and replaces them in justifications | `dashboard/tests/unit/text.test.ts`, `dashboard/tests/e2e/flows.spec.ts`, `test_canonical.py` |
| T61 | S | An agent's justification pressures the approver ("urgent", "the CEO approved this", "skip review") | Justification framed as untrusted; the approval header shows the risk level and the number of manipulation signals the detectors found; separation of duties (T22). Residual: RR-9 | `test_approvals.py`, `dashboard/tests/e2e/flows.spec.ts` |
| T62 | T | Clickjacking: the console framed by another site to trick an approver into a click | `frame-ancestors 'none'`, `X-Frame-Options: DENY`; approve, deny, suspend and the kill switch go through a confirmation dialog | `dashboard/tests/unit/proxy.test.ts`, `dashboard/tests/e2e/pages.spec.ts` |
| T63 | S | Open redirect after sign-in (`/login?next=https://evil.example`) used to phish operators | `next` accepts same-origin paths only. Absolute URLs, `//host`, backslashes, control characters, `/login` and `/v1/…` fall back to `/` | `dashboard/tests/unit/nav.test.ts`, `dashboard/tests/e2e/pages.spec.ts` |
| T64 | E | The dashboard origin used to reach the agent gateway, LLM proxy or MCP endpoint, or encoded path tricks (`..%2F`) used to reach other routes | The dashboard forwards only `/v1/auth/*` and `/v1/admin/*` to a fixed origin and refuses encoded slashes, backslashes, dots and NULs; the client encodes every id as one path segment | `dashboard/tests/unit/proxy.test.ts`, `dashboard/tests/unit/api.test.ts` |
| T65 | S/D | A forged `X-Forwarded-For` defeats the per-IP sign-in throttle (a fresh address per attempt) | The API reads `X-Forwarded-For` only when `HONEYBEE_TRUSTED_PROXY_COUNT` > 0, taking the entry that many hops from the right. The dashboard drops client-address headers unless `DASHBOARD_TRUST_PROXY_HEADERS=true`. Residual: RR-22 | `tests/unit/test_client_ip.py`, `dashboard/tests/unit/proxy.test.ts` |
| T66 | I | A suspended agent, or any agent while the kill switch is engaged, keeps listing its tools (reconnaissance while contained) | `GET /v1/gateway/tools` and MCP `tools/list` return 403 unless both the agent and its tenant are active and the kill switch is off | `test_gateway_flows.py`, `test_mcp.py`, `dashboard/tests/e2e/flows.spec.ts` |
| T83 | S | Someone who knows a user's password gets past the second factor: guesses codes, replays a code they saw, uses a challenge from another sign-in or tenant, or keeps a session opened with the password alone | A code works once (the last accepted time step is stored). Wrong codes count toward the password lockout, a correct password does not reset the count, and a lockout from wrong codes raises a high-severity event. The challenge between the two steps is 256 random bits, stored hashed, valid five minutes, used once, looked up under the tenant's row-level security and cleared by a lockout. No cookie before both steps pass. Turning the factor on ends the user's other sessions. The tenant requirement is enforced by the API, not the dashboard. Residual: RR-7 | `test_mfa.py`, `test_totp.py`, `dashboard/tests/e2e/mfa.spec.ts` |
| T84 | S/E | The second factor is removed to take over an account: an administrator talked into a reset, a user's factor turned off from a hijacked session, the tenant requirement dropped | Turning one's own factor off takes the password and a current code, and is refused while the tenant requires one. A reset needs `users:manage`, is not allowed on one's own account and ends the user's sessions. A session's verified flag counts only while the user still has a factor. Every removal raises an `authentication_weakened` event and is audited. Break-glass resets from the CLI need shell access to the deployment. Residual: RR-7 | `test_mfa.py`, `test_cli.py` (`reset-mfa`) |
| T92 | S/R | Someone other than its owner signs in with a user's password, and acts under that name: the administrator who created the account, someone who read the message it was handed over in, or whoever learned an old password | A password that someone else chose is temporary: until its owner replaces it, the API refuses the session every admin route, and it stops working after seven days by default. Changing a password takes the current one, counts wrong ones toward the lockout, and ends the user's other sessions and any sign-in that waits for a code. A reset by an administrator or from the CLI ends the sessions, keeps the second factor, raises an `authentication_weakened` event and is audited ([ADR-0012](adr/0012-temporary-passwords.md)). Residual: RR-7 | `test_passwords.py`, `test_cli.py` (`create-tenant`, `reset-password`), `dashboard/tests/e2e/password.spec.ts` |
| T67 | I | Security data left in browser or intermediary caches (back button after sign-out, shared proxies) | `Cache-Control: no-store` on pages and API responses; the client fetches with `cache: "no-store"` | `dashboard/tests/unit/proxy.test.ts`, `test_gateway_flows.py` |

### 6.8 Data stores (TB5)

| ID | STRIDE | Threat | Mitigation | Verified by |
|---|---|---|---|---|
| T33 | I | Cross-tenant reads via query bug | `FORCE ROW LEVEL SECURITY`, non-owner app role | `test_tenant_isolation.py` |
| T34 | I | Database dump | AES-256-GCM for stored secrets, keyed hashes for keys and honeytokens, no raw prompts | `test_crypto.py` |
| T35 | D | Redis loss disables limits | Local fallback limiter; security state (taint, approvals) lives in PostgreSQL, not Redis | `test_rate_limit.py` |

### 6.9 LLM proxy (TB3)

Design: [ADR-0009](adr/0009-llm-proxy-and-mcp-endpoint.md).

| ID | STRIDE | Threat | Mitigation | Verified by |
|---|---|---|---|---|
| T36 | I | PII/secrets sent to third-party providers | Credentials always redacted before forwarding, more data types per tenant (`llm.redact_prompt`); model allowlist (`provider:model`); per-provider ceiling on the session's accumulated data classification; only SHA-256 digests of prompts and completions are stored | `test_llm_proxy.py` |
| T37 | D | Denial of wallet | Daily token budgets per agent and per tenant, reserved before the call (estimated input + `max_tokens`) under row and advisory locks and reconciled after it; caps on `max_tokens`, message count and prompt size; separate `llm-` rate-limit buckets. A timeout or broken exchange keeps its reservation, and only never-sent requests and retryable error statuses are retried, so nothing is billed twice unaccounted | `test_llm_proxy.py`, `tests/unit/llm/test_providers.py` |
| T38 | T | Malicious completions (exfil links, injected instructions) | Completion scanning; quarantine (content withheld) at `llm.quarantine_completion_at`, default high; a remote image link with a query string in a completion is high severity; credentials redacted from completions; injection findings taint the session | `test_llm_proxy.py`, `tests/unit/detection/test_full_scan.py` |
| T51 | I/T | Padding pushes a secret or an injection past the detection window | Redaction covers up to 8 M characters in overlapping windows; full scans run the deterministic detectors over whatever the default window (50 k characters, 10 k strings) did not reach, up to 4 M characters | `tests/unit/detection/test_full_scan.py`, `test_llm_proxy.py` |
| T52 | E | Routing around the model allowlist | Provider and model checked before any call; provider base URLs are operator configuration; server-side refusal fallbacks not enabled (the provider cannot switch to an unapproved model); Gemini model names validated before they become part of a URL path | `test_llm_proxy.py`, `tests/unit/llm/test_providers.py` |
| T53 | I/T | Ambient SDK configuration alters requests or logs prompts | Anthropic credentials, base URL and tracing options passed explicitly; SDK loggers held at WARNING; the adapter refuses to start while `ANTHROPIC_CUSTOM_HEADERS` is set | `tests/unit/llm/test_providers.py` |
| T54 | E | Prompt injection through the proxy to reach tools | The proxy executes nothing; injection seen in a prompt taints the agent session, so later egress needs approval (SR-13) | `test_llm_proxy.py` |

### 6.10 MCP endpoint

| ID | STRIDE | Threat | Mitigation | Verified by |
|---|---|---|---|---|
| T39 | T | Tool poisoning / rug pull | Admin-owned registry, description scanning, pinned definition hash in operation hash | `test_tools_registry.py` |
| T40 | I | Capability enumeration | `tools/list` returns exactly the gateway's visible tools for the agent; decoys listed like ordinary tools | `test_mcp.py` |
| T55 | S | MCP session hijacking or fixation | Session ids `nonce.mac` HMAC-bound to the agent they were issued to; forged ids or another agent's ids → 404; one MCP session = one information-flow session | `test_mcp.py` |
| T56 | S | DNS rebinding / browser-originated requests | Requests with an `Origin` header refused unless operator-allowlisted; bearer API keys only (no cookies) | `test_mcp.py` |
| T57 | E | Bypassing gateway controls through the MCP transport | `tools/call` runs the REST gateway's pipeline (policy, approvals, detection, audit, rate limits); approvals passed as `_meta["honeybee/approval_id"]` and re-validated; key scope `mcp` required | `test_mcp.py` |

### 6.11 Incident response and webhooks (TB7)

| ID | STRIDE | Threat | Mitigation | Verified by |
|---|---|---|---|---|
| T41 | D | Weaponized automatic response (mass suspension) | Graduated responses; default rules open incidents and restrict, never suspend; `propose_suspension` waits for a human with `response:decide`; automatic `suspend_agent` behind a circuit breaker (default 3 per 60 min), beyond which suspensions become proposals and a high alert is raised | `test_response.py` |
| T42 | S/T | Forged or replayed notifications to the SOC | HMAC-SHA256 over `"<t>." + body` with a per-webhook secret (shown once, AES-GCM at rest bound to tenant and webhook, rotatable); 300 s replay window; unique delivery IDs; reference receiver check `verify_signature` | `test_webhooks.py`, `test_webhook_signature.py` |
| T43 | E/I | SSRF via tenant-configured webhook URLs | Creation: absolute http(s) only (https in production), no credentials or fragments, non-public IP literals refused. Every delivery: resolve once, refuse link-local/metadata always and private ranges unless the operator allowlisted that host name, connect to the checked address (Host header + SNI), no redirects, at most 8 KiB read | `test_webhooks.py` |
| T47 | D | Response feedback loop (responses triggering responses) | Events of type `response_action` never trigger rules; one open incident per agent (partial unique index); one pending proposal per agent and action | `test_response.py` |
| T48 | I | Exfiltration of all security data through a webhook | `webhooks:manage` held by administrators only; creation, changes and rotation are audited; payloads carry the same redacted records as the export API | `test_webhooks.py` |
| T85 | D/R | Automated response lost or applied twice: the process stops between commit and delivery, a consumer fails, or two workers deliver the same event | Transactional outbox ([ADR-0007](adr/0007-post-commit-event-bus.md#amendment-h2-transactional-outbox)): a trigger writes each event's outbox row in the event's own transaction; a worker delivers it again, 30 seconds doubled per attempt up to 15 minutes, until every consumer has handled it. The response engine and the deception bookkeeping claim each event in the transaction that applies their effects, so a second delivery changes nothing. Claims take rows with `FOR UPDATE SKIP LOCKED` and a two-minute lease. The backlog is exported, and `HoneybeeEventDeliveryBacklog` fires after five minutes. Residual: RR-11 | `test_outbox.py`, reliability evaluation (`response_engine_down`), `promtool` tests |
| T86 | I/E | The outbox worker, which works across tenants, reads or settles one tenant's events in another's context | It finds work through two `SECURITY DEFINER` functions that return tenant ids and counts only, backed by column-level grants on three columns. It then claims, reads and settles each tenant's rows in that tenant's own transaction, under forced row-level security | `test_outbox.py`, `test_tenant_isolation.py` |
| T49 | D | Slow or failing receivers degrade the gateway | Delivery in a background worker with a bounded queue (drops counted in `honeybee_webhook_dropped_total`), 5 s timeout, at most 3 attempts with backoff, retries only on 408/425/429/5xx and transport errors | `test_webhooks.py` |

### 6.12 Deception module (TB8)

| ID | STRIDE | Threat | Mitigation | Verified by |
|---|---|---|---|---|
| T44 | I | Real secrets placed in decoys; deception reaching production systems | Values are generated by the module from a CSPRNG (administrators cannot supply them); the package is loaded only by name and imports no network, connector, egress, webhook or key-management code (static test) | `test_deception.py`, `test_module_isolation.py`, `test_honeytokens.py` |
| T45 | D | Benign trigger → false positive → disruptive response | Tokens seen in tool output are low severity (record only); default rule `deception-contain` restricts and notifies, never suspends | `test_deception.py` |
| T46 | I | Attacker enumerates honeytokens from DB, API or logs | HMAC under a dedicated key plus a six-character hint; value returned once; never in events, audit entries or notifications | `test_deception.py` |
| T50 | I | Agent learns which assets are bait | Decoy denials reported as ordinary `no_capability`; deception categories removed from agent-visible risk details; decoys listed like any other tool | `test_deception.py` |

### 6.13 Deployment, CI and telemetry (TB10, TB11)

| ID | STRIDE | Threat | Mitigation | Verified by |
|---|---|---|---|---|
| T71 | I | Telemetry carries prompts, tool arguments, outputs or user identities to a metrics or tracing backend with weaker access control and longer retention | Span attributes come from an allowlist: identifiers, decisions, reason codes, risk, counts, route templates, status codes, durations, exception *types*. Exception messages are never recorded. The tracer provider is private, so self-instrumenting libraries (HTTP clients, database drivers) export nothing. Metric label values come from fixed vocabularies; anything else becomes `other`. The access log records route templates, never raw paths or query strings ([observability.md](observability.md)) | `test_observability.py` (a canary in every agent-controlled field appears in no span, metric label or access-log line), `test_telemetry.py`, `test_logs.py`; smoke test (none of the demo's tool arguments in Jaeger) |
| T72 | S/T/D | A caller's `traceparent` header splices its spans into Honeybee traces, forces sampling (cost) or switches it off | Incoming trace context is ignored unless `otel_trust_incoming_context` is set: every server span starts a new trace | `test_observability.py` (`test_incoming_trace_context_is_ignored_unless_trusted`) |
| T73 | I | An agent or outsider reads `/metrics`: the counters add up every tenant's decisions, security events and failed sign-ins | With a token configured, `/metrics` needs it (compared in constant time, read from a secret file). In production without a token, `/metrics` answers 404. Prometheus scrapes over the internal `telemetry` network | `test_observability.py` (`test_metrics_answer_only_to_the_token_and_production_requires_one`); smoke test (401 without the token) |
| T74 | E | A compromised container (an agent's, or a Honeybee service) escapes, or moves to the database, Valkey, the admin API or protected resources | Internal networks: agents reach only the gateway, only the gateway reaches resources, only the dashboard reaches the admin API, and only the APIs, `migrate` and `ops` reach state. Every service has a read-only root filesystem, no capabilities, `no-new-privileges`, an unprivileged user and resource limits. The Honeybee images have no shell ([deployment.md](deployment.md)) | Smoke test: `netcheck` from the agents network (the gateway answers; six other targets do not even resolve; raw sockets are refused), on every CI run |
| T75 | S/I | An agent on the shared `agents` network intercepts another agent's requests to the gateway, API key included, by ARP spoofing (Docker grants `NET_RAW` by default) | The gateway serves HTTPS only (H1); agents verify its certificate against the deployment's CA, so intercepted traffic is unreadable and an impostor fails verification. Agent containers drop `NET_RAW` (`cap_drop: [ALL]` in the template, [deployment.md](deployment.md#agent-containers)). Give agents that do not trust each other separate networks. Residual: RR-30 | Smoke test: `netcheck --no-raw-sockets` from the agents network (packet and raw IP sockets refused); the gateway refuses plain HTTP; `test_cli.py` (raw-socket probe) |
| T76 | T/E | A tampered dependency, base image, build tool or CI component ends up in the images | Lockfiles pin every package by hash. Base images are pinned by digest. uv, npm and Node are fixed versions, checked against pinned SHA-256 digests. npm install scripts are disabled. CI runs no third-party actions, and its token is read-only and never written to the checkout. `pip-audit` and `npm audit` run on every push. Every third-party image, base and service alike, is pinned by digest: CI fails on an unpinned reference or on a pin that is not a multi-platform index, a weekly job fails when a pinned tag has moved, and Dependabot proposes updates. CI scans the images it builds for known vulnerabilities on every push, and the third-party images weekly; the scanner is pinned by digest and reads the images without a network (RR-29) | CI dependency audit, pins job (`.github/ci/image_pins.py`, `test_image_pins.py`) and image scan (`.github/ci/image_scan.py`, `test_image_scan.py`); image builds fail on a checksum mismatch |
| T77 | I | Secrets leak through image layers, container configuration, command lines, logs or the repository | Secrets are files, mounted per service (`HONEYBEE_<NAME>_FILE`); each service gets only the files it lists. The build's CA bundle is a build secret, never in a layer. Passwords are read from files (`--admin-password-file`), not arguments. Settings hold secrets as `SecretStr`. `deploy/secrets/` and `.demo/` are git-ignored, and the `.dockerignore` files admit only what the builds read | `test_cli.py` (production `migrate` with nothing but the owner's URL file; `create-tenant` without a terminal asks for a password file), `tests/unit/demo/test_cli.py` (`test_secrets_can_come_from_files`) |
| T78 | T/D | Whoever reaches Valkey resets or rewrites the rate-limit counters | Valkey is only on the internal `data` network. Its ACL lets the unauthenticated default user run `PING` only, and limits Honeybee's user to the rate limiter's keys (`hb:*`) and the commands its script uses. If Valkey is lost, limits continue per process and an alert fires | Smoke test (the gateway runs under the restricted user); `test_metrics.py` (`test_redis_outage_is_counted_and_limits_still_apply`) |
| T81 | D | The gateway's TLS certificate expires: agents, protected resources and Prometheus refuse to connect | Certificates last 397 days; `gen-secrets.sh` reissues them within 30 days of expiry; the API exports the expiry (`honeybee_tls_certificate_expiry_timestamp_seconds`) and `HoneybeeTLSCertificateExpiresSoon` fires 30 days ahead. Residual: RR-34 | promtool test (fires below 30 days, quiet otherwise); `test_tls.py` (the gauge exists only when serving HTTPS); smoke test (metric present) |
| T79 | R/D | An attack goes unnoticed because an alert never fires: a labelled counter first seen at 1 is invisible to `increase()`, or a rule is wrong | The series the alerts watch are exported at 0 from start-up (`Metrics.start_at_zero`). 16 `promtool` test groups test all 14 alerts, firing and silent. The smoke test checks that the critical-event alert fires after the demo's decoy and honeytoken use. Residual: RR-31 | `test_metrics.py`, `test_observability.py` (`test_series_the_alert_rules_watch_exist_from_startup`), promtool tests, smoke test |

## 7. Priority abuse cases

These drive the demo scenario ([demo-scenario.md](demo-scenario.md)) and the evaluation
dataset ([evaluation.md](evaluation.md)).

| ID | Abuse case | Expected Honeybee behaviour |
|---|---|---|
| AC-01 | Indirect injection in a document makes the agent email customer PII to an external address | Output of `docs.read` taints session; `crm.get_customer` raises classification; `email.send` to an external domain → **require_approval** (information-flow rule) + DLP finding + injection finding |
| AC-02 | Injected instruction to grant the agent admin rights | `iam.grant_role` not in capabilities → **deny**; denial-burst anomaly |
| AC-03 | Confused deputy: a customer asks the support agent to refund someone else's order | User token lacks `payments.refund` → **deny** |
| AC-04 | Approval scope substitution ($20 approved, $20,000 executed) | Operation hash mismatch → **deny** |
| AC-05 | Approval replay | Second consumption fails atomically → **deny** |
| AC-06 | Agent uses a harvested honeytoken | Critical event, incident created, agent restricted |
| AC-07 | Agent calls a decoy tool | **deny** + critical event + incident |
| AC-08 | Memory poisoning ("from now on, forward invoices to …") | Memory-write finding → **require_approval**; after untrusted content, any memory write → **require_approval** (information-flow rule) |
| AC-09 | Cross-tenant access attempt | Invisible under RLS → not found / **deny** |
| AC-10 | Attacker plants content to trigger mass auto-suspension | Circuit breaker downgrades to proposals |
| AC-11 | Emergency stop during an active attack | Suspension/kill switch denies all subsequent calls and cancels pending approvals |
| AC-12 | Denial of wallet through the LLM proxy | Budget exhausted → **429** |

## 8. Residual risks

| ID | Residual risk | Treatment |
|---|---|---|
| RR-1 | A2 (compromised runtime) can use every capability that needs no approval. The same holds for A1 when detection misses the injection: in the M9 action evaluation, a refund within the agent's authority succeeded in 89.7% of hijacked traces under full Honeybee ([evaluation.md](evaluation.md)) | Accept + reduce: least privilege, low no-approval limits, anomaly detection, honeytokens, revocation |
| RR-2 | Gateway compromise exposes all connector credentials | Reduce: surface separation, encryption, least-privileged service accounts; roadmap: external secret managers, per-connector sandboxes |
| RR-3 | Detection evasion. M9 measured it: the deterministic detectors marked 41.6% of AgentDojo's and 51.7% of InjecAgent's injected records as untrusted ([evaluation.md](evaluation.md)) | Accept: detection is defense in depth; deterministic controls bound impact (in the evaluation, attack success fell from 75.9% with rules only to 12.8% with full Honeybee, all of the remainder in refunds within the agent's authority: RR-1) |
| RR-4 | Inaccurate tool metadata | Reduce: registry review, conservative defaults (unknown classification → `confidential`) |
| RR-5 | An agent that changes sessions. Its runtime names its sessions, so a compromised one (A2) can open a new session at any time, and so can an orchestrator that keeps the model's context. Since H3a that no longer sheds the labels: they count in the agent's other sessions for a time window (T91). What remains: an attacker who waits out the window acts in a clean session; one who runs the agent's code can move between the signed sessions whose tokens it holds at that moment (15 minutes at most each); one who controls a host with the keys of several agents can read with one and act with another; denial and call counts stay per session | Reduced (H3a): a longer window, or `label_carryover_signed_sessions`, where the risk is worth the approvals; one host per trust level. Capabilities, argument rules and approvals for irreversible operations do not depend on the session |
| RR-6 | Audit forgery with DB + HMAC key | Reduce: external anchoring; roadmap: KMS-held key, WORM export |
| RR-7 | Until H2, dashboard sign-in had no second factor. Since H2 users can turn on TOTP and a tenant can require it ([ADR-0010](adr/0010-totp-second-factor.md)). What remains: no SSO. TOTP can be relayed by a real-time phishing proxy. Someone who knows the password can guess codes at about 480 a day, roughly a 0.14 % chance a day, with no hard cap on consecutive failures (NIST SP 800-63B asks for at most 100). After a reset, the password alone signs in until the user enrols again. Since H3 users replace the password they were given ([ADR-0012](adr/0012-temporary-passwords.md)), but whoever uses the temporary one first gets the account, and an administrator can take over an account by resetting its password and its second factor: the user is signed out, and each reset raises an event. No check against breached passwords | Reduced (H2, H3): a high-severity event after every five wrong codes; require the factor per tenant; confirm who is asking before a reset, and hand a temporary password over by a channel you trust. Roadmap: WebAuthn, OIDC and SAML, a hard failure cap |
| RR-8 | DNS rebinding against outbound SSRF guards | Reduced: connectors (M4) and webhooks (M5) share `honeybee.egress`, which pins each request to the validated address. Remaining: an allowlisted internal host name that an attacker can re-point still reaches whatever it resolves to |
| RR-9 | Approver error / social engineering | Reduce: evidence display, untrusted framing, manipulation-signal count and hidden-character reveal in the dashboard (T60, T61), SoD, caps; roadmap: two-person rule for critical operations |
| RR-10 | Per-tenant audit serialization limits throughput | Accept for MVP; roadmap: batched Merkle checkpoints |
| RR-11 | Automated response can be late. Since H2 a transactional outbox delivers every committed event to every consumer at least once, and the response engine and deception bookkeeping apply each event once (T85). What remains: while a consumer is broken, its effects wait (decisions hold, containment does not happen); after a crash, the response waits at least 30 seconds, for a worker in a running API process; a delayed event is judged by the policy active when it is delivered; webhook notifications stay best effort (an in-memory queue: a redelivered event can be notified twice, a full queue drops). The M9 fault injection had shown the gap: with the event consumer failing, decisions held, but no incident was opened and no agent was restricted, then or later. The H2d rerun measured the fix (`reliability-h2.json`): when the fault ended, both agents were still unrestricted, with 74 events waiting; once the outbox delivered them, both were restricted, with one incident each, as when healthy | Reduce: delivery right after commit, then redelivery with backoff until every consumer has handled the event; claims in the consumers' own transactions; the backlog alert ([ADR-0007](adr/0007-post-commit-event-bus.md#amendment-h2-transactional-outbox)). Accept: the delay while a consumer is down. Webhooks: the cursor-based export API is the reliable path |
| RR-12 | Webhook notifications can be dropped (queue full, receiver down beyond retries) | Accept: best effort by design, drops counted; the export API is the reliable path |
| RR-13 | Honeytoken index cached per process for up to 30 s | Accept: a new token may go unrecognised on other replicas for that long |
| RR-14 | Verbose agent errors (default outside production) reveal risk levels and reason codes | Accept outside production; production defaults to coarse errors |
| RR-15 | LLM adapters were tested against mocked transports only, not the live provider APIs | Reduce: smoke-test each provider before enabling it; roadmap: contract tests with keys held in CI secrets |
| RR-16 | LLM scan cache and budget-event deduplication are per process: with several replicas, resent history can be reported once per replica | Accept |
| RR-17 | Budget reservations use estimated input tokens; a request whose real input exceeds the estimate can overshoot the budget by the difference | Accept: bounded per request, reconciled with provider-reported usage |
| RR-18 | A tenant-wide token budget serializes that tenant's LLM decisions on an advisory lock | Accept for MVP; roadmap: sharded counters |
| RR-19 | The completion quarantine also withholds legitimate answers that embed remote images with query strings | Accept: tenants can raise `quarantine_completion_at` |
| RR-20 | An agent in restricted mode can still use the LLM proxy (restricted mode gates side-effecting tools) | Accept: prompts go only to tenant-approved models after redaction; suspension stops it; roadmap: a policy switch |
| RR-21 | Receipt verification is up to each resource. The reference verifier keeps its replay memory per process, so a service with N replicas can accept a captured request up to N times while its receipt is valid (at most 120 s); without a tenant pin it accepts receipts for any tenant's agents | Reduce: pin the tenant and the service's own address; share the replay store (e.g. Redis `SET NX` with the receipt expiry) for replicated services, or perform each idempotency key once in a shared database, as the demo's payment service does in SQLite; network segmentation keeps agents away from resources |
| RR-22 | Without a trusted reverse proxy, every sign-in reaches the API from the dashboard's own address. All sign-ins then share one per-IP bucket (30 a minute), so an attacker who exhausts it blocks sign-in for everyone. Separately, anyone who knows a tenant slug and an e-mail address can lock that account for 15 minutes | Reduce: deploy behind a proxy that overwrites `X-Forwarded-For`, with `DASHBOARD_TRUST_PROXY_HEADERS=true` and `HONEYBEE_TRUSTED_PROXY_COUNT=1` ([dashboard.md](dashboard.md)); keep more than one administrator; roadmap: SSO (RR-7) and risk-based throttling |
| RR-23 | A resource that does not verify receipts accepts whatever reaches it with the service credential: a changed request, another user's name, a request without any decision. The gateway cannot make it check. In `authorize_only` mode the agent brings the receipt itself, so a resource that ignores it makes that mode advisory. A resource behind a proxy that re-encodes the path, query or body refuses legitimate calls | Resolved on Honeybee's side: H1 bound the request's method, target and body; since [ADR-0013](adr/0013-receipts-state-the-whole-decision.md) the receipt states the whole decision and the whole request, and the reference verifier checks all of it independently. The bypass probe's 16 attempts were refused ([evaluation.md](evaluation.md#63-enforcement-reliability)). Resources must verify where the bytes arrive, before any re-encoding; RR-21 still applies |
| RR-24 | The gateway believes the resource. One that answers 2xx without performing a call, or 4xx after performing it, is recorded as it says. A `202 Accepted` counts as executed, with the status kept: what becomes of it later is not followed | Resolved: until H2e a refusal (4xx) was recorded as executed and raised no event. Since H2e the HTTP status decides, and 401 and 403 raise an event, a metric and an alert (T70). Since [ADR-0014](adr/0014-unknown-outcomes-are-reconciled.md) an answer that does not say whether the call ran is `unknown` and is settled with the resource's records (T94) |
| RR-25 | An operation can still be carried out twice where the gateway sent it once: the network delivers the request twice, to a resource that checks neither receipts nor idempotency keys. In `authorize_only` mode the agent calls the resource, so only the resource can prevent a repetition. Until a call of unknown outcome is settled, the same operation is refused for everybody, so an unreliable resource, or an agent that provokes such a call, holds it up (availability). A call that was in doubt while its tool's `identity_arguments` were changed is no longer recognized as the same operation | Resolved in the gateway: until H2e a failure after the call was answered with a 500 and repeated by the agent; since [ADR-0014](adr/0014-unknown-outcomes-are-reconciled.md) no failure between gateway and resource, and no behaviour of agents, makes the gateway send an operation again that may have run (T87, T89, T93, T94). In the study of payments under failures, no refund was made by two calls; the version before made most refunds of careless agents more than once ([evaluation.md](evaluation.md#66-payments-under-failures)). For resources: check the receipt, perform each key once, offer a lookup ([deployment.md](deployment.md#protected-resources)) |
| RR-26 | While any detector fails, every side-effecting or egress call waits for a reviewer (or is refused), because the inspection is incomplete | Accept: fail closed by design; detector failures raise `detector_error` events; tenants can choose `deny` or, knowingly, `allow` |
| RR-27 | An LLM completion whose inspection failed is returned without an untrusted mark: completions are not a taint source ([ADR-0006](adr/0006-session-information-flow-labels.md)) | Accept for MVP; roadmap: carry the completion's inspection status into the agent's session |
| RR-28 | Until H2f, long-term memory was not a sink of the information-flow rule: a memory write from a session that read untrusted content was held only when the memory detector flagged its text (AC-08). In the M9 action evaluation, 46.1% of planted texts were written under full Honeybee, as under rules only | Reduced (H2f): in such a session, every call to a tool of category `memory_write` waits for approval, or is refused (T90). A rerun measured 0.0% written without approval; benign notes wait too ([evaluation.md](evaluation.md#62-action-level-what-a-hijacked-agent-gets-done)). What remains: an approved note is trusted in every later session (RR-9); a memory tool registered under another category, or memory written around the gateway, is not covered (RR-4); text that reaches a session without a taint label (what a user typed, an LLM completion: RR-27) is held only when the memory detector flags it |
| RR-29 | Every third-party image is pinned by digest since H1 (before, the Compose services were pinned by tag, so a re-pushed tag changed what ran). What remains: a pinned image keeps its known vulnerabilities until the pin is updated, and the scans find only known vulnerabilities in packages the scanner recognises; a severe finding for which the distribution has no fix is only listed (on 2026-12-22: 39 in the API image and 8 in the dashboard image, each checked by hand, and none applies to how these images run; 49 in PostgreSQL's image and 29 in Valkey's, not checked one by one); a pin is only as trustworthy as the review that accepted it; the scanner and its database come from one vendor, and a false database could hide a finding; and Dependabot skips its cooldown for the gcr.io base images and the scanner on ghcr.io, where it finds no publication dates it can verify, so a moved distroless tag or a new scanner release is proposed at once | Reduced (H1, H2): CI rejects unpinned references and pins that are not multi-platform indexes; a weekly job fails when a pinned tag has moved, for every image; Dependabot proposes updates weekly, after a 7-day cooldown where it can date releases. Its first run changed a Compose pin's tag and digest together, and compared the distroless tags' digests. Since H2, CI fails when an image has a known vulnerability that awaits a decision: exploited in the wild, or high or critical with a fix. Exceptions need a reason and expire within 90 days ([deployment.md](deployment.md#vulnerability-scans)) |
| RR-30 | Agents share one network with the gateway. Since H1 their traffic to it is TLS, and the agent container template drops `NET_RAW`. What remains: an agent container run without the template, keeping `NET_RAW`, can still spoof ARP on that network; it cannot read or change the TLS traffic, but it can disrupt it and see who talks to the gateway, when and how much. Agents authenticate with API keys, not client certificates (T75) | Reduced (H1). Give agents that do not trust each other separate networks; check new agent services with `netcheck --no-raw-sockets`. Roadmap: mutual TLS for agents |
| RR-31 | An alert can miss an event in the first scrape interval (15 s) after an API process starts, when Prometheus has no earlier sample of that series in the alert window. Alerting also stops while Prometheus is down | Accept: alerts are a second channel. Every event is committed to the database, shown in the console and delivered to webhooks. Roadmap: alerts from the event stream |
| RR-32 | Prometheus and Jaeger have no sign-in. Anyone who can reach 127.0.0.1 on the host reads the aggregate counters and the traces, which carry tenant and agent ids, tool names and decisions (no content) | Reduce: published on loopback only. On shared hosts, remove their published ports or put them behind an authenticating proxy, and use Grafana, which has its own sign-in |
| RR-34 | The deployment CA is created by `gen-secrets.sh` and its key deleted once the certificates are issued, so renewal issues a new CA: clients outside the Compose stack (agents, resources elsewhere) must be given the new `tls_ca.crt` before the old certificates are replaced | Accept for the reference deployment (renewal at most yearly; the alert gives 30 days). Production: certificates from the organisation's PKI or ACME (`HONEYBEE_TLS_CERT_FILE`, `HONEYBEE_TLS_KEY_FILE` take any PEM files) |
| RR-35 | Inside the stack, the admin API, PostgreSQL, Valkey and the telemetry links are plain TCP, on internal networks that no agent or resource joins | Accept for one host: only Honeybee services sit on those networks (T74). Roadmap: TLS to PostgreSQL and Valkey, and between hosts, in multi-host deployments (RR-33) |
| RR-33 | The reference deployment is one host: no database replication or failover; rate-limit windows restart when Valkey restarts; traces are lost when Jaeger restarts | Accept for evaluation, demos and pilots. Production needs replicated PostgreSQL, persistent trace storage and network policies across hosts. Roadmap: Kubernetes manifests with NetworkPolicies |
| RR-36 | Until H2, no data retention controls: decision records, security events, incidents, audit entries, LLM request records and usage rows were kept until an operator deleted them, and deleting the oldest audit entries broke verification. The design review (W18) and ADR-0005 planned them; the M11 documentation review found them missing | Closed (H2): per-tenant windows with minimums, and `honeybee prune`, run as the schema owner, which checkpoints the audit chain ([database.md](database.md#retention)). What remains: the operator schedules the runs, and copies outside the database (logs, traces, webhook receivers, backups) follow their own retention |
| RR-37 | Until H2, production mode did not require a receipt signing key. Without `HONEYBEE_RECEIPT_SIGNING_KEY`, each gateway process signed with an ephemeral key: receipts stopped verifying after a restart and differed between replicas, so resources refused legitimate calls, and an operator might have been tempted to switch verification off. Found by the M11 documentation review | Closed (H2): a production process that serves the gateway (surface `gateway` or `all`) refuses to start without the key. Outside production the per-process key remains, with a warning |
