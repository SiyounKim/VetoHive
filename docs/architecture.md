# Architecture

Honeybee is a security gateway for enterprise AI agents. Agents send it tool calls, LLM
requests and MCP calls. For each one it:

1. authenticates the agent;
2. inspects the content;
3. asks a deterministic policy engine for a decision;
4. executes allowed operations with credentials the agents never see.

Every decision is recorded in a tamper-evident audit log, and security events drive incident
response.

This document describes:

- the components;
- how a request moves through them;
- how they are deployed.

The reasons for the main decisions are in the [design records](#design-records). The threats
they answer are in the [threat model](threat-model.md), and the request and response formats
are in the [API reference](api.md).

## Contents

- [Principles in the code](#principles-in-the-code)
- [Components](#components)
- [A tool call, step by step](#a-tool-call-step-by-step)
- [When something fails](#when-something-fails)
- [How a decision is made](#how-a-decision-is-made)
- [Approvals](#approvals)
- [Sessions and information flow](#sessions-and-information-flow)
- [Events, incidents and response](#events-incidents-and-response)
- [LLM proxy](#llm-proxy)
- [MCP endpoint](#mcp-endpoint)
- [Deception module](#deception-module)
- [Data and tenancy](#data-and-tenancy)
- [Deployment](#deployment)
- [Observability](#observability)
- [Technology](#technology)
- [Design records](#design-records)

## Principles in the code

| Principle | How it holds | Where |
|---|---|---|
| The model never authorizes | The policy engine is a pure function of the request's facts and the active policy, and it calls no model. An LLM classifier, when enabled, contributes findings like any other detector | `honeybee/policy/engine.py`, [ADR-0001](adr/0001-embedded-deterministic-policy-engine.md) |
| Detection only escalates | A finding can turn an allow into an approval or a denial, never the reverse. A detector that fails or times out leaves the inspection incomplete, and side effects then wait for a person. A policy can let ordinary ones go on while only a trained classifier is down | [ADR-0004](adr/0004-monotonic-risk-escalation.md) |
| Zero trust | Every request carries a credential, and the tenant comes from that credential, never from the request. Tool outputs and completions are untrusted data, scanned before the agent sees them | `honeybee/auth/`, `honeybee/gateway/output.py` |
| Least privilege | Capabilities are deny by default. A delegated user's permissions are intersected with the agent's. Each service gets only its own secrets | [policy-language.md](policy-language.md), [deployment.md](deployment.md#secrets) |
| Fail closed | The decision is committed before anything executes, so an error before that point executes nothing. Missing or malformed attributes make deny and approval rules apply | `honeybee/gateway/service.py`, [policy-language.md](policy-language.md#missing-or-malformed-attributes-fail-closed) |
| Human in the loop | Irreversible operations need an approval bound to the exact operation. High-impact automated responses are proposals for a person | [Approvals](#approvals), [Events, incidents and response](#events-incidents-and-response) |
| No retaliation | Responses act only inside the tenant: open incidents, restrict, suspend, revoke grants. The only thing that leaves the platform is a notification to the tenant's own webhooks | `honeybee/response.py` |
| The gateway is the only way in | Agents hold no resource credentials. In the reference deployment they cannot reach resources at all, and resources can check a signed receipt on every call | [ADR-0002](adr/0002-gateway-executes-tool-calls.md), SA-1 |

## Components

The brief names six components, A to F. Each is a separate package or service with its own
tests, and each control is enforced where it is implemented, independent of the others.

```mermaid
flowchart LR
  AG["AI agents"]
  OP["Operators<br/>(browser)"]
  subgraph HB["Honeybee"]
    subgraph A["A · Gateway"]
      TC["Tool-call API"]
      MCP["MCP endpoint"]
      LP["LLM proxy"]
    end
    B["B · Policy engine<br/>pure, deterministic"]
    C["C · Detection<br/>rules · DLP · classifiers · anomaly"]
    D["D · Deception<br/>optional module"]
    E["E · Events and response<br/>incidents · webhooks"]
    CN["Connectors<br/>credential broker"]
    ADM["Admin API"]
    F["F · Dashboard<br/>Next.js"]
    DB[("PostgreSQL<br/>decisions · audit · events")]
  end
  RS["Protected resources"]
  PV["LLM providers"]
  WH["SIEM and webhook receivers"]

  AG --> TC
  AG --> MCP
  AG --> LP
  MCP --> TC
  TC --> C
  TC --> B
  TC --> CN --> RS
  LP --> C
  LP --> PV
  D -. "decoys, honeytokens" .-> C
  TC --> DB
  LP --> DB
  DB -- "committed events" --> E
  E --> WH
  OP --> F --> ADM --> DB
```

| | Component | Code | What it does | Design record |
|---|---|---|---|---|
| A | Provider-independent gateway | `honeybee/gateway/`, `honeybee/llm/`, `honeybee/api/gateway.py`, `honeybee/api/llm.py`, `honeybee/api/mcp.py` | The tool-call pipeline, the LLM proxy and the MCP endpoint. Connectors execute allowed calls and hold the resource credentials. `duplicates.py` recognizes repeated operations; `outcomes.py` finds calls without a known outcome and asks the resources about them | [ADR-0002](adr/0002-gateway-executes-tool-calls.md), [ADR-0009](adr/0009-llm-proxy-and-mcp-endpoint.md), [ADR-0014](adr/0014-unknown-outcomes-are-reconciled.md) |
| B | Deterministic policy engine | `honeybee/policy/` | `evaluate(PolicyInput, policy)` returns allow, require approval or deny, with reason codes and obligations. Versioned JSON policies, simulated before activation | [ADR-0001](adr/0001-embedded-deterministic-policy-engine.md), [policy-language.md](policy-language.md) |
| C | Hybrid detection | `honeybee/detection/` | Injection rules (English and Korean), DLP, tool-call risk, behavioural anomaly, memory poisoning, a local classifier and an optional LLM classifier. Findings are inputs to the policy, never decisions | [ADR-0004](adr/0004-monotonic-risk-escalation.md), [threat-mappings.md](threat-mappings.md#detection-categories) |
| D | Isolated deception | `honeybee/deception/`, loaded by `honeybee/plugins.py` | Decoy tools, decoy documents and honeytokens. Off unless enabled; the core never imports it | [ADR-0008](adr/0008-optional-isolated-deception-module.md) |
| E | Incident response | `honeybee/events.py`, `outbox.py`, `eventbus.py`, `response.py`, `agent_control.py`, `webhooks.py`, `api/incidents.py` | Structured events, a transactional outbox that delivers each event to every consumer, incidents, graduated automated responses, signed webhooks that wait in the database until they are taken, SIEM export (JSON and CEF) | [ADR-0007](adr/0007-post-commit-event-bus.md) |
| F | Enterprise dashboard | `dashboard/` | Operator console: approvals, incidents, events, agents, policies, audit. It reaches only the admin API | [dashboard.md](dashboard.md) |

Shared pieces:

| Package | What it holds |
|---|---|
| `honeybee/auth/` | Agents and how they sign in (`agents.py`: API keys, workload tokens, certificates, [ADR-0022](adr/0022-agents-prove-who-they-are.md)), dashboard users and sessions, their passwords (`passwords.py`, [ADR-0012](adr/0012-temporary-passwords.md)), the TOTP second factor (`mfa.py`, [ADR-0010](adr/0010-totp-second-factor.md)) and sign-in through the tenant's identity provider (`sso.py`, [ADR-0023](adr/0023-people-sign-in-at-their-company.md)), role-based access control |
| `honeybee/records/` | Records of payments, tickets, customers and authorizations in one form, whoever keeps them, and an adapter per provider (`stripe.py`, `intercom.py`, `generic.py`), with the company's financial authority as one that has to sign what it says (`authority.py`). `gateway/lookups.py` asks the systems at the same time ([ADR-0019](adr/0019-evidence-from-several-systems.md), [ADR-0026](adr/0026-only-finance-authorizes.md)) |
| `honeybee/integrations/` | The ready-made workflow for customer refunds: what to ask a company, the tool and the policy that come out, and what is wrong or risky with the choices ([integrations.md](integrations.md)). Nothing in it runs when a call is decided |
| `honeybee/replay.py`, `honeybee/policy/snapshot.py` | Past calls and cases against another policy, as functions of data that is already here; and what the record of a decision keeps for that |
| `honeybee/shadow/` | What the policy would have decided on a company's past refunds: reading an export (`lines.py`), the verdicts at each stage (`verdicts.py`), the report (`summary.py`, `files.py`), made-up refunds (`example.py`) and the command without a network (`offline.py`). Functions of a file and a policy; `honeybee/api/shadow.py` keeps the results ([shadow-mode.md](shadow-mode.md)) |
| `honeybee/security/` | AES-256-GCM encryption, keyed hashes, user-context (delegation) tokens, decision receipts (`receipts.py`, [ADR-0013](adr/0013-receipts-state-the-whole-decision.md)), password strength and hashing, TOTP codes (RFC 6238), tokens that others sign and the keys that they publish (`issuers.py`), client certificates (`certificates.py`) |
| `honeybee/db/` | Models and tenant-scoped transactions under row-level security; which version of the schema this code was written for, and which others it can work with (`schema.py`) |
| `honeybee/audit.py`, `honeybee/trails.py` | The per-tenant HMAC chain; every tenant's chain at once, for the daily verification and the change of the key ([ADR-0029](adr/0029-the-audit-key-can-be-changed.md)) |
| `honeybee/ratelimit.py` | Rate limits in Valkey, with an in-process fallback |
| `honeybee/egress.py` | Outbound HTTP pinned to a checked address, for connectors, webhooks and token issuers |
| `honeybee/telemetry.py`, `metrics.py`, `logs.py` | Traces, Prometheus metrics and logs, all without content |
| `honeybee/cli.py` | `serve`, `migrate`, `create-tenant`, `activate-tenant`, `shadow`, `verify-audit`, `rotate-audit-key`, `prune`, `reset-password`, `reset-mfa`, `allow-passwords`, `verify-restore`, `after-restore`, `check-rollback`, `check-policies`, `check-readiness`, `gen-secrets` |
| `honeybee/serving.py`, `honeybee/tls.py` | The web server with its certificate and the clients' certificates; the certificate checks of the connections to PostgreSQL and Valkey ([ADR-0021](adr/0021-stores-are-verified-or-not-used.md)) |
| `honeybee/retention.py`, `honeybee/maintenance.py` | Retention windows and the pruning run; when it and the last backup succeeded, for the alerts |
| `honeybee/restore.py`, `honeybee/rollback.py`, `honeybee/outdated.py` | What a restored database has to pass, and what makes it harmless; which protections in use an older version would ignore; which parts of the active policies have no effect in this one, and which tools it no longer lets go by themselves ([recovery.md](recovery.md)) |
| `honeybee/readiness.py` | What a deployment still lacks for a pilot, as far as the settings and the database can tell ([pilot-readiness.md](pilot-readiness.md)) |
| `honeybee/canonical.py` | Canonical arguments, the operation hash, and RFC 8785 JSON for the digests that others recompute |
| `honeybee/worker.py` | The loop that background jobs run in: the event outbox, webhooks, the calls of unknown outcome, and the watch over backups and retention |

Two packages sit beside the product: `honeybee_demo` (synthetic protected services, the demo
agent and the network check; [demo-scenario.md](demo-scenario.md)) and `honeybee_eval` (the
evaluation harness; [evaluation.md](evaluation.md)).

## A tool call, step by step

`POST /v1/gateway/tool-calls` runs six phases (`honeybee/gateway/service.py`). Each
database phase is a short transaction scoped to the tenant.

```mermaid
sequenceDiagram
  autonumber
  participant AG as Agent
  participant GW as Gateway
  participant DT as Detection
  participant DB as PostgreSQL
  participant PE as Policy engine
  participant CN as Connector
  participant RS as Protected resource
  participant EV as Response and webhooks

  AG->>GW: tool, arguments, session id, user token, approval id (API key or workload token)
  GW->>GW: rate limits per agent and tenant
  GW->>DB: A. canonicalise and validate arguments, load tenant, agent, tool, session labels, verify user token
  par B. at the same time
    GW->>DT: scan the arguments with every detector
  and only for a call the agent may make at all
    GW->>CN: ask the system of record, where the tool names one
    CN->>RS: the gateway's own question
    RS-->>CN: the record, or none
  end
  GW->>DB: C. lock session and approval, read grants and behaviour
  GW->>PE: evaluate(facts, active policy)
  PE-->>GW: decision, reason codes, obligations
  GW->>DB: write decision, approval request, session labels, events, audit entry
  DB-->>EV: committed events
  alt deny, approval needed, or authorize-only
    GW-->>AG: 403, 202 with an approval id, or 200 with a receipt
  else allow
    GW->>CN: D. execute with the gateway's credential
    CN->>RS: HTTPS to the fixed target, receipt for this decision and this request
    RS-->>CN: HTTP status and answer (untrusted), or none
    GW->>DB: D2. record the outcome, HTTP status, output digest, audit entry
    alt failed, unknown, refused (401 or 403), or an answer that cannot be read
      GW-->>AG: 502, or 200 with the outcome and no result
    else an answer to inspect
      GW->>DT: E. scan the output
      GW->>DB: raise session labels, record findings and events
      DB-->>EV: committed events
      GW-->>AG: 200 with the redacted result, or quarantined
    end
  end
```

| Phase | What happens | Fails how |
|---|---|---|
| Rate limit | Per-agent and per-tenant windows in Valkey; per-process limits if Valkey is lost | 429 |
| A. Load | Arguments canonicalised (duplicate keys, depth, size and hidden characters refused) and validated against the tool's schema. Tenant, agent, tool and session labels loaded; the user-context token verified. A call whose idempotency key is bound to an earlier call of the agent is answered from that call, and nothing below runs ([api.md](api.md#idempotency)) | Invalid input becomes a policy fact that denies |
| B. Inspect | Every detector runs on the arguments, with full-length scans past the detector window. At the same time, for a tool that names a trusted record and a call that layers 0 to 3 of the policy admit, the gateway asks the system of record itself ([ADR-0015](adr/0015-trusted-records-and-release-rules.md)) | A failing detector marks the inspection incomplete; it is never "safe". A record that cannot be read is a deny, or a person's decision where one can stand in for it |
| C. Decide | Decisions about the same operation, about the same payment, and calls with the same idempotency key, wait for each other. Session and approval rows locked; grants, behaviour, the operation hash and earlier calls of the same operation added; the policy evaluated; decision, approval, events and audit entry committed together. An idempotency key is bound only to an allowed call | Nothing runs unless this commit is confirmed: 503 |
| C2. Confirm | For an allowed call that rests on records and can change something: every record is asked for again, the policy decides again with them and with the tenant, the agent, its grants, the tool and the time as they are now, and an earlier answer is not taken twice ([ADR-0027](adr/0027-records-are-of-now.md)). In `authorize_only` mode before the receipt is handed out | Anything that differs, cannot be read or cannot be checked: not sent, `failed`, 409 or 503. The idempotency key and the approval stay free |
| D. Execute | Allowed calls in `execute` mode only, within 60 s of their decision, and within seconds of their confirmation. The connector sends the request with the gateway's credential and a receipt that states the decision and the request | Not sent: `failed`. Sent without a conclusive answer: `unknown`. Both 502 |
| D2. Settle | As soon as the resource answers, before its content is touched, the outcome is committed: `executed` (2xx), `rejected` (3xx, 4xx), `failed` (certainly no effect) or `unknown` (5xx, a timeout or a broken connection), with the HTTP status, the SHA-256 of the answer and an audit entry. A 401 or 403, and an unknown outcome, also raise an event | Tried up to four times. If all fail, the agent is told the status without the answer, and the process records the outcome as soon as the database takes it ([ADR-0018](adr/0018-connections-fail-and-outcomes-are-kept.md)). If it stops before that, the call becomes `unknown` within about five minutes |
| E. Record | The answer is scanned, credentials and policy-listed types redacted, high-risk content quarantined, and session labels raised. In an answer from a memory store, the origin label of every entry is checked first ([ADR-0016](adr/0016-memory-carries-its-provenance.md)). A refusal other than 401 or 403 is inspected the same way | If inspection fails, the answer is withheld: the agent is told the call ran, without it (`output_withheld`) |

In `authorize_only` mode the gateway executes nothing: it returns a signed receipt, and the
agent's own runtime calls the resource, which verifies the receipt. Receipts are Ed25519
signatures that expire after at most 120 seconds; the public key is at
`GET /v1/gateway/receipt-keys`. A receipt states the whole decision (tenant, agent, user, tool,
resource, arguments, policy version, approval) and, for a call that the gateway sends, the whole
request (service, method, target, body, idempotency key), so the resource can check what it is
about to do without trusting anything else in the request
([ADR-0013](adr/0013-receipts-state-the-whole-decision.md)).

### When nobody knows whether a call ran

A request that was sent and not answered conclusively may have had its effect. Such a call is
`unknown`: it is never sent again, its idempotency key and approval stay used, and the same
operation is refused for every agent until the call is settled
([ADR-0014](adr/0014-unknown-outcomes-are-reconciled.md)).

```mermaid
stateDiagram-v2
  [*] --> executing: allowed, decision committed
  executing --> executed: 2xx
  executing --> rejected: 3xx or 4xx
  executing --> failed: never sent, so certainly no effect
  executing --> unknown: sent without a conclusive answer, or no outcome recorded for 5 minutes
  unknown --> executed: the resource's records show it
  unknown --> failed: the records do not, and the request can no longer arrive (210 s)
```

Calls are settled by the gateway's own question to the resource, where the tool declares one
(`outcome_lookup`; it carries a receipt that authorizes nothing else), or by an analyst who
compares the call with the resource's books and says so in the console. Once an operation ran, the
same operation within the next hour needs a person, who sees the earlier calls. The gateway
promises that it sends an operation at most once, not that it runs exactly once: a resource can
still perform one request twice if the network delivers it twice, unless it checks the receipt or
the idempotency key (RR-25).

## When something fails

Sensitive operations fail closed, whatever is missing. Ordinary work stops only for what a decision
needs. The evaluation breaks each of these on purpose
([evaluation.md](evaluation.md#59-connections-that-break)).

| What fails | What stops | What goes on | What is made up for later |
|---|---|---|---|
| PostgreSQL | Every decision, so every tool call and prompt: `503`, after a time limit if it is silent. Nothing is sent | `/healthz` | Outcomes that a process already knew are recorded by that process. A vanished process holds up others for 10 seconds at most |
| Valkey or Redis | Nothing | Rate limits count per process. A server that does not answer costs one call half a second every 5 seconds | |
| A system of record (`facts`) | The calls whose rules need the record. The payment provider, or a company's own record service: denied with `facts_unavailable`. The support desk, the CRM or the financial authority: a person decides (`records_unconfirmed`). Between the decision and the sending, any of them: not sent | All others | |
| The protected resource | The call: `failed` when it certainly had no effect, otherwise `unknown`, which also blocks the same operation | Everything else | The gateway asks the resource what happened, where the tool says how; otherwise a person does |
| A detector | Every operation with a side effect waits for a person, or is refused | Reads, marked untrusted | |
| Only a trained classifier that the policy names as advisory | Sensitive operations wait for a person ([ADR-0004](adr/0004-monotonic-risk-escalation.md)) | Ordinary writes, reads and prompts, with everything read counted as untrusted | |
| Inspecting an answer | The agent does not get the answer (`output_withheld`) | The call is on record as executed | |
| The incident response | Nothing. No agent is contained and no incident is opened while it fails | Decisions | The events wait in the outbox and are delivered with growing pauses, up to 15 minutes |
| A webhook receiver | Nothing | Incidents are opened | Notifications wait up to three days |
| Every background worker | Nothing at once | Decisions | Missed events, notifications and unknown outcomes wait. `HoneybeeBackgroundJobStopped` fires |

## How a decision is made

The engine checks seven layers in order. A deny ends the evaluation, and reasons to require
approval accumulate ([policy-language.md](policy-language.md#how-a-decision-is-made)):

| Layer | Checks |
|---|---|
| 0. Identity | Tenant active, kill switch off, agent active |
| 1. Tool | Registered, not a decoy, enabled, arguments valid against the tool's schema |
| 2. Capability | An agent role or an unexpired, unrevoked grant covers the tool and the resource. Nothing is allowed by default |
| 3. Delegation | A user-context token, when present or required, is valid, and the user holds the permission the tool requires |
| 4. Records and rules | A record that the tool names has been read. Every matching tenant rule is evaluated, comparing the call with that record where it says so, and any deny wins. A condition that cannot be evaluated makes deny and approval rules apply. Rules attach obligations and can lift two of the holds of layer 5, but never grant access |
| 5. Risk, flow, operation | An idempotency key where the tool needs one, the same operation in doubt or done shortly before, risk thresholds, incomplete inspection, the information-flow rule, sensitive writes that no record confirms, privileged writes, irreversible operations, restricted mode |
| 6. Approval | When approval is required, a valid approval for this exact operation, by as many people as the policy asks for and for the same state of the record, allows the call once. Any other approval is a deny |

The operation hash is a SHA-256 over the canonical tenant, agent, user, tool, tool definition
hash and arguments. An approval for one operation can never authorize another.

## Approvals

```mermaid
stateDiagram-v2
  [*] --> pending: policy returns require_approval
  pending --> pending: one of several people approves
  pending --> approved: as many people as the policy asks for have approved
  pending --> denied: a person denies
  pending --> expired: approval_ttl_seconds pass (default 900)
  pending --> cancelled: cancelled, agent suspended, kill switch engaged or the record behind it changed
  approved --> consumed: the identical operation is resubmitted, re-evaluated and allowed
  approved --> cancelled: cancelled by a person
  approved --> [*]: execution window passes (default 600 s)
  consumed --> [*]
  denied --> [*]
  expired --> [*]
  cancelled --> [*]
```

- Approving executes nothing. The agent resubmits the same operation with the approval id,
  and the policy engine evaluates it again with current facts. A deny at that point still
  wins.
- Consumption is atomic and single use. A changed argument, user or tool definition changes
  the operation hash and is refused.
- The user on whose behalf the agent acts cannot approve the request, unless the policy
  explicitly allows self-approval. Each agent has a cap on pending approvals.
- A policy can ask for up to five different people
  ([ADR-0017](adr/0017-approval-by-several-people.md)). One denial ends it.
- An approval is for the record that the approver saw. If the system of record says something else
  when the call runs, the approval is void and the operation is decided anew.
- The dashboard shows the operation (tool, arguments, operation hash) apart from the agent's
  justification, which is framed as untrusted ([dashboard.md](dashboard.md)).

## Sessions and information flow

Every call belongs to an agent session, and the session's labels only ever rise
([ADR-0006](adr/0006-session-information-flow-labels.md)):

- `untrusted_content` is set when a call to a tool marked `ingests_untrusted` is allowed, and
  when an output could not be fully inspected;
- `injection_observed` is set when an injection finding of medium severity or above is seen,
  in a call's arguments or in an output;
- `max_classification` is the highest data classification the session has read.

Either label taints the session. A tainted session that has read data at or above
`untrusted_egress_min_classification` (default `confidential`, counting the egress tool's own
classification) cannot call an egress tool without approval; with `untrusted_egress_action`
set to `deny`, the call is refused. This stops the usual indirect-injection exfiltration chain
without relying on detection.

One release exists, and a tenant has to write it: when a trusted record says that the recipient may
have everything sensitive that the session has read, and the text leads its reader nowhere else, a
rule can let the call through ([ADR-0015](adr/0015-trusted-records-and-release-rules.md)). For that,
the gateway notes per session from which resources sensitive data was read.

A tainted session cannot write to long-term memory as if nothing had happened, whatever it has
read. Memory outlives the session, so a planted note would otherwise reach later sessions, which
carry no label. A tool of category `memory_write` is held or refused
(`untrusted_memory_write_action`), or, where the store keeps the gateway's labels, written and
marked as untrusted for every later reader
([ADR-0016](adr/0016-memory-carries-its-provenance.md)). Writes that are followed later without
question, such as standing instructions, are refused in a tainted session and need a person in any
other.

An agent's runtime names its sessions, so a compromised one could shed all this by opening a new
session. For a time window (`label_carryover_minutes`, default 60) Honeybee therefore counts
what an agent took in through one session in its other sessions too. A session named by a signed
user token is judged on its own: the customer's backend opened it, not the agent
([policy-language.md](policy-language.md#information-flow-across-sessions)).

Labels live in PostgreSQL, so losing Valkey does not reset them.

## Events, incidents and response

Security events are written in the same transaction as the decision that raised them, together
with an outbox row for each. They reach the consumers only after that transaction commits, and
until every consumer has handled them ([ADR-0007](adr/0007-post-commit-event-bus.md)).

```mermaid
flowchart LR
  SRC["Gateway · LLM proxy · sign-in ·<br/>admin API · response engine · CLI"]
  DB[("security_events + event_outbox<br/>(same transaction)")]
  BUS["Event bus<br/>right after commit,<br/>outbox worker retries"]
  RE["Response engine<br/>tenant response rules"]
  WH["Webhook notifications<br/>rows, sent and signed by a worker"]
  DC["Deception module<br/>(when enabled)"]
  ACT["Incident · restrict · revoke grants ·<br/>suspension proposal · suspend (circuit breaker)"]
  EXP["Export API<br/>JSON lines, CEF"]
  SIEM["SIEM, SOC"]

  SRC --> DB --> BUS
  BUS --> RE --> ACT
  BUS --> WH --> SIEM
  BUS --> DC
  DB --> EXP --> SIEM
```

- Rules match on severity, category, event type and detector, and their actions are graduated:
  `create_incident`, `notify`, `restrict_agent`, `revoke_grants`, `propose_suspension`,
  `suspend_agent` ([policy-language.md](policy-language.md#response-rules)).
- By default, high and critical events open incidents, and deception triggers restrict the
  agent and notify. Nothing suspends automatically by default.
- Automatic suspension has a circuit breaker: beyond 3 in 60 minutes, suspensions become
  proposals and a high alert is raised, so planted content cannot switch off every agent.
- Events of type `response_action` never trigger rules.
- Delivery is at least once (RR-11). Right after the commit, the bus runs every consumer and
  the rows of the events they all handled are deleted. A worker in each API process delivers
  the rest again, 30 seconds doubled per attempt up to 15 minutes: after a crash, a failing
  consumer, or an event from the operator CLI. It sends each event only to the consumers that
  have not handled it.
- Every consumer claims each event in the transaction that applies its effects, so a second
  delivery changes nothing. For webhooks the effect is a row per notification. The response
  engine writes the notifications about an incident together with the incident. A worker in each
  API process sends the rows, at least once each, until the receiver takes them or three days
  have passed.

## LLM proxy

`POST /v1/llm/chat` forwards chat requests to OpenAI, Anthropic, Gemini, an OpenAI-compatible
local server or a mock ([ADR-0009](adr/0009-llm-proxy-and-mcp-endpoint.md)). It is off
until the tenant policy enables it.

```mermaid
flowchart TB
  R["Request (key scope llm:proxy)"] --> RL["Rate limit (llm- buckets)"]
  RL --> L["A. Load tenant, agent, policy, session"]
  L --> I["B. Redact credentials and policy types; scan every message"]
  I --> D["C. Deterministic checks (policy llm section),<br/>budget reservation, request row, events, audit: committed"]
  D -->|refused| X["403 / 413 / 422 / 429 / 503"]
  D -->|allowed| P["D. Provider call under a deadline"]
  P --> S["E. Scan the completion: quarantine or redact;<br/>settle tokens and cost; taint the session if injection was seen"]
  S --> OK["200"]
```

The checks run in a fixed order, and the first that fails decides: tenant and agent status,
kill switch, proxy enabled, agent role, model allowlist, caps, the provider's classification
ceiling, provider configured, complete inspection, prompt risk. The proxy stores only SHA-256
digests of the forwarded prompt and of the completion, never their text.

## MCP endpoint

`POST /v1/mcp` speaks the Model Context Protocol over Streamable HTTP with JSON responses
(`initialize`, `ping`, `tools/list`, `tools/call`; versions 2025-11-25, 2025-06-18 and
2025-03-26). It adds no tools and no shortcut:

- `tools/list` returns exactly the gateway's tools for that agent;
- `tools/call` runs the tool-call pipeline above, with approvals passed as
  `_meta["honeybee/approval_id"]`;
- session ids are HMAC-bound to the agent they were issued to, and one MCP session is one
  information-flow session;
- requests with an `Origin` header are refused unless the operator allowlisted it.

## Deception module

The module is optional and off by default ([ADR-0008](adr/0008-optional-isolated-deception-module.md)):

- the core loads it by name through `honeybee/plugins.py` and never imports it, and a test
  fails if any other core module does;
- it imports no network, connector, egress, webhook or key-management code, and a static test
  checks this;
- decoy values come from a CSPRNG inside the module, and administrators cannot supply them, so
  no real credential or customer data can end up in a decoy;
- honeytokens are stored as keyed hashes under their own key, with a six-character hint, and
  never appear in events, audit entries or notifications;
- decoy tools never execute. A call is refused as an ordinary `no_capability` and raises a
  critical event, so the agent cannot tell bait from a forbidden tool.

Nothing in the module reaches outside the platform. Its only effects are events, and through
them the tenant's own response rules.

## Data and tenancy

All state lives in PostgreSQL ([database.md](database.md)):

- every tenant-owned table has row-level security, enabled and forced;
- the application role cannot bypass it, and the tenant is set per transaction from the
  authenticated credential ([ADR-0003](adr/0003-postgres-row-level-security.md));
- sign-in lookups run as a separate role through `SECURITY DEFINER` functions;
- the audit log is an HMAC chain per tenant, with its key outside the database, and the
  application role can only insert and read it
  ([ADR-0005](adr/0005-tamper-evident-audit-chain.md));
- each tenant sets how long records are kept, and `honeybee prune`, which the service `retention` runs
  every day as the schema owner, deletes older ones, checkpointing the audit chain first
  ([Retention](database.md#retention));
- backups are encrypted for a key that is not on the server, and signed. A restore goes into a database of
  its own, is checked, and comes back with every agent stopped until a person has compared what is missing
  ([ADR-0024](adr/0024-a-backup-is-a-program-that-runs-as-superuser.md), [recovery.md](recovery.md)).

Valkey holds only rate-limit counters. Losing it loses no security state.

## Deployment

The reference deployment is one Docker host with Compose ([deployment.md](deployment.md)).
The networks enforce SA-1: agents reach only the gateway, and only the gateway reaches the
protected resources.

```mermaid
flowchart LR
  subgraph host["One host"]
    AG["Your agents"]
    GW["api-gateway<br/>HTTPS 8000"]
    ADM["api-admin"]
    DSH["dashboard<br/>3000"]
    PG[("postgres")]
    VK[("valkey")]
    RS["Protected resources"]
    OBS["prometheus · grafana · jaeger<br/>(overlay)"]
  end
  OP["Operator browser"] -- "127.0.0.1" --> DSH
  AG -- "agents · TLS" --> GW
  GW -- "resources · TLS + receipt" --> RS
  DSH -- "admin" --> ADM
  GW -- "data" --> PG
  GW -- "data" --> VK
  ADM -- "data" --> PG
  OBS -- "telemetry" --> GW
  OBS -- "telemetry" --> ADM
  GW -- "egress" --> EXT["LLM providers ·<br/>webhook receivers"]
  ADM -- "egress" --> EXT
```

- `api-gateway` and `api-admin` run the same image with different API surfaces
  (`HONEYBEE_API_SURFACE`). The admin API has no published port: only the dashboard reaches
  it.
- Every network except `egress` and the two edge networks is internal. Each container runs
  unprivileged, without capabilities, with a read-only root file system and resource limits,
  and gets only the secret files it lists.
- `update.sh` takes the deployment to another version, waits until that is healthy, and otherwise goes back
  by itself. An older version can work with a newer schema of the same generation, so the data stays as it is
  ([recovery.md](recovery.md#updating-and-going-back)).
- One host means no failover (RR-33). That a second copy of the gateway and a second database server can take over
  was tested without containers ([pilot-readiness.md](pilot-readiness.md#high-availability)). Production needs replicated PostgreSQL and network
  policies across hosts; Kubernetes manifests are on the [roadmap](roadmap.md).

## Observability

Metrics, traces and logs carry identifiers, decisions, reason codes and counts, never prompts,
arguments or outputs. The details are in [observability.md](observability.md):

- `/metrics` needs a token;
- incoming trace context is ignored unless trusted;
- 30 alert rules have `promtool` tests, both firing and silent.

## Technology

| Layer | Choice | Why |
|---|---|---|
| API | Python 3.12+, FastAPI, Pydantic, SQLAlchemy (async), asyncpg | Typed request models; one process serves the gateway or the admin surface |
| Policy engine | Embedded, pure Python | Deterministic, testable with property tests, no sidecar hop; an OPA sidecar was considered ([ADR-0001](adr/0001-embedded-deterministic-policy-engine.md)) |
| State | PostgreSQL 16 | Row-level security, transactions for write-ahead decisions |
| Counters | Valkey 8.1 (Redis protocol, BSD-3-Clause) | Rate limits only; the client is `redis-py` |
| Dashboard | Next.js, TypeScript, Tailwind | Server-side proxy to the admin API, nonce CSP |
| Deployment | Docker, Compose, GitHub Actions | Images pinned by digest, CI without third-party actions |
| Telemetry | OpenTelemetry, Prometheus, Grafana, Jaeger | Optional overlay |

Licences of the runtime dependencies and images are listed in
[dependencies.md](dependencies.md) and [deployment.md](deployment.md#image-licences).

## Design records

| ADR | Decision | Status |
|---|---|---|
| [ADR-0001](adr/0001-embedded-deterministic-policy-engine.md) | Embedded deterministic policy engine instead of an OPA sidecar | Accepted |
| [ADR-0002](adr/0002-gateway-executes-tool-calls.md) | The gateway executes tool calls (credential brokering) | Accepted, amended in H1 and P1 |
| [ADR-0003](adr/0003-postgres-row-level-security.md) | PostgreSQL row-level security for tenant isolation | Accepted |
| [ADR-0004](adr/0004-monotonic-risk-escalation.md) | Detection may only escalate authorization decisions | Accepted, amended in M9 |
| [ADR-0005](adr/0005-tamper-evident-audit-chain.md) | Tamper-evident audit log via a per-tenant HMAC chain | Accepted, amended in M11 and H2 |
| [ADR-0006](adr/0006-session-information-flow-labels.md) | Session information-flow labels | Accepted, amended in M11, H2, H3 and P2 |
| [ADR-0007](adr/0007-post-commit-event-bus.md) | Post-commit event bus and synchronous automated response | Accepted, amended in H2 (transactional outbox) |
| [ADR-0008](adr/0008-optional-isolated-deception-module.md) | Deception as an optional, isolated module | Accepted |
| [ADR-0009](adr/0009-llm-proxy-and-mcp-endpoint.md) | Provider-independent LLM proxy and MCP endpoint | Accepted |
| [ADR-0010](adr/0010-totp-second-factor.md) | TOTP second factor for dashboard sign-in | Accepted |
| [ADR-0011](adr/0011-outcome-before-answer-and-idempotency-keys.md) | Record a tool call's outcome before inspecting the answer, and idempotency keys for retries | Accepted, amended in P1 |
| [ADR-0012](adr/0012-temporary-passwords.md) | A password that someone else chose is temporary | Accepted |
| [ADR-0013](adr/0013-receipts-state-the-whole-decision.md) | Receipts state the whole decision, and the resource checks all of it | Accepted |
| [ADR-0014](adr/0014-unknown-outcomes-are-reconciled.md) | Unknown outcomes are reconciled, and the same operation is not repeated | Accepted |
| [ADR-0015](adr/0015-trusted-records-and-release-rules.md) | Sensitive writes need a trusted record or a person | Accepted |
| [ADR-0016](adr/0016-memory-carries-its-provenance.md) | Memory carries its provenance | Accepted |
| [ADR-0017](adr/0017-approval-by-several-people.md) | Approval by several people | Accepted |
| [ADR-0018](adr/0018-connections-fail-and-outcomes-are-kept.md) | Every wait ends, and a process records later what it knows | Accepted |
| [ADR-0019](adr/0019-evidence-from-several-systems.md) | An operation rests on evidence from several systems | Accepted |
| [ADR-0020](adr/0020-copies-share-the-memory-of-used-receipts.md) | Copies of a protected service share one memory of used receipts | Accepted |
| [ADR-0021](adr/0021-stores-are-verified-or-not-used.md) | PostgreSQL and Valkey show who they are, or are not used | Accepted |
| [ADR-0022](adr/0022-agents-prove-who-they-are.md) | An agent can prove who it is without a stored secret | Accepted |
| [ADR-0023](adr/0023-people-sign-in-at-their-company.md) | People can sign in at their company's identity provider | Accepted |
| [ADR-0024](adr/0024-a-backup-is-a-program-that-runs-as-superuser.md) | A backup is a program that runs as superuser | Accepted |
| [ADR-0025](adr/0025-the-python-in-the-api-image.md) | The Python in the API image | Proposed |
| [ADR-0026](adr/0026-only-finance-authorizes.md) | Only the company's financial authority authorizes | Accepted |
| [ADR-0027](adr/0027-records-are-of-now.md) | Records are of now, and are read again before anything is sent | Accepted |
| [ADR-0028](adr/0028-shadow-evaluations-know-no-names.md) | A shadow evaluation knows no names and has nothing to act with | Accepted |
| [ADR-0029](adr/0029-the-audit-key-can-be-changed.md) | The audit key can be changed, and every trail is verified each day | Accepted |
