# Milestones and recorded test runs

Every number here comes from running the full backend suite (`uv run pytest -q`, unit tests
plus integration tests against PostgreSQL 16 and Redis) at the named commit. Counts for M1–M3
were re-run on 2026-12-15 in clean worktrees of those commits; M4 to M7 were run when the
milestone was completed. Nothing here is a benchmark: latency and detection-quality numbers
belong to the evaluation ([evaluation.md](evaluation.md)) and are reported only from real
runs.

| Milestone | Commit | Scope | Tests |
|---|---|---|---|
| M0 | `0de02f3` | Security design review, STRIDE threat model, requirements, ADR-0001..0006 | n/a (documents) |
| M1 | `e2b54ea` | Configuration, schema and migrations, PostgreSQL row-level security, security primitives | 36 passed |
| M2 | `b5254f3` | Deterministic layered policy engine, property-based invariants | 140 passed |
| M3 | `1925629` | Hybrid detection: injection rules, DLP, statistics, anomaly, memory, optional LLM classifier | 308 passed |
| M4 | `4633320` | Gateway pipeline, approvals, audit chain, events, rate limits, admin API | 386 passed |
| M5 | `43e218b` | Event bus, automated response and incidents, signed webhooks, shared egress guard, deception module | 440 passed |
| M6 | `7467c13` | Provider-independent LLM proxy, MCP endpoint, full-length scanning | 552 passed |
| M7 | this commit | Enterprise demo: synthetic protected services with receipt verification, tenant seed, attack scenario | 573 passed |

## M7 contents

Static checks: `ruff check` and `ruff format --check` clean, `mypy --strict` clean (87
source files, now including the `honeybee_demo` package), `bandit -ll` no findings. No
platform code changed in this milestone.

- **Protected services** (SR-32): a synthetic CRM, document store, e-mail outbox, payments
  and agent memory (`python -m honeybee_demo services`). Each call needs the gateway-held
  service credential and a fresh, single-use decision receipt for that tool, tool call and
  agent, optionally pinned to the tenant. Side effects stay in memory; data is fictitious.
- **Seed**: configures a provisioned tenant through the admin API. It creates a SOC
  analyst, the tool registry with HTTP connectors, the policy, four agents with keys, the
  delegation secret and the decoys.
- **Scenario**: 22 checks covering AC-01 to AC-08, AC-11 and AC-12, and SR-09, SR-11, SR-13,
  SR-23 and SR-31. The final check is the outcome in the services themselves.
- **Recorded runs** ([demo-scenario.md](demo-scenario.md)): 22 of 22 as expected, in-process
  and as separate processes over HTTP (uvicorn, PostgreSQL, Redis).
- **Threat model**: T19 now names its verification. New: T58 (receipt replay at a resource),
  T59 (cross-tenant receipts), RR-21 (per-process replay memory, unpinned tenants).
- **Fixes found while building and testing**:
  - The verifier skipped the tool-call and agent checks when the gateway's headers were
    absent. Missing headers now count as a mismatch.
  - The verifier accepted receipts for any tenant. It can now pin one.

## M6 contents

Static checks: `ruff check` and `ruff format --check` clean, `mypy --strict` clean (80
source files), `bandit -ll` no findings.

- **LLM proxy** ([ADR-0009](adr/0009-llm-proxy-and-mcp-endpoint.md), SR-29): `POST
  /v1/llm/chat` with adapters for OpenAI, Anthropic (official SDK), Gemini, OpenAI-compatible
  local servers and a mock; an opt-in `llm` policy section; redaction, scanning, quarantine,
  per-provider classification ceilings, token budgets per agent and per tenant, cost
  accounting; only digests stored. Admin log: `GET /v1/admin/llm-requests`.
- **MCP endpoint** (SR-31): `POST /v1/mcp` (Streamable HTTP, JSON responses) with
  `initialize`, `ping`, `tools/list` and `tools/call` over the gateway pipeline.
- **Full-length scanning** (SR-30): detection and redaction no longer stop at the detector
  window.
- **Fixes found while building and testing**:
  - Padding past 50,000 characters hid content from detection and redaction. So did more
    than 10,000 short strings within the 50,000.
  - A remote-image exfiltration link in a completion rated only medium, below the default
    quarantine threshold.
  - Timeouts were retried: the Anthropic SDK did this internally, the other adapters
    explicitly. A provider may bill a timed-out attempt, and the budget recorded only the
    retry.
  - Adding the defaulted `llm` policy section would have changed the re-derived hash of
    every stored policy. Every existing tenant would then have failed closed to deny-all.
  - The tool-call log did not expose the session id.

Not verified: the adapters against the live provider APIs (no keys were available). They are
tested against mocked transports only.

## M5 contents

Static checks: `ruff check` and `ruff format --check` clean, `mypy --strict` clean (74
source files), `bandit -ll` no findings.

- **Event bus** ([ADR-0007](adr/0007-post-commit-event-bus.md)): events reach consumers only
  after their transaction commits; consumer failures are isolated.
- **Automated response** (SR-25): policy `response_rules` with built-in defaults
  (`incident-on-high`, `deception-contain`); actions `create_incident`, `notify`,
  `restrict_agent`, `revoke_grants`, `propose_suspension`, `suspend_agent`; circuit breaker
  for automatic suspensions; suspensions cancel the agent's pending approvals; the kill switch
  cancels all of the tenant's pending approvals.
- **Incidents API**: list, detail (timeline, events, actions), status workflow with a terminal
  `closed` state, notes, decisions on proposed actions.
- **Webhooks** (SR-26): signed deliveries, background worker, bounded retries, destination
  checks at creation and at every delivery through the shared egress guard.
- **Deception module** ([ADR-0008](adr/0008-optional-isolated-deception-module.md), SR-27):
  honeytokens, decoy documents and decoy tools; honeytoken detector on every scanned surface;
  trigger bookkeeping; loaded only when enabled.
- **Fixes found while testing**: a conflict target on a partial unique index needed a literal
  predicate; `updated_at` columns now get a Python-side update value so views built after a
  commit never read an expired attribute; verbose agent errors no longer reveal deception
  signals; tool outputs now go through the asynchronous detectors (including the optional LLM
  classifier and module detectors).
