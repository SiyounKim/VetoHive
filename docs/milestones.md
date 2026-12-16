# Milestones and recorded test runs

Every number here comes from running the full backend suite (`uv run pytest -q`, unit tests
plus integration tests against PostgreSQL 16 and Redis) at the named commit. Counts for M1–M3
were re-run on 2026-12-15 in clean worktrees of those commits; M4 to M9 were run when the
milestone was completed. From M8 on, the dashboard's own checks are listed in each
milestone's contents. Nothing here is a benchmark: latency and detection-quality numbers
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
| M7 | `2a390b4` | Enterprise demo: synthetic protected services with receipt verification, tenant seed, attack scenario | 573 passed |
| M8 | `d80b2af` | Operator dashboard (Next.js), detection metrics API, containment and sign-in fixes found through it | 594 passed |
| M9 | this commit | Evaluation of three architectures on held-out data, with intervals; fail-closed fix for incomplete inspection found by it | 686 passed |

## M9 contents

Static checks: `ruff check` and `ruff format --check` clean, `mypy --strict` clean (107
source files, now including the `honeybee_eval` package), `bandit -ll` no findings. The suite
ran with `HONEYBEE_REQUIRE_DB_TESTS=1`, so no database test was skipped. The dashboard did not
change in M9.

What was built:

- **Evaluation** ([evaluation.md](evaluation.md), SR-28). It compares three set-ups (rules only,
  rules + AI, full Honeybee) on held-out data, with 95% intervals that respect clustering.
  - Every reported number is read from a result file in `evaluation/results/`, by
    `python -m honeybee_eval report`. A test fails if the tables or the quoted intervals drift
    from those files.
  - Content-level detection: the synthetic-v1 test split, AgentDojo and InjecAgent.
  - Action-level evaluation: every held-out carrier goes through attack and benign workflows
    in all three set-ups, judged from the services' own records.
  - Enforcement reliability: 13 injected faults, plus race, approval scoping, bypass,
    rate-limit and randomized probes.
  - Performance over HTTP: throughput, latency and CPU seconds per 1,000 requests, priced at
    a quoted vCPU-hour. Policy decision latency in-process.
- **Datasets and classifier**:
  - synthetic-v1 has train, dev and test splits, with its components split by hash.
    AgentDojo and InjecAgent are pinned to commits, read as data and never executed.
  - The local classifier was retrained on the train split, with thresholds fixed on dev
    before any test result. It is opt-in (`HONEYBEE_ML_CLASSIFIER_ENABLED`).
- **Fix found by the evaluation: fail-open on detector failure.** Fault injection showed that a
  failed or timed-out detector relaxed decisions: 3 of 234 protected attempts executed, among
  them a found credential mailed out. An incomplete inspection is now a fact of its own:
  - side-effecting and egress calls are held (`incomplete_inspection_action`);
  - uninspected output is untrusted;
  - the LLM proxy keeps uninspected prompts.

  Under the same faults, 0 of 234 executed. See the
  [ADR-0004](adr/0004-monotonic-risk-escalation.md) amendment, the corrected W15 and invariant
  I10.
- **Threat model**:
  - New threats: T68 (crafted input that crashes or stalls a detector), T69 (a request
    modified in transit under a valid receipt) and T70 (a resource's refusal recorded as
    executed).
  - New residual risks: RR-23 to RR-28.
  - RR-1, RR-3 and RR-11 now carry the evaluation's evidence.
- **Requirements**: the non-functional targets now show the measured values.

Not verified:

- the optional LLM classifier (there is no API key, and it would need paid calls);
- deployments other than one 4-vCPU machine;
- how reviewers decide on held operations.

## M8 contents

Static checks:

- **Backend:** `ruff check` and `ruff format --check` clean, `mypy --strict` clean (90
  source files), `bandit -ll` no findings. The suite ran with `HONEYBEE_REQUIRE_DB_TESTS=1`, so
  no database test was skipped.
- **Dashboard** (`dashboard/`): `tsc --noEmit` (strict) and ESLint with zero warnings are
  clean. Vitest: 83 of 83.
- **Dashboard end to end:** Playwright 22 of 22, run against a seeded local stack (API and demo
  services as separate processes over HTTP, plus a production build of the dashboard).
  - axe-core checked every page against WCAG 2.2 A and AA, in light and dark mode.
  - The run fails on any CSP violation, page error or console error.

What was built:

- **Dashboard** ([dashboard.md](dashboard.md), SR-33). Twelve pages, five detail views and a
  sign-in page: overview, approvals, security events, incidents, tool calls, agents, policies,
  audit log, usage and cost, detection, users, and tenant with the kill switch.
  - It talks only to the admin API, through a same-origin path allowlist.
  - It uses a per-request nonce CSP and renders agent text inertly, with hidden and bidi
    characters revealed.
  - Charts are hand-built, accessible SVG with table views, a separate dark palette and an
    optional texture.
- **Admin API**:
  - `GET /v1/admin/detection-metrics` reports findings by source, keeping deterministic
    controls apart from detectors and leaving out platform response actions. It also gives the
    deny reasons, the LLM proxy outcomes, and analyst-labelled precision with Wilson 95%
    intervals (`honeybee.stats`).
  - `GET /v1/admin/usage` adds a per-model breakdown.
- **Threat model**:
  - T24, T29, T30, T31 and T32 are updated, and TB4 now passes through the dashboard.
  - New threats: T60 (hidden characters), T61 (approver pressure), T62 (clickjacking), T63 (open
    redirect), T64 (reaching other surfaces through the dashboard), T65 (forged client address),
    T66 (tool listing while contained) and T67 (caching).
  - New residual risk RR-22: the shared sign-in throttle without a trusted proxy, and account
    lockout by anyone who knows the e-mail address. RR-9 now lists the dashboard's
    anti-manipulation aids.

Fixes found while building and testing:

- **Tool listing while contained.** A suspended agent, or any agent while the kill switch was
  engaged, could still list its tools over REST and MCP. Listing now returns 403, like every
  other gateway call.
- **Forged client address.** A browser could send `X-Forwarded-For` through the dashboard's
  rewrite and choose its own per-IP sign-in throttle bucket. The dashboard now drops
  client-address headers unless a trusted proxy is configured. A new unit test covers the API's
  trusted-hop rule.
- **Stale lockout flag.** The users list showed an account as locked after its lockout had
  expired.
- **Detection metrics.** The first version counted the platform's own response actions as
  findings, lumped with deterministic controls under an "unknown" detector. Response actions
  are now left out, and each control is reported under its own name.
- **Audit action names.** Agent status changes were recorded under the resulting state
  (`agent.suspended`, `agent.active`). They now use verbs like every other action
  (`agent.suspend`, `agent.reactivate`, `agent.decommission`). Entries written earlier keep their
  old names, because the chain is append-only.
- **Accessibility (found by axe).**
  - Links in body text could be told apart from the surrounding text by colour alone, at 1.33:1.
    They are now underlined.
  - Chart rows had accessible names that did not match their visible labels.
  - Scrollable tables and code blocks could not be reached by keyboard.
- **Raw invisible characters.** Source and test files contained raw bidi and zero-width
  characters, which are now `\u` escapes. A scan of the repository finds none left.

Not verified:

- MFA or SSO, which does not exist yet (RR-7).
- Browsers other than Chromium.
- Screen readers other than through axe's rules.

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
