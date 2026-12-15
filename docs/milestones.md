# Milestones and recorded test runs

Every number here comes from running the full backend suite (`uv run pytest -q`, unit tests
plus integration tests against PostgreSQL 16 and Redis) at the named commit. Counts for M1–M3
were re-run on 2026-12-15 in clean worktrees of those commits; M4 and M5 were run when the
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
| M5 | this commit | Event bus, automated response and incidents, signed webhooks, shared egress guard, deception module | 440 passed |

Static checks at M5: `ruff check` and `ruff format --check` clean, `mypy --strict` clean
(74 source files), `bandit -ll` no findings.

## M5 contents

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
