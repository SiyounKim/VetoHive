# ADR-0001: Embedded deterministic policy engine instead of an OPA sidecar

**Status:** Accepted · **Date:** 2026-12-14

## Context
The brief recommends Open Policy Agent "or an equivalent deterministic policy engine". The
engine decides every tool call, so it is on the hot path and is the system's most
security-critical component. Options considered:

| Option | Pros | Cons |
|---|---|---|
| OPA sidecar (Rego) | Mature, general-purpose, CNCF graduated | Extra service and network hop per decision; Rego is hard for SOC/UI-driven editing; obtaining all facts still requires our code; harder to property-test end to end in Python |
| Cedar via Python bindings | Purpose-built for authZ, analyzable | Bindings are third-party; schema model fits RBAC/ABAC but not our session/risk facts without contortion |
| **Embedded engine (pure Python, typed, declarative JSON policy)** | No extra hop (µs decisions); one language; property-based testing of invariants; policy documents are plain JSON that the dashboard can edit and validate | We own the correctness burden |

## Decision
Implement a **pure, side-effect-free** engine: `evaluate(PolicyInput, CompiledPolicy) -> Decision`.
All facts are loaded by the gateway beforehand; the engine performs no I/O and reads no clock
(time is an input). It uses deny-overrides combining, fixed layer ordering and tri-state
conditions. Policies are versioned JSON documents validated by a Pydantic schema with hard
size limits and no regular expressions.

Correctness burden is addressed with: exhaustive unit tests per layer, Hypothesis
property tests for the invariants (deny-by-default, monotonic risk, approval cannot override
deny, suspension always denies, privilege monotonicity, determinism), and a fuzzing-based
reliability measurement in the evaluation.

## Consequences
- A `PolicyBackend` protocol isolates the engine so an OPA/Cedar adapter can be added for
  customers that standardize on them (roadmap); the facts model is backend-neutral.
- Policies can be simulated in-process against hypothetical requests (policy test bench).
