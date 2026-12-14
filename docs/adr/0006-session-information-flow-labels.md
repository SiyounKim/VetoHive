# ADR-0006: Session information-flow labels

**Status:** Accepted · **Date:** 2026-12-14

## Decision
Each agent session carries monotonic labels stored in PostgreSQL (not Redis, so security state
cannot be lost on cache eviction):
- `untrusted_content`: set when a tool with `ingests_untrusted = true` returns output, or when
  injection is detected in any tool output.
- `max_classification`: the highest `data_classification` of tools executed in the session.

Built-in rule (configurable `untrusted_egress_action`): if a session has `untrusted_content` and
`max_classification ≥ confidential`, any tool with `egress = true` requires approval (or is
denied). Labels only ever increase within a session.

## Consequences
- Blocks the canonical indirect-injection exfiltration chain without relying on detection.
- Relies on honest session IDs (assumption SA-4). Against a compromised runtime (A2) this
  control degrades; agent-level controls remain.
