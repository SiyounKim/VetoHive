# ADR-0006: Session information-flow labels

**Status:** Accepted · **Date:** 2026-12-14 · **Amended:** 2026-12-16 (M11)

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

## Amendment, 2026-12-16 (M11): the labels as implemented

The M11 documentation review compared this record with the code (`honeybee/policy/engine.py`,
`honeybee/gateway/service.py`). The decision stands; the details differ:

- A detected injection sets its own label, `injection_observed`, instead of
  `untrusted_content`. It is set for an injection finding of medium severity or above, in a
  call's arguments as well as in an output. The rule treats either label as taint.
- `untrusted_content` is also set when an output could not be fully inspected (ADR-0004,
  M9 amendment), and it is set when a call to an `ingests_untrusted` tool is allowed, before
  the tool runs.
- The threshold is configurable: `untrusted_egress_min_classification`, default
  `confidential`. It is compared with the higher of the session's `max_classification` and
  the egress tool's own classification.
