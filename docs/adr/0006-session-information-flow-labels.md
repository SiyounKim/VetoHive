# ADR-0006: Session information-flow labels

**Status:** Accepted · **Date:** 2026-12-14 · **Amended:** 2026-12-16 (M11), 2026-12-22 (H2f)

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

## Amendment, 2026-12-22 (H2f): long-term memory is a second sink

The rule guarded one way out of a tainted session: egress. Memory is another. A note written
there outlives the session and its labels, and later sessions read it back with no label at
all, so neither the egress rule nor the taint applies to what it makes the agent do. Until
H2f only the memory detector stood in the way. In the M9 evaluation it missed 46.1% of the
planted texts ([evaluation.md](../evaluation.md#7-what-the-evaluation-found-in-honeybee-itself),
finding 7; RR-28).

**Decision.** In a session that carries either taint label, a call to a tool of category
`memory_write` requires approval, or is refused (`untrusted_memory_write_action`, default
`require_approval`). The reason code is `untrusted_memory_write`.

- **No classification threshold.** The harm is what the text makes a later session do, not
  what it discloses.
- **The text is not looked at.** A note that no detector recognizes is held like any other.
  The memory detector still raises the risk of instruction-like text, in any session.
- **Policies written before H2f get the default.** A deployment whose agents write memory
  after reading documents, and that accepts the risk, has to say `allow`
  ([deployment.md](../deployment.md#updating-a-deployment)).

**Alternatives.**

- *Store the text with its provenance and keep it out of later prompts.* Honeybee does not
  own the memory store and cannot enforce what it returns or what an agent does with a label.
- *Taint every session that reads memory.* Possible today for one tool: mark the tool that
  reads memory `ingests_untrusted`. That is the right setting for a memory that anything other
  than the gateway writes to. As a default it would taint nearly every session of an agent
  with memory, and hold most of its egress.
- *A new flag on the tool, like `egress`.* The category already exists, the memory detector
  uses it, and it is part of the tool's definition hash. A flag would start out false on
  every tool already registered.

**Consequences.**

- An agent that reads documents and keeps notes about them needs a person for each note, or a
  second agent or session whose input is trusted.
- Measured on M9's traces ([evaluation.md](../evaluation.md#62-action-level-what-a-hijacked-agent-gets-done),
  "After H2f"): no planted text was written, where 46.1% had been. No benign note was written
  without a person either, and the share of all benign workflows that complete without one fell
  from 46.5% to 31.7%.
- The rule depends on the tool's category. A memory tool registered under another category is
  not covered (RR-4). Like the egress rule, it relies on honest session ids (SA-4).
- An approved note is trusted from then on. The reviewer sees its exact text, and the approval
  covers only that text, once.
