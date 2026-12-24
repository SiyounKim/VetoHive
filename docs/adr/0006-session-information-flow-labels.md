# ADR-0006: Session information-flow labels

**Status:** Accepted · **Date:** 2026-12-14 · **Amended:** 2026-12-16 (M11), 2026-12-22 (H2f, H3a),
2026-12-24 (P2)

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

## Amendment, 2026-12-22 (H3a): labels outlive the session that raised them

The labels belonged to one session, and an agent names its sessions. An agent whose own code is
compromised (A2) could read a planted document in one session and act in the next, which started
clean. So could an orchestrator that keeps the model's context across sessions (RR-5).

**Decision.** For each agent Honeybee also notes when it last took in untrusted content, an
injection, and data of each classification, in any of its sessions (`agent_exposures`). For
`label_carryover_minutes` after that (default 60, at most a week, 0 turns it off) they count in
the agent's other sessions as if they were those sessions' own. That holds for the egress and
memory rules, for conditions on `session.labels` and `session.max_classification`, for the
detectors, and for the LLM proxy's `provider_max_classification`.

- **Labels and classifications both carry over.** The egress rule needs taint and confidential
  data. Splitting the two over different sessions must not help.
- **A session named by a signed user token is judged on its own.** The customer's backend opened
  it, not the agent, and one user's document should not hold another user's e-mail. What such a
  session takes in still counts in the sessions the agent names. A tenant that wants the rule
  there too sets `label_carryover_signed_sessions`.
- **It counts, but it is not copied.** Writing it into the other session's labels would pass it on
  from session to session without end.
- **It is noted when the session's labels are raised:** in the transaction that allows the call,
  before the tool runs, and again after the output was inspected, before the agent gets the
  answer. No later call whose content can depend on what was read sees an older state.
- **Times are rounded up to the minute.** A busy agent then writes its row at most once a minute
  per kind, and the window lasts up to a minute longer, never shorter.
- **Policies written before H3a get the default**
  ([deployment.md](../deployment.md#updating-a-deployment)).

**Alternatives.**

- *Require a signed session on every call.* The strongest answer, but agents that work without a
  user have no token today, and every existing integration would break. A deployment can still
  sign all its sessions.
- *Keep the labels on the agent for good.* Simplest and strictest. An agent that once read an
  outside document would then need a person for every later mail. Approvals would become routine,
  which is how reviewers learn to wave them through (RR-9).
- *Let only the gateway issue session ids.* The agent could still ask for a new one at any time.
- *Compare what is sent with what was read.* Paraphrasing or encoding defeats it. That is
  detection, which may add to a rule but not replace it (ADR-0004).

**Consequences.**

- An agent that names its own sessions and serves one conversation after another is held in all
  of them for an hour once one has read untrusted content and confidential data. Signing the
  session ids is the remedy: each conversation is then judged on its own.
- The window bounds what changing sessions gains; it does not remove it. An attacker who waits
  it out acts in a clean session. So does one that moves between signed sessions whose tokens
  the agent holds at that moment, or that controls a second agent on the same host (RR-5).
- Whoever can put content in front of an agent can have its unsigned sessions held, and so cost
  the reviewers time (RR-9). Before, that was limited to the session that read it.

## Amendment, 2026-12-24 (P2): what the labels are compared with

The rules treated all data and all memory alike. A reply that gave a customer their own data was held
like one that gave it to a stranger, and a shopping note like a standing instruction.

**Decision.**

- **Whose data.** A session now also notes from which resources it read data, each with its
  classification (`agent_sessions.resources`, at most 64). A `release` rule can lift the egress hold
  when a trusted record says that the recipient may have all of it
  ([ADR-0015](0015-trusted-records-and-release-rules.md)). What carries over from other sessions has
  no name there, so nothing is released for a session it counts in.
- **Memory with labels.** `untrusted_memory_write_action: label` lets an ordinary note be written, marked
  untrusted for every later reader ([ADR-0016](0016-memory-carries-its-provenance.md)). The default is
  unchanged.
- **A third sink: privileged writes.** What a tool marked `privileged`, or of category `identity`, writes
  is trusted or followed later. In a session with a taint label it is denied
  (`untrusted_privileged_write_action`, `deny` or `require_approval`).

The holds themselves did not become weaker: without a release rule, a session is held exactly as before.

## Amendment, 2026-12-24 (P4): texts of the LLM proxy that could not be inspected

A prompt that was forwarded, or a completion, although a detector failed on it, gives the session the
`untrusted_content` label, as a tool's output does. Before, such a completion came back without any mark
(RR-27). A completion that was inspected still adds no label of its own unless an injection is found in it:
what a model says rests on what it was given, and that is where the labels come from.
