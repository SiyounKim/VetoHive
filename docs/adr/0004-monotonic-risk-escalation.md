# ADR-0004: Detection may only escalate authorization decisions

**Status:** Accepted · **Date:** 2026-12-14 · **Amended:** 2026-12-16 (M9), 2026-12-24 (P4)

## Decision
Detector output (rules, statistical, ML, LLM) is aggregated into a `RiskAssessment`
(score, level, categories) and passed to the policy engine as a *fact*. The engine applies fixed
escalation rules: `critical → deny`, `high → require_approval` for side-effecting tools.
No detector output can produce `allow` where the deterministic layers would not. A detector
failure contributes no reduction in risk.

Formally: for any input `x` and risk levels `r1 ≤ r2`,
`strictness(evaluate(x, r1)) ≤ strictness(evaluate(x, r2))`, where
`allow < require_approval < deny`. This is a Hypothesis property test.

## Consequences
- An attacker who fools every detector is still bounded by capabilities, delegation,
  information-flow rules and approvals.
- Tuning detectors affects false-positive *escalations*, never security guarantees.

## Amendment, 2026-12-16 (M9): an incomplete inspection is a fact of its own

The evaluation's fault injection found that "a detector failure contributes no reduction in
risk" was true of the score but not of the decision. A detector that raised or timed out
contributed no finding. A call it would have escalated therefore went through as if nothing
had been found:

- When every content detector raised, a credential found in a document was mailed out, and an
  injected text was written to memory.
- When the asynchronous detectors hung, the credential was mailed out again.

In all, 3 of 234 protected attempts executed (`evaluation/results/reliability-before-fix.json`,
commit `a9df6a4`).

Decision:

- `RiskFacts.inspection_complete` is false when any detector failed or timed out. (Since P4 the
  facts name the detectors that failed.)
- For tools with side effects or egress, the engine treats an incomplete inspection as an
  escalation on its own. The policy setting `incomplete_inspection_action` controls it:
  `require_approval` by default, `deny`, or `allow`. Read-only calls are not affected, so
  reading continues while a detector is broken.
- Tool output whose inspection failed is marked untrusted, and the session gets the
  `untrusted_content` label, so the information-flow rule applies to it.
- The LLM proxy does not forward a prompt whose inspection is incomplete.
- The fact is deliberately kept out of tenant rule conditions. Rules may only use monotone
  operators on risk attributes, and "inspection complete" points the safe way, so a rule on it
  could relax a decision.

Invariant I10 is a property test: for any input, setting `inspection_complete` to false never
makes a decision less strict. After the change, 0 of 234 protected attempts executed under the
same faults (`evaluation/results/reliability.json`).

The cost is availability. While any detector fails, every side-effecting call waits for a
reviewer, or is refused if the setting is `deny`. Detector failures raise LOW `detector_error`
events, which operators need to watch.

## Amendment, 2026-12-24 (P4): ordinary work need not wait for a classifier

The rule treated all detectors and all operations alike (RR-26). A classifier that asks an outside
service has outages, and during each of them no agent could reach a model or change anything without a
person. Reviewers who approve everything for an hour are not a control.

Decision:

- A policy can name classifiers in `advisory_detectors`. While only these have failed, *ordinary*
  operations go on, and the decision says that the inspection was incomplete. *Sensitive* ones are held
  as before: what cannot be undone, writes to systems with sensitive data, privileged and memory writes,
  egress after untrusted content or with confidential data, every write in restricted mode, and any call
  that another detector found suspicious.
- The list can hold the two trained models and nothing else. This ADR already says that no guarantee
  rests on them. The rule detectors, the credential scan and the honeytokens are deterministic: what they
  find decides calls, so nothing goes on without them.
- Whatever could not be inspected counts as untrusted, and now also in the LLM proxy: a prompt that was
  forwarded, and a completion (RR-27). The information-flow rules then apply to the session.
- The default is the empty list. Nothing changes for a policy that does not choose this.
- The LLM classifier stops asking a provider that has not answered three times in a row, and tries again
  every 30 seconds. This saves the waiting only: what was not asked counts as failed. Failures that cost no
  time do not count, so no text can switch the classifier off by provoking them.

Invariant I10 now compares sets of failed detectors: a larger one never makes a decision less strict. I22
is new: whatever runs without a person although a detector failed is ordinary, and only advisory
detectors failed.

Alternatives considered: *a setting per operation* (more to get wrong, and the operations that must wait
are the ones the policy already treats as sensitive); *asking a second classifier* (the same outage twice,
or another vendor's bill); *failing open for a time limit* (sensitive operations would run uninspected).
