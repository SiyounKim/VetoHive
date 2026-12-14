# ADR-0004: Detection may only escalate authorization decisions

**Status:** Accepted · **Date:** 2026-12-14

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
