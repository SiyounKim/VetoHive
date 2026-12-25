# ADR-0017: Approval by several people

**Status:** Accepted · **Date:** 2026-12-24

## Context
Every hold ends with a person. An approver who is tired, hurried or deceived lets the attack through
(RR-9), and for some operations one such click is too much: closing an account, changing an agent's
standing instructions, a payment of a size that matters.

## Decision
The policy says how many different people have to approve, 1 to 5:

- per built-in hold: `irreversible_approvers`, `privileged_write_approvers`;
- per rule with effect `require_approval`: `approvers`.

If several reasons apply, the largest number counts. The default is 1 everywhere, as before.

- **Different people, by construction.** What each person decided is a row in `approval_decisions`
  whose key is the approval and the person. The application may add rows and read them, nothing else.
- **One denial ends it.** The others need not decide.
- **Everybody decides on the same thing**: the same operation hash, the same arguments, the same trusted
  records. If the record changes meanwhile, the approval is void for all of them.
- **The number is checked again when the call runs**, against the policy that is active then. An approval
  given by one person does not count for a policy that asks for two by now (`approval_insufficient`).
  The next request opens a new approval. Property test I21 holds the engine to that.
- **The clock starts with the first approval.** The window in which the call may run
  (`approval_execute_window_seconds`) begins when the last person has approved. The rule that an
  approval must be younger than the operation's last execution uses the first decision, the oldest
  judgement in it.
- **Nobody approves a request made on their own behalf**, whatever the number, unless the policy allows
  self-approval.

### Alternatives considered
- **A second role that confirms** ("maker and checker" with two permissions). More to administer, and
  one person can hold two roles. Counting people is what matters. A tenant that wants departments
  separated can give `approvals:decide` to the right users.
- **A waiting period instead of a second person.** It helps only if somebody looks during it.

## Consequences
- One deceived or careless approver is no longer enough for the operations that a tenant selects.
- **What remains.** An administrator can create a second account and use both. The audit log shows
  the account, who created it and what it approved. Two people can make the same mistake: the
  evaluation shows what a given error rate means
  ([evaluation.md](../evaluation.md#62-action-level-what-a-hijacked-agent-gets-done)).
- It costs working time and delay. Choose it for operations that are rare or large.
- An upgrade changes nothing for approvals that are open at that moment: earlier decisions are copied.
