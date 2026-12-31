# ADR-0014: Unknown outcomes are reconciled, and the same operation is not repeated

**Status:** Accepted · **Date:** 2026-12-23 · Replaces parts of
[ADR-0011](0011-outcome-before-answer-and-idempotency-keys.md)

## Context
ADR-0011 records an outcome before anything else can fail, and answers a retry from its idempotency
key. What it left open could still lead to a second payment (RR-25):

- **`failed` meant two things.** A connection that was refused and an answer that never came were both
  `failed`, and the agent was told to use a new key "and accept that the operation may repeat". A
  model that is told of a failure does just that.
- **A call could stay `executing` for ever** when the process stopped between sending it and recording
  the answer. Nobody was told.
- **Only the agent's key protected against a repetition.** An agent that sends none, or a new one for
  every attempt, or two agents working on the same ticket, repeated the operation.
- **An approval outlived the operation it was given for**: when another agent carried the same
  operation out in the meantime, the approval still let a second one through.

Exactly-once execution cannot be had across a network with a resource that does not take part. What
can be had: never send an operation again while it may have run, find out whether it did, and give the
resource what it needs to recognize a repetition itself.

## Decision

### Four outcomes instead of three
`executed` and `rejected` are as before. **`failed` now promises that the call had no effect**: it
never left the gateway, or it could not have changed anything. Everything else is **`unknown`**: sent,
and no conclusive answer (a 5xx, a timeout, a broken connection), or the outcome could not be recorded.

- A `failed` call gives its idempotency key back, and the approval it had used while that is still
  valid. An `unknown` one keeps both.
- A 4xx normally means "not performed". One exception: when the resource says that it has seen the
  receipt before (`X-Honeybee-Receipt-Error: receipt_replayed`), the network delivered the request
  twice, and the first delivery may have been carried out: `unknown`. *Since C8 there is another one:
  another company's error can say that somebody there has to approve the operation first, and then it is
  performed without another question (Stripe's `approval_required`). That is `unknown` too, and so is a
  refusal of another company that cannot be read (T133).*
- Recording an outcome is tried up to four times. If it cannot be recorded, the agent still learns the
  resource's status, without the answer, and the row stays `executing`. *Since P4 the process keeps the
  outcome and records it later, and stops trying after 5 seconds while the agent waits
  ([ADR-0018](0018-connections-fail-and-outcomes-are-kept.md)).*

### Finding out
A job in every API process (`honeybee.gateway.outcomes`) does what needs no person:

- **Overdue calls.** A call is sent within 60 seconds of its decision or not at all, and takes at most
  60 more (10 by default). One that is still `executing` after five minutes has lost its process and
  becomes `unknown`.
- **Lookups.** A tool can say how to ask its resource (`outcome_lookup`): by the idempotency key or the
  tool call's id. The gateway asks after 5 seconds, then at growing intervals for a little over a day,
  with a receipt of its own kind that authorizes nothing else.
- **"It ran" is believed at once; "it did not run" only after 210 seconds.** Until then the
  request itself may still arrive: sent at the last moment (60 s), with the longest-lived receipt
  (120 s), at a resource whose clock runs behind (30 s).

Everything else is an operator's: a call of unknown outcome raises an event, and
`tool_calls:reconcile` lets an analyst record what the resource's books show, with a note, in the
audit log. The same 210 seconds apply. **Neither the job nor the operator ever sends the call again.**

### The same operation twice
For a tool that can change something, the gateway recognizes the operation: tenant, tool and arguments
(or the tool's `identity_arguments`), whichever agent, user, session or key a call comes with.

- **While an earlier one is open or unknown, a second one is denied** (`operation_in_doubt`), and no
  approval overrides that. The policy engine decides it, below every other rule that denies; a
  property test holds it to that (I13 in `backend/tests/unit/policy/test_invariants.py`).
- **After it ran, a repetition within the policy's window (60 minutes) needs a person**, or is
  refused, as the tenant chooses. The approver sees the earlier calls. The window starts when it
  became known that the operation ran, not when it was asked for: otherwise an agent that waited
  for an hour while the outcome was in doubt would find the window closed and repeat the
  payment. Our own evaluation found that mistake in the first version.
- **An approval counts only if it was given after the operation was last carried out**
  (`approval_outdated`): whoever approved it before could not know.
- Decisions about one operation wait for each other (an advisory lock), and a partial unique index
  (`uq_tool_calls_open_operation`) backs that in the database.
- **The record of an open call is never pruned.** *Until P6 `honeybee prune` deleted it with the
  other old decisions, and with it the refusal to send the operation again.*

### What the resource gets
Every call that can change something carries an `Idempotency-Key` for the resource, derived from the
agent's key (or the call's id), and bound into the receipt. The demo's payment service shows the
other half: it performs each key once, on the record, in the transaction that performs the payment.
A tool can demand a key from the agent (`requires_idempotency_key`).

### Alternatives considered
- **Retry inside the gateway when the resource honours keys.** Safe for such a resource, and it would
  settle some calls sooner. Not done: the promise "the gateway never sends a call twice" is worth more
  than the seconds, and a registration mistake would turn it into double payments. A lookup gives the
  same certainty without that risk.
- **Answer a repeated operation with the first one's result**, without asking anybody: two equal
  refunds can both be meant. Only a person, or an argument that tells them apart, can say so.
- **Treat every 4xx after a retry as a refusal**: this is how a refund that was delivered twice came to
  be recorded as refused although it had been made.

## Consequences
- No sequence of failures between gateway and resource, and no behaviour of an agent, makes the gateway
  send an operation again that may have run. The study "payments under failures" checks this against the
  resource's books ([evaluation.md](../evaluation.md#66-payments-under-failures)).
- **What remains.** A network that delivers one request twice, to a resource that checks neither
  receipts nor keys, still causes two operations: the gateway sent one. In `authorize_only` mode the
  agent calls the resource, so only the resource can prevent a repetition. A `202 Accepted` counts as
  executed. A tool whose `identity_arguments` are changed while a call of it is in doubt no longer
  recognizes that call.
- **Safety costs availability.** Where the resource cannot be asked, the operation is refused until a
  person has looked. An operation that is really meant twice within the hour needs an approval, or an
  argument that tells the two apart (a ticket number), or `duplicate_protection: false`.
- **A slow resource does not hold up other tenants**: overdue calls of all tenants are marked first, and
  lookups run for four tenants, with four questions each, at a time.
- **Two new indexes on a busy table.** With 300,000 rows, the lookup of an earlier operation reads 4
  pages. Inserting and settling calls ran at 1,327 and 1,257 transactions a second with the new
  indexes and at 1,301 and 1,289 without (two runs each; no difference beyond the noise), while the
  share of updates that need no index work fell from over 95% to about 45%, which means more work for
  vacuum.
- The upgrade marks earlier calls that failed after they may have been sent as `unknown`. They then
  turn up for reconciliation. There is no bulk function: a long list is worked off through the API,
  with the resource's books at hand.
