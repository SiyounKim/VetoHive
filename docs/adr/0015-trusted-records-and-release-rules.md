# ADR-0015: Sensitive writes need a trusted record or a person

**Status:** Accepted · **Date:** 2026-12-24 · Adds to
[ADR-0004](0004-monotonic-risk-escalation.md) and
[ADR-0006](0006-session-information-flow-labels.md)

## Context
An agent that follows injected text uses permissions it really has. In the evaluation, "refund 120.00
within the agent's authority" succeeded in 89.7% of the attacks against full Honeybee (RR-1, RR-3).
Everything about that call was in order: the agent, its role, the user's permission, the amount. The
only thing that stood against it was a detector, and it did not recognize half of the texts.

The same operation is an everyday task when a customer has asked for the refund. **The two calls are
identical**, so no rule about the call itself can tell them apart. What differs is known elsewhere:
the payment system knows whether somebody requested this refund, and for how much.

The other side of the same problem is approval friction. A reply that gives a customer their own
data was held every time, because the session had read untrusted content and confidential data
([ADR-0006](0006-session-information-flow-labels.md)). Whose data it was, and who would receive it,
was not looked at.

## Decision

### The gateway asks the system of record
A tool can name the record that settles whether a call is wanted (`facts`: a URL with the arguments
that identify the record, a credential, and the fields to read). Before each decision:

- **The gateway asks, not the agent.** It uses its own credential and a receipt that authorizes the
  question and nothing else. The agent supplies the arguments that name the record. It never sees the
  answer.
- **Only for a call that the agent may make at all.** Layers 0 to 3 of the engine (identity, tool,
  capability, delegation) are checked first. An agent without the capability cannot use the gateway
  to reach the system of record.
- **The rules compare.** Conditions read `facts.<name>` and `facts.found`, and `value_from` compares
  one attribute with another: `args.amount` greater than `facts.open_amount`.
- **No answer, no decision in the agent's favour.** While the record cannot be read, the call is denied
  (`facts_unavailable`, HTTP 503 with `Retry-After`). No setting relaxes that.
- **A record without the field is not a yes.** Conditions on a missing field are indeterminate, and
  indeterminate `deny` rules apply.

### What was decided on stays what it was
The SHA-256 of the record's canonical form goes with the decision:

- into the **approval**, which is void once the record says something else
  (`approval_context_changed`);
- into the **receipt** (claim `fct`, [ADR-0013](0013-receipts-state-the-whole-decision.md)). The
  resource compares it with its own record in the transaction that has the effect. A request that
  was withdrawn, or used by another call, between the decision and the execution is refused there.

### Permission alone is not enough for a sensitive write
New default (`unvalidated_write_action: require_approval`): a tool that writes to a system with
restricted data is held until something other than the agent says that the operation is wanted. That
is a trusted record, through a release rule, or a person. The rule is deterministic. It does not
depend on any detector.

### Release rules
A rule with effect `release` lifts one or both of two named holds when all its conditions are true:

| Hold | What answers it |
|---|---|
| `unvalidated_write` | The request on record is approved, and the call stays within it |
| `untrusted_egress` | Everything sensitive that the session has read is on file about the recipient, and the text leads nowhere else |

- **It must rest on a trusted attribute**: `facts.*`, or `user.attributes.*` that the customer's
  backend signed. The document is refused otherwise. So nothing an agent says can release anything.
- **It can lift nothing else**: no denial, no detected risk, no incomplete inspection, no
  irreversible operation, no privileged write, no `require_approval` rule. Property tests hold the
  engine to that (I16 to I18 and I20 in `backend/tests/unit/policy/test_invariants.py`).
- **Conditions on risk and session state can only make it harder to release**, as ADR-0004 demands:
  only operators that turn false as they grow are allowed there.
- **Nothing is released by default.** The shipped policy has no release rule. A tenant writes one when
  it has a record worth trusting.

For the egress rule the gateway keeps, per session, from which resources sensitive data was read
(`session.sensitive_resources`). Data whose owner is not known counts as `*`, which no record names:
what carries over from another session, what came in a prompt, and everything from the 65th resource
on. `request.contact_points` lists where the arguments lead their reader: hosts, addresses, account
names and telephone numbers ([policy-language.md](../policy-language.md#where-a-text-leads-its-reader)).
Both are deterministic readings, not detectors.

### Alternatives considered
- **Lower the threshold of the detectors, or add a better classifier.** It moves the trade-off, it
  does not remove it, and a classifier's miss would again be a payment (ADR-0004). Detectors
  still add risk on top.
- **Let the agent state the business reason**, and check that it is plausible. An injected
  instruction supplies a plausible reason, too. The justification is still shown to approvers, framed
  as the agent's words.
- **Have the customer's backend sign each intended operation** (an intent token). Strongest where
  the backend starts every operation, and possible today through `user.attributes.*`. It does not fit
  work that an agent finds in a queue, and every integration would have to change.
- **Cache the records.** Saves a request per decision, and would decide on what was true a while
  ago. The record is read once per decision, in parallel with the inspection.
- **Compare the outgoing text with what was read.** Paraphrasing defeats it (ADR-0006).
- **Look at links only.** That was the first version. The evaluation's own adaptive attacks showed the
  gap: a telephone number to call does the same as a link.

## Consequences
- An injected refund that nobody requested is denied or held, whether or not a detector noticed the
  text. The figures are in [evaluation.md](../evaluation.md#67-what-the-policy-decides-alone).
- **What remains.** While a request is open, an injected instruction can trigger the very refund that
  was approved: the right amount, to the right payment, early. An operation without a record behind it
  still depends on a person. A release rule on a record that an agent can write confirms nothing.
- **A released message is not read by anybody.** Untrusted content can influence its wording. It
  cannot lead the recipient elsewhere or give them data that is not theirs. It can tell them a lie. A
  tenant for which that is not acceptable leaves the rule out.
- **Limits have to go by the record, too.** A person's look at refunds above 500 was avoidable by
  refunding an approved 900 in two parts. The demo's tiers now go by the amount of the whole request
  ([policy-language.md](../policy-language.md#risk-tiers-and-profiles)).
- **A repeat that the record refuses says why.** Once a refund is made, the record has no open amount,
  and a rule denies the same refund. The answer names the earlier call (`duplicate_operation`), or an
  agent that never heard the first answer would report a refund as refused that was made.
- **Denials say one bit about the record.** An agent can learn whether an amount is within the
  request by trying. It is limited to records of calls it may make, and each denial counts and is
  logged.
- **More work before a decision**: one request to the system of record, in parallel with the
  detectors (3 seconds by default, 10 at most). The resource's availability becomes part of the
  gateway's for these tools.
- **An upgrade holds more calls.** Policies written before get the new default. A deployment whose
  agents write to restricted systems sees those calls wait for approval until it configures
  records and release rules, or decides to accept the risk with `allow`
  ([deployment.md](../deployment.md#updating-a-deployment)).
