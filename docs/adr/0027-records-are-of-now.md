# ADR-0027: Records are of now, and are read again before anything is sent

**Status:** Accepted · **Date:** 2026-12-30 · Changes how [ADR-0015](0015-trusted-records-and-release-rules.md)
and [ADR-0019](0019-evidence-from-several-systems.md) read records

## Context
A decision about a refund rests on records of other systems. The gateway has always asked them before each decision,
and kept no copy of its own. Three things were still open.

**An old copy passed for the record.** Each source had a setting for how old an answer may be, `max_age_seconds`,
120 by default. The benchmark of C2 put a cache in between that ignores the request to ask again. In the minute
since its copy was made, each refund had stopped being owed. The gateway believed the copy: **13 of 39 such refunds
were made**, all of them below the limit, where approvals are on record ([evaluation.md](../evaluation.md)). A
shorter time makes that rarer and does not end it. And the age was taken from the answer's `Date`, which whoever
stands in between can write anew.

**What happened after the decision went unnoticed** (RR-42). Finance takes its authorization back, a colleague
refunds the payment in the provider's dashboard, the customer is blocked, an administrator pulls the kill switch:
if that came after the records had been read, the refund was made.

**Two operations could work on one payment at the same time.** The duplicate guard knew the operation: this tool
with these arguments. A second tool for the same payments, or another amount, was another operation. Each was
decided on by what was true before the other.

## Decision

### An answer is made after its question, or it is none
One that is dated before the question, that a cache has kept by its own word (`Age`), or whose record is of an
earlier time by its own word (`as_of`) counts for nothing, however short that time is. Clocks may differ by two
seconds. There is no setting for it any more: `max_age_seconds` is refused in new definitions, and ignored in those
that have it.

### It has to show it
A date can be put on any copy. So an answer has to show in another way that it was made for this very question:

| Shown by | Who | How |
|---|---|---|
| The question's random value (`nonce`) | The financial authority, signed. A company's own service, with the setting `echo` | Each question has a new one in the header `Honeybee-Nonce`, and the answer repeats it |
| The provider's number (`number`) | Stripe (`Request-Id`), Intercom (`X-Request-Id`) | The provider numbers its answers. The gateway asks twice, and the second answer must not have the number of the first |
| Nothing but its date | Whoever does neither, or whose number got lost on the way | The answer is read. What speaks against the operation counts, and what speaks for it needs a person: `records_not_current` |

### Everything is asked again, right before the operation is sent
The first answers are for the decision, and for the person who approves. The second ones are for sending. By then the
decision is on record, and so is that this call is under way. The gateway reads every record again and sends the
call only when

1. each of them can still be read,
2. they say what they said before: the digest over every field that the policy can see is the same
   (`records_changed`, `409`),
3. and the policy still lets the call through, asked again with these records, the time, the tenant, the agent, its
   grants and the tool as they are now (`decision_outdated`, `409`).

Otherwise nothing is sent. The call has used nothing up: neither its idempotency key nor an approval. The agent calls
again, and is answered by what is true then. A person's approval holds for the records that they saw, so it does not
count for other ones.

A confirmed call leaves within the time that the records may take to answer, plus two seconds, counted from the
second question. After that it does not leave (`decision_expired`): what was true a queue ago is not true now. The
connection may take longer than expected, so the time is checked again when the request goes out.

A call that only reads is asked about once. For one that the agent performs itself (`authorize_only`), the second
look comes before the receipt is handed out.

### One operation at a time on a payment
Each call that rests on a payment's record locks that payment, by the one name that it has at its provider,
whichever tool it came with and whichever of its names the call used. While another operation on it is under way, or
nobody knows how one ended, further ones are refused (`operation_in_doubt`). An index in the database enforces it. So
nothing that goes through the gateway can change a payment between its record and its refund.

### When nobody can say what is true now, nothing runs by itself

| What is missing | What happens |
|---|---|
| The payment's record, at the first or at the second question | Nothing is sent, `503`: the agent may try again |
| Another record, at the first question | A person decides, and is told what is missing |
| Another record, at the second question | Nothing is sent, `503`. The next call has it as a first question |
| The outcome of an earlier operation on this payment | Nothing more on this payment until it is settled: by the gateway, which asks the provider, or by a person ([ADR-0014](0014-unknown-outcomes-are-reconciled.md)) |
| The database, to confirm the decision | Nothing is sent. The call is settled as not carried out |

### A company's own service keeps the stronger form
A service that performs the operation itself still compares the digest in its receipt with its own record, in the
transaction that has the effect ([ADR-0015](0015-trusted-records-and-release-rules.md)). Nothing can come between
these two, so its answers need no `echo`. It is asked twice like the others, so that a change is noticed before
anything is sent. Because of that a receipt has an identifier of its own now: two questions within a second had the
same receipt, and a service that takes each receipt once left the second one unanswered.

## What stays open
- **The last moment.** The provider answers, and the refund arrives a little later: after the gateway's own work, which
  the benchmark measures ([evaluation.md](../evaluation.md)), and the way to the provider and back. What happens in
  between is not seen by us. Another company's API takes no condition such as "only if nothing has changed". What it does
  check itself still holds: Stripe refuses more than is left of a payment, and an idempotency key is good for one refund.
- **A provider's own copies.** If a provider answers from a replica that lags, its answer is new and its content is
  not. We cannot see that. So right after a refund we do not rely on its record alone: the gateway's own memory of
  what it has sent counts as well.
- **Two caches.** Two different copies, both with a new date or younger than three seconds, look like two answers to
  whoever has nothing but numbers to compare. It takes somebody who controls what stands between us and the provider,
  and they would have to break TLS first.
- **A service that repeats the value on a record it has kept.** If it says so (`Age`, `Date`), it is noticed. If it
  does not, it is not. It is the company's own service, and [integrations.md](../integrations.md) says what it has to do.
- **An agent that performs the operation itself** has a receipt for up to a minute. A resource that takes receipts
  from agents should compare the digest.

## Alternatives considered
- **A shorter age.** It is what we had. Whatever the number, something can happen within it.
- **Only a second question.** Without a proof of currency, the cache answers twice with the same copy, and nothing
  has changed.
- **A random parameter in the address,** to get past caches. A provider may refuse a parameter that it does not know,
  a cache may ignore it, and nothing in the answer shows which of the two has happened.
- **Keep copies and let the providers tell us of changes** (webhooks). News comes late, out of order or not at all, and
  then we decide on copies that nobody can tell from current ones.
- **Refuse what can only show a date.** That would refuse refunds that are owed, for want of a feature that many
  systems do not have. A person can look into the system.
- **Reserve the authorization at finance's system** before the refund, and settle it afterwards. It would close the
  last moment for authorizations, and it asks of every company to build a small ledger with two-phase bookings. It
  is on the [roadmap](../roadmap.md), for a customer who needs it.

## Consequences
- **What was approved, owed and current a moment ago is not enough any more.** The cases of the benchmark in which a
  copy or a change at the last moment had a refund made are regression tests now, and part of the benchmark.
- **Every refund takes one more round of questions**, all at the same time as each other. Refused and waiting calls
  cost nothing more.
- **Twice as many reads at the providers** for refunds that run. Their rate limits have to bear that.
- **Some set-ups wait for people that did not before:** a CRM or payment system read as plain JSON without `echo`,
  and a company's own record service whose operation another company performs. `honeybee check-policies` names each
  such tool before an update, and [deployment.md](../deployment.md) says what to do. Stripe, Intercom and the
  financial authority need nothing.
- **A record with a field that changes at each question can never run by itself.** The second answer always differs.
  An alert says so (`HoneybeeCallsNotConfirmed`).
