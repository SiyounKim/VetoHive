# ADR-0026: Only the company's financial authority authorizes

**Status:** Accepted · **Date:** 2026-12-29 · Changes the fourth and fifth answer of
[ADR-0019](0019-evidence-from-several-systems.md)

## Context
With ADR-0019 a refund runs without a person when six questions are answered by records. Two of the answers, that
somebody may let this money go and that it is time, came from the support ticket: a listed teammate had set an
attribute to "approved", and the ticket's own history showed it.

The benchmark of C2 played somebody who has a token of the support desk and sets that attribute *in a
teammate's name*. The history shows the teammate. Of 312 refunds that nobody had authorized, the 195 above the
limit of USD 500 waited for a person, and **all 117 below it were made** ([evaluation.md](../evaluation.md)). Over
all the ways in which the benchmark tries to get around the rules, that was 1.3%, which says little about it: for
somebody with such a token it was every time.

It was on the list of residual risks as RR-39, with the advice not to give such tokens to agents. That is not
enough. The request and its approval were kept in one place, and whoever could write there had both. No check of
the ticket can mend that, however strict: the ticket is not the place where finance decides.

## Decision

### Authorization has a source of its own
There is a fourth kind of record, `authorization`, and only one provider for it: the company's **financial
authority**, the system in which its finance decides. It answers `financial_authorization` and
`execution_timing`, and nothing else can. A ticket still says what the customer wants. What it says about an
approval counts in one direction only: a refund that the company has turned down on the ticket is refused.

### Its word proves itself
The authority answers each question with a **signed statement** about one payment
([financial-authority.md](../financial-authority.md)): whose money, how much, in which currency, by whom, from when
until when, how often. It is a JSON Web Token, checked with public keys that are part of the tool's definition.

- **It answers this question.** The gateway sends a new random value with each, and the statement repeats it. So
  no earlier statement, no copy and no statement for another gateway can pass for it, whoever sits between.
- **"No" is signed as well.** A 404 is a failure and not an answer, or anybody on the way could stop refunds.
- **Nothing unknown is passed over.** A member that this version does not know could be a condition. Then the
  statement counts for nothing.
- **It is kept with the call**, so that somebody else can check the signature later without asking us. Unless it
  names a person by an address or the like: then only its digest is.

### The policy compares it, piece by piece
A statement grants nothing. The policy compares the payment, the customer who paid, the amount that is left, the
currency and the time with the call and the payment provider's record. The language refuses a workflow that
leaves one of these comparisons out. What has been refunded since the approval, by whomever, is taken off the
amount, and off the number of times that it is good for.

### Without it, a person decides
When the authority does not answer, or its answer does not prove itself, nobody has said yes or no. That is a
question that a person can answer, so the call waits for one (`records_unconfirmed`). It is not refused, because
an outage at finance should not stop a business whose people are there. It never runs by itself. An approval
that was given without the authority's word is void as soon as that word arrives, whatever it says.

This is for the authority only. Without the payment's record the call is still denied: a person cannot know
whether the money is there.

### The boundary holds only if both sides are apart
- The authority's address must not be that of any other source, or of a system that a tool of the gateway can
  change. Its credential must not be used for anything else.
- Naming the authority, or changing a tool that rests on one, takes a permission of its own
  (`authorities:write`). An agent manager does not have it: with a key of their own in the definition they would be
  the authority.

### Policies from before stay in force and lose this one effect
An update must not switch off a company's policy, and must not go on trusting tickets either. So a policy from
before is read as it is, and its answers from the ticket count as "unknown": **each refund that ran on them now
waits for a person** until the company connects its authority. That is less automation than on the day before,
and nobody should find it out from the queue: the console says it at the policy and at the tool, `honeybee
check-policies` names every policy that it concerns, and `update.sh` asks the new version before it replaces the
old one. New policies with such parts are refused.

## Alternatives considered
- **Look harder at the ticket** (who holds which token, which app made the change). The provider does not always
  say, and it stays one system for both. This was the state before.
- **Ask the approver again, by mail or phone.** It was on the roadmap. It is a second look by a person, and that
  exists: the approval in the console.
- **Approve only in the console.** The safest, and it is what happens when no authority is connected. But then
  every refund waits for a person, which is what the integration is there to avoid.
- **Trust the connection** (TLS, a credential, a network of its own) instead of signatures. It shows who answered,
  and nothing about an old copy or a proxy on the way. It cannot be shown to an auditor either.
- **Let finance push its decisions to us**, and keep them. Then we would decide on copies, and a decision that is
  taken back would count until the news has arrived.
- **Let the gateway fetch the authority's keys by itself** (JWKS). Then whoever controls that address controls the
  keys. They are set by a person who can compare them over a second way.
- **Refuse when the authority is silent.** Then an outage at finance would refuse refunds that are owed.

## Consequences
- **RR-39 is closed for authorizations:** whoever can write tickets can no longer have a refund made that finance has
  not authorized. What they can still do is to file a *request* in somebody's name. If finance then approves it, the
  refund is made: that is [RR-44](../threat-model.md#8-residual-risks), and it is played in the benchmark and
  counted on its own.
- **A company has to build something:** one address that signs a small answer. For many that is a small service in
  front of the system where finance works. Until then a person decides on every refund, as at the default settings.
- **The authority and its key are now worth stealing.** Whoever has them can authorize up to the limit above which
  a person looks. They are in one place that the company controls, and no agent, support tool or gateway holds them.
- One more system is asked before each decision, at the same time as the others.
- An approval that a person gives in the console binds to the authority's word as it was. Another key, another
  address or another decision voids it.
