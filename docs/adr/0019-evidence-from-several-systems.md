# ADR-0019: An operation rests on evidence from several systems

**Status:** Accepted · **Date:** 2026-12-25 · Builds on
[ADR-0015](0015-trusted-records-and-release-rules.md) · **Changed by
[ADR-0026](0026-only-finance-authorizes.md):** an approval on a ticket no longer answers the fourth and fifth
question. Only the company's financial authority does, in a statement that it signs. What stands below about approvals
on tickets is how it was from C1 to C5 · **Made stricter in C8:** Intercom does not show who has created a ticket, so
what one says from the start counts only if the company has said that no program can create one, and a closed ticket is
open again only if a person has opened it

## Context
With ADR-0015 a tool can name one address that answers what the company's records say about a call, and
a release rule can let the call pass when they settle it. In a pilot, that address does not exist. The
payment is at a payment provider, what the customer wanted is in a support desk, and whether the company
agreed is in the head of a team lead, or in a field of the ticket. Each customer would have to write a
service that joins them, and would make the same mistakes:

- **A payment on record was taken for permission.** That somebody has paid says that a refund is
  *possible*. It does not say that the customer asked, that the payment is one the company refunds, that
  anybody agreed, that it is time, or how much is left.
- **One record vouched for another.** An approval on ticket A was used for payment B, because nothing
  compared the two.
- **An authorization was good more than once.** It stayed on the ticket after the refund was made.
- **"No answer" and "no" looked alike.** A 404 from a proxy became "there is no such payment"; an error
  became "nothing speaks against it".

## Decision

### Records have one form, whoever keeps them
`honeybee/records/` knows three kinds of record: `payment`, `ticket`, `customer`. Each has fixed fields
with fixed meanings (`facts.payment.remaining_amount`, `facts.ticket.request`, …). An **adapter** per
provider says how to read them: which request to send, what the answer means, and which credential is too
powerful. The first are `stripe` (payments), `intercom` (support tickets) and `json` (any system with a
JSON API, mapped field by field). The policy, the engine, the gateway and the console do not know which
provider it was. A new provider is a new adapter.

- **What cannot be told for certain is missing**, never guessed. A missing field makes a condition
  indeterminate, and that is never a yes.
- **A record is refused when it is not what was asked for**: another id, another mode (test or live),
  amounts that contradict each other, a page that is not the provider's own answer.
- **No text that somebody wrote is interpreted.** A comment "approved!" on a ticket approves nothing.
  Only attributes that the company has named count, with the values it has listed.

### Six questions, and no answer stands in for another
The policy gets `workflows`. A workflow names the tools of one operation and the questions that have to
be answered before it runs. For refunds:

| Question | Answered by |
|---|---|
| `payment_exists` | The payment provider: it was collected |
| `customer_intent` | The ticket: the customer who paid asks for a refund of this payment |
| `eligibility` | Payment, customer record and the company's own rules: age, dispute, currency |
| `financial_authorization` | The company's approval on record, and what is left of it |
| `execution_timing` | The dates of that approval |
| `remaining_amount` | The payment provider: what has not been refunded yet |

Each is `confirmed`, `refuted` or `unknown`. Refuted refuses the call (or asks a person, where the policy
says so), and unknown asks a person (or refuses). The call runs without a person only when every question
is confirmed. No setting, profile or release rule spares it that, and nothing in a workflow can allow what
another layer denies: it can only hold and refuse. The policy language refuses a workflow in which a
question is answered by a record that cannot know: customer intent needs the ticket to name this payment
and this customer, and an authorization needs the approved amount that is still open.

**What two records say together is worked out in code**, not in rules. `facts.ticket.open_amount` is the
approved amount less every refund of that payment since the approval, whoever made it. So an approval is
good for its amount once, also when a colleague makes the refund by hand. If one refund is not known, the
field is missing, and a person decides.

### A limit for all that goes back on one payment
Above an amount that the company sets, a person looks, whatever the records say. In the first version that
limit was for each refund. The evaluation's development cases showed what follows from it: an agent that
asks for parts below the limit, one every hour or two, got the whole amount back without anybody looking,
in 4 of 4 cases (the approval on the ticket covered it, and no more). Now the rule compares the refund
**plus what has gone back on the payment before**, by whomever. For this the policy language can add two
amounts (`plus`, [policy-language.md](../policy-language.md#conditions)); nothing else in it calculates. A
part of the sum that is missing or negative makes the condition indeterminate, and then a person looks.

### Another company's API gets nothing of ours
Requests to a provider are the ones its documentation describes. The decision receipt and the headers
that name the tenant, the agent and the user stay here. The other side of this: **the provider cannot
check what was decided**. What protects the operation there are its own limit (Stripe refuses to refund
more than is left), the idempotency key, and that nobody but the gateway has the credential.

### Credentials: least privilege, checked at every use
- Reading and acting take two credentials. A definition that names the same one for both is refused, and
  so is a set-up in which both hold the same key.
- An adapter refuses a key that can do everything (a Stripe secret key), each time it would be used. So a
  rotation cannot bring one in.
- **A credential is stored for its hosts** (`connector_secrets.hosts`), and the gateway sends it to no
  other. Before, whoever could edit a tool could point it at a server of their own and receive the
  credential there. The hosts change only together with the value, which that person does not know.

### A template, a preview, a check, and two steps to activate
`honeybee/integrations/` holds the ready-made workflow. A person picks the systems and a few settings, and
gets an ordinary tool and an ordinary policy. The preview says what is wrong or risky with the choices, and
what the policy decides on some twenty examples. The check reads one real record of each system. Saving
creates the tool switched off and the policy as a draft; activating stays a step of its own. The gateway
has no code path for templates.

### Past work, before anybody activates a policy
`POST /v1/admin/policies/replay` says what a policy would have allowed, held and refused of work that is
done, next to what became of it at the time. It takes calls on record, or cases from the company's own
books with the records as the providers give them today.

- **It cannot do anything.** `honeybee/replay.py` holds functions of a policy and of data that is already
  here. They get no connector, no credential and no database session. The route reads, and writes one
  audit entry with counts. Imported cases are neither stored nor logged.
- **It makes the same decision, not a similar one.** Both kinds go through the engine that the gateway
  uses. The record of a call keeps what its decision rested on (`decision_detail.inputs`), and the policy
  of that time goes first: if it does not come to its own decision again, something that counted is
  missing, and the call is left out. So is a call where the new policy looks at something that is masked
  on record, or at records that nobody looked up. How many were left out, and why, is part of the answer.
- **Records are taken back to the moment of the case.** Today's record of a payment includes the refund that
  the case is about. Refunds, changes to a ticket and approvals from then on are taken away again, with the
  help of the provider's own history. What no history tells (a dispute is there, but since when?) is
  missing, and a note says so.

### Alternatives considered
- **Run the new policy beside the active one and compare** (shadow mode). It would show the detectors and the
  limits of today, too. It also takes weeks to see what a month of records shows at once, and it needs the
  integration to be live. The replay comes first; shadow mode can follow.
- **Let the model read the ticket and say whether the customer asked.** It would work on most tickets, and
  on those that somebody has prepared for it. A classification is no authorization.
- **Copy the records into Honeybee** (webhooks, nightly import). Decisions would not depend on the
  provider being up. They would rest on what was true some time ago, and we would keep customer data that
  we do not need. A lookup is as fresh as it can be, and its failure is a refusal that the agent can retry.
- **One generic mapping instead of adapters.** The mistakes of the context sit in the details of a
  provider: a captured charge is not an authorized one, a list of refunds has pages, a bot can file a
  ticket. These belong into tested code, once.
- **Treat an approved ticket as an approval in Honeybee.** It is not bound to the exact call, and not
  given by a user of Honeybee. It is evidence for one of six questions, and a high amount still needs a
  person here.

## Consequences
- The replay knows calls only from this version on, as far as their record says what counted. For the time
  before, and for work that no agent did, a company exports cases.
- With payment records alone, every refund still waits for a person: that is the point. Tickets add the
  customer's intent, approvals on tickets the authorization. What each step brings is measured in
  [evaluation.md](../evaluation.md).
- **Evidence is as good as the control over who can write it.** Whoever can set the approval field of a
  ticket as one of the listed teammates can authorize a refund up to the limit above which a person looks
  in Honeybee. With Intercom, a program with a token that may write tickets can name a teammate as the
  author of a change. So an agent must never have such a token, and the preview points out tools that write
  to the system the evidence comes from.
- A decision takes as long as the slowest provider, and fails when one is down. The agent gets a `503` and
  can retry; nothing is held in between.
- Between the lookup and the refund there is a moment in which a colleague can refund the same payment. The
  provider's own limit then decides, and `open_amount` counts both afterwards.
- The adapters were written from published descriptions and tested against the examples in them, **never
  against the providers themselves** ([integrations.md](../integrations.md#what-was-verified)). The first
  pilot has to begin with a provider's test mode.
- Since C9 a company can try the ready-made workflow on an export of its books before any of this is set up
  ([ADR-0028](0028-shadow-evaluations-know-no-names.md)).
