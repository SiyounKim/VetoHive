# Connecting your systems

How to let agents make customer refunds that rest on your own records: what your payment provider, your
support desk and your CRM have on file, and what your company has approved there. Why it is built this
way: [ADR-0019](adr/0019-evidence-from-several-systems.md). The routes:
[api.md](api.md#setting-up-a-workflow). The policy behind it:
[policy-language.md](policy-language.md#workflows-that-need-evidence).

## Contents

- [What it does](#what-it-does)
- [Setting it up](#setting-it-up)
- [Trying it on past refunds](#trying-it-on-past-refunds)
- [Credentials](#credentials)
- [Providers](#providers)
- [What was verified](#what-was-verified)
- [What it cannot do](#what-it-cannot-do)

## What it does

**A payment record alone never authorizes a refund.** Before a refund, the gateway asks six questions, and
each is answered on its own:

| Question | Confirmed when | Otherwise |
|---|---|---|
| Is there such a payment, and was it collected? | The provider has it, and the money was captured | Refused |
| Did the customer who paid ask for this refund? | The ticket asks for a refund, names this payment, and its customer is the one who paid | Refused if there is no such ticket or it says something else; a person decides if it leaves this open, or if you have not connected tickets |
| Is the payment one that you refund? | It is young enough, not disputed, in your currency, and the customer is not blocked | A person decides |
| Has somebody authorized this amount? | One of your approvers has approved it on the ticket, and enough of it is left | Refused above the approved amount or after a rejection; a person decides if nobody has decided yet |
| May it be made now? | The first day has come, and the approval has not run out | Refused before the first day; a person decides after the last |
| Is enough of the payment left? | The provider says so, all earlier refunds counted | Refused |

A refund with six confirmed answers is made at once, as long as no more goes back on the payment than the
limit that you set. Above it, in one refund or in several, a person decides in the console in any case. If a system does not answer, nothing is refunded, and the agent can
try again.

What you get from each further system:

| You connect | The gateway can answer | What a person still does |
|---|---|---|
| Payment records | Existence, eligibility, remaining amount | Decides on every possible refund. Impossible ones never reach them |
| … and support tickets | Also the customer's intent | Authorizes every refund that a customer has asked for |
| … with your approvals on them | All six | Approves on the ticket, as before. Decides here on what is open, and above the limit |
| … and customer records | All six, with your CRM's block list | The same, and on blocked customers |

## Setting it up

In the console: **Integrations**. You need an administrator, or an agent manager and a policy author.

1. **Choose** a starting point and fill in the settings. For the ticket fields, use the names exactly as
   your support desk shows them.
2. **Store the credentials** ([below](#credentials)), each with the host it is for.
3. **Look at the preview.** It lists problems that have to be solved, risks to know about, who answers
   each question, and what the policy decides on about twenty examples. Nothing is sent.
4. **Check with a real case.** Enter the ids of a payment and a ticket. The gateway reads both, as it would
   before a decision, and shows what it understood and what it would decide. Nothing is refunded.
5. **Save.** The tool is saved switched off, and the policy as a draft.
6. **Try it on past refunds** ([below](#trying-it-on-past-refunds)): what would have run, waited and been
   refused last month?
7. **Activate the policy** (administrators only), then **switch the tool on**, and give an agent the role
   that may use it.

**Several shops or payment accounts:** one tool for each, set up one after the other. Each keeps a workflow of
its own (`customer-refund`, `customer-refund-2`, …), so the choices for one do not change the other. A
workflow that somebody has edited to cover more tools is left alone.

To change a set-up that is in use, preview the new choices and take the tool's definition and the policy
from there. A changed source makes a new version of the tool, and approvals given for the old one no
longer count.

**Limits you decide on:** the amount above which a person looks (`person_above`; what has gone back on the
same payment before counts), how many people
(`people_needed`), how old a payment may be (`refund_days`), and whether refunds that nobody has asked for
go to a person or are refused (`unasked`).

**Notice when it stops working.** An expired credential or an outage at a provider stops every refund, and
nobody is asked in its place. The page **Integrations** shows what the last day's lookups of each system came
to, and the alert `HoneybeeRecordsUnavailable` fires when most of them fail
([observability.md](observability.md#alerts)).

## Trying it on past refunds

A replay decides on work that is done, and shows it next to what happened then. **Nothing is sent, refunded
or activated**, and no provider is asked. It shows what would have run by itself, waited for a person or been
refused, and it points out what a person should look at first: refunds that would run although somebody
refused them, and refunds that would be refused although somebody made them.

There are two kinds of past work:

- **Cases from your own books.** For the time before you had a gateway. Per refund: when it was decided on
  (`at`), the arguments that an agent would have sent, both records as your providers give them today, and
  what you decided (`outcome`). Up to 200 at a time, as JSON or as one case per line:

  ```json
  {"id": "case-17", "at": "2026-11-03T14:05:00Z", "outcome": "approved",
   "arguments": {"payment_id": "pi_…", "ticket_id": "631", "amount": 4900},
   "records": {"payment": {"id": "pi_…", "object": "payment_intent", "…": "…"},
               "ticket": {"id": "631", "type": "ticket", "…": "…"}}}
  ```

  The console shows an example for your own set-up under "What a case looks like". Take the answers of the
  requests that [Providers](#providers) names, unchanged. Do include the refund
  itself: the replay takes the records back to the moment of the case. `null` instead of a record says
  that there was none.
- **Calls on record.** What your agents asked the gateway for. Connect the systems first and leave the old
  policy in place, so that every refund still waits for a person. The gateway then looks up the records,
  and after a week you can replay the new policy on real requests.

**Read it with care.** A case is left out, with the reason, when its record does not say enough. These are
not refusals, and a replay of which half is left out says little. A replay does not show rate limits, what the
detectors would find today, whether the same refund was asked for twice, or what an agent would have done
after another answer. A dispute on a payment is left open, since the provider does not say when it began.

**Your customers' data.** Imported cases are used for this one answer and not stored or logged. The audit log
keeps who made a replay, of which policy, and the counts. The gateway does not collect past records by itself:
exporting them is up to you.

## Credentials

- **Two for one provider.** One can only read, and answers the questions. The other makes the refund and can
  do nothing else. The gateway refuses a set-up that uses one key for both.
- **Tied to its host.** Store each with the host it is meant for. The gateway sends it to no other, even if
  somebody changes the address of a tool. A ready-made workflow takes no credential without a host.
- **Never the key that can do everything.** Stripe's secret keys (`sk_…`) are refused at every use, for
  reading and for refunds. Use restricted keys (`rk_…`).
- **The gateway cannot see what a restricted key may do.** The provider does not say. Set its permissions as
  below, and look at them again when you rotate it.

| For | Permissions | Must not have |
|---|---|---|
| Reading payments at Stripe | *Charges and Refunds*: Read; *PaymentIntents*: Read | Any Write permission |
| Making refunds at Stripe | *Charges and Refunds*: Write (it includes Read) | Anything else |
| Reading tickets at Intercom | *Read tickets* | *Write tickets*, or anything else |

**Let Stripe confirm the names before you create the keys.** Stripe's command line tool lists the permissions
that a request needs. It asks Stripe with a secret key of yours, so take one of a test environment:

```bash
stripe keys permissions "GET /v1/charges/:id" "GET /v1/payment_intents/:id" "POST /v1/refunds"
```

**No agent may hold a credential that can write what the evidence rests on.** With Intercom, a program that
may write tickets can name one of your teammates as the author of a change. Whoever has such a token can
approve refunds up to your limit. The preview warns when another tool of the gateway writes to one of the
systems. It does not know about credentials that exist elsewhere.

## Providers

Every source takes `id` (the argument of the tool that names the record), `max_age_seconds` (120 by
default) and `timeout_seconds` (3 by default, at most 10). The gateway keeps no copy of a record and tells
caches on the way not to answer from theirs without asking (`Cache-Control: no-cache`). One that does so
anyway is found out by the date of its answer: older than `max_age_seconds`, it counts as none. A younger
copy is believed.
The settings, with their descriptions, are also in the console and at
`GET /v1/admin/integrations/templates`.

### Stripe (`stripe`, payments)

Reads `GET /v1/payment_intents/{id}` or `GET /v1/charges/{id}`, with the refunds of the payment, for one
API version (`Stripe-Version`). Refunds go to `POST /v1/refunds` as a form, with an `Idempotency-Key`, and
with the ticket and the gateway's call in the metadata, so that a refund whose answer was lost can be
found again.

| Setting | Meaning |
|---|---|
| `secret` | Name of the stored credential that can only read |
| `objects` | `payment_intent` or `charge`: what your agent names |
| `mode` | `test` or `live`. A key or a payment of the other mode is refused |
| `customer` | The field that says who paid: `customer`, `receipt_email`, `billing_details.email` or `metadata.<key>`. It has to hold the same name for a customer as the ticket does |
| `base_url` | Only for a service with the same API that your operator has allowed |

- Paid means: the charge succeeded and was captured. An authorization that was never captured is not paid.
- Refunds that are under way count as made. Where Stripe's sum and the single refunds differ, the larger
  counts.
- Stripe's answer lists at most a first page of refunds. If there are more, or if the listed ones add up to
  less than Stripe's sum, what is left of an approval is unknown, and a person decides.
- **An accepted refund is not a completed one.** Stripe can take it as `pending` and fail it later, for
  example when your balance is too low. The gateway records that Stripe has accepted it.

### Intercom (`intercom`, support tickets)

Reads `GET /tickets/{id}` for one API version (`Intercom-Version`). A ticket has no fixed place for a
refund, so you say which attributes hold what.

| Setting | Meaning |
|---|---|
| `secret` | Name of the stored credential that can only read tickets |
| `base_url` | Your region: `https://api.intercom.io`, `https://api.eu.intercom.io` or `https://api.au.intercom.io` |
| `customer` | `external_id` or `email` of the ticket's contact |
| `request` | The attribute with what the customer wants, and its values that mean a refund |
| `payment` | The attribute with the payment's id |
| `bots_may_file` | Off: a request that a bot or an app has filed does not count, so an agent cannot file the request it then acts on |
| `approval` | The attribute with your decision, its values, the approved amount with its currency and decimals, the first day, how many days it holds, and **the ids of the teammates whose approval counts** |

- An approval counts only when the ticket's history shows that a listed teammate gave it. If anybody else
  changes the payment, the amount or the date after that, it is void.
- Text on a ticket is never interpreted.
- A ticket names one customer. A group ticket with several contacts names none, and a person decides.
- The API returns up to 500 history entries. A longer history is not complete, and a person decides.

### Any JSON API (`json`, all three kinds)

For a payment system, a support desk or a CRM of your own, or a small service in front of one. It names
the URL with `{id}` in it, and for each field where in the answer it is.

```json
{
  "provider": "json", "id": "customer_id",
  "url": "https://crm.example.com/v1/customers/{id}",
  "auth": {"type": "bearer", "secret": "crm-read"},
  "fields": {"id": "customer.id", "status": "customer.state"},
  "values": {"status": {"active": ["active"], "blocked": ["blocked", "fraud"], "closed": ["closed"]}}
}
```

- `values` says what your system's words mean. A word that is not listed means nothing.
- A 404 means "there is no such record". So the address must be that of the system itself.
- An approval in such an answer is taken as it is said. Your service has to make sure who may give it.
- `refunds` of a payment source says where the list of refunds is. Without it, or when the list adds up to
  less than `refunded_amount`, what is left of an approval is unknown.

### A provider that is not listed

Write a small service in front of it and use `json`, or add an adapter: a class in
`backend/src/honeybee/records/` that says what to request, how to read the answer, and which credentials to
refuse. Nothing else changes ([development.md](development.md)).

### What a provider sees

The request that its documentation describes, from the address of your deployment, with
`User-Agent: honeybee-gateway/1.0`. Not who your agent, your user or your company is, and nothing about the
decision. A refund carries the ticket's id and the gateway's id of the call in its metadata.

## What was verified

**Neither adapter has ever talked to the provider itself.** There were no accounts, no live payments and
no paid calls. They were written from what the providers publish, and tested against the example objects in
it and against local stand-ins (`honeybee_demo.providers`).

| | Read directly | Known only from search results |
|---|---|---|
| Stripe | The OpenAPI description, [`stripe/openapi`](https://github.com/stripe/openapi) at `2b75040` (2026-12-24), API version `2026-09-30.endive`: the requests, the objects, the error types, and that a refund of more than is left is refused. The permissions that an app can ask for, [`stripe/stripe-apps`](https://github.com/stripe/stripe-apps/blob/32405661ab087ccf268bfbf47e0f73f534edf641/schema/stripe-app.schema.yaml) at `3240566`: `charge_read`, `charge_write` and `payment_intent_read`, and none for refunds. The command above, [`stripe/stripe-cli`](https://github.com/stripe/stripe-cli/blob/9d968107d5076530d2c7d50587b96f657323e29a/pkg/cmd/resource/keys_permissions.go) at `9d96810` (its code was read, it was not run) | That restricted keys have the same permissions, with refunds under *Charges and Refunds* ([docs](https://docs.stripe.com/keys/restricted-api-keys)), that a missing one is answered with 403, and how idempotency keys behave ([docs](https://docs.stripe.com/api/idempotent_requests)) |
| Intercom | The OpenAPI description, [`intercom/intercom-openapi`](https://github.com/intercom/intercom-openapi) at `5b91090` (2026-12-23), version 2.19: the request, the ticket, its history, and that `PUT /tickets/{id}` accepts an `admin_id` | That reading takes the scope *Read tickets* ([docs](https://developers.intercom.com/docs/build-an-integration/learn-more/authentication/oauth-scopes)) |

The providers' documentation sites could not be opened from the environment this was built in.

**Not known, and to be tested first in a pilot, in the providers' test modes:**

- whether Intercom returns the label or the internal id of a list attribute (the adapter takes a list of
  accepted values, so both can be given);
- whether Stripe's `amount_refunded` counts refunds that are under way, and what a failed refund does to it
  (the adapter counts the larger of two sums, and a person decides when the listed refunds fall short of
  Stripe's sum);
- how soon a refund shows up when the payment is read again, and the rate limits of either API;
- currencies for which Stripe's smallest unit is not the usual one.

## What it cannot do

- **It cannot make the provider check the decision.** Another company's API does not know our receipts. If
  the refund key leaks, its holder can make refunds without the gateway. Keep it here only, and rotate it.
- **It cannot tell a real approval from one that a stolen account gave.** A listed approver's account in the
  support desk can approve up to your limit. Protect those accounts, and keep the limit where a wrong
  refund is bearable.
- **No exactly-once promise.** A call without an answer is never repeated by the gateway. It looks for the
  refund at the provider and otherwise asks a person
  ([ADR-0014](adr/0014-unknown-outcomes-are-reconciled.md)).
- **A small gap stays** between reading the records and making the refund. If a colleague refunds the same
  payment in that moment, the provider's own limit decides.
- **It does not judge whether the customer is right.** That is what your approver does.
