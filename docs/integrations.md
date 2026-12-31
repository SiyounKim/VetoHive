# Connecting your systems

How to let agents make customer refunds that rest on your own records: what your payment provider, your
support desk and your CRM have on file, and what your finance has authorized. Why it is built this
way: [ADR-0019](adr/0019-evidence-from-several-systems.md),
[ADR-0026](adr/0026-only-finance-authorizes.md) and [ADR-0027](adr/0027-records-are-of-now.md). The routes:
[api.md](api.md#setting-up-a-workflow). The policy behind it:
[policy-language.md](policy-language.md#workflows-that-need-evidence). What your finance system has to
answer: [financial-authority.md](financial-authority.md).

## Contents

- [What it does](#what-it-does)
- [Setting it up](#setting-it-up)
- [Trying it on past refunds](#trying-it-on-past-refunds)
- [Credentials](#credentials)
- [Providers](#providers)
- [Records of now](#records-of-now)
- [What was verified](#what-was-verified)
- [Asking the providers' own test environments](#asking-the-providers-own-test-environments)
- [What it cannot do](#what-it-cannot-do)

## What it does

**A payment record alone never authorizes a refund.** Before a refund, the gateway asks six questions, and
each is answered on its own:

| Question | Confirmed when | Otherwise |
|---|---|---|
| Is there such a payment, and was it collected? | The provider has it, and the money was captured | Refused |
| Did the customer who paid ask for this refund? | The ticket asks for a refund, names this payment, and its customer is the one who paid | Refused if there is no such ticket or it says something else; a person decides if it leaves this open, or if you have not connected tickets |
| Is the payment one that you refund? | It is young enough, not disputed, in your currency, and the customer is not blocked | A person decides |
| Has your financial authority authorized it, for this much? | Your finance system has signed that it approved a refund of this payment, for this customer, in this currency, and enough of the amount is left | Refused when it says something else, or has rejected or revoked it; a person decides if it has not decided yet, or does not answer, or if you have not connected it |
| May it be made now? | The first day has come, and the authorization has not run out | Refused before the first day; a person decides after the last |
| Is enough of the payment left? | The provider says so, all earlier refunds counted | Refused |

A refund with six confirmed answers is made at once, as long as no more goes back on the payment than the
limit that you set. Above it, in one refund or in several, a person decides in the console in any case. If the
payment provider does not answer, nothing is refunded, and the agent can try again. If your support desk, your CRM
or your finance system does not answer, a person decides, and is told what is missing.

**Right before the refund is sent, the gateway asks all of them again.** If anything that counts says something
else by now, or cannot be read, nothing is sent: the authorization was taken back, a colleague has refunded the
payment, the customer was blocked. The agent calls again, and is answered by what is true then. An old copy from a
cache counts for nothing, whatever its date says ([Records of now](#records-of-now)).

**An approval that somebody has noted on a ticket authorizes nothing.** Whoever can write tickets could set it, in
anybody's name. It is shown to the person who decides, and a refund that was turned down there is refused.

What you get from each further system:

| You connect | The gateway can answer | What a person still does |
|---|---|---|
| Payment records | Existence, eligibility, remaining amount | Decides on every possible refund. Impossible ones never reach them |
| … and support tickets | Also the customer's intent | Authorizes every refund that a customer has asked for |
| … and your financial authority | All six | Approves in your finance system. Decides here on what is open, and above the limit |
| … and customer records | All six, with your CRM's block list | The same, and on blocked customers |

## Setting it up

In the console: **Integrations**. You need an administrator, or an agent manager and a policy author.

1. **Choose** a starting point and fill in the settings. For the ticket fields, use the names exactly as
   your support desk shows them. For the financial authority, enter the public key that your finance has given
   you, and compare its thumbprint with them over a second way.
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

**Notice when it stops working.** An expired credential or an outage at the payment provider stops every refund,
and nobody is asked in its place. At one of the other systems it means that people decide on every refund. The page
**Integrations** shows what the last day's lookups of each system came to, and alerts fire when most of them fail
(`HoneybeeRecordsUnavailable`, `HoneybeeRecordsIncomplete`), when answers are old (`HoneybeeRecordsNotCurrent`), and
when most refunds are stopped right before they are sent (`HoneybeeCallsNotConfirmed`)
([observability.md](observability.md#alerts)).

## Trying it on past refunds

There are two ways. The **[shadow evaluation](shadow-mode.md)** takes an export of your books and needs none of the steps
above: use it first, to see whether this is worth setting up. The **replay** below takes the answers of the systems
themselves, or calls that came through the gateway, and tries one exact policy on them before you activate it.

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
               "ticket": {"id": "631", "type": "ticket", "…": "…"},
               "authorization": {"payment": "pi_…", "authorization": {"id": "RA-1029", "…": "…"}}}}
  ```

  The console shows an example for your own set-up under "What a case looks like". Take the answers of the
  requests that [Providers](#providers) names, unchanged. Do include the refund
  itself: the replay takes the records back to the moment of the case. `null` instead of a record says
  that there was none. What your finance decided goes in as a statement without its signature
  ([financial-authority.md](financial-authority.md#the-statement)): the replay believes it, since you say it about
  your own past. Leave it out if you do not know. Then a person decides on the case, as they would have.
- **Calls on record.** What your agents asked the gateway for. Connect the systems first and leave the old
  policy in place, so that every refund still waits for a person. The gateway then looks up the records,
  and after a week you can replay the new policy on real requests.

**Read it with care.** A case is left out, with the reason, when its record does not say enough. These are
not refusals, and a replay of which half is left out says little. A replay does not show rate limits, what the
detectors would find today, whether the same refund was asked for twice, whether a record would have changed right
after the decision, or what an agent would have done after another answer. A dispute on a payment is left open,
since the provider does not say when it began.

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
- **People approve in one place.** Stripe can have approval rules of its own, and a key that is marked as an agent's
  has some from the start, for refunds too. Give the gateway a key that none of them applies to
  ([why](#stripe-stripe-payments)).

| For | Permissions | Must not have |
|---|---|---|
| Reading payments at Stripe | *Charges and Refunds*: Read; *PaymentIntents*: Read | Any Write permission |
| Making refunds at Stripe | *Charges and Refunds*: Write (it includes Read) | Anything else |
| Reading tickets at Intercom | *Read tickets* | *Write tickets*, or anything else |
| Reading the statements of your financial authority | Whatever your finance system calls it: reading them | Approving, or anything else |

**Let Stripe confirm the names before you create the keys.** Stripe's command line tool lists the permissions
that a request needs. It asks Stripe with a secret key of yours, so take one of a test environment:

```bash
stripe keys permissions "GET /v1/charges/:id" "GET /v1/payment_intents/:id" "POST /v1/refunds"
```

**No agent may hold a credential that can write what the evidence rests on.** With Intercom, a program that
may write tickets can name one of your teammates as the author of a change. Whoever has such a token can file a
refund request in a colleague's name. It cannot authorize one: that is why the authorization comes from another
system. The gateway refuses a tool that can write to the address of your financial authority, and a set-up in which
the authority shares its address or its credential with another system. The preview warns when another tool of the
gateway writes to one of the other systems. It does not know about credentials that exist elsewhere.

## Providers

Every source takes `id` (the argument of the tool that names the record) and `timeout_seconds` (3 by
default, at most 10). The gateway keeps no copy of a record to decide on, and asks for each record twice: before
the decision, and right before it sends a refund. What an answer has to show: [Records of now](#records-of-now).
The settings, with their descriptions, are also in the console and at
`GET /v1/admin/integrations/templates`.

Two reads for a refund are far below what the providers allow. Stripe takes 100 requests a second for an account, 25 in
a test environment, and on average 500 reads for each payment. Intercom takes 10,000 a minute from one app
([where this is from](#what-was-verified)). Over the limit, a record counts as unknown, like any other that cannot be read.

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
  less than Stripe's sum, what is left of an authorization is unknown, and a person decides.
- **An accepted refund is not a completed one.** Stripe can take it as `pending` and fail it later, for
  example when your balance is too low for 45 days. The gateway records that Stripe has accepted it.
- **Stripe can put a refund before somebody of yours, and make it days later.** When an approval rule at Stripe applies
  to the gateway's key, Stripe answers with the error `approval_required` and keeps the request for up to 14 days. It
  makes the refund when somebody approves it there, and asks the gateway nothing more, whatever your records say by
  then. So keep such rules off this key. If one applies all the same, the call stays open (`upstream_held_back`): an
  event says so, and nothing else is refunded on this payment. The gateway looks for the refund for about a day. After
  that, or when it was rejected at Stripe, note on the call what became of it.
- **Three currencies have a unit of their own at Stripe**: 5 Icelandic krónur are `500`, 5 Ugandan shillings are `500`,
  and 5 Malagasy ariary are `5`. Your limit, your agents and your finance have to mean the same by a number as Stripe
  does. The preview warns.

### Intercom (`intercom`, support tickets)

Reads `GET /tickets/{id}` for one API version (`Intercom-Version`). A ticket has no fixed place for a
refund, so you say which attributes hold what. **The id is the one of the API** (`id`), and not the number that the
Inbox shows (`ticket_id`). With the other one, there is no such ticket, or it is about something else, and the refund
is refused.

| Setting | Meaning |
|---|---|
| `secret` | Name of the stored credential that can only read tickets |
| `base_url` | Your region: `https://api.intercom.io`, `https://api.eu.intercom.io` or `https://api.au.intercom.io` |
| `customer` | `external_id` or `email` of the ticket's contact |
| `request` | The attribute with what the customer wants, and its values that mean a refund |
| `payment` | The attribute with the payment's id |
| `only_people_create` | Off: what a ticket says from the start does not count until a person has set it, because Intercom does not show who has created a ticket. Switch it on if no agent, bot or app of yours can create tickets |
| `bots_may_file` | Off: a request that a bot or an app has set does not count, and a closed ticket that one has opened again does not count as open. So an agent cannot file the request it then acts on |
| `approval` | Optional: the attribute in which your colleagues note a decision, its values, the amount with its currency and decimals, the first day, how many days it holds, and the ids of the teammates whose notes are read. **It authorizes nothing.** A refund that was turned down there is refused, and whoever decides here sees the note |

- A note counts only when the ticket's history shows that a listed teammate made it. If anybody else
  changes the payment, the amount or the date after that, it is void.
- Text on a ticket is never interpreted.
- **Who has created a ticket is on record nowhere.** Intercom's answer does not say it, and what a ticket is given when
  it is created is in no entry of its history. So you have to say whether anybody but people can create tickets. An
  agent with a tool that creates tickets is such a program. If you say that only people can and a program can all the
  same, its ticket counts as the customer's word, and only your finance stands between it and the refund.
- **A ticket that was closed is open again only if the history shows that a person has opened it.** Otherwise a program
  could take up a request that the customer has settled, while your finance's authorization still stands.
- A ticket names one customer. A group ticket with several contacts names none, and a person decides.
- The API returns up to 500 history entries. A longer history is not complete. Then it cannot be seen who filed the
  request, so unless `bots_may_file` is on, the request does not count, and a person decides.

### Your financial authority (`authority`, authorizations)

The only provider whose word can authorize a refund. It is yours: the system in which your finance decides, or a
small service in front of it, that signs each answer. [financial-authority.md](financial-authority.md) has the
protocol and a complete example.

| Setting | Meaning |
|---|---|
| `url` | Its address, with `{id}` for the payment. Not the address of any other system in the set-up |
| `auth` | How the gateway signs in, with a credential that can only read the statements, and that is used for nothing else |
| `issuer`, `audience` | What each statement names as its author, and as the gateway that it is for |
| `keys` | One to five public keys as JSON Web Keys, each with a name of its own (`kid`) |

- **Naming it takes an administrator** (`authorities:write`): whoever could enter a key of their own would be the
  authority.
- If it does not answer, or cannot prove what it says, a person decides. An answer that somebody else has signed,
  or that belongs to another question, is an event of high severity, and the alert `HoneybeeRecordNotProven` fires.

### Any JSON API (`json`, payments, tickets and customers)

For a payment system, a support desk or a CRM of your own, or a small service in front of one. It names
the URL with `{id}` in it, and for each field where in the answer it is.

```json
{
  "provider": "json", "id": "customer_id",
  "url": "https://crm.example.com/v1/customers/{id}",
  "auth": {"type": "bearer", "secret": "crm-read"},
  "fields": {"id": "customer.id", "status": "customer.state"},
  "values": {"status": {"active": ["active"], "blocked": ["blocked", "fraud"], "closed": ["closed"]}},
  "echo": "nonce"
}
```

- `values` says what your system's words mean. A word that is not listed means nothing.
- `echo` names the field in which your system repeats the header `Honeybee-Nonce` of the question. It shows that the
  answer is of now. **Without it a person decides on every refund that rests on this record**
  ([Records of now](#records-of-now)).
- A 404 means "there is no such record". So the address must be that of the system itself. With `echo`, a 404
  repeats the value too.
- An approval in such an answer is a note, as on any ticket, and authorizes nothing.
- **For tickets, your service answers for who has filed a request.** The gateway cannot see it in such an answer. Leave
  the request out if a program has filed it, or has opened the ticket again: then a person decides.
- `refunds` of a payment source says where the list of refunds is. Without it, or when the list adds up to
  less than `refunded_amount`, what is left of an authorization is unknown.

### A provider that is not listed

Write a small service in front of it and use `json`, or add an adapter: a class in
`backend/src/honeybee/records/` that says what to request, how to read the answer, and which credentials to
refuse. Nothing else changes ([development.md](development.md)).

### What a provider sees

The request that its documentation describes, from the address of your deployment, with
`User-Agent: honeybee-gateway/1.0`. Not who your agent, your user or your company is, and nothing about the
decision. A refund carries the ticket's id and the gateway's id of the call in its metadata.

## Records of now

A refund rests on what is true when it is sent, not on what was true when somebody last looked. So:

1. **An answer from before the question counts for nothing**: one with an older date (clocks may differ by two
   seconds), one that a cache has kept by its own word (`Age`), and one whose record is of an earlier time by its own
   word (`as_of`). The gateway asks caches not to answer (`Cache-Control: no-cache`), and does not rely on it.
2. **An answer has to show that it was made for this question.** A date is not enough: anybody on the way can put a
   new one on an old copy.
3. **Everything is asked for again right before a refund is sent**, and the policy decides again on what the answers
   say then.

| System | How it shows that its answer is of now | What you have to do |
|---|---|---|
| Stripe | It numbers its answers (`Request-Id`). The second answer must not have the number of the first | Nothing |
| Intercom | The same, with `X-Request-Id` | Nothing |
| Your financial authority | It repeats the question's random value in what it signs | What [financial-authority.md](financial-authority.md) says |
| Any JSON API | It repeats the question's random value in the field that `echo` names | Let it repeat the value, or put a small service in front of it that does |

**A system that can only show a date does not run anything by itself.** What it says against a refund counts. What it
says for one needs a person, who sees `records_not_current`. The preview warns, the page **Integrations** says for each
system how it shows it, and `honeybee check-policies` lists the tools concerned.

**A small service in front of a CRM** has one job: read the record from the CRM when it is asked, and only then, and
answer with the value of the question in it. It must not repeat the value on something that it has kept. If your CRM
offers a choice between a fast copy and the current record, take the current one. A `Date` or an `Age` of the CRM's
own answer should be handed through: the gateway takes both at their word, and then finds out a copy that you did
not know of.

**What the gateway stops** right before it sends, always with nothing sent, and with neither the idempotency key nor an
approval used up:

| Code | What happened | What the agent should do |
|---|---|---|
| `409 records_changed` | A record says something else than a moment ago. The call's page names which | Call again |
| `409 decision_outdated` | The records are the same, and the policy does not let the call through any more: a time has passed, a grant has ended, somebody has switched something off | Call again |
| `503 facts_unavailable` | A record could not be read again | Try again after half a minute |
| `503 decision_not_confirmed` | The gateway could not look, because of its database or a defect of its own | Try again after half a minute |

A record that says something else each time it is read, such as one with a counter in a field that you have named, can
never run by itself. `HoneybeeCallsNotConfirmed` fires then. Name only fields that mean something.

**One refund at a time on a payment.** While one is under way, further ones on the same payment are refused
(`operation_in_doubt`), whichever tool they come with and whichever of its names they use. So are they while nobody
knows how one ended.

## What was verified

The financial authority is a protocol of ours. It was tested with every kind of key it accepts, against the
example in its guide and against the demo's stand-in (`honeybee_demo.finance`), and never with a real finance system.

**Neither of the two other adapters has ever talked to the provider itself.** There were no accounts, no live payments and
no paid calls. They were written from what the providers publish, and tested against the example objects in
it and against local stand-ins (`honeybee_demo.providers`).

| | Read directly | Known only from search results in the official documentation, on 2026-12-31 |
|---|---|---|
| Stripe | The OpenAPI description, [`stripe/openapi`](https://github.com/stripe/openapi) at `2b75040` (2026-12-24), API version `2026-09-30.endive`: the requests, the objects, the error types, and that a refund of more than is left is refused. The permissions that an app can ask for, [`stripe/stripe-apps`](https://github.com/stripe/stripe-apps/blob/32405661ab087ccf268bfbf47e0f73f534edf641/schema/stripe-app.schema.yaml) at `3240566`: `charge_read`, `charge_write` and `payment_intent_read`, and none for refunds. The command above, [`stripe/stripe-cli`](https://github.com/stripe/stripe-cli/blob/9d968107d5076530d2c7d50587b96f657323e29a/pkg/cmd/resource/keys_permissions.go) at `9d96810` (its code was read, it was not run). The two descriptions in the same place, `api/openapi-spec/`: the list of error codes, with `approval_required`, `action_blocked` and `idempotency_key_in_use`, and what an approval request is, with `refund.create` among the actions that can wait for one | *Permissions:* reading refunds takes `charge_read`, changing them `charge_write`, which includes reading; both are under *Charges and Refunds* ([reference](https://docs.stripe.com/keys/permissions-reference), [restricted keys](https://docs.stripe.com/keys/restricted-api-keys)). A missing one is answered with 403, and the answer names it ([errors](https://docs.stripe.com/error-handling)). *Answers:* every request has a number of its own, `Request-Id` ([request ids](https://docs.stripe.com/api/request_ids)). *Repetitions:* the first answer to an idempotency key is kept for at least 24 hours, a 500 included ([idempotent requests](https://docs.stripe.com/api/idempotent_requests)). *Approval rules* and the 14 days ([two-party approvals](https://docs.stripe.com/account/approvals)). *Limits* ([rate limits](https://docs.stripe.com/rate-limits)). *Currencies* ([supported currencies](https://docs.stripe.com/currencies)). *Refunds that wait* up to 45 days for your balance ([refunds](https://docs.stripe.com/refunds)) |
| Intercom | The OpenAPI description, [`intercom/intercom-openapi`](https://github.com/intercom/intercom-openapi) at `5b91090` (2026-12-23), version 2.19, the newest one with a number there: the request, the ticket, its history, and that `PUT /tickets/{id}` accepts an `admin_id` | *Permissions:* reading takes the scope *Read tickets*, writing *Write tickets* ([scopes](https://developers.intercom.com/docs/build-an-integration/learn-more/authentication/oauth-scopes)). A missing one is answered with 401, not 403 ([changelog](https://developers.intercom.com/docs/references/preview/changelog)); the gateway treats both alike. *Sign-in:* a token as `Bearer`, at one of three regions ([REST API](https://developers.intercom.com/docs/build-an-integration/learn-more/rest-apis)). *Limits:* 10,000 calls a minute for an app and 25,000 for a workspace, counted in steps of 10 seconds ([rate limiting](https://developers.intercom.com/docs/references/rest-api/errors/rate-limiting)). *History:* at most 500 entries ([a ticket](https://developers.intercom.com/docs/references/rest-api/api.intercom.io/tickets/getticket)). *Which id* ([updating a ticket](https://developers.intercom.com/docs/references/rest-api/api.intercom.io/tickets/updateticket)) |

The providers' documentation sites could not be opened from the environment this was built in. A search that was limited to
them returned parts of their pages. **That search has corrected us once:** the gateway took every error of Stripe's for a
refusal, `approval_required` too. The agent could have asked again, and both refunds would have waited at Stripe for
somebody to approve them.

**Not known, and to be tested first in a pilot, in the providers' test modes:**

- whether Intercom returns the label or the internal id of a list attribute (the adapter takes a list of
  accepted values, so both can be given);
- whether Stripe's `amount_refunded` counts refunds that are under way, and what a failed refund does to it. The
  documentation says neither (the adapter counts the larger of two sums, and a person decides when the listed refunds
  fall short of Stripe's sum);
- how soon a refund shows up when the payment is read again;
- that every answer of Intercom has an `X-Request-Id`, and no two the same. Its documentation does not mention the header.
  Its own client library reads it ([`intercom-node`](https://github.com/intercom/intercom-node)), as `stripe-python`
  does with Stripe's ([`stripe-python`](https://github.com/stripe/stripe-python)). Without the header a person decides on every
  refund;
- with which HTTP status Stripe says `approval_required` (the gateway goes by the code and not by the status), and whether a rule
  applies to your key. Look under *Approvals* in Stripe's Dashboard;
- whether anything in Intercom's answer says who has created a ticket, and whom its history names when an app has opened
  one again. The published example of a ticket has the first state set by a bot, and no word of its creator.

## Asking the providers' own test environments

`backend/tests/integration/test_sandboxes.py` asks a provider what is assumed about it above: that a key which can only read
reads a payment and cannot refund it, that every answer has a number of its own, that a refund shows as soon as
somebody asks, that one idempotency key is one refund, that no more than what is left is refunded, and one refund the
whole way through the gateway, with a colleague who is faster on the second. Every test also runs against the stand-ins, always.
**Against the providers nobody has run them yet.** They take a test account of yours, and are skipped without one.

Nothing live can be reached with them. A key that is not for Stripe's test mode is refused before anything is sent, an answer
about live data ends the test, and in Intercom nothing is written before the workspace has given the name that you have
set. No money moves. What stays behind there is made up: customers, payments, contacts and tickets, named "synthetic".

**Stripe, in the test mode or a sandbox.** Three keys, none of them live:

| Variable | Key |
|---|---|
| `HONEYBEE_SANDBOX_STRIPE_READ_KEY` | The restricted key that the gateway reads with, as [above](#stripe-stripe-payments) (`rk_test_...`) |
| `HONEYBEE_SANDBOX_STRIPE_REFUND_KEY` | The restricted key that it refunds with (`rk_test_...`) |
| `HONEYBEE_SANDBOX_STRIPE_SETUP_KEY` | A key that may write customers, payment intents and refunds, to make the payments that the tests need |

**Intercom, in a test workspace.** Make a ticket type for customers, with a list attribute `Request type` that has an item `Refund`, and
a text attribute `Payment ID`:

| Variable | Value |
|---|---|
| `HONEYBEE_SANDBOX_INTERCOM_READ_TOKEN` | The access token that the gateway reads with, as [above](#intercom-intercom-support-tickets) |
| `HONEYBEE_SANDBOX_INTERCOM_WRITE_TOKEN` | One of another app, which may write tickets and contacts and read its own teammate (`read_single_admin`) |
| `HONEYBEE_SANDBOX_INTERCOM_WORKSPACE` | The id of the workspace, as in its web address |
| `HONEYBEE_SANDBOX_INTERCOM_TICKET_TYPE` | The id of the ticket type |

Set them in your shell, and nowhere in the repository. Then, from `backend/`, with PostgreSQL ([development.md](development.md)):

```bash
uv run pytest -q -rs tests/integration/test_sandboxes.py
```

A test that fails with `[sandbox]` and passes with `[stand-in]` has found a difference between the provider and what is assumed here.

## What it cannot do

- **It cannot make the provider check the decision.** Another company's API does not know our receipts. If
  the refund key leaks, its holder can make refunds without the gateway. Keep it here only, and rotate it.
- **It cannot tell whether your finance was deceived.** Whoever can write tickets can file a request in a
  colleague's name, or open a settled one again in it. If finance has approved it, the refund is made. Let finance look at the case itself
  ([RR-44](threat-model.md#8-residual-risks)).
- **It is as safe as your finance system and its key.** Whoever takes them over can authorize up to your limit. Keep
  the limit where a wrong refund is bearable.
- **No exactly-once promise.** A call without an answer is never repeated by the gateway. It looks for the
  refund at the provider and otherwise asks a person
  ([ADR-0014](adr/0014-unknown-outcomes-are-reconciled.md)).
- **A last moment stays** between the second look at the records and the refund: hundredths of a second for the gateway's
  own work ([measured](evaluation.md)), and the way to the provider and back. Another company's API takes no refund "only if nothing has changed". If a colleague refunds the
  same payment in that moment, the provider's own limit decides ([RR-42](threat-model.md#8-residual-risks)).
- **It cannot see a provider's own copies.** If a provider answers from a copy of its data that lags behind, the answer
  is new and what it says is not.
- **It does not judge whether the customer is right.** That is what your finance does.
