# Shadow evaluation of past refunds

What would the gateway have decided on the refunds that your company has already dealt with? A shadow evaluation
answers that from an export of your books. **It asks no system, sends nothing and makes no refund.** It needs no
agent, no connection, no credential and no right to change anything on your side.

Why it is built this way is in [ADR-0028](adr/0028-shadow-evaluations-know-no-names.md).

## Contents

- [Two ways to run it](#two-ways-to-run-it)
- [In the console](#in-the-console)
- [On your own machine, without a network](#on-your-own-machine-without-a-network)
- [What an export can say](#what-an-export-can-say)
- [The settings file](#the-settings-file)
- [How a line becomes a verdict](#how-a-line-becomes-a-verdict)
- [The report](#the-report)
- [What leaves your machine, and what is kept](#what-leaves-your-machine-and-what-is-kept)
- [What it cannot show](#what-it-cannot-show)
- [How to check it](#how-to-check-it)
- [From here to a pilot](#from-here-to-a-pilot)

## Two ways to run it

| | In the console | On your own machine |
|---|---|---|
| Where the file is read | In your browser | By a command, without a network |
| What reaches Honeybee | The columns that you pick, with numbers in place of names | Nothing |
| What is kept | The report and its lines, 30 days unless you say otherwise | What you write to your own disk |
| Who has a record of it | The audit trail of your organization | Nobody |
| For | Working on it together | A first look, or data that may not leave |

Both use the same code for the verdicts, and give the same numbers for the same file and policy.

## In the console

*Shadow evaluation*, under *Analyze*. It takes `shadow:write` to make one and `shadow:read` to see one. Administrators
and policy authors have both. The role `shadow_analyst` has these two and nothing else, for somebody who should
see the refunds and not the rest.

1. **Choose the file**, a CSV with one line for each refund that was made or refused. Or try it with made-up refunds.
2. **Say what its columns mean.** Names that are ours are recognised by themselves. Where a column has words
   of your own, such as *released*, say what each one means. What is the same for every line can be stated once.
3. **State your limits**: from which amount a person looks, how old a payment may be, and so on. They are the
   same as in the [set-up of the real thing](integrations.md).
4. **Look at what is going to be sent**, line by line if you like. Then evaluate.

The settings can be saved as a file and used again, here and with the command.

**An organization that only evaluates.** The operator of an installation can create one that does nothing else:

```bash
docker compose run --rm ops create-tenant --slug prospect --name "A prospect" --admin-email lead@prospect.example --evaluation
```

Its people can evaluate, manage their own accounts, set how long things are kept, and read their audit trail. Every
other route refuses them (`403 evaluation_only`), administrators included. So there can be no agent, no tool, no
credential and no connection to one of your systems, by mistake either. When the company decides to go on, with the id
that `create-tenant` has printed:

```bash
docker compose run --rm ops activate-tenant --tenant-id 00000000-0000-0000-0000-000000000000
```

## On your own machine, without a network

The command is part of the API's image. `--network none` leaves the container no way out, whatever is in it:

```bash
mkdir -p shadow && docker run --rm --network none --user "$(id -u):$(id -g)" -v "$PWD/shadow:/data" honeybee-api:local shadow --example /data
```

```bash
docker run --rm --network none --user "$(id -u):$(id -g)" -v "$PWD/shadow:/data" honeybee-api:local shadow /data/refunds.csv --map /data/map.json --out /data/report
```

The first one writes made-up refunds and their settings. The second one evaluates them, and does the same with
yours. It writes `report.html`, `report.json` and `lines.csv`, readable by you alone. It needs no configuration, no
key and no database, and it refuses to open a connection or to start a program even where a network is there.

`--policy policy.json` tries a policy of yours instead of the one that comes with Honeybee. `--fields` lists what
an export can say.

## What an export can say

Three columns are needed. Every other one that you have makes the answer more definite, and what is missing is
[said to be missing](#how-a-line-becomes-a-verdict).

| Column | What it is | Words |
|---|---|---|
| `at` | When the refund was decided on. Needed | |
| `amount` | How much was refunded, or asked for. Needed | |
| `outcome` | What became of it. Needed | `made`, `refused`, `open` |
| `by_a_person` | Whether a person decided on it | `yes`, `no` |
| `minutes` | How long that took them | |
| `payment.id` | Which payment. Lines with the same one are refunds of it | |
| `payment.captured_amount` | How much was collected | |
| `payment.status` | What became of the payment. Not needed where the amount collected is stated | `paid`, `authorized`, `pending`, `failed` |
| `payment.refunded_amount` | How much of it had gone back before this refund. Leave it out if you only have today's total: the refunds in the file are counted | |
| `payment.currency` | The currency of the payment and of the refund | |
| `payment.created_at` | When it was paid | |
| `payment.disputed` | Whether the customer had disputed it with their bank by then | `yes`, `no` |
| `payment.customer` | Who paid | |
| `ticket.found` | Whether a request of the customer is on record | `yes`, `no` |
| `ticket.status` | Whether that request was open at the time | `open`, `closed` |
| `ticket.request` | What they asked for | `refund`, `other` |
| `ticket.customer` | Who asked, by the name that `payment.customer` uses | |
| `ticket.payment` | About which payment, if the request says so | |
| `authorization.found` | Whether anybody at the company authorized it | `yes`, `no` |
| `authorization.status` | What they decided | `approved`, `pending`, `rejected`, `revoked` |
| `authorization.approved_amount` | Up to how much | |
| `authorization.approved_at` | When they decided | |
| `authorization.valid_from` | From when it was good. Not stated: from the decision on | |
| `authorization.valid_until` | Until when. Not stated: as long as your settings say | |
| `authorization.currency` | In which currency, if not in that of the payment | |
| `authorization.customer` | For which customer, if they said so | |
| `authorization.payment` | For which payment, if they said so | |
| `customer.found` | Whether your customer records have them | `yes`, `no` |
| `customer.status` | How those had them at the time | `active`, `blocked`, `closed` |
| `customer.refunds_allowed` | Whether they may have refunds at all | `yes`, `no` |

**State what was true at the time**, not what is true today. A customer who was blocked last week was not
blocked when they got their money back in spring. If you only know today's state, leave the column out.

There is no column for names, addresses, notes or reasons, and any other column is refused.

## The settings file

What the console saves and the command reads with `--map`:

```json
{
  "columns": { "at": "Refund date", "amount": "Amount", "outcome": "Result", "authorization.status": "Finance" },
  "study": {
    "name": "Refunds of the spring",
    "limits": { "currency": "usd", "person_above": 50000, "refund_days": 90 },
    "writing": {
      "decimals": 2, "decimal_mark": ".", "dates": "year_first", "utc_offset": "+00:00",
      "words": { "outcome": { "made": ["refunded"], "refused": ["declined"] }, "authorization.status": { "approved": ["released"] } },
      "for_all": { "payment.currency": "usd", "ticket.status": "open" }
    },
    "reviews": { "minutes": 4, "cost_per_hour": 30 }
  }
}
```

| Part | Meaning |
|---|---|
| `columns` | Our column → the title of yours |
| `study.limits` | `currency` and `person_above` (in the smallest unit) are needed. `people_needed` (1), `refund_days` (90), `unasked` (`require_approval` or `deny`), `approval_days` (30: how long an approval is good for where the export does not say it) |
| `study.writing` | How your file writes amounts and times: `decimals`, `decimal_mark` (`.` or `,`), `dates` (`year_first`, `day_first`, `month_first`), `utc_offset` for times without a zone, your `words`, and what is the same `for_all` lines |
| `study.reviews` | What a person's look costs you: `minutes`, unless the export has a column for it, and `cost_per_hour`. Left out, the report counts looks and names no time and no money. There are no figures of ours in it |

## How a line becomes a verdict

Each line is put before the same rules, by the same code, as a call of an agent would be: the
[six questions](integrations.md) about a refund, and your own policy. What the line says takes the place
of the records.

| Verdict | Means |
|---|---|
| **Runs by itself** | Every question is answered with yes, and no rule wants a person |
| **A person decides** | A question is open, or a rule asks for a look, for example above your limit |
| **Refused** | Something on record speaks against it, for example that finance has turned it down |
| **Your export does not say enough** | With what is missing, it could be any of these. It is counted on its own, never as a success |

- **Four stages.** Each line is judged with your payment records alone, then with the support tickets, with your
  [financial authority](financial-authority.md), and with your customer records. So the report shows what each
  connection would bring before you build it.
- **Earlier refunds count.** The refunds of the same payment that the file has before a line are taken off what
  is left, and one within the hour before brings a person in.
- **A line that cannot be read is left out**, and the report says which one and what was wrong with it, without
  repeating the value.
- **Your own rules decide as well.** If your policy already has the ready-made workflow, the evaluation uses its tool
  with all your rules for it, and the limits of the evaluation in place of the workflow's. If not, it uses a name for
  the tool that your policy does not mention, so that rules for some other tool do not decide by accident.

## The report

How many refunds and how much money would have run by themselves, waited for a person or been refused, at each
stage; the reasons; what your export lacks; and, where you gave minutes and an hourly rate, what people
spend on it now and would then, **as a range**, because what the export does not say may turn out either way. Two
lists are for looking up in your own file, by line number:

- **Made then, and refused by these rules.** Either the refund was wrong, or the rule does not fit you.
- **Refused then, and run by these rules.** Somebody knew something that no record says.

It can be exported as a page (HTML, without scripts and without anything from elsewhere), as a table (CSV) and as
JSON. For the 240 made-up refunds, of which 235 can be read:

| With these connected | Runs by itself | A person decides | Refused | Not enough said |
|---|---|---|---|---|
| Payment records | 0 | 232 | 3 | 0 |
| Payment records and support tickets | 0 | 222 | 13 | 0 |
| Payment records, support tickets and your financial authority | 173 | 25 | 33 | 4 |
| All of these, and your customer records | 168 | 29 | 33 | 5 |

These refunds are invented, with faults put in on purpose. The numbers show what a report looks like, and say
nothing about any company.

**It can come out that people have more to do than before**, for example when nobody looks at refunds today, or when
finance decides on none of them in a form that a system could sign. The report says so.

## What leaves your machine, and what is kept

| | Console | Command |
|---|---|---|
| Your file, its name and its other columns | Stay in the browser | Stay on your disk |
| Names and numbers of payments and customers | Replaced in the browser, by the place where each comes first: 0, 1, 2 … The server refuses anything else in these columns (`422 names_not_replaced`), and nobody there can turn them back | Compared in memory only |
| Your own words | Replaced in the browser by ours | Not repeated |
| A cell that does not fit its column | Sent as `?` | Not repeated |
| What you call the evaluation | Sent and kept: put no names in it | In the report |
| Amounts, times, states | Sent | Read |
| The report and the lines with their verdicts | Kept for your organization alone, for 30 days (1 to 365, *Tenant* → *Data retention*), then gone from every screen at once and deleted by the next run of `honeybee prune` | Written where you say |
| Who made, exported or deleted it | In the audit trail, with counts and digests | |

**What is kept is not anonymous.** It has no names, but whoever knows that a customer got USD 412.07 back on
3 March finds the line. Delete an evaluation when you are done with it: that works at once. As with all data,
older [backups](recovery.md) keep it until they are gone.

## What it cannot show

- **What your export says about an authorization is taken as if your finance had signed it.** Nobody has checked
  who wrote it. In operation only a [signed statement](financial-authority.md) counts, and until your finance's
  system gives one, a person decides on every refund.
- **It knows the refunds that reached your books.** What an agent would have asked for beside them, or what somebody
  would have talked it into, nobody can say. For that there is the [benchmark](evaluation.md), with other people's
  refunds and made-up attacks.
- **In operation the gateway reads every record itself**, right before the decision and again before anything is
  sent. An export is a copy, and it may be wrong in ways that the systems are not.
- **An export does not say whether a person has filed a request.** One that a bot or an app has filed, or a settled
  ticket that one has opened again, waits for a person in operation
  ([integrations.md](integrations.md#intercom-intercom-support-tickets)). Here it counts like every other. If
  programs create tickets in your support desk, leave `ticket.request` empty on their lines.
- Limits on how often an agent may call, and what the detectors look for in texts, are not in it.
- **Whether a refund was right, only you can say.** The report compares rules with what happened. It does not
  know the truth about either.
- One currency and one kind of operation: customer refunds.

## How to check it

The report names three kinds of digests (SHA-256): of the lines as they were read, of the rules of each stage, and of
all verdicts with the rules. Whoever has the same file, the same settings and the same policy gets the same ones, with
the console or with the command. For the made-up refunds and the policy that comes with Honeybee, they are

| | SHA-256 |
|---|---|
| The lines as they were read | `2914bf716e25905f0c8aeb9c098c007aeb7ac7552ac593a2e951923364e6dcd4` |
| All verdicts, and the rules | `9288b935eeb75f9c0685f1191d3c4af13743fcf6e516bb2889f98ebadaba2aea` |

`backend/tests/unit/test_shadow.py` fails if this page says something else. That the verdicts are the gateway's own is
tested too: `backend/tests/integration/test_shadow.py` plays seventeen situations through the real gateway, with
stand-ins for the four systems, and through an evaluation of the matching line.

## From here to a pilot

1. Run it on your own machine with a month of refunds, and go through the two lists.
2. Add columns until little is left in *your export does not say enough*, or accept what is.
3. Decide on the limit. A person looks at everything above it.
4. Find out who can sign what finance decides: [financial-authority.md](financial-authority.md). Until then nothing
   runs by itself, and the other checks work all the same.
5. [Set the workflow up](integrations.md) in the providers' test modes. What else has to be there before a pilot is in
   [pilot-readiness.md](pilot-readiness.md), and what the gateway does not do yet in
   [known-limitations.md](known-limitations.md).
