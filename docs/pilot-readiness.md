# Pilot readiness

What has to be true before a real company's systems are connected, what is there already, and what is missing. This is a
review by the team that built Honeybee, as of 2026-12-30 (C9). It is not an audit, nobody from outside has looked, and
**it does not say that Honeybee is ready for production.** Passing tests show that what was thought of works. They say
nothing about what nobody thought of.

A pilot here means: one company, a small number of refunds, in the providers' test modes first, with an amount above
which a person decides, and with people who look every day.

## Contents

- [In short](#in-short)
- [Ask the deployment itself](#ask-the-deployment-itself)
- [High availability](#high-availability)
- [Backup and recovery](#backup-and-recovery)
- [The audit key](#the-audit-key)
- [Strong agent authentication](#strong-agent-authentication)
- [Running it every day](#running-it-every-day)
- [What nobody has tried](#what-nobody-has-tried)
- [Decisions for the owner](#decisions-for-the-owner)

## In short

| | There | Missing before a pilot | Missing before real operations |
|---|---|---|---|
| [High availability](#high-availability) | Copies of the gateway share everything that matters through the database. A second database server can take over, and nothing is forgotten if replication is synchronous. Both tested | Nothing: a pilot can bear an hour without the gateway, because no refund is then made by an agent | A database with a synchronous standby, two copies of the gateway on different machines, something in front of them. The Compose deployment is one machine |
| [Backup and recovery](#backup-and-recovery) | Encrypted, signed backups once a day; a restore that checks everything; measured times | A restore by your people, with the real recovery key. A place off the machine | Recovery to any moment, which a managed PostgreSQL has |
| [The audit key](#the-audit-key) | It can be changed while the gateway runs. Every trail is verified daily | Somewhere to keep the lines that a change prints | Heads of the trails that leave the deployment by themselves; a key in a key management service |
| [Strong agent authentication](#strong-agent-authentication) | Tokens of the agent's platform, client certificates, and a switch for each agent, each tenant and the whole installation that refuses keys alone | One of the two set up with your real platform, then the switch | The same for every agent |
| [Running it every day](#running-it-every-day) | 30 alerts, each tested; health checks; updates that go back by themselves | Somebody whom the alerts reach. Today they are shown and sent to nobody | People on call, access reviews, a tested plan for an incident |
| Security from outside | Threat model, tests that notice when a safeguard is missing | An [independent penetration test](known-limitations.md#data-protection-and-compliance) of an isolated deployment, or the decision to begin without one | The same, repeated |

## Ask the deployment itself

```bash
docker compose run --rm ops check-readiness
```

One line for each point that the settings and the database can answer, with what to do about it, and exit status 2 while
anything is missing. For the deployment: encrypted and verified connections, a backup within 26 hours, the retention job
and the verification of the audit trails within two days. For each organization: agents that cannot sign in with a key alone, people
with a second factor or a company sign-in, a financial authority behind every tool that pays money back, a webhook that
tells somebody, and policies whose every part has an effect.

It cannot see whether a backup was ever restored, whether anybody reads the alerts, or anything else on this page.

## High availability

**What there is.** The gateway keeps nothing in its process that a decision rests on: approvals, idempotency keys,
the operations under way, the labels of sessions, the audit trail and the events that wait are in PostgreSQL. Rate limits
are shared through Valkey, and counted by each process while that is away.

**What was tested** (`backend/tests/integration/test_availability.py`, with real processes and two real PostgreSQL
servers, in CI on every push):

| What is lost | What happens |
|---|---|
| One of two copies of the gateway, killed while a call is under way | The other goes on at once. It does not send that call again: neither with the same key nor as a new one, until the resource or a person has said what became of it |
| (nothing: both copies get the same operation at the same moment) | One lets it through. The other refuses it, or asks a person |
| The database server, while agents work, with a **synchronous** standby that takes over | Calls under way get a `503`. Repeated with their keys, each is carried out once. Everything that was let through is on record, and the audit trail verifies. The gateway needs no restart |
| The database server **and** the gateway's process, while the resource works | The new server knows that the call was let through. It is not repeated |
| The same with an **asynchronous** standby that lags | What it had not received is forgotten. **The same refund would be made again** if the payment system let it. This test is there to show it |
| The standby, with no other one | Nothing is let through until it is back |

So the database is what has to be available, and it has to be **synchronous**: a transaction counts as committed once a
second server has it. That costs a round trip between the two for each of the few transactions of a call, which we have
not measured over a real distance.

**What it takes:**

1. **PostgreSQL 16 with a synchronous standby** and one address that follows the server in use. Managed databases offer
   this under names such as *Multi-AZ*. Ask yours whether a failover can lose a committed transaction. If you run it
   yourself: two standbys of which one has to answer (`ANY 1 (…)`), or a lost standby stops everything.
2. **Two copies of `api-gateway`** on different machines, with the same settings and the same `secrets/`. The receipt
   signing key above all: a resource accepts the receipts of one key.
3. **Something in front of them** that asks `/readyz` and leaves out a copy that does not answer 200. If agents show
   client certificates, it has to pass the TLS connection through ([deployment.md](deployment.md#agent-identity)).
4. **The network segmentation built anew.** It is what keeps agents from reaching resources without the gateway, and on
   one machine Compose does it ([deployment.md](deployment.md#network-segmentation)).
5. **Updates one copy after the other.** Versions of one generation run side by side
   ([recovery.md](recovery.md#updating-and-going-back)). `update.sh` is for one machine: there, an update is about 20
   seconds without an answer.

**The admin API, the console and Valkey** may be away for a while: agents go on, and what needs a person waits. While
`api-admin` is away, approvals expire as always.

**What it costs:** the servers for two copies of every service come to USD 287 a month at list prices
([costs.md](costs.md#servers)). A managed database with a standby, a load balancer and the traffic between them are not in
that figure, and nobody has asked for a quote.

**For a pilot, one machine will do**, if everybody knows what happens when it stops: agents get no answer, no refund is
made by one, and people make refunds as they did before.

## Backup and recovery

**What there is** ([recovery.md](recovery.md)): a backup once a day, or more often, encrypted for a key that is not on the
server and signed by one that is. A restore that uses nothing unsigned, checks the schema, the walls between tenants, every audit
trail and every stored secret, and hands over a database in which every agent stands still. CI does all of it on every
push, on machines that are thrown away.

| | Now | Limit |
|---|---|---|
| What can be lost | Everything since the last backup, by default up to 24 hours | One hour with `HONEYBEE_BACKUP_EVERY_HOURS=1` (then keep more of them, with `HONEYBEE_BACKUP_KEEP`). To the second only with a managed database |
| How long a new machine takes | Under a minute with an almost empty database. 100 seconds for restore and switch with 554 MB on a machine that stands ready | The time until somebody notices, finds the recovery key and has a machine |

**What is missing:**

1. **A restore by your people with the real recovery key**, on a machine that is not the server. Before the pilot, and
   then every quarter. No test of ours can show that the key can be found.
2. **A place off the machine** for the backups, from which this machine cannot delete. Nothing copies them there.
3. **The comparison with the payment system after a restore.** What was refunded since the backup is not known to the
   gateway any more. The steps are written down ([After a restore](recovery.md#after-a-restore)). Nobody has done them with a
   real payment system.

## The audit key

**What there is** ([ADR-0029](adr/0029-the-audit-key-can-be-changed.md)): the key can be changed while the gateway runs, in
three steps ([recovery.md](recovery.md#changing-the-audit-key)). What was written before stays verifiable, and whoever has
the old key can neither change it nor go on with it. Every trail is verified once a day, and a broken one raises a critical alert.

**What is missing:**

1. **A schedule.** Change it when somebody who had access leaves, after every incident on the server, and once a year
   in any case. Nothing reminds you.
2. **A place for the lines that a change prints**, where nobody who can write to the database can write.
3. The key is on the machine whose trail it protects. A key management service and heads that are exported by
   themselves are on the [roadmap](roadmap.md#enforcement).

## Strong agent authentication

**What there is** ([ADR-0022](adr/0022-agents-prove-who-they-are.md)): an agent can sign in with a short-lived token of the
platform that it runs on, and a key or a token can be bound to a client certificate. An API key that is bound to nothing
can be refused for one agent, for a tenant, or with `HONEYBEE_STATIC_KEYS_ALLOWED=false` for the whole installation. No
administrator of a tenant can undo the last one.

**It is off by default**, because a new installation has no platform to trust yet. So it is a step of the set-up, and
`check-readiness` reports it until it is done.

**What is missing:** it was tested with tokens that our tests sign and with certificates that they make, against real
connections. It has not been tried with a real Kubernetes cluster, a cloud's identities or SPIRE (RR-30).

**The order for a pilot:**

1. Register the platform as an issuer and each agent as a subject, or bind each key to a certificate
   ([deployment.md](deployment.md#agent-identity)).
2. Watch on the Agents pages that the old keys are no longer used.
3. Set `HONEYBEE_STATIC_KEYS_ALLOWED=false`, start the two APIs again, and see that `check-readiness` agrees.

People are the same question. Require a second factor or a sign-in at your identity provider for each tenant
([deployment.md](deployment.md#single-sign-on)). Single sign-on was tried with a Keycloak of our own, and with no
account at a commercial provider.

## Running it every day

**What there is:** 30 alert rules, each with a test that shows it firing and one that shows it silent; a dashboard;
health checks that the start and the update wait for; an update that makes a backup first and goes back by itself; and
a page for [what to do when](recovery.md#what-to-do-when) something breaks.

**What is missing before a pilot:**

| | Why |
|---|---|
| **Alerts that reach somebody.** Prometheus shows them. There is no Alertmanager in the deployment, because where they should go is yours to say ([observability.md](observability.md#alerts)) | A broken audit trail or a missing backup is of no use on a page that nobody opens |
| **A name for each role:** who approves, who approves when they are away, who runs the machine, who holds the recovery key, who may stop an agent | The [emergency stop](dashboard.md) works at once, if somebody presses it |
| **How fast people answer.** Above the limit, and whenever a record cannot be read, a refund waits for a person, for 15 minutes unless the [policy](policy-language.md#settings) says otherwise. Then it has expired, and the agent has to ask again | Every estimate of time and money here assumes one minute for each decision. Nobody has been timed |
| **An hour without the gateway, rehearsed:** how refunds are made then | It will happen once |
| **A look at finance's own books each week**, against the gateway's list | It is the only check that does not rest on Honeybee |

**Before real operations,** in addition: people on call, a review of who has access every quarter, logs that are kept and searched, a
target for availability and a way to measure it, and a rehearsed incident.

## What nobody has tried

- **The providers themselves.** The adapters for Stripe and Intercom were written from published descriptions and
  tested against stand-ins ([integrations.md](integrations.md#what-was-verified), RR-41). Tests for the providers' own
  test environments are ready, and need credentials that only you can create
  ([how](integrations.md#asking-the-providers-own-test-environments)). Look there also whether an approval rule of
  Stripe's applies to the gateway's key: none should.
- **A company's finance system that signs what it authorizes.** Only our demo has one
  ([financial-authority.md](financial-authority.md)).
- **Real agents with real models.** The attacks in the [evaluation](evaluation.md) are played by a program that does what a
  deceived model might.
- **An attack by somebody who did not build it.**
- **Months.** Nothing has run for longer than a day.

## Decisions for the owner

1. **Where the pilot runs:** one machine with Compose, or a managed database and two copies of the gateway from the
   start. For a pilot in test modes, one machine is enough.
2. **Whether an outside test comes before the pilot or before real money.** We recommend before real money at the
   latest, on an isolated deployment. It has a price that nobody has asked for yet.
3. **Who signs what finance decides**, and whether refunds without that go to a person until then. That is the default.
4. **What a pilot customer is promised.** Nothing here is certified, and no availability has been measured.
