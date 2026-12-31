# Cost estimates

What Honeybee costs to run for a month: servers, storage and the time of the people who approve. The
calculation joins three things: what the evaluation measured (speed and storage at commit `edb9cbc`, decisions at
`3007bbe`), published prices, and assumptions that are stated as such.

Every figure in money is an **estimate**. It is not a quote or a bill. Nothing was deployed or provisioned to
produce it. Prices change, and they differ between providers, regions and commitments.

## Contents

- [In short](#in-short)
- [What goes in](#what-goes-in)
- [A month of 10,000 workflows](#a-month-of-10000-workflows)
- [A month of 10,000 refunds](#a-month-of-10000-refunds)
- [Servers](#servers)
- [What a call costs](#what-a-call-costs)
- [Storage](#storage)
- [People](#people)
- [Language models](#language-models)
- [What the estimates leave out](#what-the-estimates-leave-out)
- [Recomputing](#recomputing)

## In short

- **People cost more than machines.** With 10,000 workflows a month under `balanced`, reviewers' time is about
  USD 3,115 of USD 3,402. The total is USD 0.34 for a workflow.
- **The servers cost USD 287 a month** for two copies of every service, whether or not there is any work. The
  CPU that 10,000 workflows need is worth about a cent.
- **So the policy decides the cost.** `strict` comes to USD 5,428, `streamlined` to USD 2,548, and Honeybee as
  it was in M9 to USD 2,964. The time for a decision matters most: at three minutes instead of one, a workflow
  under `balanced` costs USD 0.96.
- **Connected records save people's time once finance signs what it authorizes.** 10,000 refunds cost
  USD 5,382 of reviewers' time at the default settings and USD 3,786 with every record connected. With a higher
  limit for a person's look they cost USD 2,110.

## What goes in

Every input is in [evaluation/cost-assumptions.json](../evaluation/cost-assumptions.json), with its basis and
its source. The [evaluation
report](../evaluation/results/README.md#operating-cost-every-assumption-and-what-follows) shows them beside
the result.

| Input | Value | Basis |
|---|---|---|
| A vCPU for an hour | USD 0.04048 | Price list: AWS Fargate, Linux/x86, on demand, us-east-1 (AmazonECS offer published 2026-12-10) |
| A GB of memory for an hour | USD 0.004445 | The same offer |
| A GB of database storage for a month | USD 0.23 | Price list: gp3 for PostgreSQL in two zones, us-east-1 (AmazonRDS offer published 2026-12-18) |
| A GB of backup for a month | USD 0.095 | The same offer |
| Core services | 4.5 vCPU and 3.25 GB | The limits in `deploy/compose.yaml`, always on |
| Copies | 2 | Assumption: one may fail |
| Kept for | 400 days | The default retention |
| Workflows a month | 10,000 | Assumption, to scale from: the evaluation's mix, in which each of six workflows is equally frequent |
| A person's time for a decision | 1 minute | Assumption. Nobody was timed |
| An hour of a reviewer | USD 30.76 | Published statistics: the median wage of customer service representatives, USD 21.53 (U.S. Bureau of Labor Statistics, May 2025), which is 70% of what an employer pays |

- **Fargate is a reference, not a recommendation.** It prices CPU and memory separately, so the measurements
  map onto it directly.
- **The wage figures come from a web search.** The Bureau's pages could not be opened from the network that
  the evaluation ran in. Check them before you rely on them.

## A month of 10,000 workflows

The same workflows under every configuration of the evaluation:

| Configuration | Decisions for 100 workflows | Servers, USD | Storage and backup, USD | Reviewers' time, USD | Total, USD | Per workflow, USD |
|---|---|---|---|---|---|---|
| A. Rules only | 0.0 | 287.05 | 0.54 | 0 | 288 | 0.03 |
| B. Rules + AI (local classifier) | 0.0 | 287.05 | 0.54 | 0 | 288 | 0.03 |
| C1. Honeybee, first benchmark (M9) | 52.2 | 287.05 | 0.54 | 2,677 | 2,964 | 0.30 |
| C2. Honeybee before this milestone (H3) | 66.9 | 287.05 | 0.54 | 3,431 | 3,719 | 0.37 |
| D1. Honeybee now, strict | 100.3 | 287.05 | 0.54 | 5,141 | 5,428 | 0.54 |
| D2. Honeybee now, balanced | 60.8 | 287.05 | 0.54 | 3,115 | 3,402 | 0.34 |
| D3. Honeybee now, streamlined | 44.1 | 287.05 | 0.54 | 2,261 | 2,548 | 0.25 |

What a workflow costs under `balanced` if two assumptions change, in USD:

| | 1,000 workflows a month | 10,000 | 100,000 |
|---|---|---|---|
| 30 seconds for a decision | 0.44 | 0.18 | 0.16 |
| 60 seconds for a decision | 0.60 | 0.34 | 0.31 |
| 180 seconds for a decision | 1.22 | 0.96 | 0.94 |
| 600 seconds for a decision | 3.40 | 3.14 | 3.12 |

- **"Rules only" looks cheap because nobody looks.** It has no approvals. What its attacks cost is not in the
  table ([evaluation.md](evaluation.md#62-action-level-what-a-hijacked-agent-gets-done)).
- **Read the first column for your own mix.** The evaluation's workflows include closing accounts and large
  refunds as often as replies. A deployment in which these are rare needs fewer decisions.

## A month of 10,000 refunds

What the gateway asks people if all 10,000 refunds are owed, at every level of integration
([evaluation.md](evaluation.md#610-refunds-at-every-level-of-integration)). The assumptions are the same. Servers and
storage are the USD 288 from above:

| What the gateway can read | Decisions at the gateway for 100 refunds | Reviewers' time, USD | With servers and storage, USD | Per refund, USD |
|---|---|---|---|---|
| Nothing: the default settings | 105.0 | 5,382 | 5,670 | 0.57 |
| Payment records | 105.0 | 5,382 | 5,670 | 0.57 |
| … and support tickets | 105.0 | 5,382 | 5,670 | 0.57 |
| … and what finance has authorized | 73.5 | 3,767 | 4,055 | 0.41 |
| … and customer records: the complete policy | 73.9 | 3,786 | 4,074 | 0.41 |
| The same, a person above USD 2,000 instead of 500 | 41.2 | 2,110 | 2,398 | 0.24 |

- **This is the second look, not the first.** At every level finance decides whether the money goes back: 90 to 92
  decisions for 100 refunds, which are not in the table. Companies make this decision without Honeybee too.
- **It depends on the amounts and on how often records are in order.** Of the 312 refunds behind the table, 195 are
  above USD 500, and a person looks at each of them unless the limit is higher. A company can replay its own past
  refunds before it activates anything ([integrations.md](integrations.md)).
- **Also not in the table:** to put a ticket right that the gateway refused (7 of 100 refunds, wherever tickets are
  read), to set the integration up, and to build the part of finance's own system that signs what it has decided
  ([financial-authority.md](financial-authority.md)).

## Servers

The Compose files ([deployment.md](deployment.md#services)) cap every service's CPU and memory. Priced at
those caps, all month (730 hours), for one copy:

| Service | Compose limit | USD a month at the limit |
|---|---|---|
| `postgres` | 1 vCPU, 1 GiB | 32.80 |
| `valkey` | 0.5 vCPU, 256 MiB | 15.59 |
| `api-gateway` | 1 vCPU, 768 MiB | 31.98 |
| `api-admin` | 1 vCPU, 768 MiB | 31.98 |
| `dashboard` | 1 vCPU, 512 MiB | 31.17 |
| **Core stack** | **4.5 vCPU, 3.25 GiB** | **143.52** |
| `prometheus`, `grafana`, `jaeger` (observability overlay) | 0.5 vCPU, 512 MiB each | 16.40 each |
| **With the overlay** | **6 vCPU, 4.75 GiB** | **192.72** |

- **Two copies of the core stack cost USD 287.05 a month.** That is the figure in the table above. The Compose
  stack itself runs one copy and has no replication (RR-33).
- **Fargate rounds memory up.** It runs only certain combinations of CPU and memory ([AWS: task CPU and
  memory](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/fargate-tasks-services.html)). At the
  time of writing, the smallest memory was 1 GB for 0.5 vCPU and 2 GB for 1 vCPU. At those sizes one copy of
  the core stack comes to about USD 162 a month, or USD 216 with the overlay.
- **Two services are not in the table, because they sleep** but for a minute or so a day: `retention` (0.5 vCPU,
  256 MiB) and, where backups are set up, `backup` (1 vCPU, 512 MiB). On one machine they cost nothing extra.
  Where every container is paid for, run them as scheduled tasks. At ten minutes a day that comes to about
  USD 0.11 and 0.22 a month.
- **A managed database has its own price,** which is not estimated here.
- **On a single virtual machine,** the core stack fits in 4.5 vCPU and 3.25 GiB under these caps; add 1.5 vCPU
  and 1.5 GiB for the overlay. Price a machine of that size from your provider.

## What a call costs

CPU that 1,000 allowed calls use, in the API server and PostgreSQL together, with 16 connections on one
process:

| Configuration | CPU seconds for 1,000 allowed calls | Allowed calls a second, one process |
|---|---|---|
| A. Rules only | 53.2 (45.2–55.1) | 24.9 (23.7–29.9) |
| B. Rules + AI (local classifier) | 51.4 (45.3–53.2) | 27.3 (24.9–31.8) |
| C1. Honeybee, first benchmark (M9) | 58.4 (51.4–62.2) | 23.2 (22.8–26.4) |
| C2. Honeybee before this milestone (H3) | 53.3 (49.9–54.0) | 25.9 (25.3–28.0) |
| D1. Honeybee now, strict | 56.7 (51.2–59.2) | 25.6 (22.8–27.0) |
| D2. Honeybee now, balanced | 56.2 (49.8–61.7) | 23.7 (21.5–27.3) |
| D3. Honeybee now, streamlined | 56.7 (52.5–62.9) | 23.4 (21.0–25.8) |

- **In money that is almost nothing:** about USD 0.63 for a million allowed calls under `balanced`.
- **P5's machine, of the same type, was faster:** 42.4 CPU seconds and 30.9 calls a second for `balanced`. The code is
  not the reason ([evaluation.md](evaluation.md#64-performance-and-cost)).
- **These are floors.** They price CPU as if the machine were always busy. At that load, a call mostly waits
  ([evaluation.md](evaluation.md#64-performance-and-cost)).
- **Size for the peak, not the average.** 59.0 allowed calls a second came out of three processes on the machine
  of the measurement, which also ran the database and the load. In P5 it was 84.9.
- **The reference stack runs one gateway process.** It may use one vCPU, and so may its database.

## Storage

- **A call leaves about 5.8 KB in the database,** indexes included: its record, its audit entry, and the
  events and incidents that belong to it. With 400 days of retention, that is what the storage column above
  consists of.
- **Long arguments take more.** The measurement used the demo's short mails and requests, and a redacted copy
  of the arguments is kept. What a call returns is not kept, only its digest ([database.md](database.md)).
- **Prometheus** keeps its metrics for 15 days, on a disk of its own.

## People

- **Every decision is one person's look at one operation.** An operation that needs two people counts twice.
- **An hour costs USD 30.76** in the estimate, and a decision takes a minute. Both are assumptions. Put in
  your own.
- **Fewer decisions are a choice about risk.** What each profile lets through is in
  [evaluation.md](evaluation.md#62-action-level-what-a-hijacked-agent-gets-done), with what happens when
  people approve what they should not.
- **People also have to be there.** The simulation of reviewers shows how long an approval waits, and how many
  expire, if reviewers watch the queue, are notified, or look now and then.

## Language models

- **Proxied model calls are billed by the provider,** to the tenant's own provider account.
  - Honeybee adds no instructions or context to a proxied request. Redaction swaps sensitive values for
    placeholders such as `[REDACTED:email]`, which can change the token count slightly either way.
  - It records each request's cost from the tenant's own price table (`llm_requests.cost_micros`). It enforces
    daily token budgets per agent and per tenant (`agent_daily_token_budget`, `tenant_daily_token_budget` in
    [policy-language.md](policy-language.md)).
- **The optional LLM classifier spends tokens on every text it scans.**
  - It is off unless `HONEYBEE_LLM_CLASSIFIER_PROVIDER` is set. Each text sent is at most
    `HONEYBEE_LLM_CLASSIFIER_MAX_INPUT_CHARS` (default 6,000) characters.
  - Spending is capped at `HONEYBEE_LLM_CLASSIFIER_DAILY_TOKENS` (default 2,000,000) per tenant per process
    per day.
  - The worst case a day is that cap × processes × tenants × the model's price per token. Check the provider's
    current price list; none is quoted here.
  - Its cost and its benefit were not measured: only the local classifier was evaluated
    ([evaluation.md](evaluation.md#8-limitations)).
- **The local statistical classifier costs CPU only.** It was switched on in every measured configuration
  except "rules only".

## What the estimates leave out

- People who operate the platform, write policies and answer incidents. Nothing here measures their time.
- What it costs the business when a workflow is delayed, refused or never finished, and what an attack costs.
- Load balancers, NAT gateways, data transfer, logs, traces and metrics, and a registry for images.
- A managed database's own price beyond its storage.
- Headroom beyond the caps and the second copy.
- Tokens paid to LLM providers.

## Recomputing

- To use other prices or assumptions, change `evaluation/cost-assumptions.json`. Then run this from
  `backend/`. It writes the evaluation report again, with the new costs:

  ```bash
  uv run python -m honeybee_eval report
  ```
- To measure the speed on your own machine, run this first, with the evaluation database described in
  [evaluation.md](evaluation.md#9-reproducing). It takes about half an hour and needs the machine for itself:

  ```bash
  uv run python -m honeybee_eval perf-configurations --usd-per-vcpu-hour 0.04048 --price-source "<where the price came from>"
  ```
