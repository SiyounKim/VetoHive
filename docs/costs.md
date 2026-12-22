# Cost estimates

What Honeybee costs to run, estimated from the M9 performance measurements and a published cloud price list.

Every figure here is an **estimate**. It is not a quote or a bill, and nothing was deployed or provisioned to produce it. The measurements are in [evaluation.md](evaluation.md#64-performance-and-cost), with their limits in [section 8](evaluation.md#8-limitations). The prices are inputs that change, and they differ between providers, regions and commitments.

## Contents

- [Prices used](#prices-used)
- [Cost per call](#cost-per-call)
- [Fixed footprint of the reference deployment](#fixed-footprint-of-the-reference-deployment)
- [Cost by monthly volume](#cost-by-monthly-volume)
- [LLM costs](#llm-costs)
- [What the estimates leave out](#what-the-estimates-leave-out)
- [Recomputing](#recomputing)

## Prices used

AWS Fargate, Linux/x86, on demand, in us-east-1. The source is the AWS Price List API: the AmazonECS offer for us-east-1, published 2026-12-10, with prices effective 2026-11-01.

| Unit | Price | Usage type |
|---|---|---|
| vCPU-hour | USD 0.04048 | `USE1-Fargate-vCPU-Hours:perCPU` |
| GB-hour of memory | USD 0.004445 | `USE1-Fargate-GB-Hours` |

Fargate is used as a reference because it prices CPU and memory separately, so the measurements map onto it directly. It is not a recommendation. The M9 runs used an x86 machine (Intel Xeon, 2.30 GHz), so no ARM prices are given: ARM performance was not measured.

A month is 730 hours.

## Cost per call

The M9 performance runs measured the CPU that 1,000 tool calls use, in the API server plus PostgreSQL, on one worker:

| Set-up | CPU seconds per 1,000 allowed calls | USD per 1,000 allowed calls | USD per million allowed calls |
|---|---|---|---|
| A. Rules only | 26.91 (23.17–28.34) | 0.000303 | 0.30 |
| B. Rules + AI | 25.98 (24.54–32.38) | 0.000292 | 0.29 |
| C. Full Honeybee | 31.83 (29.66–32.19) | 0.000358 | 0.36 |

- **Refusing a call is cheaper than executing one:** 20–27 CPU seconds per 1,000 denied calls.
- **These are floors.** They price CPU seconds as if the machine were fully busy. Real capacity runs below saturation, because latency at saturation is queueing: the p95 at 16 connections was 825 ms, against 40 ms with one connection.
- **Throughput:**
  - One worker saturated at about 38 allowed calls a second under full Honeybee.
  - Three workers side by side served about 106 a second.
  - Each worker peaked at 143–148 MB of memory.
- **Later code on a slower machine costs more.** After the hardening work up to H2e, one worker on a 2.10 GHz Xeon served about 28 allowed calls a second at about 47 CPU seconds per 1,000: USD 0.53 per million. How much of the difference is the machine and how much the code was not separated; H2e alone adds about 8% to latency one call at a time ([evaluation.md](evaluation.md#64-performance-and-cost)). For a cautious estimate, multiply the CPU figures on this page by 1.5.

## Fixed footprint of the reference deployment

The Compose files ([deployment.md](deployment.md#services)) cap every service's CPU and memory. Priced at those caps, all month:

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

- **Fargate rounds memory up.**
  - It runs only certain combinations of CPU and memory ([AWS: task CPU and memory](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/fargate-tasks-services.html)). At the time of writing, the smallest memory was 1 GB for 0.5 vCPU and 2 GB for 1 vCPU.
  - At those sizes the core stack comes to about USD 162 a month, or USD 216 with the overlay.
- **One host is not production.** The reference deployment has no replication (RR-33). A production layout needs:
  - at least two gateway replicas;
  - a replicated, backed-up database, usually a managed service with its own pricing (not estimated here);
  - persistent storage for traces and metrics.
  
  Each of those multiplies the figures above.
- **On a single virtual machine,** the core stack fits in 4.5 vCPU and 3.25 GiB under these caps; add 1.5 vCPU and 1.5 GiB for the overlay. Price a machine of that size from your provider. No VM prices are given here.

## Cost by monthly volume

The marginal CPU for full Honeybee at 31.83 CPU seconds per 1,000 allowed calls, priced at USD 0.04048 per vCPU-hour:

| Allowed calls a month | Average calls a second | Average vCPU busy | CPU cost a month |
|---|---|---|---|
| 1 million | 0.4 | 0.01 | USD 0.36 |
| 10 million | 3.9 | 0.12 | USD 3.58 |
| 100 million | 38.6 | 1.23 | USD 35.79 |
| 1 billion | 385.8 | 12.28 | USD 357.91 |

- **Below about 100 million calls a month, the fixed footprint dominates.** One gateway worker at saturation handles about 99 million calls in 30 days. Real deployments run below saturation and add replicas for availability, not for throughput.
- **Size for peaks, not averages.** The average rates above assume flat traffic. Plan workers for the peak rate with headroom, using the throughput figures in [Cost per call](#cost-per-call).

## LLM costs

- **Proxied model calls are billed by the provider,** to the tenant's own provider account.
  - Honeybee adds no instructions or context to a proxied request. Redaction swaps sensitive values for placeholders such as `[REDACTED:email]`, which can change the token count slightly either way.
  - It records each request's cost from the tenant's own price table (`llm_requests.cost_micros`). It enforces daily token budgets per agent and per tenant (`agent_daily_token_budget`, `tenant_daily_token_budget` in [policy-language.md](policy-language.md)).
- **The optional LLM classifier spends tokens on every text it scans.**
  - It is off unless `HONEYBEE_LLM_CLASSIFIER_PROVIDER` is set. Each text sent is at most `HONEYBEE_LLM_CLASSIFIER_MAX_INPUT_CHARS` (default 6,000) characters.
  - Spending is capped at `HONEYBEE_LLM_CLASSIFIER_DAILY_TOKENS` (default 2,000,000) per tenant per process per day.
  - The worst case a day is that cap × processes × tenants × the model's price per token. Check the provider's current price list; none is quoted here.
  - Its cost and its benefit were not measured: M9 evaluated the local classifier only ([evaluation.md](evaluation.md#8-limitations)).
- **The local statistical classifier costs CPU only.** It was enabled in set-ups B and C of the measurements above.

## What the estimates leave out

- Storage:
  - the PostgreSQL volume, which grows with traffic up to the tenants' retention windows ([database.md](database.md#retention));
  - backups;
  - Prometheus's 15 days of metrics.
- Network: load balancers, NAT gateways and data transfer.
- Logging and log storage.
- Container registry storage.
- A managed database's own pricing.
- Idle capacity, headroom and redundancy beyond the caps above.
- Tokens paid to LLM providers.
- People's time: operating the stack, reviewing approvals and responding to incidents. For most deployments, this is likely the largest cost. Reviewer load depends on how many operations a tenant's policy holds for approval. In the evaluation's mix of workflows, full Honeybee stopped 66.1% of the benign ones by design, nearly all of them to wait for a reviewer.

## Recomputing

- The CPU figures come from `evaluation/results/perf.json`. Run this from `backend/`, with the evaluation database described in [evaluation.md](evaluation.md):

  ```bash
  uv run python -m honeybee_eval perf --usd-per-vcpu-hour 0.04048 --price-source "<where the price came from>"
  ```
- To use another price, pass it as `--usd-per-vcpu-hour`. Then recompute the tables here: CPU seconds ÷ 3,600 × the vCPU-hour price, and limit × 730 × the unit price for the fixed footprint.
