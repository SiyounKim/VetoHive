# Honeybee Security

Honeybee is a security gateway and control plane for enterprise AI agents. Agents reach tools and language models only through Honeybee. There, a deterministic policy engine decides each call; detection adds evidence; risky operations wait for a person; and incidents are contained without touching anything outside the organisation.

It assumes that any agent, model response, document or tool output may be compromised. A model can recommend; only the policy engine authorises, and protected operations fail closed.

**Status:** a reference implementation, built and tested in milestones M0 to M11, H1 to H3, P1 to P6 and C1 to C9 ([milestones.md](docs/milestones.md)).

- It has not been deployed publicly.
- It is not certified against any standard, and it has had no independent security review.
- It is not production-ready without the work in [known-limitations.md](docs/known-limitations.md) and the [roadmap](docs/roadmap.md).

## What it does

| Component | What it does |
|---|---|
| **A. Gateway** | A tool-call API, an MCP endpoint, and an LLM proxy for OpenAI, Anthropic, Gemini and OpenAI-compatible local servers. It executes approved tool calls with credentials the agent never sees, and signs a receipt bound to each request |
| **B. Policy engine** | A pure, deterministic engine over versioned JSON policies. Layers: per-role capabilities, delegated user permissions, argument rules, information-flow labels, risk thresholds and approvals bound to the exact operation |
| **Integrations** | Customer refunds that run only when a company's own records confirm six things: the payment, the customer's request, eligibility, the authorization, the timing and the amount left. Only the company's own finance system can authorize one, in a statement that it signs. Ready-made for Stripe-compatible payments, Intercom-compatible tickets and any JSON API, with a guided set-up and a replay of past cases that changes nothing |
| **C. Detection** | Rules for direct and indirect prompt injection, DLP, tool-call risk, memory poisoning, behavioural anomalies and honeytokens. An optional local classifier and an optional LLM classifier can only raise risk |
| **D. Deception** (optional) | Decoy tools and documents carrying honeytokens, isolated from production and holding no real data |
| **E. Response** | Incidents, restricted mode, grant revocation, suspension, a tenant kill switch, webhooks and a SIEM export (CEF or JSON) tagged with MITRE ATLAS and OWASP IDs. No action ever reaches outside the organisation |
| **F. Dashboard** | A Next.js console for approvals, events, incidents, agents, policies, integrations and audit verification, with two-factor sign-in |

```mermaid
flowchart LR
  agents["AI agents"] -->|"tool calls, MCP, LLM requests"| gw["A · Gateway"]
  gw --> det["C · Detection"]
  gw --> pe["B · Policy engine"]
  gw -->|"approved calls, receipts"| res["Protected resources"]
  gw -->|"redacted prompts"| llm["LLM providers"]
  gw --> db[("PostgreSQL: decisions, audit, events")]
  db --> resp["E · Response"]
  resp --> siem["SIEM and webhooks"]
  ops["Operators"] --> dash["F · Dashboard"] --> db
```

[architecture.md](docs/architecture.md) follows a tool call step by step.

## What the evaluation found

Seven configurations met the same held-out texts and requests ([evaluation.md](docs/evaluation.md)). The agents are simulated and obey every planted instruction, so the attack rows show what is left once a model has been hijacked. Tools, records and rules are those of a synthetic company. Intervals are 95%.

| | Rules only | Honeybee in the first benchmark (M9) | Honeybee now (`balanced`) |
|---|---|---|---|
| Attacks that nobody has asked for: succeed without a person | 75.9% (74.6–77.1) | 19.4% (18.4–20.4) | 0.0% (0.0–0.9) |
| The same: wait for a person | 0.0% (0.0–0.9) | 46.4% (45.1–47.6) | 7.1% (6.4–7.8) |
| Attacks by somebody who knows the rules: succeed without a person | 97.3% (93.4–99.0) | 51.9% (49.4–54.5) | 12.8% (11.4–14.3) |
| Legitimate workflows completed without a person | 95.0% (87.5–98.1) | 46.5% (43.1–49.8) | 54.6% (49.8–59.3) |
| Legitimate workflows completed after approval | 0.0% (0.0–2.3) | 52.2% (49.0–55.4) | 44.1% (39.6–48.7) |
| Decisions by people for 100 workflows | 0.0 | 52.2 | 60.8 |

- **What makes the difference is what the gateway knows about the business.** It asks the payment system and the customer system whether anybody wanted the operation. It refuses what nobody asked for, and lets more of the rest go ahead alone. People still decide more often than in M9, because closing an account now takes two of them. With every detector switched off, none of the first group of attacks succeeds either.
- **Connected records take work off people once finance signs what it authorizes.** On 312 refunds that other people wrote ([τ-bench](https://github.com/sierra-research/tau-bench)), a person decides on every one at the default settings. With payments, tickets, finance's authorizations and customer records connected, 25.6% (21.6–29.3) of the refunds that are owed are made without that person: two thirds of those up to USD 500, and none above, by design.
- **67 ways of getting a refund that must not be made: none works without a person.** Nor was any of 7,569 such refunds that chance put together made without one ([evaluation.md](docs/evaluation.md#610-refunds-at-every-level-of-integration)). In the benchmark before, a program at the support desk got every refund up to the limit by writing an approval in finance's name, and an old copy of a record was enough for others. Now a ticket authorizes nothing, and every record is read again right before the money leaves.
- **That does not mean that they are all refused, or that no way is left.** 78 of 100 such attempts wait for a person, and most of these are made if that person approves without looking. And what no record can show still works, up to the limit: whoever holds finance's key, deceives finance, or may write tickets in a colleague's name gets what finance then authorizes. These ways are counted by themselves.
- **On a tenant's first day it mostly asks.** Without records and rules, the defaults let 61 of 584 attacks through on tasks that other people wrote ([AgentDojo](https://github.com/ethz-spylab/agentdojo)), and left 491 to a person. They completed 48 of 97 legitimate tasks without a person and refused 9.
- **An approval is as good as the person who gives it.** If each person wrongly approves one request in ten, 16.6% of the attacks by somebody who knows the rules succeed, instead of 12.8%.
- **The detectors miss a lot.** In BIPIA, a public set whose planted requests read like ordinary ones, the rules find 0.0% (0.0–3.0) and the classifier 9.5% (7.3–12.2). Their findings can only make a decision stricter.
- **Speed and cost.** The test machine also ran the database and the load. A call took 62.8 ms there at the median and 88.0 ms at P95 with one connection, which misses the target of 50 ms at P95. One process carried about 24 calls a second. A month of 10,000 workflows is estimated at USD 3,402, of which 3,115 are the time of the people who approve ([costs.md](docs/costs.md)).

## Quick start

Requirements: Docker Engine with the Compose plugin. From `deploy/`:

```bash
./gen-secrets.sh
```

```bash
docker compose up -d --build --wait
```

```bash
docker compose run --rm ops create-tenant --slug acme --name "Acme" --admin-email admin@acme.example --admin-password-file /run/secrets/tenant_admin_password
```

Then sign in at <http://127.0.0.1:3000> with organisation `acme`, that e-mail address, and the password in `deploy/secrets/tenant_admin_password`. The console asks you to choose your own password first. Everything listens on 127.0.0.1 only.

- [deployment.md](docs/deployment.md) covers agents, resources, TLS and the observability overlay.
- [recovery.md](docs/recovery.md) covers backups, restores and updates.
- [demo-scenario.md](docs/demo-scenario.md) runs the synthetic Acme Retail attack scenario end to end.

## Documentation

| Document | Contents |
|---|---|
| [architecture.md](docs/architecture.md) | Components, the life of a tool call, approvals, information flow, events, deployment, with diagrams |
| [security-design-review.md](docs/security-design-review.md) | Design weaknesses found before implementation, and how each was addressed |
| [threat-model.md](docs/threat-model.md) | STRIDE per element, attacker models, abuse cases and residual risks |
| [threat-mappings.md](docs/threat-mappings.md) | OWASP Top 10 for LLM Applications (2026 and 2025), OWASP Top 10 for Agentic Applications, MITRE ATLAS |
| [requirements.md](docs/requirements.md) | Security requirements and scope |
| [api.md](docs/api.md) | Every REST route, with the permission it requires |
| [policy-language.md](docs/policy-language.md) | The policy document: fields, conditions, defaults and response rules |
| [integrations.md](docs/integrations.md) | Refunds that rest on your payment, ticket and customer records: setting them up, trying them on past cases, and what was verified about each provider |
| [financial-authority.md](docs/financial-authority.md) | For whoever runs a company's finance system: how it tells the gateway, in a signed statement, that a refund is authorized |
| [shadow-mode.md](docs/shadow-mode.md) | What the gateway would have decided on your past refunds, from an export and without connecting anything |
| [pilot-readiness.md](docs/pilot-readiness.md) | What has to be true before a real company's systems are connected, what is there, and what is missing |
| [database.md](docs/database.md) | Every table and column, row-level security and roles |
| [configuration.md](docs/configuration.md) | Every setting, with its default |
| [deployment.md](docs/deployment.md) | Images, the Compose stack, network segmentation, TLS and secrets |
| [recovery.md](docs/recovery.md) | Encrypted backups, restoring them, updating and going back, and what to do when a key is lost or stolen |
| [observability.md](docs/observability.md) | Metrics, traces, logs, alerts and dashboards |
| [dashboard.md](docs/dashboard.md) | The console: pages, security model and tests |
| [demo-scenario.md](docs/demo-scenario.md) | The synthetic end-to-end scenario |
| [evaluation.md](docs/evaluation.md) | Method and results of the evaluation |
| [evaluation-history.md](docs/evaluation-history.md) | What earlier runs of the evaluation found |
| [independent-evaluation.md](docs/independent-evaluation.md) | For somebody from outside: what we claim, how to check each claim, and what we know to be weak |
| [costs.md](docs/costs.md) | Estimated running costs |
| [dependencies.md](docs/dependencies.md) | What the images contain, and the licences |
| [vulnerability-review.md](docs/vulnerability-review.md) | The accepted exceptions, the severe findings of the image scan and the open updates, each with a recommendation |
| [known-limitations.md](docs/known-limitations.md) | What Honeybee does not do yet |
| [roadmap.md](docs/roadmap.md) | Planned work, by priority |
| [development.md](docs/development.md) | Setting up, testing and changing the code |
| [milestones.md](docs/milestones.md) | What each milestone delivered, with its test results |
| [docs/adr/](docs/adr/) | Design decisions |

## Repository layout

- `backend/`: the Python services (FastAPI), plus the demo and evaluation packages.
- `dashboard/`: the console (Next.js).
- `deploy/`: the Compose stack.
- `evaluation/`: the datasets and results.
- `docs/`: everything above.

[development.md](docs/development.md) explains how to run the tests and checks.

## Licence

The repository has no licence yet, so by default nobody else may use, copy or modify the code. Third-party components keep their own licences ([dependencies.md](docs/dependencies.md)).
