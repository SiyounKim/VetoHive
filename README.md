# Honeybee Security

Honeybee is a security gateway and control plane for enterprise AI agents. Agents reach tools and language models only through Honeybee. There, a deterministic policy engine decides each call; detection adds evidence; risky operations wait for a person; and incidents are contained without touching anything outside the organisation.

It assumes that any agent, model response, document or tool output may be compromised. A model can recommend; only the policy engine authorises, and protected operations fail closed.

**Status:** a reference implementation, built and tested in milestones M0 to M11 and the hardening milestones H1 and H2 ([milestones.md](docs/milestones.md)).

- It has not been deployed publicly.
- It is not certified against any standard, and it has had no independent security review.
- It is not production-ready without the work in [known-limitations.md](docs/known-limitations.md) and the [roadmap](docs/roadmap.md).

## What it does

| Component | What it does |
|---|---|
| **A. Gateway** | A tool-call API, an MCP endpoint, and an LLM proxy for OpenAI, Anthropic, Gemini and OpenAI-compatible local servers. It executes approved tool calls with credentials the agent never sees, and signs a receipt bound to each request |
| **B. Policy engine** | A pure, deterministic engine over versioned JSON policies. Layers: per-role capabilities, delegated user permissions, argument rules, information-flow labels, risk thresholds and approvals bound to the exact operation |
| **C. Detection** | Rules for direct and indirect prompt injection, DLP, tool-call risk, memory poisoning, behavioural anomalies and honeytokens. An optional local classifier and an optional LLM classifier can only raise risk |
| **D. Deception** (optional) | Decoy tools and documents carrying honeytokens, isolated from production and holding no real data |
| **E. Response** | Incidents, restricted mode, grant revocation, suspension, a tenant kill switch, webhooks and a SIEM export (CEF or JSON) tagged with MITRE ATLAS and OWASP IDs. No action ever reaches outside the organisation |
| **F. Dashboard** | A Next.js console for approvals, events, incidents, agents, policies and audit verification, with two-factor sign-in |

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

These numbers come from real runs on held-out data, with 95% confidence intervals ([evaluation.md](docs/evaluation.md)). The evaluation assumes a hijacked agent that obeys every planted instruction.

| | Rules only | Full Honeybee |
|---|---|---|
| Attacks that succeeded | 75.9% (74.6–77.1) | 12.8% (12.0–13.7) |
| Benign workflows completed without a person | 95.0% (87.5–98.1) | 31.7% (30.1–33.5) |

- **Attacks.** Full Honeybee's remaining attack success comes from one of the seven scenarios: refunds within the agent's own authority, at 89.7%. 53.0% of attack traces ended held for a reviewer.
- **Benign work.** The lower completion is by design: four of the six benign workflows are operations that full Honeybee always sends to a reviewer. The fourth is new. Since the hardening milestone H2f, an agent that has read untrusted content needs approval to write to long-term memory in the same session. That stopped the 46.1% of planted notes that got through before, and lowered completion from 46.5%. A tenant can switch the rule off.
- **Detection.** On external benchmarks, the deterministic detectors flagged 41.6% (AgentDojo) and 51.7% (InjecAgent) of injected records as untrusted. That is why access control does not depend on detection.
- **Cost.** In M9, one worker served about 38 allowed calls a second at about 32 ms of CPU each: roughly USD 0.36 of CPU per million calls. On a slower machine after H2e, it was about 28 calls a second at 47 ms, or USD 0.53 ([costs.md](docs/costs.md)).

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
| [database.md](docs/database.md) | Every table and column, row-level security and roles |
| [configuration.md](docs/configuration.md) | Every setting, with its default |
| [deployment.md](docs/deployment.md) | Images, the Compose stack, network segmentation, TLS and secrets |
| [observability.md](docs/observability.md) | Metrics, traces, logs, alerts and dashboards |
| [dashboard.md](docs/dashboard.md) | The console: pages, security model and tests |
| [demo-scenario.md](docs/demo-scenario.md) | The synthetic end-to-end scenario |
| [evaluation.md](docs/evaluation.md) | Method and results of the evaluation |
| [costs.md](docs/costs.md) | Estimated running costs |
| [dependencies.md](docs/dependencies.md) | What the images contain, and the licences |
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
