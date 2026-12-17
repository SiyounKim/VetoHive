# Roadmap

Planned work, in priority order within each area, with the residual risk (RR-…) or limitation each item addresses. The roadmap has no dates: none of it is scheduled or committed. What exists today is in [architecture.md](architecture.md). What does not work yet is in [known-limitations.md](known-limitations.md).

Priorities:

- **Next:** the next hardening milestone, which closes the most important open gaps.
- **Then:** needed before a production pilot with real data.
- **Later:** extends the scope.

## Contents

- [Next: hardening](#next-hardening)
- [Enforcement](#enforcement)
- [Detection](#detection)
- [Reliability](#reliability)
- [Identity and access](#identity-and-access)
- [Data protection and compliance](#data-protection-and-compliance)
- [LLM proxy](#llm-proxy)
- [Deployment and operations](#deployment-and-operations)
- [Dashboard](#dashboard)
- [Evaluation](#evaluation)
- [Deferred scope](#deferred-scope)

## Next: hardening

The proposed contents of the next hardening milestone, most important first:

1. **Safe retries and visible refusals** (RR-25, RR-24).
   - An idempotency key from the agent, honoured by the gateway.
   - The execution recorded before any post-processing.
   - The resource's status kept on the tool call, with an event when a resource refuses the gateway's authorisation.
2. **Memory writes as an information-flow sink** (RR-28). Hold writes from a tainted session, or store them with their provenance and keep them out of later prompts.
3. **Vulnerability scanning of the pinned images in CI** (RR-29).
4. **Dashboard image clean-up**: leave out `sharp`, and ship third-party notices ([Dashboard](#dashboard)).

## Enforcement

| Priority | Item | Addresses |
|---|---|---|
| Then | Two-person approval for operations a tenant marks critical | RR-9 |
| Then | Mutual TLS or workload identity for agents, in place of API keys alone | RR-30 |
| Then | Taint windows per agent as well as per session, so a new session does not shed labels | RR-5 |
| Then | Carry a completion's inspection status into the agent's session | RR-27 |
| Then | A policy switch that stops LLM use in restricted mode | RR-20 |
| Then | A shared replay store (for example Valkey `SET NX` with the receipt expiry) in the reference receipt verifier | RR-21 |
| Later | External secret managers for connector credentials, and connectors in separate sandboxes | RR-2 |
| Later | An audit key held in a KMS, and write-once export of chain heads | RR-6 |

## Detection

| Priority | Item | Addresses |
|---|---|---|
| Then | Record OWASP Top 10 for LLM Applications 2026 IDs on events, as a new export schema version that keeps the 2025 field for a deprecation period | [threat-mappings.md](threat-mappings.md#versions-and-sources) |
| Then | A detector for `context_poisoning` (instructions planted in retrieved context and conversation threads), or drop the category | [threat-mappings.md](threat-mappings.md#not-covered) |
| Then | Retrain the local classifier with external, licence-compatible data, and re-run the M9 evaluation | RR-3 |

## Reliability

| Priority | Item | Addresses |
|---|---|---|
| Then | Batched Merkle checkpoints for the audit chain, so appends no longer serialise per tenant | RR-10 |
| Then | Sharded token-budget counters | RR-18 |
| Then | Alerts raised from the event stream as well as from Prometheus | RR-31 |
| Then | Webhook notifications sent from the event outbox rather than an in-memory queue, so a restart or a full queue no longer loses them | RR-12 |
| Later | An alert when no process runs the event outbox worker: its gauges then read 0, so the backlog alert cannot fire | RR-11 |
| Later | Honeytoken index and LLM scan cache shared between replicas | RR-13, RR-16 |

## Identity and access

| Priority | Item | Addresses |
|---|---|---|
| Then | Single sign-on through the customer's identity provider (OIDC, then SAML) | RR-7 |
| Then | Password change, required at first sign-in: today the administrator who creates a user chooses the password, and it cannot be changed | RR-7 |
| Then | WebAuthn and passkeys, a second factor that a phishing proxy cannot relay | RR-7 |
| Then | A hard cap on consecutive second-factor failures that keeps the account locked until an administrator acts, as NIST SP 800-63B asks (at most 100) | RR-7 |
| Then | Risk-based sign-in throttling that does not depend on a trusted proxy | RR-22 |
| Later | SCIM provisioning | [requirements.md](requirements.md) |

## Data protection and compliance

| Priority | Item | Addresses |
|---|---|---|
| Then | Time-partitioned `tool_calls`, `security_events`, `audit_log` and `llm_requests`, so pruning drops whole partitions instead of deleting rows | — |
| Then | Documented backup, restore and disaster-recovery procedures, tested | RR-33 |
| Then | Readiness work for SOC 2 and ISO 27001 (see below) | — |
| Then | An independent penetration test of an isolated, authorised deployment | [known-limitations.md](known-limitations.md#data-protection-and-compliance) |

Readiness for SOC 2 and ISO 27001 means:

- mapping Honeybee's controls to the SOC 2 Trust Services Criteria and to ISO/IEC 27001 Annex A;
- writing the operating procedures an audit asks for: access reviews, change management, incident response, vendor management and vulnerability management;
- collecting evidence from the audit log and CI.

None of this is certification. Honeybee makes no compliance claim until an accredited auditor has issued a report.

## LLM proxy

| Priority | Item | Addresses |
|---|---|---|
| Then | Contract tests against each live provider API, with keys held in CI secrets and spending authorised | RR-15 |
| Later | Count input tokens exactly before reserving (a local tokenizer or the provider's token-counting endpoint, at the cost of latency), so a budget cannot overshoot | RR-17 |

## Deployment and operations

| Priority | Item | Addresses |
|---|---|---|
| Then | Kubernetes manifests with NetworkPolicies that rebuild the Compose segmentation | RR-33, [deployment.md](deployment.md#limitations) |
| Then | TLS to PostgreSQL and Valkey, and between hosts | RR-35 |
| Then | Replicated PostgreSQL and persistent trace storage | RR-33 |
| Then | Certificates from the organisation's PKI or ACME, with automatic renewal | RR-34 |
| Later | Sign-in for Prometheus and Jaeger, or no published ports | RR-32 |

## Dashboard

| Priority | Item | Addresses |
|---|---|---|
| Next | Leave `sharp` and libvips out of the image: the dashboard does not use Next's image optimiser, and its endpoint is outside the sign-in check | [dependencies.md](dependencies.md#what-needs-attention) |
| Next | Ship a third-party notices file in the image, generated at build time from the traced packages | [dependencies.md](dependencies.md#what-needs-attention) |
| Then | Screens for agent registration, connectors, the tool registry, webhooks, response rules and deception assets | [dashboard.md](dashboard.md#known-limitations) |
| Then | A structured policy editor that validates as the user types | [dashboard.md](dashboard.md#known-limitations) |
| Later | Live updates instead of polling; local time zones and translations | [dashboard.md](dashboard.md#known-limitations) |

## Evaluation

| Priority | Item | Addresses |
|---|---|---|
| Then | Evaluate the optional LLM classifier (needs an API key and authorisation to spend) | [evaluation.md](evaluation.md#8-limitations) |
| Then | Runs with real models instead of assumed compromise, and with an adaptive attacker who knows the rules | [evaluation.md](evaluation.md#8-limitations) |
| Then | Performance on separate hosts, with the resources over the network | [evaluation.md](evaluation.md#8-limitations) |

## Deferred scope

[requirements.md](requirements.md) deferred these when the scope was set. SSO has since moved up to [Identity and access](#identity-and-access). The rest remain out of scope until the items above are done:

- multi-agent orchestration security;
- large-scale deception;
- custom model training;
- SCIM provisioning;
- connectors for specific SIEM products.
