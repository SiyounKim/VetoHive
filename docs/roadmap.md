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

The hardening milestones H2 and H3 and the milestone "security hardening and benchmark improvement" (P1 to
P6) are done ([milestones.md](milestones.md)). Receipts state the whole decision, calls of unknown outcome are
settled instead of repeated, and the same operation is not carried out twice (RR-23, RR-24, RR-25). Sensitive
writes need a record of the business or a person, memory carries its provenance, and critical operations can
need several people (RR-1, RR-3, RR-9, RR-28). Policies state by risk when a person is asked. Notifications
survive a restart, ordinary work can go on while a classifier is down, and broken connections leave no
contradictions behind (RR-11, RR-12, RR-26). Every configuration has been measured on the same traces.
The milestone after it (C1 to C4) added refunds that rest on a company's own records, the hardening that a
pilot needs before it sees real data, and a judgement on every accepted flaw.

What matters most now, in this order:

1. **An attack by people who did not write the rules**, on an isolated deployment that they are authorised to
   attack. The team that wrote the policy also wrote the 21 attack scenarios of the evaluation. That is its
   largest gap ([evaluation.md](evaluation.md#8-limitations)). AgentDojo's tasks have tested the default
   settings, but not the demo's rules.
2. **Reviewers and models that are not assumed.** How often people approve what they should not, how fast they
   answer, and how often a current model follows planted text are assumptions today. A test with volunteers and
   synthetic data needs no customer. A test with real models needs authorisation to spend.
3. **A first test with the providers themselves.** Refunds can be set up on a company's own payment, ticket and
   customer records, and tried on past cases before anything is activated
   ([integrations.md](integrations.md)). The adapters were written from published descriptions. Their test
   modes come next: that needs accounts there, and somebody's go-ahead (RR-41).
4. **What the first pilot has to try in its own surroundings:** a restore with the real recovery key (RR-33),
   sign-in at the company's identity provider (RR-7), and its agents' platform as an issuer of tokens (RR-30).
   All three have been tested against stand-ins of our own. The whole list is in
   [pilot-readiness.md](pilot-readiness.md).
5. **A current Python in the API image** (RR-29) instead of Debian's 3.13.5, so that its security fixes arrive
   when Python releases them. [ADR-0025](adr/0025-the-python-in-the-api-image.md) proposes how. It is built, with
   a list and a scan of the libraries inside, on AMD64 and ARM64. It waits for an OpenSSL that is not released
   yet, and then for a decision.

## Enforcement

| Priority | Item | Addresses |
|---|---|---|
| Next | Try agent sign-in with a real Kubernetes cluster and with SPIRE | RR-30, [deployment.md](deployment.md#agent-identity) |
| Next | Try the adapters in the providers' test modes, and settle what their descriptions leave open | RR-41, [integrations.md](integrations.md#what-was-verified) |
| Then | Adapters for further payment, support and CRM systems, and ready-made workflows for other operations (cancelling an order, changing payout details, mail to a customer) | RR-1, [evaluation.md](evaluation.md#69-the-default-policy-on-tasks-that-other-people-wrote) |
| Then | A second policy that decides beside the active one on live calls, for what a replay of records and an evaluation of past refunds cannot show | [ADR-0019](adr/0019-evidence-from-several-systems.md) |
| Then | Reserve an authorization at finance's system before the refund and settle it afterwards, for a customer who needs the last moment closed too | RR-42, [ADR-0027](adr/0027-records-are-of-now.md) |
| Then | A warning at registration when a tool takes an address and is not marked as egress | RR-4 |
| Then | Let the agent's runtime mark the messages of a prompt that it did not get through the gateway | RR-27 |
| Then | A policy switch that stops LLM use in restricted mode | RR-20 |
| Then | The receipt verifier as a small package of its own, for Python and one more language, so that a customer does not copy the reference | RR-21, RR-23 |
| Then | Follow a `202 Accepted` to its end: poll the resource until the operation is done | RR-24 |
| Later | External secret managers for connector credentials, and connectors in separate sandboxes | RR-2 |
| Then | Heads of the audit trails that leave the deployment by themselves, to where its owner cannot write | RR-6, RR-43 |
| Later | An audit key held in a KMS | RR-6 |

## Detection

| Priority | Item | Addresses |
|---|---|---|
| Then | Record OWASP Top 10 for LLM Applications 2026 IDs on events, as a new export schema version that keeps the 2025 field for a deprecation period | [threat-mappings.md](threat-mappings.md#versions-and-sources) |
| Then | A detector for `context_poisoning` (instructions planted in retrieved context and conversation threads), or drop the category | [threat-mappings.md](threat-mappings.md#not-covered) |
| Then | Retrain the local classifier with external, licence-compatible data, and test it on a set whose results nobody knows yet. BIPIA's are known now. The policy does not depend on it, so this helps reviewers more than it stops attacks | RR-3 |

## Reliability

| Priority | Item | Addresses |
|---|---|---|
| Then | Batched Merkle checkpoints for the audit chain, so appends no longer serialise per tenant | RR-10 |
| Then | Sharded token-budget counters | RR-18 |
| Then | Alerts raised from the event stream as well as from Prometheus | RR-31 |
| Later | Honeytoken index and LLM scan cache shared between replicas | RR-13, RR-16 |

## Identity and access

| Priority | Item | Addresses |
|---|---|---|
| Next | Try single sign-on with accounts at the usual providers | RR-7, [deployment.md](deployment.md#single-sign-on) |
| Then | SCIM, so that Honeybee hears at once when somebody leaves, and logout that starts at the provider | RR-7 |
| Later | SAML, for providers without OpenID Connect | RR-7 |
| Then | WebAuthn and passkeys, a second factor that a phishing proxy cannot relay | RR-7 |
| Then | A hard cap on consecutive second-factor failures that keeps the account locked until an administrator acts, as NIST SP 800-63B asks (at most 100) | RR-7 |
| Then | Risk-based sign-in throttling that does not depend on a trusted proxy | RR-22 |

## Data protection and compliance

| Priority | Item | Addresses |
|---|---|---|
| Then | Time-partitioned `tool_calls`, `security_events`, `audit_log` and `llm_requests`, so pruning drops whole partitions instead of deleting rows | — |
| Then | A command that encrypts stored secrets anew under the newest version of the encryption key | [recovery.md](recovery.md#when-somebody-else-may-have-a-key) |
| Then | Readiness work for SOC 2 and ISO 27001 (see below) | — |
| Next | An independent penetration test of an isolated, authorised deployment | [known-limitations.md](known-limitations.md#data-protection-and-compliance) |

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
| Then | TLS for the admin API behind the dashboard and for the telemetry links, for deployments on several hosts | RR-35 |
| Then | Replicated PostgreSQL with point-in-time recovery, for a deployment without a managed database, and persistent trace storage | RR-33, [recovery.md](recovery.md#what-can-be-lost-and-how-long-it-takes) |
| Then | Certificates from the organisation's PKI or ACME, with automatic renewal | RR-34 |
| Then | Node.js 24 in the dashboard image, before 22 stops getting fixes at the end of April 2027 | RR-29 |
| Then | A weekly look at what the projects themselves announce, for the few packages that face the network: the databases that CI asks can be weeks behind | RR-29, [vulnerability-review.md](vulnerability-review.md#advisories-that-no-scan-reported) |
| Later | Sign-in for Prometheus and Jaeger, or no published ports | RR-32 |

## Dashboard

| Priority | Item | Addresses |
|---|---|---|
| Then | Screens for agent registration, connectors, the tool registry, webhooks, response rules and deception assets | [dashboard.md](dashboard.md#known-limitations) |
| Then | A structured policy editor that validates as the user types | [dashboard.md](dashboard.md#known-limitations) |
| Later | Live updates instead of polling; local time zones and translations | [dashboard.md](dashboard.md#known-limitations) |

## Evaluation

| Priority | Item | Addresses |
|---|---|---|
| Then | Evaluate the optional LLM classifier (needs an API key and authorisation to spend) | [evaluation.md](evaluation.md#8-limitations) |
| Next | Attacks by people who did not write the rules | [evaluation.md](evaluation.md#8-limitations) |
| Next | Runs with real models instead of assumed compromise, and reviewers whose errors and response times are measured | [evaluation.md](evaluation.md#8-limitations), RR-9 |
| Then | Performance on separate hosts, with the resources over the network | [evaluation.md](evaluation.md#8-limitations) |
| Then | A profile of a call, and fewer round trips to the database, until 95% of the calls take less than 50 ms on the evaluation's machine | [requirements.md](requirements.md), [evaluation.md](evaluation.md#64-performance-and-cost) |

## Deferred scope

[requirements.md](requirements.md) deferred these when the scope was set. SSO has since moved up to [Identity and access](#identity-and-access). The rest remain out of scope until the items above are done:

- multi-agent orchestration security;
- large-scale deception;
- custom model training;
- SCIM provisioning;
- connectors for specific SIEM products.
