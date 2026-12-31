# Known limitations

What Honeybee does not do, does only in part, or has not been tested against. Each item links to where it is measured or tracked. The residual risks (RR-…) are in the [threat model](threat-model.md#8-residual-risks). Planned work is in the [roadmap](roadmap.md).

This page summarises; the detail is in the linked sections. When a limitation is fixed, its residual risk is updated, and so is this page.

## Contents

- [Security boundaries](#security-boundaries)
- [Detection](#detection)
- [Reliability](#reliability)
- [Identity and access](#identity-and-access)
- [Data protection and compliance](#data-protection-and-compliance)
- [LLM proxy](#llm-proxy)
- [Deployment and operations](#deployment-and-operations)
- [Dashboard](#dashboard)
- [Evaluation](#evaluation)
- [Licensing](#licensing)
- [Not yet done at all](#not-yet-done-at-all)

## Security boundaries

Honeybee bounds what an agent can do; it does not make a manipulated agent safe. These limits follow from that.

- **Misuse within an agent's authority** (RR-1). An agent can still do anything it is allowed to do without a person, whether it was hijacked or runs compromised code.
  - Since P2, a write to a system with restricted data needs a trusted record that confirms it, or a person. That is only as good as the record: planted text can still trigger a refund that finance has approved, at a moment of its choosing, and a record that agents can write confirms nothing.
  - Everything below that classification rests on the agent's permission and the information-flow rules. Keep no-approval limits low.
- **Trusted records have to exist.** A tool without a record to ask leaves only a person. The system of record becomes part of the decision: while it cannot be read, these calls are refused.
  - Without records and rules, the default settings mostly ask. On tasks that other people wrote, 10.4% of the attacks succeeded without a person, 84.1% waited for one, and half of the legitimate tasks went through alone ([evaluation.md](evaluation.md#69-the-default-policy-on-tasks-that-other-people-wrote)).
- **What your finance authorizes is made, also when finance was deceived** (RR-44). Nothing on a ticket authorizes
  a refund any more, in whoever's name (ADR-0026). But whoever can write tickets can file a *request* in a
  colleague's name, or open a settled one again in it, and whoever has the key of your financial authority needs nobody. High amounts always need a
  person here.
- **Somebody has to build the financial authority's side**: one address that signs a small answer
  ([financial-authority.md](financial-authority.md)). Without it, a person decides on every refund. While it does
  not answer, a person decides without knowing what it would have said (RR-45).
- **A payment provider cannot check a decision** (RR-40). It knows no receipts, so the refund credential must
  exist nowhere else.
- **A mail that a release rule lets through is read by nobody** (RR-38).
  - It goes only to the person whom the data is about, and leads them to no link, address, account or telephone number that the policy does not name. It can still tell them something false.
  - Contact points are read from the text as written. A number in words, a number split over two arguments, or "acme dot example" is not seen. Text that looks like a contact but is none (`invoice.pdf`, a long order number) costs a release, and a person decides.
- **Resources must refuse traffic that does not come through the gateway.**
  - The gateway signs a receipt bound to each executed request. Checking it is up to the resource, and so is keeping agents off the resource's network.
  - A resource that skips the check accepts any request that reaches it (RR-21, RR-23).
  - The reference verifier remembers used receipts in its process unless it is told to keep them in a file
    or in the service's database. Only then do copies share them, and a restart does not forget them
    (RR-21).
- **Memory is only as traceable as its store** (RR-28).
  - Where the store keeps the gateway's labels, an entry's origin is known in every later session. A store that cannot keep them is read as untrusted, and after untrusted content its writes wait for approval.
  - Only tools registered with the categories `memory_write` and `memory_read` are covered. Memory outside the gateway is not seen.
  - Text that enters a session without a taint label (what a user typed, or an LLM completion) is written as trusted unless the memory detector flags it.
  - A store can return an old entry with its old label, or leave one out.
- **The egress rule starts at confidential data.**
  - Untrusted content in a session holds outbound calls only when the session or the tool handles data at or above `untrusted_egress_min_classification` (default `confidential`).
  - INTERNAL data can still leave after an injection ([evaluation.md](evaluation.md#8-limitations)).
- **A patient attacker can still shed the taint labels** (RR-5).
  - Since H3a, opening a new session no longer does it: what an agent took in counts in its other sessions for an hour. An agent whose own code is compromised can wait that hour out, move between signed sessions whose tokens it holds, or act through a second agent on the same host.
  - The same rule holds back honest work. An agent that names its own sessions and serves several people waits for approvals in all of them once one conversation has read untrusted content and confidential data. Have your backend sign the session ids ([policy-language.md](policy-language.md#information-flow-across-sessions)).
- **An LLM completion is as trusted as its prompt** (RR-27). It taints the session when an injection is found in it or when it could not be inspected. Text that the agent got around the gateway and put into a prompt is not recognised as untrusted unless a detector finds something in it. An agent in restricted mode can still use the LLM proxy (RR-20).
- **Approvers can be fooled.** The dashboard shows the evidence and the manipulation signals, but a reviewer who approves a malicious operation lets it run (RR-9). A policy can ask for up to five people. People who trust each other's judgement make the same mistake, though, and an administrator can use two accounts.
- **Tool metadata must be accurate.** Honeybee cannot tell what a tool really does. A tool registered as `read` that deletes data defeats the approval rules (RR-4).
- **A compromised gateway exposes every connector credential** it holds (RR-2). An attacker with database write access and the audit HMAC key can rewrite the audit chain (RR-6).

## Detection

- **Detection is probabilistic and misses.**
  - On public benchmarks, the deterministic detectors marked 41.6% (34.6–48.9) of AgentDojo's injected records and 51.7% (42.8–60.4) of InjecAgent's as untrusted (RR-3).
  - Requests that read like ordinary ones are hardly ever recognised. In BIPIA, a set that came after the detectors, the rules marked none of 2,400 planted requests, and the classifier 9.5% (7.3–12.2) ([evaluation.md](evaluation.md#61-content-level-what-detection-alone-recognises)).
  - Detection is defence in depth. Access control does not depend on it: a test plays every scenario of the action evaluation with detection switched off and pins what the policy decides alone.
  - **A credential in an ordinary document** is the exception. Only detectors (the secret scan, honeytokens) can tell that an agent is sending one on. With detection switched off, the demo's policy lets such a mail go to an internal address.
- **The local classifier was trained on synthetic data only**, and it helps little on the public sets ([evaluation.md](evaluation.md#8-limitations)). It also raises false alarms: it marked 10.0% (7.2–13.8) of harmless texts that contain words typical of injections.
- **Masking goes by patterns, checksums and the names of fields.** It does not recognise a token of an unknown format in a field with an ordinary name, a resident number sent as a JSON number (as many timestamps look alike), or personal data without a pattern, such as names and postal addresses. Those reach the agent and the call log as they are.
- **The optional LLM classifier has not been evaluated.** That needs an API key and authorisation to spend.
- **`context_poisoning` has no detector.** The category exists in the taxonomy and in the gateway's injection set, but nothing raises it ([threat-mappings.md](threat-mappings.md#not-covered)).
- **Events record OWASP Top 10 for LLM Applications 2025 IDs.**
  - The 2026 list renumbered most risks. [threat-mappings.md](threat-mappings.md) has the crosswalk.
  - Moving events to 2026 IDs changes the export schema.
- **While a detector fails, work waits** (RR-26).
  - By default, every side-effecting or egress call waits for a reviewer or is refused, and no prompt is forwarded. A policy can exempt ordinary operations while only a trained classifier is down ([policy-language.md](policy-language.md#while-a-classifier-is-down)). Sensitive operations always wait.
  - During such an outage, whatever the agent reads counts as untrusted, so its mail waits, and for `label_carryover_minutes` afterwards too.
  - The failure of any other detector holds every side effect, whatever the policy says.

## Reliability

- **Automated response can be late** (RR-11).
  - Every committed event reaches every consumer at least once, through a transactional outbox. While a consumer is broken, though, its effects wait: decisions hold, but no incident is opened and no agent is restricted until it works again.
  - After a crash between commit and delivery, the response waits at least 30 seconds, until a worker in a running API process delivers the events. With background tasks off in every API process, nothing delivers them.
  - A delayed event is judged by the policy active when it is delivered.
- **A webhook notification can arrive twice, late or not at all** (RR-12). It waits in the database and is sent until the receiver takes it.
  - A process that stops between the receiver's answer and noting it sends the notification again, with the same id.
  - What a receiver does not take within three days is dropped, as is what goes beyond 10,000 notifications waiting for it. The export API still has the events.
- **Honeybee does not promise exactly-once execution** (RR-25, [ADR-0014](adr/0014-unknown-outcomes-are-reconciled.md)). The gateway sends an operation again only when it knows that the earlier one had no effect. What it cannot control:
  - The network can deliver one request twice. A resource that checks the receipt or the idempotency key performs it once; one that checks neither performs it twice. In the [study of payments under failures](evaluation.md#66-payments-under-failures) this is the only way left to pay twice.
  - In `authorize_only` mode the agent calls the resource, so only the resource can prevent a repetition.
- **A call of unknown outcome blocks its operation until it is settled** (RR-25).
  - Where the resource offers a lookup, that takes seconds to minutes. A tenant's lookups run at about 80 a minute, so after a mass outage the last ones take longer.
  - Where it does not, a person has to look into the resource's records and settle the call on its page. Until then the same operation is refused for every agent.
  - There is no bulk settlement in the console; the API can be scripted.
- **What a process could not record is lost with it** ([ADR-0018](adr/0018-connections-fail-and-outcomes-are-kept.md)). While PostgreSQL is away, the process that got a resource's answer keeps it in memory. If the process stops before the database is back, the outcome is unknown. Look at `honeybee_tool_call_outcomes_kept` before you restart one.
- **Nothing works without PostgreSQL.** There is no degraded mode that decides from a copy of the policy: a copy knows nothing of a stopped agent or a kill switch, and leaves no audit trail.
- **"The same operation" is judged by the tool's arguments.** An operation that is really meant twice within the hour waits for approval unless its arguments differ (a ticket number), and a repetition with a changed argument is a new operation. `identity_arguments` says which arguments count. Changing them while a call is in doubt makes the gateway forget that this call was the same operation.
- **A lookup follows the tool's current definition.** If the lookup's address or fields are changed while calls are open, those calls are looked up the new way.
- **A replay returns no answer.** The gateway keeps no outputs or receipts, so the retry of a call that ran learns that it ran, not what it returned.
- **The gateway believes the resource's status** (RR-24). A resource that answers 2xx without performing a call, or 4xx after performing it, is recorded as it says. A `202 Accepted` counts as executed; what becomes of it later is not followed.
- **Per-tenant serialisation.** Audit appends and tenant-wide token budgets serialise per tenant (RR-10, RR-18).
- **Per-process caches.**
  - The honeytoken index can lag by up to 30 seconds on other replicas (RR-13).
  - LLM scan deduplication is per process (RR-16).

- **Records of other systems** ([integrations.md](integrations.md#what-it-cannot-do)).
  - The adapters for Stripe and Intercom have never talked to the providers (RR-41). They were written from
    published descriptions. The first pilot has to start in a provider's test mode.
  - There are two adapters and one for any JSON API. Refunds through Stripe can be made; for other payment
    providers the refund goes through your own service.
  - A decision takes as long as the slowest system, and a refund that runs asks every system twice. Without the
    payment provider nothing is refunded; without one of the others people decide.
  - A refund that a provider has accepted can still fail there later. The gateway records that it was accepted.
  - A rule of your own at Stripe can put a refund before somebody there. When they approve it, up to 14 days later, it is
    made on the records of then, and the gateway is not asked. Keep such rules off the gateway's key.
  - Records are read again right before a refund is sent. In the moment between that and its arrival, somebody can
    still refund the same payment or take an authorization back, and nobody sees it (RR-42).
  - An answer can be new and what it says old: a provider's own copy that lags behind, or a service of the company that
    repeats the question's value on something it has kept (RR-46).
  - A CRM or payment system that can show nothing but a date lets nothing run by itself. Somebody has to put a small
    service in front of it ([integrations.md](integrations.md#records-of-now)).
- **A replay shows the policy, not the whole gateway.** It leaves out rate limits, what detectors would find
  today, and what an agent would have done after another answer. It knows calls only from C1 on, as far as
  their record says what counted.

## Identity and access

- **Single sign-on does not end sessions at the provider's word** ([ADR-0023](adr/0023-people-sign-in-at-their-company.md), RR-7).
  - Somebody who is disabled there cannot sign in again, but the session that they have goes on for up to 12 hours, or half an hour without activity. Disable them here as well.
  - Accounts are created and get their roles at sign-in only: no SCIM. OpenID Connect only: no SAML. One provider per tenant, with a client secret.
  - Tried with a Keycloak that runs next to the tests. Not tried with an account at Entra ID, Okta or Google.
- **The second factor has limits** ([ADR-0010](adr/0010-totp-second-factor.md), RR-7).
  - TOTP can be phished: a proxy that relays the password and the code in real time gets a session. WebAuthn, which would prevent this, is not supported.
  - Someone who knows the password can guess codes at about 480 a day, roughly a 0.14 % chance a day. Every five wrong codes lock the account and raise a high-severity event, but nothing caps consecutive failures.
  - There are no recovery codes. A user who loses the device needs an administrator, or the operator's `honeybee reset-mfa`, and after a reset the password alone signs in until the user enrols again.
- **A temporary password belongs to whoever uses it first** ([ADR-0012](adr/0012-temporary-passwords.md), RR-7).
  - An administrator chooses it and passes it on. Until the user has replaced it, anyone who reads it can take the account. It expires after seven days by default.
  - An administrator can reset another user's password and second factor, and then sign in as that user. The user is signed out, and each reset raises an event.
  - Honeybee sends no e-mail, so a user cannot reset a forgotten password alone.
- **New passwords are not checked against breached ones.** An offline estimate refuses those that are easy to guess. Its word lists are English.
- **Sign-in throttling needs a trusted proxy.**
  - Without one, all sign-ins share one per-IP bucket.
  - Anyone who knows a tenant slug and an e-mail address can lock that account for 15 minutes (RR-22).
- **Self-approval is recognised by name.** Honeybee compares the user in the agent's token with the approver's address and with the *subject in user tokens* on their account. Where your tokens name people by another id, enter it on the Users page; until then a person can approve what an agent asks for in their name.
- **An API key alone is enough for an agent until you say otherwise.** A copy of one works from anywhere. Tokens of the agent's platform and client certificates do better, and are set up through the API. They have not been tried with a real Kubernetes cluster, cloud or SPIRE (RR-30). An agent, a tenant or the whole installation can refuse keys alone ([deployment.md](deployment.md#agent-identity)).

## Data protection and compliance

- **Retention covers the database only.** Logs, traces, Prometheus, webhook receivers and SIEM copies keep what they received for as long as they are configured to. Backups keep what has been deleted since, for 14 days by default ([recovery.md](recovery.md#setting-up-backups)).
- **Requests for approval keep contact data readable.** Approvers have to see which address a mail goes to, so the e-mail addresses and phone numbers in a call's arguments stay in that record until it is pruned (`decisions_days`).
- **Pruning can make a dormant tool look new.** The first-use anomaly check looks at the tool calls that are kept, so after pruning, the first call to a tool unused for longer than the decisions window raises the anomaly again: a false positive, not a miss.
- **Up to a day is lost with the machine.** Backups are made once a day where they are set up, and nothing takes them off the machine by itself. There is no point-in-time recovery, no replication and no disk encryption ([recovery.md](recovery.md#what-can-be-lost-and-how-long-it-takes), RR-33).
- **The audit trail shows tampering only as far as its key is out of reach.**
  - Whoever has the newest key, and can write to the database as its owner, can rewrite the trail without a trace (RR-6). Both are on the same machine. A new key ([recovery.md](recovery.md#changing-the-audit-key)) shuts out who has the old one, and seals what is there, right or wrong (RR-43).
  - A trail that was cut off together with its head looks like one that ended there. Only a number and MAC kept outside the database tell the two apart, and nothing exports them by itself.
- **Stored secrets are encrypted anew only when they are entered anew.** A new version of the encryption key is used for what is stored from then on; the old version has to stay until the last secret stored with it has been replaced.
- **No certification.**
  - Honeybee is not certified against SOC 2 or ISO 27001, and no audit has taken place.
  - The design supports future readiness: a tamper-evident audit trail, RBAC, encryption of stored secrets and versioned policies.
  - The gaps above would be findings in an audit: no point-in-time recovery, an audit key on the machine whose trail it protects, and a second factor that is optional unless the tenant requires it. Nobody has yet shown over months that backups are made and restored as [recovery.md](recovery.md) says.
- **No independent security review or penetration test** has been done. The [security design review](security-design-review.md) and the [threat model](threat-model.md) were written by the same team that built the code.

## LLM proxy

- **The provider adapters were tested against mocked transports, not the live APIs** (RR-15). Smoke-test each provider before enabling it.
- **Budgets can overshoot.** A reservation uses the estimated input tokens, so a request whose real input is larger overshoots by the difference (RR-17).
- **The completion quarantine also withholds legitimate answers** that embed remote images with query strings (RR-19).

## Deployment and operations

The reference deployment is one Docker Compose host. [deployment.md](deployment.md#limitations) lists its limits in full. The main ones:

- **One host.** There is no database replication or failover, and an update stops the gateway for a moment. What it takes to have a second of everything, and what was tested of it, is in [pilot-readiness.md](pilot-readiness.md#high-availability). Rate-limit windows restart with Valkey, and traces are lost when Jaeger restarts (RR-33).
- **After a restore, every agent stands still** until an administrator of each tenant has compared what was done since the backup, and releases the emergency stop. That is meant so ([recovery.md](recovery.md#after-a-restore)).
- **Two links without TLS inside the stack.** The admin API behind the dashboard and the telemetry services run on internal networks that no agent or resource joins (RR-35).
- **Private CAs, renewed by hand.** Renewal replaces the CA (RR-34).
- **Agents share one network with the gateway.** A container run without the agent template can still spoof ARP (RR-30).
- **Image scans find known vulnerabilities only.** Severe ones without a fix are listed and do not fail the run, so someone has to read them ([vulnerability-review.md](vulnerability-review.md) did so on 2026-12-28). A pinned image keeps its vulnerabilities until its pin is updated, and the scans run on GitHub, not in a deployment (RR-29).
- **Python in the API image is a build by a third party**, with its libraries linked in. The scan looks them up by a list, so it knows only what is published for the names on it, and the publisher decides when a fix is built. Its signature says who built a file, and not that the build could be repeated with the same result ([ADR-0025](adr/0025-the-python-in-the-api-image.md), RR-29).
- **Monitoring gaps.** Prometheus and Jaeger have no sign-in (RR-32). An alert can miss an event in the first scrape after a process starts (RR-31).
- **No Kubernetes manifests.** Multi-host deployments must rebuild the network segmentation themselves.

## Dashboard

[dashboard.md](dashboard.md#known-limitations) has the full list. The main ones:

- Agent registration, connectors, the tool registry, webhooks, response rules and deception assets have no screens yet. They use the admin API.
- Policy drafts are edited as raw JSON.
- English only, times in UTC only, and the UI polls instead of streaming.

## Evaluation

[evaluation.md](evaluation.md#8-limitations) explains what the numbers can and cannot be used for. In short:

- The same team wrote the rules, the attack scenarios and the synthetic set. The default settings were also tested on AgentDojo's tasks, the demo's rules were not. Nobody from outside has tried to get around the policy.
- The action evaluation assumes that the agent obeys every planted instruction. No real model took part, and no real reviewer.
- What the business's records say is a premise of the evaluation, not a finding: nobody has asked for the operations that the planted text wants, and the everyday work is on record. The adaptive attacks and the workflows with incomplete records test what happens where that does not hold.
- The rules of the demo's policy were written with the scenarios in mind. Only the texts are held out.
- Reviewers are simulated. How often people err, and how long they take, are assumptions.
- The performance runs shared one 4-vCPU machine with every other service. With one connection, a call took 88.0 ms at P95 there, which misses the target of 50 ms, and one gateway process was busy at about 24 calls a second ([evaluation.md](evaluation.md#64-performance-and-cost)). Measure on your own machines before you size a deployment.
- The cost figures in [costs.md](costs.md) are estimates built on those runs.

## Licensing

- **The repository has no licence file.** Until the owner chooses a licence, nobody else has permission to use, copy or modify the code. This is the owner's decision.
- **Grafana, in the observability overlay, is AGPL-3.0** ([deployment.md](deployment.md#image-licences)).

## Not yet done at all

The scope recorded in [requirements.md](requirements.md) defers these. None of them exists in the code:

- multi-agent orchestration security;
- large-scale deception;
- custom model training;
- SCIM and SAML (single sign-on is by OpenID Connect);
- connectors for specific SIEM products; generic webhooks and the CEF and JSON export exist.
