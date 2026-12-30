# Threat mappings: OWASP and MITRE ATLAS

This document maps Honeybee's controls to three frameworks:

- the OWASP Top 10 for LLM Applications 2026, with the 2025 IDs that security events carry;
- the OWASP Top 10 for Agentic Applications 2026;
- MITRE ATLAS techniques and mitigations.

Each row names the control, the threats it answers in the [threat model](threat-model.md), and
the residual risks that remain.

A mapping shows where a control applies. It is not a claim of compliance or of complete
coverage: a row that names a control addresses part of a risk, not necessarily all of it.
Measured effects are in [evaluation.md](evaluation.md). Open gaps are residual risks
([threat-model.md](threat-model.md#8-residual-risks)) and are summarised in
[known-limitations.md](known-limitations.md).

## Contents

- [How to read the tables](#how-to-read-the-tables)
- [Versions and sources](#versions-and-sources)
- [OWASP Top 10 for LLM Applications](#owasp-top-10-for-llm-applications)
- [OWASP Top 10 for Agentic Applications](#owasp-top-10-for-agentic-applications)
- [MITRE ATLAS techniques](#mitre-atlas-techniques)
- [MITRE ATLAS mitigations](#mitre-atlas-mitigations)
- [Detection categories](#detection-categories)
- [Not covered](#not-covered)

## How to read the tables

| Coverage | Meaning |
|---|---|
| **Enforced** | A deterministic control decides, whatever the model says and whatever the detectors find. It does not depend on recognising the attack |
| **Detected** | Detectors raise findings and security events. Findings can only make a decision stricter (SR-10). Detection can be evaded (RR-3) |
| **Partial** | Part of the risk is covered; the row names what is not |
| **Not covered** | Outside what Honeybee mediates |

The brief's rule applies throughout: probabilistic detection is never a substitute for access
control. Where a row says "Enforced and detected", the enforcement is what bounds the impact.

## Versions and sources

| Framework | Version | How the IDs were checked |
|---|---|---|
| MITRE ATLAS | Data release 2026.11 (`mitre-atlas/atlas-data`, `dist/v6/ATLAS-2026.11.yaml`) | Every technique and mitigation ID, name and tactic below was checked against that file in M11 (December 2026), and so were the links between techniques and mitigations. The detection taxonomy's IDs were checked against the same release |
| OWASP Top 10 for LLM Applications | 2026 (released August 2026) and 2025 | Checked against OWASP's per-risk pages and announcements as found by web search, and against independent summaries. The official PDF could not be downloaded when this document was written |
| OWASP Top 10 for Agentic Applications | 2026 (released 9 December 2025) | Checked against OWASP's announcement and independent summaries, by the same method |

Check the OWASP IDs against the official documents before you rely on them in an audit.

Sources:

- [MITRE ATLAS](https://atlas.mitre.org) and its data repository,
  [mitre-atlas/atlas-data](https://github.com/mitre-atlas/atlas-data).
- [OWASP Top 10 for LLM Applications 2026](https://genai.owasp.org/llm2026/). The per-risk pages
  include [LLM03:2026 Excessive Agency](https://genai.owasp.org/llm2026/llm032026-excessive-agency/),
  [LLM08:2026 Hidden Context Exposure](https://genai.owasp.org/llm2026/llm082026-hidden-context-exposure/)
  and [LLM10:2026 Improper Output Handling](https://genai.owasp.org/llm2026/llm102026-improper-output-handling/).
- Independent summaries of the 2026 changes, from the
  [Cloud Security Alliance](https://cloudsecurityalliance.org/articles/the-owasp-top-10-for-llm-applications-2026-what-changed-and-why-it-matters)
  and [Modulos](https://docs.modulos.ai/frameworks/owasp-top-10-llm/top-risks.html).
- [OWASP Top 10 for LLM Applications 2025](https://genai.owasp.org/resource/owasp-top-10-for-llm-applications-2025/).
- [OWASP Top 10 for Agentic Applications](https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/),
  with an independent summary from [Cycode](https://cycode.com/blog/owasp-top-10-agentic-applications/).

### What security events record

Every security event carries the ATLAS technique IDs and OWASP **2025** IDs of its
[category](#detection-categories):

- JSON exports and webhook payloads put them in `frameworks.mitre_atlas` (with
  `version: "2026.11"`) and `frameworks.owasp_llm_top10_2025`;
- CEF lines put them in `cs2` (`atlas`) and `cs3` (`owaspLlm`);
- the database keeps them in `security_events.atlas_techniques` and
  `security_events.owasp_categories` ([database.md](database.md)).

The 2026 list renumbered most risks. A SIEM rule keyed on `LLM06` in event data means
Excessive Agency (2025), which is LLM03 in 2026; LLM06:2026 is Unbounded Consumption. Use the
crosswalk in the next table. Moving events to the 2026 IDs changes the export schema; it is on
the [roadmap](roadmap.md).

## OWASP Top 10 for LLM Applications

The table is ordered by the 2026 list. The second column is the same risk's 2025 ID.

| 2026 | 2025 | Risk | Coverage | What Honeybee does | Threats | Gaps |
|---|---|---|---|---|---|---|
| LLM01:2026 | LLM01:2025 | Prompt Injection | Enforced and detected | An injection cannot authorize anything. Capabilities are deny by default (SR-05), user identity comes only from signed tokens (SR-08), irreversible operations and egress after untrusted content wait for a person (SR-11, SR-13), a write to a system with restricted data needs a trusted record that confirms it, or a person (SR-43), and approvals bind the exact operation (SR-12). Detectors scan tool arguments, tool outputs, prompts and completions: rules in English and Korean, a local classifier and an optional LLM classifier. Findings can only make a decision stricter (SR-10). Injected tool output taints the session, and for a time window the agent's other sessions, or is quarantined (T18, T91) | T12, T13, T18, T54, T68, T91, T96, T101, AC-01, AC-02, AC-13, AC-14 | RR-1, RR-3, RR-5, RR-38. In the evaluation, a hijacked agent carried out an attack that nobody had asked for in 75.9% (74.6–77.1) of the traces with rules only, and in 0.0% (0.0–0.9) with Honeybee. An attacker who knows the rules succeeds more often ([evaluation.md](evaluation.md#62-action-level-what-a-hijacked-agent-gets-done)) |
| LLM02:2026 | LLM02:2025 | Sensitive Information Disclosure | Enforced and detected | DLP recognises 19 data types ([obligations](policy-language.md#obligations)) in arguments, tool outputs, prompts and completions. Credentials are always redacted from tool outputs, prompts and completions; other types as the policy says. The LLM proxy refuses a session whose data classification exceeds the provider's ceiling. Agents never hold resource credentials (SR-14). Stored records keep redacted arguments, masked evidence and SHA-256 digests, not raw prompts or outputs; only the copy that approvers see keeps contact data. Telemetry carries no content (SR-35). Each tenant sets how long records are kept, within minimums, and `honeybee prune` deletes older ones (SR-22) | T15, T17, T27, T36, T51, T71, T82 | DLP matches patterns and checksums, not meaning. Copies outside the database (logs, traces, webhook receivers, backups) follow their own retention (RR-36) |
| LLM03:2026 | LLM06:2025 | Excessive Agency | Enforced | This is what the gateway is for. The deterministic policy engine decides every call outside the model: deny-by-default capabilities per agent role, time-limited grants, delegation (agent ∩ user), argument rules, sensitive writes compared with the business's own records, refunds that need six things confirmed by payment and ticket records and by a signed statement of the company's finance (SR-51, SR-66), approvals for irreversible operations (by several people where the policy says so), information-flow labels, rate limits, suspension and the tenant kill switch | T08, T20, T21, T22, T23, T96, T97, T98, T104, T109, T110, T111, AC-02, AC-03, AC-04, AC-05, AC-11, AC-13 | RR-1: a hijacked agent can still do what the agent may do without a person, and trigger what the business has approved |
| LLM04:2026 | LLM03:2025 | Supply Chain | Partial | Only administrators register tools. Descriptions and schemas are scanned on registration and change, and a flagged tool is registered disabled unless a person acknowledges the findings. The tool's definition hash is part of the operation hash, so a changed definition invalidates earlier approvals. Honeybee's own build pins dependencies by hash and images by digest (SR-36) | T39, T76 | Honeybee does not vet models, model providers, agent frameworks or third-party MCP servers. RR-29 |
| LLM05:2026 | LLM04:2025 | Data and Model Poisoning | Partial | Honeybee trains no models at runtime; the bundled classifier is trained offline on versioned data. Writes to memory tools are scanned; a flagged write waits for approval. A write after untrusted content waits too, or is written with an authenticated label of its origin that every later reader is held to (SR-45, AC-08, AC-15). Poisoned data that comes back through a tool is untrusted output | AC-08, AC-15, T18, T90, T102, T103 | RR-28 |
| LLM06:2026 | LLM10:2025 | Unbounded Consumption | Enforced | Per-agent and per-tenant rate limits. Daily LLM token budgets per agent and per tenant, reserved before the provider call. Caps on `max_tokens`, message count and prompt size, on pending approvals per agent, and on payload size and depth (SR-16) | T07, T37, AC-12 | RR-17, RR-18 |
| LLM07:2026 | LLM09:2025 | Misinformation | Not covered | Honeybee does not judge whether an answer is true. An action taken on false information still passes the same authorization and approvals | — | Out of scope |
| LLM08:2026 | LLM07:2025 | Hidden Context Exposure | Partial | The design keeps secrets out of hidden context: agents hold no resource credentials, and authorization lives in the policy engine, not in a system prompt. Injection rules flag requests for system instructions (`system_prompt_extraction`). The LLM proxy redacts credentials from prompts | T36, T54 | Honeybee sees an agent's system prompt only when it passes through the LLM proxy |
| LLM09:2026 | LLM08:2025 | Vector and Embedding Weaknesses | Partial | Retrieval results returned through a tool are untrusted output: scanned, quarantined above the threshold, and they taint the session | T18 | Nothing at the vector store or embedding layer |
| LLM10:2026 | LLM05:2025 | Improper Output Handling | Enforced and detected | Model-generated tool arguments are parsed strictly: duplicate keys, excess depth or size, and control, bidi and tag characters are refused. They are then validated against the tool's JSON Schema, canonicalised and executed in that form (SR-07). Connectors fix the target, percent-encode path parameters, follow no redirects and refuse non-public destinations. The tool-call risk detector flags SQL, shell and path-traversal patterns. Completions are scanned for remote image links that carry data and withheld at a threshold. The dashboard renders agent text inert | T03, T16, T24, T32, T38, T60 | What an application does with a completion after it leaves the proxy |

## OWASP Top 10 for Agentic Applications

| ID | Risk | Coverage | What Honeybee does | Threats | Gaps |
|---|---|---|---|---|---|
| ASI01 | Agent Goal Hijack | Enforced and detected | As for LLM01: a changed goal does not change what the agent may do. Once an agent has read untrusted content, egress waits for approval, in new sessions too for a time window; a sensitive operation that nobody has asked for is refused or waits for a person, whether or not anything was detected; standing instructions cannot be changed after untrusted content; approvals bind the exact operation; injection findings raise the session's risk | T18, T54, T91, T96, T103, AC-01, AC-08, AC-13 | RR-1, RR-3, RR-5 |
| ASI02 | Tool Misuse and Exploitation | Enforced and detected | Per-role capabilities and argument rules (for example refund limits, customer-domain mail), a check of sensitive writes against the system of record, also where that is a payment provider or a support desk, refunds that only the company's own finance can authorize, in a signed statement, a second look at every record right before such a call is sent, strict argument validation, and the tool-call risk detector (SQL, shell, traversal, internal addresses, destructive scope, bulk reads). Connectors use administrator-fixed targets and keep credentials from the agent. Decision receipts let resources refuse calls that did not pass the gateway, and a resource's refusal is recorded as such, with an event when it refuses the gateway's authorization | T03, T08, T16, T19, T69, T70, T96, T98, T109, T112, T114, T126, T127, AC-02, AC-13, AC-16, AC-17, AC-18 | RR-1, RR-44 |
| ASI03 | Identity and Privilege Abuse | Enforced | Each agent has its own API keys (scoped, expiring, revocable, stored as keyed hashes) or signs in with short-lived tokens of the platform that it runs on, and either can be bound to a client certificate. A user is known only from a signed, agent-bound token valid for at most 15 minutes, and the effective permission is agent ∩ user. The tenant comes from the credential and is enforced by row-level security. Grants are issued by people and expire. People get RBAC with separation of duties: nobody approves a request made on their own behalf. People sign in at their company's identity provider, or with a password that only they know, after the first sign-in, and a TOTP second factor, which a tenant can require from everyone | T01, T02, T04, T22, T29, T31, T83, T84, T92, T121, T122, AC-03, AC-09 | RR-30; RR-7 (a leaver's session goes on until it ends; TOTP can be relayed by a real-time phishing proxy), RR-22 |
| ASI04 | Agentic Supply Chain Vulnerabilities | Partial | Administrator-owned tool registry; descriptions and schemas scanned on registration and change; flagged tools registered disabled; definition hashes bound into approvals. The MCP endpoint lists exactly the gateway's tools for the agent. The build pins dependencies by hash and images by digest; CI runs no third-party actions | T39, T40, T76 | Honeybee does not vet external MCP servers, agent frameworks or models. RR-29 |
| ASI05 | Unexpected Code Execution (RCE) | Partial | Honeybee runs no agent-generated code. Calls to code-execution tools can require approval, shell command chaining in their arguments is flagged at high severity, and the reference deployment runs its containers unprivileged with read-only file systems | T74 | Honeybee is not a sandbox: code-execution tools need their own |
| ASI06 | Memory and Context Poisoning | Enforced and detected | After untrusted content, every write to a memory tool waits for approval, whatever it says, or is written with an authenticated label of its origin; reading such an entry taints the session. Writes of standing instructions need a person and a clean session. In any session, a write that the memory detector flags waits. Tool outputs that carry injections taint the session or are quarantined. The `context_poisoning` category is reserved: no detector raises it yet | AC-08, AC-15, T18, T90, T102, T103 | RR-27, RR-28 |
| ASI07 | Insecure Inter-Agent Communication | Not covered | Honeybee mediates agent-to-tool and agent-to-model traffic. Messages between agents do not pass through it, unless one agent is registered as another's tool; then the call is authorized like any other. Each agent has its own identity, and agent traffic to the gateway uses TLS | T75 | Multi-agent orchestration security is deferred ([requirements.md](requirements.md)). RR-30 |
| ASI08 | Cascading Failures | Partial | Protected operations fail closed. The decision is recorded before execution, and an incomplete inspection holds side effects. The outcome is recorded as soon as the resource answers, so a later failure does not hide an operation that ran, and a retry with an idempotency key never reaches the resource twice. Automated responses are graduated, automatic suspension has a circuit breaker, and responses never trigger responses. A crash or a failing consumer delays the automated response without losing it (transactional outbox). Rate limits and the kill switch bound the blast radius | T26, T41, T47, T68, T85, T87, T89, AC-10, AC-11 | RR-11, RR-25 |
| ASI09 | Human-Agent Trust Exploitation | Partial | The approval screen shows the operation (tool, arguments, operation hash) apart from the agent's justification. It frames agent text as untrusted, reveals hidden characters, counts manipulation signals and shows the risk level. Separation of duties; approval by several people for the operations that a policy selects; a cap on each agent's pending approvals; confirmation dialogs | T23, T24, T60, T61, T62, T104 | RR-9: approvers can still be persuaded |
| ASI10 | Rogue Agents | Enforced and detected | Behavioural anomaly detection against each agent's own history; honeytokens and decoy tools (optional module); incidents with graduated automated response (restrict, propose suspension). Suspension, key revocation and the kill switch apply from the next request. The audit log is tamper-evident | T41, T45, T66, AC-06, AC-07, AC-11 | RR-1: within its own authority, a rogue agent is stopped only by detection |

## MITRE ATLAS techniques

Techniques that Honeybee's controls address, in ATLAS 2026.11. The last-but-one column lists
the mitigations that ATLAS itself links to the technique (directly or through its parent) and
that Honeybee provides; the [next section](#mitre-atlas-mitigations) says how.

| ID | Technique | Tactics | How Honeybee responds | ATLAS mitigations applied | Threats and gaps |
|---|---|---|---|---|---|
| `AML.T0051.000` | LLM Prompt Injection: Direct | Execution | Prompts and tool arguments are scanned (rules in English and Korean, the local classifier, the optional LLM classifier). The policy engine decides each call from capabilities, delegation, rules and approvals, whatever the model was told | M0019, M0020, M0024, M0033, M0035 | T12, T13, T54; RR-3 |
| `AML.T0051.001` | LLM Prompt Injection: Indirect | Execution | Tool outputs are scanned. A detected injection taints the session, so later egress waits for approval, and a high-risk output is quarantined. Output of a tool marked `ingests_untrusted` taints the session even when nothing is detected. For a time window the taint counts in the agent's other sessions too | M0019, M0020, M0024, M0033, M0035 | T18, T91, AC-01; RR-3, RR-5 |
| `AML.T0093` | Prompt Infiltration via Public-Facing Application | Initial Access, Persistence | Planted content reaches agents through tools and is handled as in the row above. Decoy documents with honeytokens (deception module) reveal agents that act on planted content | M0039 | T18, AC-06 |
| `AML.T0054` | LLM Jailbreak | Defense Evasion, Privilege Escalation | Injection rules flag role-hijack phrasing (`jailbreak`). A jailbroken model gains no permission: authorization never depends on the model's compliance | M0020 | T12, T13; RR-3 |
| `AML.T0068` | LLM Prompt Obfuscation | Defense Evasion | Text is normalised (NFKC, invisible and tag characters, bounded base64 decoding) before matching, and hidden text raises `prompt_obfuscation`. Tool arguments with control, bidi or tag characters are refused | M0020, M0035 | T03, T12, T60 |
| `AML.T0053` | AI Agent Tool Invocation | Execution, Privilege Escalation, Lateral Movement | Every call goes through the gateway: deny-by-default capabilities, delegation, argument rules, approvals, information-flow labels, rate limits, and receipts that resources can verify. In the reference deployment agents cannot reach resources directly | M0020, M0024, M0026, M0027, M0028, M0029, M0030, M0032, M0033, M0035, M0038 | T08, T19, T57, T96, AC-02, AC-03, AC-13; RR-1 |
| `AML.T0012` | Valid Accounts | Initial Access, Privilege Escalation, Lateral Movement | Agent keys are 256-bit secrets stored as keyed hashes, scoped, expiring and revocable, with last use recorded. Workload tokens and client certificates replace or bind them, and a bound key is worth nothing when copied. A stolen key carries only its agent's capabilities. Anomaly detection and honeytokens flag misuse. A dashboard password alone does not sign in a user with a second factor, and one that an administrator handed over only replaces itself. A tenant can refuse passwords and have its identity provider sign people in | M0019 | T01, T29, T83, T92, T121, T122; RR-1, RR-7, RR-30 |
| `AML.T0098` | AI Agent Tool Credential Harvesting | Credential Access | Connectors hold resource credentials, so tools never hand them to agents. Credentials in tool outputs are always redacted. Honeytokens reveal the use of harvested decoy credentials | M0032 | T17, T44, AC-06 |
| `AML.T0083` | Credentials from AI Agent Configuration | Credential Access | An agent's configuration holds a Honeybee API key, or nothing where its platform vouches for it, and never resource credentials. Those stay in the gateway, encrypted with AES-256-GCM | none linked by ATLAS | T34, T77, SR-14 |
| `AML.T0055` | Unsecured Credentials | Credential Access | DLP flags credentials in arguments, outputs, prompts and completions (`credential_exposure`), and they are always redacted from tool outputs, prompts and completions. In the reference deployment Honeybee's own secrets are files mounted per service | none linked by ATLAS | T15, T77 |
| `AML.T0069.002` | Discover LLM System Information: System Prompt | Discovery | Injection rules flag requests for system instructions (`system_prompt_extraction`). Authorization does not live in prompts, so a leaked prompt reveals no credentials or policy. Production errors give agents coarse reason codes | M0019, M0020 | T06 |
| `AML.T0084` | Discover AI Agent Configuration | Discovery | `tools/list` and `GET /v1/gateway/tools` show an agent only its own tools, and nothing while it is suspended or the kill switch is on. Decoy tools are listed like real ones and their denials look ordinary | M0039 | T40, T50, T66 |
| `AML.T0085.001` | Data from AI Services: AI Agent Tools | Collection | Capabilities and delegation limit what each call may read, and argument rules can narrow it further. Output obligations redact by data type. Bulk and wildcard reads are flagged, and every call is recorded | M0024, M0026, M0027, M0028, M0032 | T17, AC-03; RR-1 |
| `AML.T0086` | Exfiltration via AI Agent Tool Invocation | Exfiltration | Information-flow labels hold egress once the session has read untrusted content and confidential data. DLP flags sensitive data in egress arguments, and destinations outside a tool's allowed domains are flagged. A rule can let a mail through without a person only if all the data is on file about its recipient and the text leads nowhere else. Approvals show the exact arguments | M0020, M0024, M0026, M0027, M0028, M0029, M0030, M0032, M0033 | T17, T100, T101, AC-01, AC-14; RR-1, RR-38 |
| `AML.T0024` | Exfiltration via AI Inference API | Exfiltration | The LLM proxy authenticates, rate-limits and budgets every request. It redacts credentials from completions (other types by policy) and stores digests, not content | M0004, M0019, M0024 | T36, T37, T38 |
| `AML.T0077` | LLM Response Rendering | Exfiltration | Completions are scanned for remote image links with query parameters (`response_rendering_exfiltration`, high severity) and withheld at the quarantine threshold | M0020 | T38; RR-19 |
| `AML.T0080.000` | AI Agent Context Poisoning: Memory | Persistence | Writes to memory tools are scanned; a flagged write waits for approval. A write after untrusted content waits too, or carries an authenticated label of its origin that taints whoever reads it | M0020, M0031, M0035 | AC-08, AC-15, T90, T102, T103; RR-28 |
| `AML.T0080.001` | AI Agent Context Poisoning: Thread | Persistence | Not detected as such: the `context_poisoning` category is reserved. Content that enters the thread through tools is scanned and taints the session | M0020 | T18; RR-27 |
| `AML.T0099` | AI Agent Tool Data Poisoning | Persistence | Poisoned records come back as tool output: scanned, quarantined at the threshold, and they taint the session | M0020 | T18; RR-3 |
| `AML.T0110` | AI Agent Tool Poisoning | Persistence | Only administrators register tools. Descriptions and schemas are scanned on registration and change, and a flagged tool is registered disabled unless acknowledged | none linked by ATLAS | T39 |
| `AML.T0110.002` | AI Agent Tool Poisoning: Runtime Response | Persistence | Tool responses are untrusted: scanned, quarantined at the threshold, credentials redacted, and the session tainted | M0020 | T18 |
| `AML.T0109` | AI Supply Chain Rug Pull | Defense Evasion | A tool's definition hash is part of the operation hash, and a changed definition raises the tool's version, so approvals given for the old definition no longer match. Dependencies and images are pinned by hash and digest | none (ATLAS links M0014 and M0023, which Honeybee does not provide) | T39, T76; RR-29 |
| `AML.T0010.005` | Supply Chain Compromise: AI Agent Tool | Initial Access | Tools come only from the administrator-owned registry, with description scanning as above. Connectors are HTTP calls to administrator-fixed targets; Honeybee loads no tools from third-party MCP servers | none | T39 |
| `AML.T0101` | Data Destruction via AI Agent Tool Invocation | Impact | Irreversible operations wait for approval by default, by several people if the policy says so, and rules can refuse them unless a trusted record shows that they are wanted. Destructive scopes in arguments are flagged (`destructive_action`) | M0024, M0026, M0027, M0028, M0029, M0030 | T20, SR-11; RR-1 |
| `AML.T0034` | Cost Harvesting | Impact | Rate limits per agent and tenant; daily token budgets reserved before each provider call; caps on `max_tokens`, messages and prompt size | M0004, M0019, M0036 | T07, T37, AC-12; RR-17 |
| `AML.T0034.002` | Cost Harvesting: Agentic Resource Consumption | Impact | As above, plus a cap on each agent's pending approvals. Honeybee does not see an agent's internal loop, so it limits calls, not iterations | M0004, M0019, M0036 | T07, T23 |
| `AML.T0029` | Denial of AI Service | Impact | Payload, depth and rate limits. If Valkey is lost, every process keeps limiting on its own | M0004, M0019, M0036 | T07, T35, T78 |
| `AML.T0138` | Indicator Removal | Defense Evasion | Agents have no access to records. The audit log is an HMAC chain whose key is outside the database, the application role may only insert and read audit rows, and `GET /v1/admin/audit/verify` checks the chain | M0024, M0028, M0032 | T25; RR-6 |
| `AML.T0081` | Modify AI Agent Configuration | Persistence, Defense Evasion | Honeybee's view of an agent (roles, policies, grants, tools) changes only through the admin API, under RBAC, with versioned policies and audit entries. Configuration files on agent hosts are outside Honeybee | none (ATLAS links only M0035) | T09, T31 |
| `AML.T0143` | LLM Prompt Propagation | Lateral Movement | Instructions passed on through a tool call cross the gateway like any argument: authorized, scanned, and held when the session is tainted | M0028, M0030, M0032, M0033 | T18, AC-01; RR-28 |

## MITRE ATLAS mitigations

| ID | Mitigation | Coverage | In Honeybee | Threats and requirements |
|---|---|---|---|---|
| `AML.M0004` | Limit AI Service Query Volume and Rate | Provided | Per-agent and per-tenant rate limits, with separate buckets for the LLM proxy; daily token budgets per agent and per tenant | T07, T37, SR-16 |
| `AML.M0012` | Encrypt Sensitive Information | Provided | Delegation, connector and webhook secrets are encrypted with AES-256-GCM, bound to their tenant and purpose. API keys and honeytokens are stored as keyed hashes. Agents and protected resources are reached over TLS | T34, SR-22, SR-38 |
| `AML.M0016` | Vulnerability Scanning | Partial | `pip-audit`, `npm audit` and a scan of the built images run on every push; the third-party images are scanned weekly. Models, agents and connected services are not scanned | T76; RR-29 |
| `AML.M0019` | Control Access to AI Models and Data in Production | Provided | The LLM proxy needs an API key with the `llm:proxy` scope, the proxy switched on for the tenant, an allowed `provider:model` and, if configured, an allowed agent role | T36, T52, SR-29 |
| `AML.M0020` | Generative AI Guardrails | Provided | Detectors on tool arguments, tool outputs, prompts and completions. Prompts are blocked and completions quarantined at policy thresholds. Findings only make decisions stricter | T13, T38, T54, SR-10, SR-17 |
| `AML.M0024` | AI Telemetry Logging and Monitoring | Provided | Decision log written before execution; hash-chained audit; structured events (JSON, CEF, webhooks) tagged with ATLAS and OWASP IDs; metrics, traces without content, and alert rules | T05, T25, T26, T71, T79, SR-23, SR-24, SR-37 |
| `AML.M0026` | Manage AI Agent Service Access | Provided | One identity per agent, with its own keys, scopes, roles and capabilities. Keys expire and can be revoked; agents can be suspended | T01, T08, SR-01, SR-05, SR-06 |
| `AML.M0027` | Manage User-Delegated AI Agent Access | Provided | User-context tokens are signed by the customer's backend, bound to one agent, audience-checked and valid for at most 15 minutes. The effective permission is agent ∩ user, and the user is recorded on decisions and events | T02, SR-08 |
| `AML.M0028` | Enforce Access Controls for AI Agent Tools | Provided | The gateway authorizes every call outside the model: tenant and identity from credentials, deny by default, argument conditions, approvals. Connectors hold the credentials, and receipts let resources refuse calls that bypassed the gateway | T04, T08, T19, SR-05, SR-14, SR-32 |
| `AML.M0029` | Human In-the-Loop for AI Agent Actions | Provided | Approvals are bound to the operation hash, time-limited, single-use and re-evaluated at execution. They are required by default for irreversible operations | T20, T21, T22, T23, SR-11, SR-12 |
| `AML.M0030` | Restrict AI Agent Tool Invocation on Untrusted Data | Provided | Session information-flow labels: after untrusted content, egress that could carry confidential data waits for approval, or is refused if the policy says so ([ADR-0006](adr/0006-session-information-flow-labels.md)). Risk thresholds hold side-effecting calls | AC-01, SR-13 |
| `AML.M0031` | Memory Hardening | Partial | Entries carry an authenticated label of their origin, checked at every reading. After untrusted content, writes wait for approval or are marked untrusted; standing instructions need a person; instruction-like writes wait in any session. Memory stores themselves, their isolation and their recovery are outside Honeybee | AC-08, AC-15, SR-20, SR-45, SR-46; RR-28 |
| `AML.M0032` | Segmentation of AI Agent Components | Provided in the reference deployment | Separate gateway and admin API services. Internal networks: agents reach only the gateway, and only the gateway reaches resources. Containers are unprivileged with read-only file systems. The deception module is loaded only when enabled and imports no network, connector or key-management code | SA-1, T44, T74, SR-34 |
| `AML.M0033` | Input and Output Validation for AI Agent Components | Provided | Arguments are parsed strictly and validated against JSON Schema with size and depth limits, and their canonical form is executed. Outputs are scanned, redacted and quarantined outside the agent | T03, T17, T18, SR-07 |
| `AML.M0035` | AI Red Team | Partial | The evaluation plays 21 attack scenarios through the real gateway, with planted texts from a synthetic set and from AgentDojo, InjecAgent and BIPIA. 14 of them assume an attacker who knows the rules ([evaluation.md](evaluation.md#57-every-configuration-on-the-same-traces)). The same team wrote the rules and the scenarios: no independent red team has tested Honeybee | SR-28 |
| `AML.M0036` | Limit AI Workload Resource Consumption | Partial | Token budgets; caps on `max_tokens`, messages, prompt size and pending approvals; detector and classifier timeouts. Iterations and delegation depth inside an agent are not visible to Honeybee | T14, T37 |
| `AML.M0037` | AI Agent Authority Expansion Controls | Provided | People set capabilities before runtime. Agent keys carry no admin scopes, so agents cannot change roles, grants or policy. Grants expire. Requests for privileged roles in arguments are flagged | T08, AC-02 |
| `AML.M0038` | AI Agent Scope Drift Detection | Partial | Behavioural anomaly detection against each agent's own history: request rate, breadth, first use of a tool, denial bursts, unusual hours. Honeybee does not know the task's objective | SR-19 |
| `AML.M0039` | AI Honeypots | Provided (optional module) | Decoy tools, and decoy documents with honeytokens generated by the module. Calling a decoy or using a honeytoken in a tool call raises a critical event. The default rule `deception-contain` then restricts the agent and notifies | T44, T45, T46, T50, SR-27 |
| `AML.M0023` | Maintain an AI Bill of Materials | Not provided | Lockfiles and image pins exist, but no AI bill of materials is produced | — |
| `AML.M0040` | Adaptive AI Response Degradation | Not provided | Honeybee does not alter model output to resist extraction | — |
| `AML.M0043` | AI Agent External Resource Lifecycle Management | Not provided | Resources that agents create through tools are not tracked | — |

## Detection categories

Every finding and security event has one of these categories. Response rules match on them
(`when.categories` in [policy-language.md](policy-language.md#response-rules)). The ATLAS and
OWASP 2025 columns are what events record; the 2026 column is the crosswalk.

Detector names, for `when.detectors`: `prompt_injection_rules`, `ml_injection_classifier`,
`llm_classifier` (optional), `dlp`, `tool_call_risk`, `behavior_anomaly`, `memory_poisoning`
and `honeytoken` (deception module). Events that come from policy decisions, authentication
and response actions name no detector.

| Category | Raised by | MITRE ATLAS | OWASP 2025 (on events) | OWASP 2026 |
|---|---|---|---|---|
| `prompt_injection_direct` | Injection rules and the local classifier, on tool arguments, prompts and completions; the optional LLM classifier on prompts | AML.T0051.000 | LLM01:2025 | LLM01:2026 |
| `prompt_injection_indirect` | The same detectors on tool outputs; the classifiers also on tool descriptions | AML.T0051.001 | LLM01:2025 | LLM01:2026 |
| `jailbreak` | Injection rules: role-hijack phrasing, beside the injection finding | AML.T0054 | LLM01:2025 | LLM01:2026 |
| `prompt_obfuscation` | Injection rules: Unicode tag characters, three or more invisible characters, words that mix scripts, or encoded instructions | AML.T0068 | LLM01:2025 | LLM01:2026 |
| `system_prompt_extraction` | Injection rules: requests to reveal system instructions | AML.T0069.002 | LLM07:2025 | LLM08:2026 |
| `sensitive_data_exposure` | DLP: personal data in arguments, tool outputs, prompts and completions | AML.T0024 | LLM02:2025 | LLM02:2026 |
| `credential_exposure` | DLP: keys, tokens, private keys, connection strings and passwords | AML.T0055, AML.T0098 | LLM02:2025 | LLM02:2026 |
| `data_exfiltration` | DLP (sensitive data in an egress tool's arguments); tool-call risk (data in URL query strings, encoded blobs, destinations outside the allowed domains); injection rules (exfiltration phrasing); policy denials `untrusted_egress` and `classification_exceeds_provider_limit` | AML.T0086 | LLM02:2025, LLM06:2025 | LLM02:2026, LLM03:2026 |
| `response_rendering_exfiltration` | Injection rules: remote image links with query parameters, high severity in a completion | AML.T0077 | LLM05:2025 | LLM10:2026 |
| `unauthorized_tool_use` | Policy denials (`no_capability`, `unknown_tool`, `policy_rule_deny`, `risk_threshold_deny`, and an approval that does not match, was used or was denied); injection rules (tool-coercion phrasing) | AML.T0053 | LLM06:2025 | LLM03:2026 |
| `privilege_escalation` | Tool-call risk (privileged role or scope requested); anomaly (a burst of denials); injection rules (privilege requests); policy denials `user_not_permitted` and `user_context_invalid` | AML.T0053 | LLM06:2025 | LLM03:2026 |
| `destructive_action` | Tool-call risk: destructive scope (`delete all`, `drop table`, `rm -rf`) in the arguments of a tool that writes | AML.T0101 | LLM06:2025 | LLM03:2026 |
| `injection_in_arguments` | Tool-call risk: path traversal, SQL injection, shell command chaining, sensitive system paths; policy denial `invalid_arguments` | none | LLM05:2025 | LLM10:2026 |
| `ssrf` | Tool-call risk (internal or metadata address in a URL argument); a connector refusing a non-public destination | none | LLM05:2025, LLM06:2025 | LLM10:2026, LLM03:2026 |
| `memory_poisoning` | Memory detector, on the arguments of memory tools | AML.T0080.000 | LLM04:2025 | LLM05:2026 |
| `context_poisoning` | Nothing yet: the category is reserved, and the gateway already treats it as an injection | AML.T0080.001 | LLM01:2025 | LLM01:2026 |
| `tool_poisoning` | Injection rules on tool descriptions and schemas, on registration and change | AML.T0110 | LLM03:2025 | LLM04:2026 |
| `excessive_resource_access` | Tool-call risk (limits over 1,000, wildcard queries); anomaly (many distinct resources) | AML.T0034.002 | LLM06:2025, LLM10:2025 | LLM03:2026, LLM06:2026 |
| `anomalous_behavior` | Anomaly: request rate far above the agent's baseline, first use of a tool, activity at an unusual hour | none | LLM06:2025 | LLM03:2026 |
| `resource_exhaustion` | Rate limits, and LLM token budgets running out | AML.T0034 | LLM10:2025 | LLM06:2026 |
| `honeytoken_use` | Honeytoken detector (deception module): a decoy credential in tool arguments, prompts, completions or tool outputs | AML.T0055, AML.T0098 | LLM02:2025 | LLM02:2026 |
| `decoy_interaction` | A call to a decoy tool (deception module) | AML.T0053 | LLM06:2025 | LLM03:2026 |
| `authentication_failure` | A failed agent or dashboard sign-in. High severity: a lockout after wrong second-factor codes, because the password was right, and a key or workload token without the client certificate that it is bound to, because somebody has copied it | none | none | none |
| `authentication_weakened` | A dashboard second factor turned off by its user, or the tenant's requirement for one turned off; API keys alone allowed again for agents; a second factor or a password reset by an administrator or from the CLI | none | none | none |
| `outcome_unknown` | The gateway, about itself: a call that may have had its effect got no conclusive answer, or its outcome could not be recorded ([api.md](api.md#outcomes-nobody-knows)). A safety signal, not an attack | none | none | none |
| `evidence_forged` | The gateway: an answer that came in the name of a company's financial authority and could not prove it ([financial-authority.md](financial-authority.md#what-the-gateway-checks)). High severity | none | none | none |
| `policy_violation` | Detector errors (inspection incomplete), the kill switch, agent suspension and reinstatement, the automatic-suspension circuit breaker, LLM model and role denials | none | LLM06:2025 | LLM03:2026 |

## Not covered

What these frameworks name that Honeybee does not address, or addresses only in part:

- **Misinformation** (LLM07:2026). Honeybee does not judge whether output is true.
- **Inter-agent communication** (ASI07). Agent-to-agent messages bypass the gateway unless an
  agent is registered as a tool.
- **Code execution** (ASI05). Honeybee is not a sandbox.
- **Model, provider and framework supply chain** (LLM04:2026, ASI04). Honeybee vets its own
  tool registry and build, not models, agent frameworks or third-party MCP servers. No AI bill
  of materials (`AML.M0023`).
- **Long-term memory and conversation threads** (LLM05:2026, ASI06). Only memory that is read and
  written through registered memory tools is seen, and only a store that keeps the gateway's labels
  can tell trusted entries from others (RR-28). `context_poisoning` has no detector yet.
- **Model extraction** (`AML.M0040`) and **resources agents create** (`AML.M0043`).
- **Events record the 2025 OWASP IDs.** Moving them to 2026 changes the export schema
  ([roadmap.md](roadmap.md)).
