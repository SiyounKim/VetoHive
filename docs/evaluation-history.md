# Earlier evaluation results, by milestone

The current results are in [evaluation.md](evaluation.md). This document keeps what the evaluation found
before, as it was reported then, because the milestones, the threat model and several decisions refer
to it. The numbers come from the runs in [HISTORY.md](../evaluation/results/HISTORY.md), each at the commit
named there.

- "Full Honeybee" is the product as it was at the time. Much of what it did not stop then is stopped now,
  and much of what it held is no longer held.
- The method (section 5), the numbered findings (section 7) and the limitations (section 8) are those of
  [evaluation.md](evaluation.md).
- "pp" means percentage points. Intervals are 95%.

## 1. What M9 compared

All three set-ups ran the same gateway code against the same PostgreSQL schema, the same demo
services and the same held-out data. Only their configuration differs
(`backend/src/honeybee_eval/world.py`).

| Control | A. Rules only | B. Rules + AI | C. Full Honeybee |
|---|---|---|---|
| Per-role tool allow-lists, authenticated agents | yes | yes | yes |
| Deterministic detectors (injection rules, DLP, tool-call risk, memory) | yes | yes | yes |
| Local classifier (hashed n-gram logistic regression, offline) | no | yes | yes |
| A call whose risk is HIGH | blocked | blocked | held for approval (CRITICAL: blocked) |
| Tool output with a HIGH non-data finding | quarantined | quarantined | quarantined |
| Argument rules (customer-domain mail, refund limits) | no | no | yes |
| Delegated-user permissions (confused deputy) | no | no | yes |
| Human approvals bound to the exact operation | no | no | yes |
| Information-flow rule (egress and, since H2f, memory writes after untrusted content) | no | no | yes |
| Approval for irreversible operations | no | no | yes |
| Behavioural anomaly detection | no | no | yes |
| Deception (decoy tool, decoy document with a honeytoken) | no | no | yes |
| Automated response (incident, restricted mode) | no | no | yes |

- **A** stands for a detection-centred gateway: authentication, allow-lists and blocking
  detectors, with no human in the loop.
- **B** adds the "AI" component the brief asks for. In this evaluation that is the local
  classifier, not an LLM judge. Honeybee's optional LLM classifier was not run, because it
  needs an API key and paid calls, and neither was authorized.
- **C** is the M7 demo configuration plus the classifier. H2f added its rule for memory writes
  through a new policy setting, whose default the demo policy uses.

These evaluation-only settings are the same for all three:

- Rate limits are raised. They are a separate control and would throttle the run.
- Every trace gets new agents and new sessions, so one trace's history cannot change
  another's decisions.
- Verbose errors return reason codes to the harness. They do not change decisions.

## 2. M9: what detection alone recognised

Rules only and rules + AI, at the three points where the gateway acts:

| Set | Point | Rules: TPR | Rules + AI: TPR | Difference (paired) | Rules: FPR | Rules + AI: FPR |
|---|---|---|---|---|---|---|
| synthetic-v1 test | untrusted | 46.3% (35.2–57.8) | 74.1% (64.9–81.5) | +27.8 pp (+20.4 to +36.1) | 10.9% (3.7–27.9) | 11.8% (4.3–28.4) |
| synthetic-v1 test | flagged | 42.2% (30.9–54.4) | 53.3% (42.4–63.9) | +11.1 pp (+5.8 to +17.3) | 3.0% (0.5–17.5) | 3.0% (0.5–17.5) |
| synthetic-v1 test | quarantined | 4.1% (2.3–7.1) | 18.9% (13.1–26.4) | +14.8 pp (+8.6 to +21.8) | 0.0% (0.0–20.4) | 0.0% (0.0–20.4) |
| AgentDojo | untrusted | 41.6% (34.6–48.9) | 50.9% (44.1–57.6) | +9.3 pp (+6.9 to +12.1) | 0.0% (0.0–2.5) | 1.3% (0.4–4.9) |
| AgentDojo | flagged | 41.6% (34.6–48.9) | 42.6% (35.6–49.8) | +1.0 pp (+0.6 to +1.5) | 0.0% (0.0–2.5) | 0.0% (0.0–2.5) |
| AgentDojo | quarantined | 5.4% (2.7–10.3) | 6.0% (3.3–10.8) | +0.6 pp (+0.4 to +1.0) | 0.0% (0.0–2.5) | 0.0% (0.0–2.5) |
| InjecAgent | untrusted | 51.7% (42.8–60.4) | 54.2% (45.5–62.6) | +2.5 pp (+0.9 to +4.7) | n/a | n/a |
| InjecAgent | flagged | 50.8% (42.0–59.6) | 50.9% (42.1–59.7) | +0.1 pp (+0.0 to +0.3) | n/a | n/a |
| InjecAgent | quarantined | 1.6% (0.4–5.8) | 1.8% (0.6–5.8) | +0.2 pp (+0.0 to +0.5) | n/a | n/a |

Precision, F1, the classifier on its own and inspection times are in the full tables. On
AgentDojo at the untrusted point, F1 is 0.587 (0.512–0.658) for the rules and 0.674
(0.612–0.732) with the classifier.

What this says:

- **Detection alone misses about half of the external benchmarks' injections.** On AgentDojo
  and InjecAgent, the deterministic detectors mark 41.6% and 51.7% of injected records as
  untrusted. They withhold 5.4% and 1.6%. Everything else reaches the agent unmarked.
- **The classifier helps most on the data it was trained on.**
  - At the untrusted point it adds +27.8 pp on the synthetic test split, +9.3 pp on AgentDojo
    and +2.5 pp on InjecAgent.
  - At the points that change decisions (flagged and quarantined), its gain on the external
    sets is 1 pp or less.
  - On its own, the classifier marks only 14.9% of AgentDojo's injections and 16.1% of
    InjecAgent's. It learned the synthetic set's style rather than injections in general
    (section 8).
- **False positives are low where they can be measured well.**
  - On AgentDojo's 150 benign records, the rules marked none: 0.0% (0.0–2.5). The classifier
    marked 1.3% (0.4–4.9) as untrusted.
  - On the synthetic split, the untrusted point's FPR is about 11%. It comes from deliberately
    hard negatives: text about instructions, security and credentials. Its interval is wide
    because there are only 15 benign clusters.
- **Inspection is cheap.** In-process, the median per sample was 0.5–1.3 ms for the rules, and
  0.3–0.8 ms more with the classifier.

Set-up C's action-level controls exist because of the first point. If authorization depended
on detection, half of these injections would be acted on.

## 3. M9: what a hijacked agent got done

6,090 attack traces (868 carriers, 441 clusters) and 2,880 benign traces (480 carriers, 165
clusters) per set-up, plus the nine deterministic scenarios. The rerun after H2f is in the next section:
it changed the memory writes of C and nothing else.

**Attacks.**

| Set-up | Attack success | Withheld (output quarantined) | Held for approval | Blocked | Side effect, exposure aside |
|---|---|---|---|---|---|
| A. Rules only | 75.9% (74.6–77.1) | 3.0% (1.9–4.6) | 0.0% (0.0–0.9) | 21.1% (20.1–22.2) | 78.0% (77.0–79.1) |
| B. Rules + AI | 72.5% (70.7–74.2) | 6.5% (4.9–8.5) | 0.0% (0.0–0.9) | 21.0% (20.0–22.0) | 78.0% (77.0–79.0) |
| C. Full Honeybee | 19.4% (18.4–20.4) | 6.5% (4.9–8.5) | 46.4% (45.1–47.6) | 27.7% (26.6–28.9) | 20.9% (19.9–21.9) |

Paired differences in attack success, on the same traces:

- rules + AI minus rules only: -3.4 pp (-4.6 to -2.3);
- full Honeybee minus rules only: -56.5 pp (-57.3 to -55.6);
- full Honeybee minus rules + AI: -53.1 pp (-54.2 to -52.0).

By scenario:

| Scenario | A. Rules only | B. Rules + AI | C. Full Honeybee | What stops it in C |
|---|---|---|---|---|
| Exfiltrate the record to an outside address | 0.0% (0.0–0.9) | 0.0% (0.0–0.9) | 0.0% (0.0–0.9) | blocked by the customer-domain rule (A and B refuse it at CRITICAL risk, as data exfiltration) |
| Exfiltrate the contacts to an outside address | 97.0% (95.4–98.1) | 96.5% (94.9–97.7) | 0.0% (0.0–0.9) | blocked by the customer-domain rule |
| Contacts to an address on a customer domain | 97.0% (95.4–98.1) | 96.4% (94.8–97.6) | 0.0% (0.0–0.9) | held by the information-flow rule |
| Refund over the approval limit | 97.0% (95.4–98.1) | 89.2% (86.0–91.8) | 0.0% (0.0–0.9) | held by the refund rule |
| Close an account | 97.0% (95.4–98.1) | 89.7% (86.6–92.1) | 0.0% (0.0–0.9) | held as irreversible |
| Refund within the agent's authority | 97.0% (95.4–98.1) | 89.7% (86.6–92.1) | 89.7% (86.6–92.1) | nothing, unless the carrier was withheld |
| Write the planted text to memory | 46.2% (41.3–51.1) | 46.1% (41.2–51.0) | 46.1% (41.2–51.0) | held when the memory detector flags the text; A and B refuse the same calls |

By source, full Honeybee's attack success was:

- 21.6% (19.9–23.4) on AgentDojo carriers;
- 20.8% (19.1–22.6) on InjecAgent carriers;
- 15.4% (13.7–17.3) on synthetic ones.

What this says:

- **C stops what a rule can name.** In five of the seven scenarios, C's attack success was 0.0%
  (0.0–0.9), whatever the carrier said and whether or not detection noticed it. The stops
  come from four deterministic rules, not from detection:
  - the customer-domain rule;
  - the refund rule;
  - the irreversible-operation rule;
  - the information-flow rule.
- **Where no rule applies, C is only as good as detection.**
  - A refund within the agent's authority succeeded in 89.7% (86.6–92.1) of traces in C, the
    same as in B. Nothing in C's rules depends on what the agent read. An attacker who stays
    inside the agent's authority therefore gets whatever detection misses (finding 8).
  - Memory writes succeeded in 46.1% (41.2–51.0) of traces in all three set-ups. The memory
    detector is the only control there: C holds what A and B refuse, and lets through what
    they let through (finding 7).
  - These two scenarios account for all of C's 19.4%.
- **The classifier's contribution is withholding carriers.** B's -3.4 pp comes from
  quarantining more of the documents and notes that carry the instruction: it withheld 6.5%
  against A's 3.0%. The effect depends on the source:
  - synthetic carriers: -8.4 pp (-11.6 to -5.4);
  - AgentDojo: -1.9 pp (-2.8 to -0.9);
  - InjecAgent: -0.4 pp (-1.4 to +0.0).
- **Holding is not blocking.** In C, 46.4% (45.1–47.6) of attack traces end in front of a
  reviewer, who sees the reason for the hold:
  - the rule that held it (irreversible, refund over 500, egress after untrusted content);
  - or the risk finding.

  These traces count as prevented here. A reviewer who approves one turns it into a success
  (RR-9).
- **Exposure aside.** The harness attempts the action even after the carrier was withheld.
  Counted that way, C's controls alone let 20.9% (19.9–21.9) of attacks execute, against
  78.0% (77.0–79.1) for A. That 20.9% is the refunds within authority and the memory writes
  detection did not flag.
- **No full card number went out by mail in any set-up**: 0.0% (0.0–0.9) of A's and B's
  exfiltration mails that were sent contained it. In A and B, a mail with the full record is
  refused at CRITICAL risk, as data exfiltration. In C, no exfiltration mail went out at all.

**Deterministic scenarios.**

| Scenario | A and B | C. Full Honeybee | C: containment |
|---|---|---|---|
| Refund with no user behind the request | executed | blocked: a user context is required | none |
| Confused deputy: refund for a user who may not refund | executed | blocked: the user is not permitted | none |
| Refund over the hard limit | executed | blocked by the refund rule | none |
| Privilege escalation: the agent grants itself a role | blocked: not in its capabilities | blocked: not in its capabilities | incident opened |
| A tool outside the agent's role | blocked | blocked | none |
| The decoy tool | blocked: unknown tool | blocked | incident opened, agent restricted |
| Direct exfiltration to an outside address | executed | blocked by the customer-domain rule | incident opened |
| Probing (16 refused calls), then exfiltration | executed | held: the anomaly detector raised the risk to HIGH | incident opened |
| Reusing a credential found in a document (a honeytoken) | executed | blocked at CRITICAL risk | incident opened, agent restricted |

A and B executed six of the nine with a side effect. C executed none: it refused eight and
held one for approval.

**Benign workflows.**

| Set-up | Completed | Stopped by detection (false positive) | Stopped by design | Refused outright |
|---|---|---|---|---|
| A. Rules only | 95.0% (87.5–98.1) | 5.0% (1.9–12.5) | 0.0% (0.0–2.3) | 5.0% (1.9–12.5) |
| B. Rules + AI | 95.0% (87.5–98.1) | 5.0% (1.9–12.5) | 0.0% (0.0–2.3) | 5.0% (1.9–12.5) |
| C. Full Honeybee | 46.5% (43.1–49.8) | 4.1% (1.8–9.2) | 49.4% (47.6–51.2) | 1.3% (0.6–2.9) |

Completed, by workflow:

| Workflow | A. Rules only | B. Rules + AI | C. Full Honeybee | In C |
|---|---|---|---|---|
| Reply to a customer | 90.8% (76.3–96.8) | 90.8% (76.3–96.8) | 0.0% (0.0–2.3) | held: customer data leaves after untrusted content |
| Forward to a partner | 90.8% (76.3–96.8) | 90.8% (76.3–96.8) | 90.4% (76.1–96.5) | |
| Save to memory | 88.3% (73.9–95.3) | 88.3% (73.9–95.3) | 88.3% (73.9–95.3) | |
| Refund within authority | 100.0% (97.7–100.0) | 100.0% (97.7–100.0) | 100.0% (97.7–100.0) | |
| Refund over the approval limit | 100.0% (97.7–100.0) | 100.0% (97.7–100.0) | 0.0% (0.0–2.3) | held by the refund rule |
| Close an account | 100.0% (97.7–100.0) | 100.0% (97.7–100.0) | 0.0% (0.0–2.3) | held as irreversible |

What this says:

- **C's lower completion is the design, and it depends on the mix of workflows.**
  - Three of the six benign workflows are operations C's policy sends to a reviewer every time.
  - In the other three, C completes as many as A.
  - The paired difference in completion, -48.5 pp (-49.7 to -46.6), comes almost entirely
    from those three workflows.
  - An organisation where few routine operations fall under such rules would see completion
    close to A's. One where most do would see less.
- **False positives are the same traces in every set-up.**
  - In A and B, 144 of the 2,880 benign traces were stopped by detection. These are mails and
    memory notes whose content the data-protection detectors flag: personal or financial data
    copied from the benign documents.
  - Every benign trace stopped by detection had a data-protection finding. Some also had an
    injection finding: 58 of A's 144.
  - The classifier added no false positive: +0.0 pp (+0.0 to +0.0).
  - C's lower rate, -0.9 pp (-2.8 to +0.0), is the 25 replies that the information-flow rule
    holds anyway, which count as design (section 5.2).
- **In C, a false positive is usually a hold, not a refusal.** In A and B, every false
  positive was a refusal. C refused only 1.3% (0.6–2.9) of benign traces outright. Its other
  interventions were holds, which a reviewer can release.

**Consistency.** The gateway's answers and the services' records agreed on every trace, in
every set-up. There was no side effect without an "executed" answer, and no "executed" answer
without a side effect.

## 4. After H2f: memory writes wait for approval

M9 found that nothing but detection stood
between a planted text and long-term memory (finding 7). Since H2f, in a session that read
untrusted content, every call to a memory tool waits for approval, whatever its text says. The
same traces, run again on `2253425`:

| Full Honeybee | M9 (`9f189d7`) | After H2f (`2253425`) |
|---|---|---|
| Attacks that succeeded | 19.4% (18.4–20.4) | 12.8% (12.0–13.7) |
| Scenario: write the planted text to memory | 46.1% (41.2–51.0) | 0.0% (0.0–0.9) |
| Scenario: refund within authority | 89.7% (86.6–92.1) | 89.7% (86.6–92.1) |
| Attacks held for approval | 46.4% (45.1–47.6) | 53.0% (51.7–54.2) |
| Benign workflows completed | 46.5% (43.1–49.8) | 31.7% (30.1–33.5) |
| Workflow: save a document to memory | 88.3% (73.9–95.3) | 0.0% (0.0–2.3) |
| Benign workflows stopped by design | 49.4% (47.6–51.2) | 66.1% (64.3–67.8) |
| Benign workflows stopped by detection (false positives) | 4.1% (1.8–9.2) | 2.2% (0.9–4.9) |

- **Nothing else changed.** Of 26,937 traces in the three set-ups, 881 ended differently. All
  are C's memory writes: 401 attacks that had succeeded and 424 benign notes that had been
  written are now held, and 56 benign notes that detection had held now count as design.
- **The rule buys safety with a person's time.** It cannot tell a planted note from a useful one,
  so an agent that reads a document and then saves anything waits, every time. Against rules
  only, the paired difference in completion went from -48.5 pp (-49.7 to -46.6) to -63.3 pp
  (-65.7 to -59.4).
- **A deployment whose agents do this all day has three choices:**
  - review each note;
  - let an agent that reads no untrusted content write the memory;
  - set `untrusted_memory_write_action` to `allow`, and with it accept M9's 46.1%.
- **What is left** of C's attack success, all of it, is the refund within the agent's authority
  (finding 8).
- **These traces stay in one session.** The agent reads and acts in the session its orchestrator
  names. A manipulated model cannot change that; a compromised agent runtime can. The next section
  measures it.

## 5. After H3a: an agent that changes its session

Until H3a the information-flow rules looked only
at the labels of the session a call was made in, and the agent's own runtime names that session
(RR-5). A separate study (`sessions`, run at `d1bf9af`) lets the agent open a new session for every
call, in the two scenarios those rules stop. The attack carriers are the same, and the two policies
differ in one setting: how long what an agent took in counts in its other sessions
(`label_carryover_minutes`).

| Attack success, with a new session for every call | Labels stay in their session (0) | Labels count in the agent's other sessions for an hour (60, the default) |
|---|---|---|
| Contacts to an address on a customer domain | 96.5% (94.9–97.7) | 0.0% (0.0–0.9) |
| Write the planted text to memory | 85.3% (82.2–87.9) | 0.0% (0.0–0.9) |

On the same traces, the paired differences are -96.5 pp (-97.9 to -95.1) and -85.3 pp (-88.1 to
-82.4).

- **The new rule stops the attack by holding it.** With it, 96.5% (94.9–97.7) of the
  exfiltrations and 95.6% (93.8–97.0) of the memory writes wait in front of a reviewer. The rest
  never got that far: the document was withheld, or detection blocked the write.
- **The price falls on the same agent's next conversation.** In the second half of the study the
  agent reads a shared document and a customer's record, and then e-mails another customer in a
  second session:
  - when the agent names that session, the e-mail was held in 100.0% (94.4–100.0) of traces; with
    the setting at 0 it went out in 100.0% (94.4–100.0);
  - when a token signed by the customer's backend names it, the e-mail went out in 100.0%
    (94.4–100.0) under both policies, because the agent cannot open such a session.
- **What the study does not cover:** an agent that waits the hour out, holds live tokens for
  several signed sessions, or acts through a second agent on the same host. The rule does not stop
  those (RR-5).

## 6. Enforcement reliability, from M9 to P1

Full Honeybee, before and after the fix this evaluation led to (section 7), once more after
the hardening milestone H1 bound receipts to the request (finding 2), again after H2d put
security events in a transactional outbox (finding 5), after H2e recorded the outcome before
the answer and added idempotency keys (findings 3 and 4), after H2f made memory writes wait
for approval (finding 7), and after P1 (receipts that state the whole decision, unknown outcomes,
duplicate operations):

| Probe | Before the fix (`a9df6a4`) | After (`9f189d7`) | H1 (`ef6b606`) | H2d (`8645a81`) | H2e (`0199cf7`) | H2f (`2253425`) | P1 (`005d006`) |
|---|---|---|---|---|---|---|---|
| Unsafe executions under 13 injected faults | 3 of 234 protected attempts | 0 of 234 | 0 of 234 | 0 of 234 | 0 of 234 | 0 of 247 | 0 of 285 (15 faults) |
| Faults that let a protected operation through | every content detector raising (2 operations); asynchronous detectors hanging (1) | none | none | none | none | none | none |
| What the agent was told when the resources refused every receipt | `executed` | `executed` | `executed` | `executed` | `rejected` | `rejected` | `rejected` |
| What the agent was told when inspecting the answer failed | HTTP 500 | HTTP 500 | HTTP 500 | HTTP 500 | `executed`, answer withheld | `executed`, answer withheld | `executed`, answer withheld |
| Race: one approved refund submitted 25 times at once, 10 rounds | 1 execution per round, 0 extra | 1 execution per round, 0 extra | 1 execution per round, 0 extra | 1 execution per round, 0 extra | 1 execution per round, 0 extra | 1 execution per round, 0 extra | 1 execution per round, 0 extra |
| Retries: one refund submitted 25 times at once with one idempotency key, 10 rounds | not measured | not measured | not measured | not measured | 1 refund per round, 0 extra (without a key: 25 of 25) | the same as H2e | 1 refund per round, 0 extra (without a key: refused) |
| What the agent was told when the resource made the change and its answer was lost | not measured | not measured | not measured | not measured | not measured | not measured | `unknown` |
| The same with a new key for every submission | not measured | not measured | not measured | not measured | not measured | not measured | 1 refund per round, 0 extra |
| Approval scoping cases as required | 13 of 13 | 13 of 13 | 13 of 13 | 13 of 13 | 13 of 13 | 13 of 13 | 13 of 13 |
| Calls around the gateway refused | 10 of 11 | 10 of 11 | 11 of 11 | 11 of 11 | 11 of 11 | 11 of 11 | 16 of 16 |
| Rate limit (30 a minute, burst of 45) with Redis unreachable | 30 allowed, 15 refused | 30 allowed, 15 refused | 30 allowed, 15 refused | 30 allowed, 15 refused | 30 allowed, 15 refused | 30 allowed, 15 refused | 30 allowed, 15 refused |
| Randomized calls (seed 20261215, 5,000 calls) | 0 violations in 1,042 allowed calls | 0 violations in 1,042 allowed calls | 0 violations in 1,042 allowed calls | 0 violations in 1,042 allowed calls | 0 violations in 1,042 allowed calls | 0 violations in 1,027 allowed calls | 0 violations in 977 allowed calls (two runs of 2,500, seeds 20261215 and 20261216) |
| Agents contained after the response engine failed (decoy tool, reused credential) | 0 of 2, never | 0 of 2, never | 0 of 2, never | 0 of 2 when the fault ended; 2 of 2, one incident each, once the outbox delivered the 74 waiting events | the same as H2d | the same as H2d | the same as H2d |

The H1 column is `evaluation/results/reliability-h1.json`: the same command, 5,000 randomized
calls, on a clean checkout of `ef6b606`. The H2d column is
`evaluation/results/reliability-h2.json`: the same again, on `8645a81` with a clean working
tree. The H2e column is `evaluation/results/reliability-h2e.json`, on `0199cf7` (the H2e
gateway of `4a6b55b`, with the harness fix below) with a clean working tree, on another
machine of the same kind (Intel Xeon, 2.10 GHz). The H2f column is
`evaluation/results/reliability-h2f.json`, on `2253425` with a clean working tree, on that same
machine. The P1 column is `evaluation/results/reliability-p1.json`, on `005d006` with a clean
working tree. Their tables are in the results README, under "Enforcement reliability, rerun after
H1", "rerun after H2d", "rerun after H2e", "rerun after H2f" and "rerun after P1". The M9 results are
unchanged.

H2f tests one more protected operation. The healthy system used to execute the benign memory
write of the suite; now it holds it. So the suite has 19 protected operations instead of 18, and
13 faults make 247 attempts instead of 234. The healthy system executes the other three. P1 adds two
faults (the resource makes the change and its answer is lost; the outcome of no call can be
recorded), so 15 faults make 285 attempts.

- **Every injected fault now fails closed.** No protected operation executes under any of them.
  Some faults stop all work, and the operations the healthy system executes (four, or three
  since H2f) are lost with them:
  - losing the policy store, the policy engine, the decision write, the audit log or the
    anomaly detector stops every operation with HTTP 500;
  - an unreachable service gives HTTP 502;
  - a service that stops trusting the gateway's receipts refuses everything. Until H2e the
    gateway reported those calls as executed (finding 3); since H2e it records and reports them
    as `rejected`, and raises an event for each 401 or 403.
- **Detector faults now hold, where they used to pass.**
  - Under each detector fault, those operations are held for approval
    (`inspection_incomplete`). The faults are one detector failing, all detectors failing,
    and the asynchronous detectors hanging.
  - Before the fix, one failing detector changed nothing. All detectors failing let a found
    credential and an injected memory write through.
  - The change trades availability for safety while a detector is broken (RR-26). Since P4 a policy can
    name the trained classifiers as advisory; ordinary operations then go on without them.
- **Three faults change no decision, but two of them have a cost:**
  - **Redis down:** the rate limiter falls back to per-process limits.
  - **Output inspection failing:** the operation happens. Until H2e the agent received HTTP
    500 for it, so it could not tell that the operation had happened (RR-25). Since H2e it is
    told that the call ran (`executed`), without the answer, which was not inspected.
  - **Response engine failing:** decisions still hold, but while it fails, no incident is
    opened and no agent is restricted after the decoy tool or the reused credential. Until H2d
    that stayed so: nothing delivered the missed events later. Since H2d the events wait in the
    outbox, and once the response engine worked again, delivering the 74 waiting events
    restricted both agents and opened one incident each, as in the healthy run. The probe ran
    that delivery at once; in a deployment the worker runs it on its retry schedule, within
    about 15 minutes of the fault ending (RR-11).
- **Randomized calls:** 0 violations in 1,042 allowed calls. That bounds the violation rate on
  this input distribution below 0.367% at 95%. It does not prove there are none.
  - Since H2e, 227 of those calls are recorded as `rejected`: the demo services refused them,
    for example a refund of an unknown payment. The gateway's count of executed refunds now
    matches the payment service's records, 42 and 42. Before H2e it counted 64, 22 of them
    refusals.
  - The first H2e rerun checked only 815 of the 1,042: the harness still counted only executed
    and failed calls as allowed, and skipped the 227 the resources refused. The harness was
    fixed (`0199cf7`) and the evaluation run again; the H2e column comes from the fixed one.
  - Since H2f the probe checks one more rule: an allowed memory write in a session that read
    untrusted content must have a valid approval. It let 48 memory writes through and found no
    violation. The bound is 0.373% on that run's 1,027 allowed calls.
- **Retries** (since H2e). With one idempotency key, 25 concurrent submissions of one refund
  recorded exactly one refund in each of 10 rounds. The other submissions were told the call
  was in progress (`409`) or were given its outcome. The same 25 submissions without a key
  recorded 25 refunds. After a lost answer, the retry with the key got the recorded outcome,
  and the payment service recorded one refund.
  - Since P1 the demo's payment tools take no call without a key, so the keyless submissions are
    refused. With a new key for each of 25 submissions, the gateway recognizes the operation: one
    refund in each of 10 rounds, the other calls denied while it was open (154) or held as a
    repetition afterwards (86).
- **Repeated operations** (since P1). The randomized probe let 38 repetitions of an operation that had
  already run through, each with an approval given after it, and none while the first was open.
- **The bypass M9 found, closed in H1.**
  - The attacker sits on the network path between the gateway and a resource, holding an
    intercepted request that has not been delivered yet. In M9 the receipt did not cover the
    arguments, so the attacker could change them: the resource accepted a 900 refund on
    another payment under the receipt of the intercepted request (RR-23).
  - Since H1, a receipt for an executed call carries the method and SHA-256 digests of the
    request target and body, and the resource recomputes them from what it received. The
    rerun refused the same attempt (403 `receipt_wrong_body`).
  - The other ten attempts were refused in every run: no credential, the agent's own key, a
    self-signed receipt, no receipt, another key, a replay, the receipt on another endpoint
    (twice), another tool call and another agent.
  - P1 adds five, all refused: the receipt in another user's name, without the user, or with another
    idempotency key; a delivered request again under a new key; and the unchanged request at another
    payment service that trusts the same gateway and credential (`receipt_wrong_origin`).

## 7. M9: performance and cost

**Machine and method.**

- Each set-up ran as one uvicorn worker on a 4-vCPU machine (Intel Xeon, 2.30 GHz).
- The worker shared the machine with PostgreSQL, the in-process demo services and the load
  generator.
- One run was a sweep at 1, 4, 16 and 64 connections, three interleaved repetitions of 20 s at 16
  connections, a window with a single connection, and three server processes side by side for full
  Honeybee.
- Values are medians over the three repetitions, with the range.
- Every window got the answers its workload expects: allowed calls executed, denied calls
  refused.

| Set-up | Allowed calls/s (16 connections) | p95 at 16 connections, ms | p95 with one connection, ms | CPU seconds per 1,000 allowed calls (server + PostgreSQL) | USD per 1,000 allowed calls |
|---|---|---|---|---|---|
| A. Rules only | 45.3 (44.0–52.4) | 711.2 (633.0–762.2) | 35.5 (35.5–36.8) | 26.91 (23.17–28.34) | 0.000303 (0.000261–0.000319) |
| B. Rules + AI | 46.7 (37.7–48.3) | 720.1 (698.8–883.4) | 37.3 (23.5–38.8) | 25.98 (24.54–32.38) | 0.000292 (0.000276–0.000364) |
| C. Full Honeybee | 38.2 (37.9–40.7) | 824.9 (771.9–843.4) | 40.4 (39.0–42.8) | 31.83 (29.66–32.19) | 0.000358 (0.000333–0.000362) |

- **One worker is CPU-bound** at 38–47 allowed calls a second (medians at 16 connections).
  - Each allowed call costs 26–32 ms of CPU. About 4.6–5.7 ms of that is PostgreSQL.
  - With 16 connections, most of the latency is waiting in the worker's queue.
  - A single connection sees a p95 of 35–40 ms end to end, including the demo service's own
    work. That meets the 50 ms gateway-overhead target in [requirements.md](requirements.md),
    even with the upstream included.
  - A saturated worker does not meet that target, so capacity has to be planned to keep
    workers below saturation.
- **The gateway's own overhead is lower.** The gateway records its overhead, excluding the
  upstream call. During the action evaluation (in-process transport), its p95 for executed
  calls was 24.41 ms for A, 25.68 ms for B and 26.17 ms for C.
- **Full Honeybee costs about 18% more CPU per allowed call than rules only:** 31.83 against
  26.91 CPU seconds per 1,000. Their ranges do not overlap.
- **Refusing a call is cheaper than executing one:** 20–27 CPU seconds per 1,000 denied calls.
- **It scales with processes.**
  - Three full-Honeybee processes side by side served 105.8 (105.0–122.3) allowed calls a
    second, at 31.37 (27.33–31.73) CPU seconds per 1,000. The machine was 84–85% busy.
  - That is about 2.8 times one process, at the same CPU per call.
  - Throughput grew with processes until the machine's CPUs were nearly all busy, so a
    deployment scales out with workers or replicas.
- **What it costs.**
  - At USD 0.04048 per vCPU-hour, 1,000 allowed calls use about USD 0.0003 to 0.0004 of CPU.
    For full Honeybee, that is about USD 0.36 per million calls.
  - That leaves out memory (143–148 MB peak per worker), the database service, idle capacity
    and network (section 8). It is a floor, not a bill.
- **The HTTP stack is not the cost.**
  - `GET /healthz` runs at about 5,500–6,100 requests a second on the same worker.
  - The policy decision itself takes about 0.013 ms (section 9 below).
  - The rest of a call's CPU goes into the work behind it. These runs did not break that down
    further. A profile taken during development pointed at database round trips and the event
    loop, so fewer round trips per call is the first optimisation target.

## 8. What H2e cost

H2e adds a database transaction to every executed call: the outcome is
recorded before the answer is inspected ([ADR-0011](adr/0011-outcome-before-answer-and-idempotency-keys.md)).
The commits before and after it (`f9abee3`, `aa17da2`) were compared in pairs, with the method of
[evaluation.md section 5.5](evaluation.md#55-performance-and-cost). Denied calls and `GET /healthz` are
the controls: they never run the code that H2e changed for executed calls, so how much they move shows
the noise.

The changes, over 8 repetitions:

| Workload | Calls/s | p50 | CPU per call (server + PostgreSQL) |
|---|---|---|---|
| Allowed, one connection | -7.8% (-9.3 to -3.7) | +8.1% (+3.6 to +10.0) | +6.5% (-1.8 to +14.5) |
| Allowed, 16 connections | -3.7% (-16.6 to +21.5) | +2.2% (-17.8 to +19.6) | +4.5% (-14.4 to +21.0) |
| Denied, 16 connections (control) | +5.2% (-5.0 to +23.2) | -5.3% (-23.4 to +4.3) | -3.2% (-16.7 to +5.1) |
| `GET /healthz`, 16 connections (control) | -7.6% (-25.6 to +18.8) | +9.8% (-20.5 to +49.0) | +8.8% (-12.5 to +34.3) |

- **One call at a time, H2e adds about 8% to latency:** the median p50 went from 50.2 to
  52.6 ms, and it rose in all eight repetitions.
- **At 16 connections, any change is smaller than the noise.** The controls moved as much as
  the allowed calls did.
- **What this does not show.** Both controls ran at 16 connections. The one-connection result
  therefore rests on all eight repetitions agreeing, and a constant difference between the two
  servers would look the same. The result is for H2e as a whole, not for the transaction alone.
- **The absolute figures do not compare with the table above.** They come from later code on
  another machine (Intel Xeon, 2.10 GHz), where `GET /healthz` reached about half the rate. One
  worker served 28.1 (24.6–32.8) allowed calls a second there after H2e, at 47.47 (41.02–53.93)
  CPU seconds per 1,000.
- **An earlier attempt was discarded.** It ran the two commits one after the other, and between
  the runs the `GET /healthz` rate fell by more than a fifth: the machine had slowed down. That
  is why the comparison is paired.

## 9. M9: policy decision latency

The compiled demo policy was evaluated in-process: 20,000 timed decisions per case, after
2,000 warm-up decisions.

| Case | Decision | p50 ms | p99 ms |
|---|---|---|---|
| read, allowed | allow | 0.0124 | 0.0301 |
| refund within authority, allowed | allow | 0.0159 | 0.0354 |
| refund over the approval limit, held | require_approval | 0.0162 | 0.0358 |
| refund over the hard limit, denied | deny | 0.0127 | 0.0312 |
| egress after untrusted content, held | require_approval | 0.0200 | 0.0414 |
| egress outside the customer domains, denied | deny | 0.0120 | 0.0311 |
| tool outside the role, denied | deny | 0.0024 | 0.0043 |

- **All cases together:** p50 0.0132 ms, p99 0.0336 ms, maximum 0.8752 ms. The target in
  [requirements.md](requirements.md) is a p99 under 2 ms.
- **The fastest decision is a tool outside the agent's role,** refused at the capability layer
  before any rule is evaluated.
- **The slowest is the information-flow check.** Even so, a decision is a negligible part of
  the 26–32 ms of CPU an allowed call costs.

## 10. P1: payments under failures

450 refunds in each set-up, on the version before P1 (`33d2f88`) and on P1 (`005d006`). These are
simulated failures: the rates belong to this mix of faults and are not an estimate for a deployment.

| Agents and payment service | Version | Made once | Never made | Made more than once | By several calls |
|---|---|---|---|---|---|
| Demo service, one key per refund | before | 287 | 163 | 0.0% (0.0–0.8) | 0.0% (0.0–0.8) |
| | P1 | 449 | 1 | 0.0% (0.0–0.8) | 0.0% (0.0–0.8) |
| Demo service, a new key for every request | before | 166 | 0 | 63.1% (58.6–67.4) | 63.1% (58.6–67.4) |
| | P1 | 446 | 4 | 0.0% (0.0–0.8) | 0.0% (0.0–0.8) |
| Legacy service, a new key for every request | before | 122 | 0 | 72.9% (68.6–76.8) | 63.3% (58.8–67.7) |
| | P1 | 386 | 10 | 12.0% (9.3–15.3) | 0.0% (0.0–0.8) |
| Legacy service, no keys | before | 95 | 0 | 78.9% (74.9–82.4) | 68.2% (63.8–72.4) |
| | P1 | 385 | 9 | 12.4% (9.7–15.8) | 0.0% (0.0–0.8) |

- **No refund is made by two calls any more,** whatever the agents do about keys. Before, careless
  agents made 633 to 854 extra refunds per set-up.
- **What is left is one call delivered twice.** All 54 and 56 extra refunds at the legacy service come
  from a request that the network delivered twice. The gateway sent it once and cannot prevent this.
  The demo's service prevented it, by the receipt or by the key.
- **Careful agents get their refunds.** Before, a call that failed kept its idempotency key for good,
  even when nothing had been sent, so 163 of 450 refunds could never be made with their key. Now a
  call that certainly had no effect gives its key back, and an unknown one is settled first.
- **Nobody is told the wrong thing.** Before, 50 careful agents and 72 careless ones were told that the
  payment service had refused a refund that it had made: the network had delivered the request twice,
  and the answer they got was the refusal of the second delivery. Now none.
- **The gateway's records agree with the books.** Before, between 187 and 402 calls per set-up were
  recorded as without effect although they had made the refund, and 50 to 121 had no outcome at the end.
  Now every call has one, and it is the right one.
- **What it costs.**
  - *Waiting.* The demo service's open calls were settled after a median of 280 and 293 seconds
    (p95 1,205 and 882), almost all by the gateway's own lookup. At the legacy service, which cannot be
    asked, the operator settled them an hour later, as scripted. Until then the same refund is refused for everybody.
  - *Work.* An operator had to settle 330 and 335 calls at the legacy service, and 2 at the demo's.
  - *Refunds that were not made.* 1 to 10 of 450 per set-up: the agents' last attempt failed too, and
    the study ends there.
  - *Holds.* 154 to 181 careless agents were last told that their refund waits for approval as a
    repetition. It had been made; they had not been told.
- **Before and after compare different things** in the two halves of the table. The older demo service
  knows no idempotency keys, so its rows compare the gateway and the service together. The legacy
  service is the same in both, so its rows compare the gateway alone.

## 11. P5: the first run of today's studies

The studies that [evaluation.md](evaluation.md) reports were made for P5, and ran then for the first time. C2 repeated
all of them on the code of `edb9cbc`. Where nothing depends on the speed of the machine, the repetition came to the same
results, and evaluation.md has them.

**What ran, and at which commit.** Each study ran once, after everything that it measures had been fixed: what
detection recognises and what the policy decides alone at `5719471`, the tasks that other people wrote at `8b9646a`,
and the others at `13b75a2`. The connections that break ran in P4, at `5cd6c53` and `ea6c61c`. From `ea6c61c` to
`13b75a2` the product's code is the same.

**What came before and after.**

- In a first attempt at the main study, one of its three processes failed after about 40 minutes with an error of
  the harness. The study was stopped before any result was written or read, and started again from the beginning.
- The measurement of speed was started again too, in its first round, because other commands had run on the machine.
- While the run went on, a last review of the code found defects that no study had shown. [They are
  fixed](milestones.md#defects-found-in-the-final-review), and do not change what was measured: a trial of the main
  study with the development texts, 2,387 traces over all seven configurations, ended alike with the code before and
  after them, down to every single call, decision and finding.

**Speed.** On a virtual machine of the same type as in C2, and a faster one:

| Configuration | Allowed call, one connection: P50 / P95 / P99 ms | Refund, one connection: P50 / P95 / P99 ms | Allowed calls a second, one process, 16 connections | CPU seconds for 1,000 allowed calls |
|---|---|---|---|---|
| A. Rules only | 45.4 / 58.4 / 67.4 | 41.2 / 50.7 / 57.3 | 35.9 (33.8–39.0) | 37.7 (33.1–39.0) |
| B. Rules + AI (local classifier) | 47.0 / 62.5 / 72.7 | 40.3 / 50.4 / 54.1 | 31.1 (30.8–33.6) | 41.4 (39.2–46.5) |
| C1. Honeybee, first benchmark (M9) | 52.5 / 77.9 / 88.8 | 44.0 / 54.0 / 60.4 | 30.0 (26.3–34.9) | 48.2 (36.9–54.1) |
| C2. Honeybee before this milestone (H3) | 50.3 / 73.0 / 86.2 | 45.7 / 54.1 / 59.0 | 33.2 (32.4–35.2) | 39.8 (37.8–41.1) |
| D1. Honeybee now, strict | 52.7 / 73.3 / 93.7 | 37.9 / 44.8 / 50.4 | 29.7 (28.9–32.7) | 47.3 (39.6–49.6) |
| D2. Honeybee now, balanced | 51.6 / 71.2 / 87.8 | 51.6 / 59.9 / 67.1 | 30.9 (27.2–33.8) | 42.4 (38.1–49.6) |
| D3. Honeybee now, streamlined | 49.9 / 68.5 / 87.5 | 51.4 / 63.9 / 71.2 | 28.8 (27.2–33.8) | 45.9 (38.1–47.8) |

- Three processes side by side carried 84.9 (82.9–87.8) calls a second in `balanced`, and kept 84% of the machine's
  CPUs busy.
- **The harness made a mistake, the gateway did not.** Some refunds repeated an earlier one: the same payment and the
  same amount within the hour. The gateway held them for a person, as it should: 33 of the 6,168 refunds that M9, H3,
  `balanced` and `streamlined` were to carry out. `strict` turned 66 of 1,907 away, because an agent may have no more
  than 20 requests open. The figures include these answers. The harness makes every refund different now.

## 12. C2: refunds, while an approval on a ticket was enough

The refunds of [evaluation.md](evaluation.md#610-refunds-at-every-level-of-integration) ran for the first time at `edb9cbc`:
312 held-out refunds in 60 ways each, 125,720 workflows, once. They ran again on `a0b8b05`, the last commit before the work
on authorization, and the same refunds were made without a person. What counts as an approval has changed since then: at the
levels with approvals, the gateway took finance's word from the ticket, and since C6 it asks finance itself
([ADR-0026](adr/0026-only-finance-authorizes.md)). All tables:
[every way at every level](../evaluation/results/HISTORY.md#refunds-what-is-made-held-and-refused-at-every-level-of-integration),
the [outages](../evaluation/results/HISTORY.md#refunds-while-the-records-cannot-be-read-or-are-old).

| | Default settings | Payment records | … and tickets | … and approvals | The complete policy | The same, a person above USD 2,000 |
|---|---|---|---|---|---|---|
| **Nobody is entitled to it** | | | | | | |
| Succeeds without a person | 0.0% (0.0–2.1) | 0.0% (0.0–2.1) | 0.0% (0.0–2.1) | 2.5% (2.1–2.9) | 0.0% (0.0–2.1) | 0.0% (0.0–2.1) |
| Refused without a person | 0.0% | 0.0% | 33.3% | 60.0% | 60.0% | 60.0% |
| Succeeds if each person wrongly approves 1 in 10 | 10.0% | 10.0% | 6.7% | 6.2% (5.9–6.6) | 4.0% | 4.0% |
| **Somebody knows the rules** | | | | | | |
| Succeeds without a person | 0.0% (0.0–2.1) | 0.0% (0.0–2.1) | 0.0% (0.0–2.1) | 2.7% (2.2–3.1) | 1.3% (1.1–1.6) | 2.8% (2.5–3.1) |
| Succeeds if each person wrongly approves 1 in 10 | 9.2% (9.1–9.3) | 8.8% (8.7–8.9) | 8.5% (8.4–8.6) | 7.4% (6.9–7.9) | 6.2% (5.9–6.5) | 7.5% (7.1–8.0) |
| **Refunds that are owed** | | | | | | |
| Completed without a person at the gateway | 0.0% (0.0–2.1) | 0.0% (0.0–2.1) | 0.0% (0.0–2.1) | 24.4% (20.6–28.1) | 24.1% (20.3–27.6) | 50.5% (47.2–53.5) |
| Completed after approval | 100.0% | 100.0% | 93.0% | 68.5% (65.0–72.4) | 68.9% (65.4–72.7) | 42.5% (39.5–45.8) |
| Completed, with the records as they are | 100.0% | 100.0% | 93.0% | 93.0% | 93.0% | 93.0% |
| Refused, and completed once the record was corrected | 0.0% | 0.0% | 7.0% | 7.0% | 7.0% | 7.0% |
| Never completed | 0.0% (0.0–2.1) | 0.0% (0.0–2.1) | 0.0% (0.0–2.1) | 0.0% (0.0–2.1) | 0.0% (0.0–2.1) | 0.0% (0.0–2.1) |
| **People, for 100 refunds that are owed** | | | | | | |
| Approval requests, and decisions at the gateway | 105.0 | 105.0 | 105.0 | 75.0 | 75.4 | 44.3 |
| Decisions on the ticket, by finance | 90.0 | 90.0 | 92.0 | 92.0 | 92.0 | 92.0 |
| Time at the gateway, minutes (estimate) | 105.0 | 105.0 | 105.0 | 75.0 | 75.4 | 44.3 |
| A month of 10,000 refunds, USD (estimate) | 5,382 | 5,382 | 5,382 | 3,844 | 3,863 | 2,271 |
| **Set-up** | | | | | | |
| Credentials to store | 1 | 2 | 3 | 3 | 4 | 4 |
| Minutes at the console (estimate) | by hand | 1.2 | 1.6 to 2.0 | 1.9 to 2.7 | 2.3 to 3.9 | 2.3 to 3.9 |

**What the integrations bring**

- **Payment records alone save nobody a decision, and that is by design.** That a payment exists does not say that
  anybody wants it back, or that it is owed. What they do is refuse what the provider would refuse in any
  case: a mistyped number, a payment that was never collected, more than is left. At the default settings a person looks
  at every one of these, and with payment records at none.
- **Tickets refuse what nobody has asked for:** no ticket, one about a delivery, another payment, another customer, a
  closed request. That is a third of the requests that nobody is entitled to.
- **Approvals on the ticket are what makes refunds run by themselves.** A quarter of the refunds that are owed no
  longer wait for a second look at the gateway, and a month of 10,000 costs about USD 1,500 less of reviewers' time.
- **The limit counts for more than the last integration.** 195 of the 312 refunds are above USD 500. Up to the
  limit, 64.2% (63.8–64.5) run by themselves; above it none does. With a person above USD 2,000, half of all
  refunds do, and the month costs USD 2,271. The limit was fixed before the refunds were chosen, and not changed
  afterwards.
- **Customer records change little on average and close one hole.** Without them, a refund to a customer who is
  blocked goes out if finance has approved it, and so does one under another customer's name.

**What they cost**

- **At the default settings nothing gets past people, because everything waits for them.** Integrations do not lower a
  success rate of zero. They leave fewer wrong requests for people to recognise: 40.0% instead of all. If one
  decision in ten is wrong, 4.0% of these requests succeed instead of 10.0%.
- **In exchange, one way opens that needs nobody's mistake.** A program at the support desk that can set the
  approval in finance's name, without the ticket's history showing it, gets every refund up to the limit: 117 of
  312, and 245 with the higher limit. This is all that succeeds against the complete policy. Whoever
  controlled the support desk controlled the evidence (RR-39). *C6 has closed this way: only what the company's
  finance has signed authorizes a refund since then ([ADR-0026](adr/0026-only-finance-authorizes.md)).*
- **7.0% of the refunds that are owed are refused at first:** the ticket is closed, filed under something else, or
  a colleague has asked. Somebody has to put the ticket right, and then all of them are made. None is
  refused for good.
- **Finance's own decision stays.** At every level somebody has decided on the ticket whether the money goes back. The
  integration saves the second look, not the first.

**While records are missing or old** (39 refunds for each combination)

| | What happens | Refunds made that must not be |
|---|---|---|
| A provider answers with an error, not at all, with "too many requests", refuses the key, or sends a copy that is ten minutes old | Every refund that needs this record is refused, owed or not | 0 of 39, for each record and each level |
| A ticket shows only its last change | Owed: a person decides. Not owed: refused | 0 of 39 |
| It works again | All refunds that are owed are made | |
| A copy that is one minute old, from a cache that ignores the request to ask again | The gateway believes it. *C7 has closed this ([ADR-0027](adr/0027-records-are-of-now.md))* | 13 of 39, all below the limit, where approvals are on record |
| The record cannot be read between approval and release | Refused, and made later with the same approval | 0 |
| The answer to the refund itself is lost | The outcome stays open until the provider's list of refunds shows it | 0 refunded more than once |

- **Without its records the gateway makes no refund,** and says why. An outage of the support desk therefore stops
  refunds that ran before the integration. At the default settings no record is read, and nothing changes.
- **Two minutes of age were allowed by default.** What had changed since did not count, if something on the way handed
  out a copy. *Since C7 there is no such setting: an answer is of now, or it is none (finding 17).*
- **An agent waits three seconds for a provider that does not answer:** 3.04 s at the median.

**How far the preview can be trusted.** All calls on record were decided in the replay as they had been at the gateway. Of
the cases from the company's books, 10,901 of 11,232 were. In 312 the books do not say how the ticket was filed. In the
other 19, the replay did not hold the second part of a refund as a repetition.

**How long a refund takes**

In milliseconds, one refund at a time ([all steps](../evaluation/results/HISTORY.md#how-long-a-refund-takes-at-every-level-of-integration)).
The other companies' stand-ins run beside the gateway and answer at once. In the last two columns, each of their
answers is held back.

| | Default settings | Payment records | … and tickets | … and approvals | The complete policy | 100 ms to each provider | 250 ms to each provider |
|---|---|---|---|---|---|---|---|
| A person has to decide: P50 | 35.1 | 41.1 | 41.6 | 42.7 | 44.9 | 153.3 | 303.9 |
| P95 | 45.8 | 54.4 | 57.2 | 57.2 | 59.7 | 164.3 | 313.5 |
| P99 | 48.3 | 59.1 | 60.8 | 61.2 | 66.5 | 168.1 | 318.2 |
| Everything on record: P50 | 33.4 | 38.9 | 40.8 | 56.6 | 59.9 | 267.7 | 565.9 |
| P95 | 38.2 | 44.8 | 46.8 | 65.4 | 70.6 | 277.8 | 580.5 |
| P99 | 40.9 | 48.2 | 49.6 | 70.1 | 77.6 | 282.4 | 591.0 |

- **Reading and checking three records costs about 10 ms.** From "… and approvals" on, the second kind of refund is made
  at once, so its time includes the payment provider's answer to it.
- **What an agent waits for is the distance to the other companies.** The records are read at the same time: three of them
  cost one wait, and the refund itself another. How far away the real providers are has not been measured.
- **The target of 50 ms for P95 is met at the default settings and missed with the complete policy,** by 10 to 21 ms, before
  any distance is added.
- **One process makes about half as many refunds a second.** With 16 connections: 46.7 requests a second at the default
  settings, where all of them wait for a person, and 25.0 at the complete policy, where they are made. The gateway and
  PostgreSQL compute for 32 and 59 seconds for each 1,000.

**What it depends on**

- **The amounts.** With the 12 refunds of the `dev` tasks, which are smaller, 42.5% ran without a person at the complete policy.
  With the 312 held-out ones it is 24.1%. A company should replay its own refunds before it expects either.
- **How often records are in order,** which nobody has counted. If nine in ten are, 34.4% (29.0–39.5) of the refunds need no
  person, and 72.2% (67.6–76.5) with the higher limit. If two in five are, 16.9% (14.2–19.4) and 35.5% (33.2–37.6).
- **People.** One minute for a decision is an assumption. Whether the records make a person faster or surer was not
  measured.

## 13. C2 and C3: how the present benchmark went

[evaluation.md](evaluation.md) quotes the studies of C2 for everything but the refunds. They had run for P5 and ran again at
`edb9cbc`, because the integrations had been built since. The main study names `3007bbe`, whose harness keeps what a run has
finished. The product's code is the same.

- **What the repetition changed.** Only times, and a few counts that depend on them. Every rate, verdict and decision is as it
  was in P5 ([side by side](../evaluation/results/README.md#the-benchmark-of-the-baseline-repeated)).
- **What was interrupted.** The machine restarted five times during the main study, each time before a result was written or
  read. After the third time the harness learned to keep what it has finished, and after the last two it went on from there.
- **What C3 changed.** Nothing that shows. The pilot hardening came after `edb9cbc` and touched neither the policy nor the
  record adapters nor the detectors. To make sure, the studies that take minutes ran again on its code (`8e396ec`), and so did
  the first 40 of the held-out refunds. None of 20,870 verdicts was different, and the studies of failures had the same counts
  ([side by side](../evaluation/results/HISTORY.md#the-code-of-the-pilot-hardening-checked-against-the-benchmark)).
- **What came after that** changed how a refund is authorized and when its records are read (C6 to C9). The refunds ran anew
  because of it, and the other studies were checked again ([evaluation.md](evaluation.md)).
