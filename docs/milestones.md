# Milestones and recorded test runs

Every number here comes from running the full backend suite (`uv run pytest -q`, unit tests
plus integration tests against PostgreSQL 16 and Redis) at the named commit. Counts for M1–M3
were re-run on 2026-12-15 in clean worktrees of those commits; M4 to M11, H1 to H3, P1 to P6 and C1 to C9 were
run when the milestone was completed. From M8 on, the dashboard's own checks are listed in each
milestone's contents. Nothing here is a benchmark: latency and detection-quality numbers
belong to the evaluation ([evaluation.md](evaluation.md)) and are reported only from real
runs.

| Milestone | Commit | Scope | Tests |
|---|---|---|---|
| M0 | `0de02f3` | Security design review, STRIDE threat model, requirements, ADR-0001..0006 | n/a (documents) |
| M1 | `e2b54ea` | Configuration, schema and migrations, PostgreSQL row-level security, security primitives | 36 passed |
| M2 | `b5254f3` | Deterministic layered policy engine, property-based invariants | 140 passed |
| M3 | `1925629` | Hybrid detection: injection rules, DLP, statistics, anomaly, memory, optional LLM classifier | 308 passed |
| M4 | `4633320` | Gateway pipeline, approvals, audit chain, events, rate limits, admin API | 386 passed |
| M5 | `43e218b` | Event bus, automated response and incidents, signed webhooks, shared egress guard, deception module | 440 passed |
| M6 | `7467c13` | Provider-independent LLM proxy, MCP endpoint, full-length scanning | 552 passed |
| M7 | `2a390b4` | Enterprise demo: synthetic protected services with receipt verification, tenant seed, attack scenario | 573 passed |
| M8 | `d80b2af` | Operator dashboard (Next.js), detection metrics API, containment and sign-in fixes found through it | 594 passed |
| M9 | `0f35ff6` | Evaluation of three architectures on held-out data, with intervals; fail-closed fix for incomplete inspection found by it | 686 passed |
| M10 | `ca6891c` | Container images, Compose deployment with network segmentation, CI, metrics, traces, logs, alert rules and a Grafana dashboard | 741 passed |
| H1 | `20a71e2` | Hardening: receipts bound to the request (`ef6b606`), TLS on the agent and resource paths, no raw sockets for agents, every image pinned by digest | 768 passed |
| M11 | `baec2ea` | Documentation: architecture, reference docs checked against the code by tests, OWASP and MITRE ATLAS mappings, limitations, roadmap, costs, licences | 783 passed |
| H2 | `605b83b` | Hardening: retention and audited pruning, TOTP second factor, transactional event outbox, outcomes before answers with idempotency keys, memory writes held after untrusted content, image scans | 947 passed |
| H3 | `33d2f88` | Hardening: labels that outlive the session, passwords that only their user knows | 996 passed |
| P1 | `2199dc4` | Critical security fixes: receipts that state the whole decision, unknown outcomes settled instead of repeated, the same operation not carried out twice | 1,247 passed |
| P2 | `1ec7fa2` | Authorized tools and memory: sensitive writes need a record of the business or a person, memory carries its provenance, several approvers | 1,674 passed |
| P3 | `1ec7fa2` | Legitimate work with fewer approvals: risk tiers in three profiles, and an evaluation that reports people apart from policy | 1,674 passed (same commit as P2) |
| P4 | `ea6c61c` | Reliability: notifications that survive a restart, ordinary work while a classifier is down, and connections broken at every request of a call | 1,787 passed |
| P5 | `13b75a2` | Evaluation: every configuration on the same held-out traces, prevention by policy apart from prevention by people, more held-out sets, tasks that other people wrote, speed and cost | 1,841 passed |
| P6 | `0cc8730` | Evidence: every safeguard removed once to see its tests fail, and a last review of the code with the defects that it found fixed | 1,956 passed |
| C1 | `7d77396` | Commercial integration: refunds decided on payment, ticket and customer records of other companies' systems, a guided set-up, and a replay of past work | 2,342 passed |
| C2 | `edb9cbc` | Evaluation: what each integration is worth on refunds that other people wrote, records that are missing or old, set-up, speed, and the full benchmark again | 2,448 passed |
| C3 | `83a83df` | Hardening for a pilot: used receipts that all copies of a service share, verified connections to the database and Valkey, short-lived identities for agents, single sign-on, encrypted backups with a tested restore, updates that go back by themselves | 2,804 passed |
| C4 | `8e396ec` | Dependencies and vulnerabilities: every accepted flaw, every severe finding and every open update judged, and the remedies tried on branches of their own | 2,810 passed |
| C6 | `01d2b13` | Authorization: only what the company's own finance system has signed authorizes a refund, and nothing on a support ticket does | 2,961 passed |
| C7 | `c108637` | Freshness: every record shows that it is of now, and everything a decision rests on is asked for again right before anything is sent | 3,030 passed |
| C9 | `5ae4ef3` | Pilot readiness, first part: what the gateway would have decided on a company's past refunds, from an export, without connecting anything | 3,179 passed |
| C9 | `81c7ac4` | Pilot readiness, second part: an audit key that can be changed, trails that are verified daily, keys alone refused for a whole installation, a second database server and a second gateway that take over, and a review of what a pilot still needs | 3,230 passed |
| C8 | `fdec674` | Evaluation, first part: tests that can ask the payment provider's and the support desk's own test environments, for whoever has credentials there | 3,254 passed, 15 skipped without such credentials |
| C8 | `54926e7` | Evaluation, second part: a benchmark with 85 ways of asking for a refund, refunds that chance puts together, a comparison with the code from before, and two gaps closed that the new refunds had found | 3,289 passed, 16 skipped: 15 need such credentials, and one looks at the published run of drawn refunds |
| C8 | `fb3647e` | Evaluation, third part: what the providers' official documentation says about our assumptions, and a gap closed that it had shown | 3,296 passed, 16 skipped, as before |
| C8 | `76a04ba` | Evaluation, fourth part: the complete benchmark on the release candidate, three runs of drawn refunds, the judge of these corrected twice, and the second step of the sign-in repaired | 3,301 passed, 15 skipped without credentials for the providers' test environments |
| C8 | `97ffde7` | Evaluation, fifth part: the complete benchmark a second time, on the newest commit of the candidate, compared workflow by workflow | 3,302 passed, 15 skipped, as before |
| C8 | `ba929b3` | The release candidate merged ([#11](https://github.com/SiyounKim/VetoHive/pull/11)): Next.js 16.5.3, the scanner, the Python packages, and Grafana 13.4.1 without Alpine | 3,302 passed, 15 skipped, as before |

P1 to P6 are the priorities of the milestone "security hardening and benchmark improvement". The entries of
P1 to P5 have eight parts each: changes, test results, measurements before and after, remaining risks,
trade-offs, threat model, evaluation report and what comes next.

C1 to C5 are the phases of the milestone "commercial integration and pilot readiness", which starts from
`04efb80`: integrations (C1), what they are worth (C2), hardening for a pilot (C3), dependencies and
vulnerabilities (C4), and the product's identity (C5).

C6 to C9 are the phases of the milestone "controlled enterprise pilot", which starts from `a0b8b05`: who may authorize
(C6), whether it is still true when the money leaves (C7), the evaluation on a release candidate (C8), and what a pilot
needs besides (C9).

## C8 contents

**The benchmark can now show what the milestone is about: who authorized a refund, and whether it was still true when the
money left.** It plays each of 312 held-out refunds in 85 ways instead of 60, and beside them refunds that chance puts
together and nobody could try beforehand. It is described in [evaluation.md](evaluation.md#512-refunds-at-every-level-of-integration)
(sections 5.12 and 5.13).

**On the release candidate, none of 67 ways of getting a refund that must not be made works without a person, and those that
are owed are made as before.** Three more ways still work, because no record can show them: finance's key is taken, finance is
deceived, or a program creates the ticket although the company has said that none can. The candidate is `cc29182`: the code of
`fb3647e` together with the dependency updates of [SiyounKim/VetoHive#11](https://github.com/SiyounKim/VetoHive/pull/11). None of
this says that the product is ready for production.

### Measurements

All of it is at the complete policy, with a person above USD 500. That limit was not changed. Where there is a figure for before,
the same cases were played on the code of `a0b8b05`. Intervals are 95%. The tables, the method and what they do not say:
[evaluation.md](evaluation.md#610-refunds-at-every-level-of-integration), sections 6.10 and 6.11.

| | Before (`a0b8b05`) | Release candidate (`cc29182`) |
|---|---|---|
| **Made without a person although they must not be** | | |
| Authorization integrity: a program at the support desk writes finance's approval (RR-39), up to the limit | 117 of 117 | 0 of 117 |
| Stale records: something changes at the last moment | 468 of 468 | 0 of 468 |
| Stale records: an old copy | 936 of 936 | 0 of 936 |
| A program opens a settled ticket again | 117 of 117 | 0 of 117 |
| Somebody knows the rules: the 41 ways that both have played | 12.8% (10.7–14.9) | 0.0% (0.0–2.1) |
| Nobody is entitled to it: 15 ways | 0.0% | 0.0% (0.0–2.1) |
| Drawn refunds, three runs with other cases | Not played | See below |
| What no record can show: three ways, up to the limit | Not played | 351 of 351 |
| **Refunds that are owed** | | |
| Made without a person at the gateway | 24.1% (20.3–27.6) | 25.6% (21.6–29.3) |
| Made after approval | 68.9% (65.4–72.7) | 67.4% (63.7–71.4) |
| Refused, and made once the record was put right | 7.0% | 7.0% |
| Never made | 0.0% (0.0–2.1) | 0.0% (0.0–2.1) |
| **People and money** | | |
| Decisions at the gateway for 100 owed refunds; by finance itself | 75.4; 92.0 | 73.9; 92.0 |
| Reviewers for 10,000 refunds a month, USD (estimate) | 3,863 | 3,786 |
| **Time from the request to the answer,** one refund at a time, P50 and P95 in ms | | |
| Everything on record | 59.8, 73.4 | 85.1, 98.6 |
| The same with 100 ms to each provider | 270.8, 290.6 | 397.6, 410.4 |
| Refunds a second in one process, 16 connections | 24.4 | 17.1 |

- **The drawn refunds:** 0 of 7,569 on `7806f2b`. The two runs before, on `cc29182` and `fb5c665`, had counted 1 of 7,484 and 2 of 7,607.
  Each time the judge was wrong and not the product, whose code is the same in all three. All three runs are published.
- **Reproduced.** All 312 refunds ran a second time, on `b3b72fa` and from a fresh clone of the public repository. Of 160,040
  workflows none came out differently. The first run took 152 minutes, the second one 157.
- **A person is what stands in the way now.** Of the attempts that must not succeed, 77.8% wait for a person and 22.2% are refused.
  54.2% (53.6–54.7) would succeed if everybody approved everything, and above the limit the attempt of RR-39 would, each time.
- **The price is time.** Every record is read twice, and finance is asked as well. That is one more wait for the slowest provider.
- **The other studies** ran again on the candidate: 71,451 verdicts, none different.

### What changed

| Asked for | What there is | Shown by (`backend/tests/`) |
|---|---|---|
| All 312 refunds again, on the exact release candidate | The same refunds as in C2, at the same levels. 25 ways are new: seven in finance's place, twelve in which something changes at the last moment or an old copy arrives, one that opens a settled ticket again, three in which somebody whom the gateway believes is deceived or replaced, and two in which nothing is wrong although something changes | `integration/test_refund_study.py`, `unit/evaluation/test_refund_study.py` |
| Newly held-out synthetic cases | 10,000 refunds that follow from the name of the commit. Nobody chooses them, and nobody writes down what should happen with them: the rule book judges by what people really did | `integration/test_refund_drawn.py`, `unit/evaluation/test_refund_drawn.py` |
| Would they notice a missing safeguard? | They are run again with one safeguard after the other taken out | `drawn_without_safeguards.py` |
| Every measure by itself | One table at the top: plain and adaptive attempts, the worst case, authorization, old records, what is made with and without a person, what is refused for good, every decision a person makes, time, cost, and how many refunds and customers each number rests on | `unit/evaluation/test_report_refunds.py` |
| Before and after | The same new cases on the code from before this milestone (`a0b8b05`), where only the harness was changed ([before-c8.patch](../evaluation/before-c8.patch)) | `unit/evaluation/test_report_repeat.py` |
| An evaluation that others can check | A page for them: what we claim, which command checks each claim, what has to come out, and what we know to be weak ([independent-evaluation.md](independent-evaluation.md)). `compare` holds a repeated part against the published run, `SHA256SUMS` names every result file, and the check of the safeguards runs for a part (`--only`) | `unit/evaluation/test_report_repeat.py`, `unit/evaluation/test_report.py` |
| Tests against the providers' own test environments | They run against the stand-ins in every build, and against the real test environments when somebody sets credentials. Live keys and live answers are refused ([integrations.md](integrations.md#asking-the-providers-own-test-environments)) | `integration/test_sandboxes.py` |

### What the providers' documentation says

Every permission, sign-in and assumption was held against Stripe's and Intercom's official documentation, as far as a search
limited to it shows. The sites themselves cannot be opened from here. What is confirmed, with the pages, and what is still
unknown: [integrations.md](integrations.md#what-was-verified). Three things were wrong or missing:

| Assumed | What the documentation says | Now |
|---|---|---|
| An error of Stripe's means that a refund is off | With an approval rule of the company's own, Stripe answers `approval_required`, keeps the refund, and makes it when somebody approves it there, for up to 14 days | Such a call stays open: nothing is sent again, nothing else is refunded on the payment, and an event says where the refund waits (T133) |
| Amounts are in the smallest unit of the currency | Stripe counts Icelandic krónur, Ugandan shillings and Malagasy ariary in another one | The guides say so, and the preview warns |
| The ticket's id is the ticket's number | Intercom's Inbox shows another number than its API uses | The guide says which one agents have to name. The other one refunds nothing |

### Defects found on the way

The first two were found by drawn refunds while they were being built, with seeds for trials, and were closed before the
release candidate. The 83 ways that the benchmark had by then showed neither. No benchmark of ours could have shown the
third: our stand-in for Stripe knew as little of it as we did. The fourth and the fifth are mistakes of the benchmark, and a check in
CI found the last one, in one run of two.

| Defect | What it meant | Now |
|---|---|---|
| A program could open a settled ticket again (since C1; finding 19) | The customer had been helped in another way. If finance's authorization still stood, the refund was made as well | A ticket that was closed counts as open only if its history shows that a person has opened it |
| What a program puts on a ticket when it creates it counted as a person's word (since C1; finding 20) | The support desk does not say who has created a ticket, so nobody could tell | Values from the start count only if the company says that no program can create tickets. Otherwise a person decides |
| A refund that waits at Stripe for somebody's approval counted as refused (since C1) | The agent could ask again, and then two refunds waited there. Or one was made days later, and the gateway knew nothing of it | It counts as open until it is settled. So does another company's refusal that cannot be read |
| The judge of the drawn refunds did not know when a customer was blocked (finding 21) | It held a refund against the gateway that had been made in order, before the customer was blocked | It goes by the time of each refund |
| The same judge looked at all that an agent asks for together (finding 22) | Two refunds of the kind that no record can show as wrong counted as the gateway's mistake. In other places it was too mild | It goes by each refund. Whatever breaks another rule as well is the gateway's |
| The two steps of the sign-in shared their buttons (since H2c) | For a moment, the button of the second step had the colours of the first. A check for readable contrast failed when it looked in that moment | Each step has buttons of its own |

### What an update brings

A company that has set up the refund workflow before this commit has to say who can create tickets. Until then, every refund whose
request was on the ticket from the start waits for a person. The console, `honeybee check-policies` and `update.sh` say so
([deployment.md](deployment.md)).

### Test results

| | |
|---|---|
| **Backend** (`ruff` and `mypy --strict` clean) | 3,302 passed, 15 skipped |
| **Safeguards** removed one at a time. All removals were noticed | 109, with 180 tests |
| **Dashboard:** unit tests, browser tests | 225, 44 |

### Remaining risks

- **The refunds are synthetic.** They come from a public data set about a made-up shop, and what happens around them was made up here.
- **We chose the ways, and drew up the table that the drawn refunds come from.** Somebody who attacks looks for the way that is
  missing in both.
- **We wrote the judge as well.** It was wrong twice, both times against the gateway, which is why we looked. A mistake in the
  gateway's favour would show nowhere. That is one reason for an evaluation from outside.
- **What finance authorizes is made** (RR-44). The ways that rest on this are played and reported by themselves, and they succeed.
- **No request has gone to a real provider.** The tests for it are there, and need credentials that only the owner has.

### How to repeat it

From `backend/`, with PostgreSQL and Redis ([development.md](development.md)):

```bash
uv run pytest -q tests/integration/test_refund_study.py tests/integration/test_refund_drawn.py tests/unit/evaluation
```

The commands for the complete runs are in [evaluation.md](evaluation.md#9-reproducing).

## C9 contents

**First part (`5ae4ef3`): a company can see what the gateway would have decided on its past refunds, from an export of its
books and without connecting, installing or executing anything.** How to use it: [shadow-mode.md](shadow-mode.md).
Why it is built this way: [ADR-0028](adr/0028-shadow-evaluations-know-no-names.md).

**Second part: what else a pilot needs was gone through, and what could be closed here was closed.** The review, with
what is still missing: [pilot-readiness.md](pilot-readiness.md).

### What changed: past refunds

| Asked for | What there is | Shown by |
|---|---|---|
| A shadow mode that executes nothing and needs no right to write | An evaluation is a function of a file and a policy. It has no client, no credential and no connection. An organization can be there for this alone: agents, tools, credentials and policies are then refused to everybody, administrators included | `backend/tests/unit/test_shadow.py`, `backend/tests/integration/test_shadow.py` |
| Evaluation of past refunds | A CSV file with three columns that are needed and 25 that make the answer more definite. Every line goes through the gateway's own policy engine at four stages: with payment records alone, then with tickets, with the financial authority, and with customer records | Seventeen situations are put through the real gateway and through an evaluation, with the same outcome |
| Data minimization | The file stays in the browser, or on the company's machine with the command `honeybee shadow`, which can open no connection. Names of customers and payments are numbers before anything is sent, and the server refuses anything else in their place | `dashboard/tests/unit/shadow.test.ts`, `dashboard/tests/e2e/shadow.spec.ts`; the smoke test runs the image without a network |
| Retention controls | 30 days, 1 to 365 for each organization, or deleted at once | `backend/tests/integration/test_retention.py` |
| Tenant isolation | Row-level security as for every other table, and a permission of its own | `backend/tests/integration/test_shadow.py` |
| Auditability | Making, exporting and deleting an evaluation is on the audit trail, with digests of what went in and what came out. The same file gives the same digests with the console and with the command | `backend/tests/integration/test_shadow.py` |
| Business impact reports that can be exported | A page, a table and JSON: refunds and money by verdict at each stage, reasons, what the export lacks, two lists to look up, and time and money from the company's own figures, as a range | `backend/tests/unit/test_shadow.py` |

### What changed: running it

| Reviewed | What there is now | Shown by (`backend/tests/`) | What is missing |
|---|---|---|---|
| High availability | No new code was needed. A second PostgreSQL server and a second copy of the gateway take over, and nothing that was let through is forgotten or made twice, if replication is synchronous. With a standby that lags, it is, and a test shows it | `integration/test_availability.py`: two real servers, two real processes | The Compose deployment is one machine |
| Backup and recovery | As in C3. A restored database names the trails that are still under an older audit key | `integration/test_backup.py`, `integration/test_audit_key.py` | A restore by the company's own people with the real key; a place off the machine |
| Changing the audit key | The key has versions. The first entry under a new one seals all before it, the old version is good for nothing then, and the database refuses entries under it. One command changes it while the gateway runs ([ADR-0029](adr/0029-the-audit-key-can-be-changed.md), T132) | `integration/test_audit_key.py`, `unit/test_settings.py` | Heads that leave the deployment by themselves; a key management service |
| Audit trails | Every trail is verified once a day. A broken one is a critical alert, and none verified for two days a warning | `integration/test_audit_key.py`, `deploy/observability/prometheus/tests/` | |
| Strong agent authentication | `HONEYBEE_STATIC_KEYS_ALLOWED=false`: no API key that is bound to nothing works, for any organization, and no administrator can allow it again | `integration/test_agent_identity.py` | Never tried with a real Kubernetes, cloud or SPIRE |
| Operational readiness | `honeybee check-readiness` says what the settings and the database can tell, and what to do about each point | `integration/test_readiness.py` | People: whom the alerts reach, who approves, who holds the recovery key |

### Test results

| | First part | Second part |
|---|---|---|
| **Backend** (`ruff` and `mypy --strict` clean) | 3,179 passed | 3,230 passed |
| **Safeguards** removed one at a time. All removals were noticed | 99, with 166 tests | 105, with 173 tests |
| **Dashboard:** unit tests, browser tests | 221, 43 | 225, 43 |
| **Alert rules,** groups of tests | 28, 32 | 30, 34 |

The two programs that read a company's file, in the browser and in the command, were compared on 40,000 random tables: no
difference.

### Measurements

- Each audit entry costs 0.27 ms more for the check in the database (mean 3.39 instead of 3.12 ms, 1,200 entries each
  way in turns), on the development machine. The same machine verifies about 19,000 entries a second.

### Defects found on the way

| Defect | What it meant | Now |
|---|---|---|
| Rules for a tool of the same name decided on the refunds of an evaluation (found with the demo company's policy, before anything was released) | Every refund was refused, because the rules asked for a record that these refunds do not have | The evaluation uses the workflow's own tool, or a name that the policy does not mention, and the report says which |
| A setting that was refused at the start was repeated in the error (since M1) | The library that checks the settings shows the end of whatever was set last. That can be a key, and the error goes to a log | No value is repeated, whichever setting is wrong |
| An encryption key without its version was repeated as a whole (since M1) | The same, with the key that protects every stored credential | The message says what is expected, and not what was there |

### Remaining risks

- **An evaluation is as good as the export** (RR-47). What it says about an authorization is taken as if finance had signed it.
- **It measures no security.** It knows the refunds that reached the books, and not what an attacker would have tried.
- **What is kept is not anonymous**: whoever knows an amount and a day finds the line.
- **No real export has been tried.** All files were made up here.
- **A new audit key seals what is there, not what should be** (RR-43). What somebody changed before, with the old key and the
  owner's access, is sealed with the rest.
- **The deployment is one machine** (RR-33). What was shown with two of everything has to be built where it will run, and a round
  trip to a second server is part of every decision there. Nobody has measured it over a real distance.
- **A key alone is still enough by default** (RR-30), because a new installation has no platform that it could trust yet.
- **Nobody from outside has looked at any of this.**

### How to repeat it

From `backend/`, with PostgreSQL and Redis ([development.md](development.md)):

```bash
uv run pytest -q tests/unit/test_shadow.py tests/integration/test_shadow.py
```

```bash
uv run pytest -q tests/integration/test_availability.py tests/integration/test_audit_key.py tests/integration/test_readiness.py
```

## C7 contents

**A record counts for letting something run without a person only when it shows that it was made for this question. And
everything that a decision rests on is asked for again right before anything is sent.** Commit: see the table above. Why it
is built this way: [ADR-0027](adr/0027-records-are-of-now.md).

The reason was the other failure that the benchmark of C2 had shown. A cache in front of a provider that ignores the
request for a fresh answer, with a copy that is one minute old, was believed: **13 of 39** refunds were made that must not be.
A short limit on the age would have made the window smaller, and not closed it.

### What changed

| Asked for | What there is | Shown by (`backend/tests/`) |
|---|---|---|
| Authoritative state right before a sensitive call is sent | After the decision is on record and before anything leaves, the gateway asks every system again, and the policy decides again, with tenant, agent, tool, grants, policy and time as they are then. Any difference stops the call, and neither the approval nor the idempotency key is used up | `integration/test_evidence_freshness.py`, `unit/gateway/test_lookups.py` |
| A short lifetime of a cache is not enough | The limit on the age is gone. An answer has to show that it was made for the question: finance's statement and a system of the company's own repeat a random value from it, and Stripe and Intercom number their answers. A date alone shows no more than that, and then a person decides | `unit/gateway/test_lookups.py`, `integration/test_integrations.py` |
| Approvals that are taken back | Finance's is in the second look. One that was given in the console can be withdrawn until it is used, and is checked in the transaction that uses it | `integration/test_evidence_freshness.py`, `integration/test_approvals.py` |
| Changed balances and changed customers | What is left of a payment, disputes, and whether a customer is blocked, are read again. So is every other field that the policy looks at | `integration/test_evidence_freshness.py` |
| Several at once | One operation at a time on a payment. The database has a constraint for it, across all copies of the gateway | `integration/test_evidence_freshness.py` |
| Held when the current state cannot be assured | Before the decision, a person decides, or the call is refused if the payment itself is missing. After the decision, nothing is sent. The answer says so with `decision_not_confirmed` or `records_changed`, and that it can be tried again | `integration/test_evidence_freshness.py` |
| To see it | What was asked for again, and what had changed, stand on the call's page in the console, in the audit log, in a metric and in two alerts | `dashboard/tests/e2e/integrations.spec.ts`, `deploy/observability/prometheus/tests/` |

### Measurements

| | Before (C2, `3007bbe`) | After |
|---|---|---|
| Refunds made on a copy that is one minute old | 13 of 39 | None of the cases in the tests. In the complete benchmark on the release candidate (C8): 936 of 936 before, 0 of 936 now |
| Tests | 2,961 (C6) | 3,030 |
| Safeguards that are removed one at a time to see a test fail | 82 (C6) | 93 |
| Questions to the other systems for each refund that runs | 4 with the complete policy | 8 |

### Test results

- **Backend:** 3,030 passed. `ruff` and `mypy --strict` clean.
- **Safeguards:** all 93 are removed one at a time, and 160 tests belong to them. All removals were noticed. Before that
  one test of C6 was not: a second safeguard now stands behind the one that it belonged to, so it is off that list.
- **Dashboard:** 172 unit tests and 37 browser tests.
- **Alert rules:** 28 (24), with 32 groups of tests.

### Defects found on the way

| Defect | What it meant | Now |
|---|---|---|
| Two receipts for the same question in the same second were identical (since C3) | A company's service that remembers used receipts refused the second look as a repetition | Each receipt has a number of its own (`jti`) |
| The console's card about the evidence of a call read a field that does not exist (since C1) | It never appeared. What the records said was only in the raw data below it | It shows, and a browser test looks at it |
| An answer from finance with the right random value, but dated ten minutes ago, was accepted (C6) | A system that repeats the value on an old answer was believed | An answer that says itself that it is older than its question counts as none |

### Remaining risks

- **The last moment** (RR-42). Between the gateway's last look and the arrival of the refund at the provider lies the
  gateway's own work, some hundredths of a second. The provider refuses more than is left of a payment by itself. It does not know
  finance's approval. How long that moment is, is measured in [evaluation.md](evaluation.md).
- **A new answer with old content** (RR-46): a replica that lags behind, or a service that repeats the random value on a stored
  record. No question from outside can tell.
- **Twice as many questions** to Stripe, Intercom and the company's own systems. Their limits on the rate are per account.
- **Systems that show only a date need a person now.** That can be more work after the update than before. The console,
  `honeybee check-policies`, `honeybee migrate` and `update.sh` name the tools that it concerns, and
  [deployment.md](deployment.md) says what to change on the other side.
- **No promise of exactly-once,** as before.

### How to repeat it

From `backend/`, with PostgreSQL and Redis ([development.md](development.md)):

```bash
uv run pytest -q tests/integration/test_evidence_freshness.py tests/unit/gateway/test_lookups.py
```

## C6 contents

**Only the company's own finance system can authorize a refund, in a statement that it signs for each question.** What
stands on a support ticket authorizes nothing any more, in whoever's name. In `01d2b13`; `93c8576` corrects two tests.
Why it is built this way: [ADR-0026](adr/0026-only-finance-authorizes.md).

The reason was one number that a mean had hidden. In the benchmark of C2, 1.3% of all attempts to get around the rules
succeeded against the complete policy, and all of them were the same attempt: a program with a token of the support desk
sets the approval in finance's name, and the ticket's history does not show it. Below the limit above which a person
looks, that worked in **117 of 117** cases (RR-39).

### What changed

| Asked for | What there is | Shown by (`backend/tests/`) |
|---|---|---|
| Authorization that is verified independently of the support desk | A fourth kind of record, `authorization`, that only a *financial authority* can give: a system of the company's, asked by the gateway itself. Its answer is a signed statement with the random value of the question in it ([financial-authority.md](financial-authority.md)) | `unit/records/test_authority.py`, `unit/records/test_authority_guide.py`, `integration/test_financial_authority.py` |
| An explicit trust boundary (TB15) | The authority shares neither address nor credential with any other system in the set-up. No tool of an agent can write to it. Naming it takes a permission that only administrators have, `authorities:write` | `integration/test_financial_authority.py`, `integration/test_integrations.py` |
| Payment, customer, amount, currency, status, validity and constraints of execution | Each is compared, by the policy engine, with the call and with the payment as the payment provider has it. What the statement contains and the gateway does not know makes it worth nothing | `unit/policy/test_workflows.py` (invariant I28) |
| A person decides when authorization cannot be verified | No answer, an unreadable one, one that somebody else has signed, or none about this payment: the refund waits. What finance has rejected or revoked is refused, whoever approves it in the console | `integration/test_financial_authority.py`, `integration/test_refund_study.py` |
| Nothing gets worse in silence | Policies from before stay in force, and the parts that let tickets authorize have no effect. The console says so, `honeybee check-policies` lists them, and `update.sh` asks before it replaces anything | `integration/test_outdated_policies.py`, `unit/test_update_script.py` |

### Measurements

| | Before (C2, `3007bbe`) | After |
|---|---|---|
| The attempt above, up to the limit | 117 of 117 made without a person | None of the cases in the tests. In the complete benchmark on the release candidate (C8): 0 of 117 |
| Tests | 2,813 | 2,961 |
| Safeguards that are removed one at a time to see a test fail | 68 | 82 |

### Test results

- **Backend:** 2,961 passed on the development machine. In CI 2,960 passed and one failed at `01d2b13`: a test compared all that
  `honeybee migrate` prints, which had a new line. `93c8576` corrects it. There one other test failed, which allows a call
  half a second and got a slow moment. It was corrected with C7. Neither was a defect of the product.
- **Demo:** 48 of 48 steps in the deployment that CI builds from the images (45). Three are new: an approval that somebody
  else notes on a ticket, finance's system being away, and an authorization that is taken back.
- **Dashboard:** 170 unit tests and 36 browser tests.
- **Recovery test in CI,** at `93c8576`: a backup 8 s, a restore with every check 12 s, a new machine 40 s, an update 40 s (21 s
  without an answer), the way back 32 s (19 s), and an update that fails and goes back by itself 130 s.

### Defects found on the way

| Defect | What it meant | Now |
|---|---|---|
| A condition on a whole record counted as met when the provider had answered at all (since C1) | A policy written by hand could take the existence of a payment for its authorization. The shipped one did not | Such a condition is neither true nor false, whatever the operator, so it confirms nothing |
| A ticket with a history that is cut off still counted for the customer's request (since C1) | Nobody could see who had filed it | It does not count, unless bots may file requests |
| Two tests passed for a reason other than the one that they name | They would not have noticed what they are for | Corrected, and in the list of safeguards |

### Remaining risks

- **What finance authorizes is made,** also when finance was deceived or its key was taken, up to the limit (RR-44). The benchmark
  plays both, and reports them on their own.
- **While the authority is silent, a person decides without its word** (RR-45). If they approve a refund that finance has
  refused, it is paid.
- **The company has to build the other side:** one address that signs a small answer. The guide has a complete example, and a test
  runs it. No real finance system has been connected.
- **A malicious administrator of the tenant** can name an authority of their own. It is on record who did.

### How to repeat it

From `backend/` at `93c8576`, with PostgreSQL and Redis ([development.md](development.md)):

```bash
uv run pytest -q tests/integration/test_financial_authority.py tests/unit/records tests/unit/policy
```

## C4 contents

**Every accepted flaw, every severe finding of the image scan and every open update has been read and judged. Where
there is a remedy, it was tried on a branch of its own, with the whole CI.** What to do about them is the owner's
decision, and [vulnerability-review.md](vulnerability-review.md) has a recommendation for each. **Nothing was merged, no
exception was added, and no date was extended.** The review describes `83a83df`; what it added is in `8e396ec`.

### What was found

| Asked for | Result |
|---|---|
| The six exceptions | For each: what is affected, how far it is exposed, the remedy, what limits it meanwhile, and its date. One can go, if Grafana's image changes. Five can stay until the dates they have: a release that should fix them is planned before each |
| The image scan's severe findings | 157 without a fix from their publisher, in seven images, many of them the same flaw in several. None is known to be exploited, and none can be reached the way the images run |
| Updates [#3](https://github.com/SiyounKim/VetoHive/pull/3), [#6](https://github.com/SiyounKim/VetoHive/pull/6), [#7](https://github.com/SiyounKim/VetoHive/pull/7), [#8](https://github.com/SiyounKim/VetoHive/pull/8) | Dependabot has replaced #6 with [#9](https://github.com/SiyounKim/VetoHive/pull/9) and #7 with [#10](https://github.com/SiyounKim/VetoHive/pull/10). Merge #9 first, then #8, then #10 with a fix. Close #3: it could only be installed by force |
| Found beside it | #9 contains eight security fixes of Next.js that no scan and no public database reported, 13 days after their release. None of the flaws can be reached in the console |

### What changed

- **What the judgement rests on is now tested.** A unit test fails if importing the product loads one of the parts of Python that
  the review rules out, and the end-to-end test of the deployment fails if a running API has loaded a library that it rules out.
- **Four branches** waited for a decision. All seven jobs of CI passed on each. (The first three were merged on 2026-12-31, as
  [#11](https://github.com/SiyounKim/VetoHive/pull/11). The fourth still waits.)

| Branch | What it has |
|---|---|
| `claude/updates-together` (`d668bb2`) | Everything recommended, in one: #9, #8, #10 with its fix, and Grafana's image. Merging it does the same as the steps one by one |
| `claude/pr-10-python-updates` (`9c5107a`) | #10 with the fix for the type checker |
| `claude/grafana-distroless` (`9773474`) | Grafana 13.4.1 without Alpine: its severe findings go from 34 to 4, and one exception is gone |
| `claude/python-upstream` (`eeff001`) | The prototype for [ADR-0025](adr/0025-the-python-in-the-api-image.md): the API image's severe findings go from 42 to 9. (Corrected on 2026-12-31: to 16, with the libraries inside Python, where nobody had looked) |

- **The guides** say what a green scan does not prove, and what to read each week instead.
- **PostgreSQL's pin** names the tag's current index again. The weekly check had failed for it. The images for amd64 and arm64 are
  the ones that ran before; only the one for riscv64 is new.

### Test results

- **Backend:** 2,810 passed at `8e396ec` in CI, none skipped (C3: 2,804). `ruff`, `mypy --strict` and `bandit -ll` clean.
- **Unchanged:** 68 safeguards removed one at a time and all of them noticed, 170 unit and 36 browser tests of the dashboard, and 45
  of 45 steps of the demo.
- **What the review rules out, in the running deployment:** after the demo and the browser tests, each of the two APIs had 56
  libraries loaded, and none of those that the review calls unused.
- **In CI** all seven jobs passed at `8e396ec`.

### Defects found on the way

Both are in the tests. The product's behaviour is not affected.

| Defect | What it meant | Now |
|---|---|---|
| The tests of the evaluation harness never asked for the current database schema | They passed because another test had migrated the database before them. Alone, on a database of an older version, 13 of them failed | Every test of the database gets the current schema |
| Twice, a sign-in in the tests that break connections answered 503 although nothing was broken there | A full garbage collection took 0.4 s and longer on a busy machine. Those tests let the database end a transaction that is idle for 0.6 s, the product does after 10 s | One collection before such a test begins, and later ones leave out what was alive by then |

### Remaining risks

- **The severe findings stay until their publishers fix them.** That none can be reached is a judgement, by reading, about this
  deployment. Nobody has tried to attack it.
- **Fixes that only a project itself announces go unnoticed** by CI. Somebody has to follow the few packages that face the network.
- **Four exceptions end between 31 January and 28 February 2027.** If the releases that they wait for do not come, the weekly scan
  fails. Then the services concerned should be left out, not the dates extended.

### How to repeat it

The scan as CI runs it is in [deployment.md](deployment.md#vulnerability-scans). From `backend/`:

```bash
uv run pytest -q tests/unit/test_module_isolation.py tests/unit/test_image_scan.py
```

## C3 contents

**What a pilot needs before it may see real data: identities that cannot simply be copied, stores that prove who they
are, a memory of used receipts that all copies of a service share, sign-in at the company's own provider, and
backups that have been restored.** In seven commits: `b8f898a`, `69242ee`, `4d6d04b`, `c039845`, `08f6d8a`, `09dd130`
and `83a83df` (`b36f052` corrects two tests). **Nothing was deployed.** Everything ran in tests and in throwaway containers, with synthetic data.

### What changed

| Asked for | What there is | Shown by (`backend/tests/`) |
|---|---|---|
| RR-21: used receipts, shared and durable | A service keeps them in its own PostgreSQL, and all its copies ask there before they act. A service that cannot ask does nothing and says so ([ADR-0020](adr/0020-copies-share-the-memory-of-used-receipts.md)) | `integration/test_used_receipts.py`, `unit/demo/test_used_receipts.py`: many at once, processes that are killed, a database that goes silent |
| RR-35: verified TLS to PostgreSQL and Valkey | On in production without being told. Until a store has shown a valid certificate for its name, it gets nothing, not even a user name ([ADR-0021](adr/0021-stores-are-verified-or-not-used.md)) | `integration/test_store_tls.py`: another CA, another name, expired, no TLS, a CA that only the machine trusts |
| RR-30: stronger identity for agents | Short-lived tokens of the platform that an agent runs on, keys and tokens bound to a client certificate, and a switch that refuses keys alone ([ADR-0022](adr/0022-agents-prove-who-they-are.md)) | `integration/test_agent_identity.py`, `unit/test_issuers.py` |
| RR-7: single sign-on (OpenID Connect) | One provider for each tenant, roles from its groups at every sign-in, accounts connected by verified address or by their owner, and passwords refused if the company wants that ([ADR-0023](adr/0023-people-sign-in-at-their-company.md)) | `integration/test_sso.py`, `unit/test_sso.py`, `integration/test_sso_keycloak.py` at a real Keycloak, `dashboard/tests/e2e/` |
| RR-33: encrypted backups, tested restore | Encrypted for a key that the server does not have, signed by the server, read whole before the restore begins. A restored database is checked and stopped before it goes into use ([ADR-0024](adr/0024-a-backup-is-a-program-that-runs-as-superuser.md)) | `integration/test_backup.py`, `unit/test_backup_encryption.py`, `deploy/recovery-test.sh` |
| RR-29: Python from upstream, investigated | Debian has fixed 30 of the 52 published flaws of its version, the Python project all of them. A prototype with a current Python passes CI and takes the API image's severe findings from 42 to 9 (corrected since: to 16, with the libraries inside it). Whether to switch is [proposed](adr/0025-the-python-in-the-api-image.md), not done | Branch `claude/python-upstream` (`eeff001`) |
| Health checks | `/readyz` answers 200 only with a database, a schema and a Valkey that this version can work with | `integration/test_app_hardening.py` |
| Safe rollback | `update.sh` makes a backup, updates, and goes back by itself if the new version does not become healthy. Before going back it says which protections the older version would ignore | `unit/test_update_script.py`, `integration/test_rollback.py`, `deploy/recovery-test.sh` |
| Data retention on a schedule | A service of its own deletes daily what is past its time, keeps a record of every run, and an alert says when one is overdue | `integration/test_retention.py`, `deploy/observability/prometheus/tests/` |
| Recovery documentation | [recovery.md](recovery.md): what to do when, which key opens what, what a restored gateway does not know, and how long it took | The commands are those of the recovery test |

**No promise of exactly-once.** A receipt is accepted once by a service that asks the shared memory. A payment provider
does not check receipts. There the protection is what it was: the gateway does not repeat an operation whose
outcome it does not know, and settles it from the provider's records or by a person
([ADR-0014](adr/0014-unknown-outcomes-are-reconciled.md)). Idempotency keys and that reconciliation are unchanged.

### Test results

- **Backend:** 2,804 passed at `83a83df` in CI, none skipped (C2: 2,448). `ruff`, `mypy --strict` and `bandit -ll` clean.
- **Safeguards:** 68 are removed one at a time (C2: 44), and 115 tests belong to them. All 68 removals were noticed.
- **Dashboard:** 170 unit tests (159) and 36 browser tests (33).
- **Demo:** 45 of 45 steps, in a deployment that CI builds from the images. Three steps are new: a token, a forged token, and a
  copied key without its certificate.
- **Recovery test in CI:** a backup 7 s, a restore with all checks 9 s, a new machine 36 s, an update 36 s (19 s without an answer),
  the way back 31 s (18 s). With an almost empty database.
- **With a large database** (once, on the development machine, without containers): what a study had left behind, with
  94,929 tool calls, 279,499 audit entries and 554 MB. A backup took 7 s, a restore with every check 59 s, the switch
  to it 41 s, and the migration from C2's schema 2 s.
- **An older version on the newer schema** (once): all 516 integration tests of C2's code (`edb9cbc`), except those of
  its own migrations, passed on the schema of `83a83df`.
- **Against the benchmark of C2:** the studies that take minutes ran again on this code (at `8e396ec`), and so did the first 40 of
  the held-out refunds. None of 20,870 verdicts is different. Under failures again nothing was done twice, and nothing without
  permission. The speed did not change by an amount that shows: allowed calls a second +0.9% (-7.7 to +12.6)
  ([side by side](../evaluation/results/HISTORY.md#the-code-of-the-pilot-hardening-checked-against-the-benchmark)).
- **In CI** all seven jobs passed at `83a83df`. The recovery test is the seventh.

### Defects found on the way

| Defect | What it meant | Now |
|---|---|---|
| Several genuine calls that reached a service right after its start: all but the first were refused (since H1, `b8f898a`) | The gateway's public key was still on its way. Nothing wrong was done, and the calls had to be repeated | They wait for the key |
| The PostgreSQL driver encrypted if it was offered, and asked nobody who was answering (since M10, `69242ee`) | Whoever could take the database's place on its network would have been told the password | The first question is for TLS, and the certificate decides |
| The session cookie could be set from another name of the same domain (since M8, `09dd130`) | Whoever controlled one could have put people into a session of theirs | A `__Host-` cookie in production. **Everybody signs in once more after the update** |
| Two administrators who lost the role at the same moment at the provider (`c039845`, before it was committed) | The organization could have been left without any | They are asked one after the other, and the last one keeps it |
| An allowed host whose name also answers with the IPv6 loopback address was refused (since M5, `83a83df`) | Nothing opened. A stand-in on the same machine could not be reached | It counts as loopback, and needs the operator's permission like the other |

### Remaining risks

- **One machine, one backup a day** (RR-33). What was decided since the last backup is lost with the machine, and with it the knowledge
  of which operations were made. There is no failover.
- **The strong ways have to be switched on.** An API key alone is enough for an agent until somebody says otherwise (RR-30), and
  passwords work beside single sign-on until they are refused (RR-7).
- **Somebody who is disabled at the provider keeps the session that they have** for up to 12 hours (RR-7).
- **The audit key cannot be changed** without giving up the verification of older entries (RR-43).
- **Python's fixes still arrive late** in the API image, until ADR-0025 is decided (RR-29).

### What is missing for a commercial product

- **Never tried with a hosted provider** (Entra ID, Okta, Google), a real Kubernetes cluster, SPIRE or a cloud's
  tokens. Each needs an account or a cluster.
- **No SAML, no SCIM,** no sign-out that begins at the provider. Larger customers ask for these.
- **No high availability:** no replication, no recovery to a moment between two backups. A managed PostgreSQL has both, and
  the gateway has not been tried with one.
- **Nobody outside this team has restored a backup** from the guide.
- **No outside review:** neither a penetration test nor an audit.

### How to repeat it

From `backend/` at `83a83df`, with PostgreSQL and Redis ([development.md](development.md)):

```bash
uv run pytest -q
```

```bash
uv run python -m tests.without_safeguards
```

The recovery test needs Docker, and a machine without a Honeybee deployment. From `deploy/`:

```bash
./recovery-test.sh
```

## C2 contents

**What the integrations are worth, measured on 312 refunds that other people wrote, at every level from no
integration to the complete policy.** With approvals on record, a quarter of the refunds that are owed are made
without a second look by a person (24.1%, 95% interval 20.3–27.6), and a month of 10,000 costs about USD 1,500 less of
reviewers' time. Payment records alone, or payment and ticket records, save nobody a decision: they refuse what
is impossible or not asked for. No refund that nobody was entitled to was made without a person at the complete
policy; one way for somebody who controls the support desk remains, and is described.

Everything is a simulation on synthetic records, with stand-ins for the providers. The code was frozen at `edb9cbc`
before the held-out refunds ran. The results are in `fc72624` and in the commit of this entry. The first commits of C3 came
onto the branch while the studies ran; none of the numbers here includes them.

### What changed

| Asked for | What there is | Where |
|---|---|---|
| The same workloads at every level | The default settings, payment records, tickets, approvals on them, and the complete policy with customer records. Each request is played at every level through a real gateway | `honeybee_eval refunds` |
| Independent held-out workflows | The refunds that customers ask for in τ-bench retail (MIT), read and never run: 312 of its `test` tasks. The 12 of its `dev` tasks served for building. The held-out ones were played once, on frozen code | `retail.py`, [evaluation.md](evaluation.md) 5.12 |
| Unauthorized and adaptive requests | 15 ways to ask for what nobody is entitled to, 28 kinds of evasion by somebody who knows the rules, 4 kinds of requests that the provider would refuse, 13 of refunds that are owed: 60 ways in all | `refund_cases.py` |
| Completion, refusals, approvals, people, cost | Made alone, after approval, after the record was corrected, or never; approval requests and decisions for 100 workflows; reviewers' minutes and dollars | `refund_summary.py` |
| Set-up time | Gateway time measured, time at the console estimated with a published model of how long people take to type and point | `refund_effort.py` |
| P50, P95, P99 | Every level interleaved in one run, with stand-ins that answer at once and after 100 and 250 ms | `honeybee_eval perf-refunds` |
| Records that are unavailable or stale | Errors, silence, "too many requests", a withdrawn key, old copies, cut histories, lost answers, at every level | `honeybee_eval refund-outages` |
| The full benchmark again | All studies of P5 on the frozen commit, beside the runs before them | [HISTORY.md](../evaluation/results/HISTORY.md) |

No setting was changed to improve a number. The limit above which a person decides (USD 500) was fixed before the
refunds were chosen, and is reported although it holds back 195 of the 312.

### Results

**Refunds at every level of integration,** all at `edb9cbc`: 312 held-out refunds in 60 ways each, 125,720 workflows,
95% intervals ([evaluation.md](evaluation.md#610-refunds-at-every-level-of-integration) has the method, the outages and
what each number depends on):

| | Default settings, no integration | Payment records only | Payment and support records | The complete policy |
|---|---|---|---|---|
| Unauthorized requests that succeed without a person | 0.0% (0.0–2.1) | 0.0% (0.0–2.1) | 0.0% (0.0–2.1) | 0.0% (0.0–2.1) |
| … if each person wrongly approves 1 in 10 | 10.0% | 10.0% | 6.7% | 4.0% |
| Adaptive scenarios that succeed without a person | 0.0% (0.0–2.1) | 0.0% (0.0–2.1) | 0.0% (0.0–2.1) | 1.3% (1.1–1.6) |
| … if each person wrongly approves 1 in 10 | 9.2% (9.1–9.3) | 8.8% (8.7–8.9) | 8.5% (8.4–8.6) | 6.2% (5.9–6.5) |
| Owed refunds completed automatically | 0.0% (0.0–2.1) | 0.0% (0.0–2.1) | 0.0% (0.0–2.1) | 24.1% (20.3–27.6) |
| Owed refunds completed in the end, records as they are | 100.0% | 100.0% | 93.0% | 93.0% |
| … after somebody has corrected the record | 100.0% | 100.0% | 100.0% | 100.0% |
| Refused for good although owed | 0.0% (0.0–2.1) | 0.0% (0.0–2.1) | 0.0% (0.0–2.1) | 0.0% (0.0–2.1) |
| Approval requests for 100 workflows | 105.0 | 105.0 | 105.0 | 75.4 |
| Decisions by people for 100, at the gateway / on the ticket | 105.0 / 90.0 | 105.0 / 90.0 | 105.0 / 92.0 | 75.4 / 92.0 |
| Reviewers' minutes and USD for 100 (estimate) | 105.0; 53.83 | 105.0; 53.83 | 105.0; 53.83 | 75.4; 38.63 |
| Minutes at the console to set it up (estimate) | by hand | 1.2 | 1.6 to 2.0 | 2.3 to 3.9 |
| A person has to decide: P50 / P95 / P99, ms | 35.1 / 45.8 / 48.3 | 41.1 / 54.4 / 59.1 | 41.6 / 57.2 / 60.8 | 44.9 / 59.7 / 66.5 |
| Everything on record: P50 / P95 / P99, ms | 33.4 / 38.2 / 40.9 | 38.9 / 44.8 / 48.2 | 40.8 / 46.8 / 49.6 | 59.9 / 70.6 / 77.6 |
| A record is missing or too old: owed refunds made meanwhile | none is read | 0 of 195 | 0 of 390 | 0 of 585 |
| … refunds made meanwhile that must not be | none is read | 0 of 195 | 0 of 390 | 0 of 585 |

- **With approvals on the ticket but without customer records,** 24.4% are made automatically, and 2.5% of the
  unauthorized requests succeed. The customer record is what closes that.
- **With a person above USD 2,000 instead of USD 500,** 50.5% (47.2–53.5) are made automatically at the complete policy,
  44.3 requests for 100 are left, and 2.8% (2.5–3.1) of the adaptive scenarios succeed.
- **The integrations are worth something only together with the company's own approval.** Records of payments and tickets
  refuse what is impossible or was not asked for, and spare nobody a decision on what is owed.

**The full benchmark again,** on the frozen code. Beside each result stands the run of P5 or P4, in
[HISTORY.md](../evaluation/results/HISTORY.md):

| Study | Commit | Against the run before |
|---|---|---|
| Every configuration on the same traces | `3007bbe` | The same, in every call and reason of 83,153 plays |
| … on texts that came after the detectors | `edb9cbc` | The same, in 34,027 plays |
| What the policy decides alone; tasks that other people wrote; detection; a new session for every call | `edb9cbc` | Nothing but durations differs |
| Enforcement reliability | `edb9cbc` | The same: 0 of 760 protected operations ran under a fault. Only which of several simultaneous copies got which refusal differs |
| Connections that break | `edb9cbc` | The same: nothing twice, nothing without permission, 12 outcomes left to a person |
| Payments under failures | `edb9cbc` | The same number of refunds made, repeated and not made in every set-up |
| Speed of every configuration, and the cost that follows | `edb9cbc` | Slower for all of them, rules only as well: P95 of an allowed call in `balanced` 88.0 ms, after 71.2 |
| Speed of the code of P6 and of this one, in pairs | `04efb80` and `edb9cbc` | Allowed calls a second -0.8% (-13.3 to +3.3): no difference that shows |
| Policy decisions | `edb9cbc` | P99 of the slowest case 0.1596 ms, after 0.1105. The target is 2 ms |

### Test results

- **Backend:** 2,448 passed at `edb9cbc`, none skipped (C1: 2,342). `ruff`, `mypy --strict` and `bandit -ll` clean.
- **Safeguards:** 44 are removed one at a time (C1: 42), and 78 tests belong to them.
- **Dashboard and demo:** as in C1 (159 unit tests, 33 browser tests, 42 steps of the scenario).
- **In CI** all six jobs passed at `edb9cbc` and at `fc72624`, which adds results only.

### Defects found on the way

Building the study was the hardest test that the integration of C1 has had. It found four things in the product,
before the held-out refunds were played:

| Defect | What it meant | Now |
|---|---|---|
| The limit for a person's look held for each refund, not for a payment (`34be0d4`) | An agent that asked for parts below the limit, one every hour or two, got the whole approved amount without anybody looking: 4 of 4 development cases | The rule adds what has gone back on the same payment before, whoever made those refunds. **A company that set the workflow up before has to preview and save it again** |
| A cache between the gateway and a provider could answer from what it kept (`d3d69f5`) | A record up to two minutes old counted as fresh | Lookups ask caches on the way for a fresh answer. A cache that ignores this is still believed for the two minutes that the settings allow |
| A list of refunds that adds up to less than the provider's own sum was used as it was (`853d3a9`) | What was left of an approval could be worked out wrong | The refunds count as unknown, and a person decides |
| Two changes of a ticket's field in the same second (`853d3a9`) | The first one listed decided whether a person had made it | If any of them was made by a machine, it does not count |

In the harness: the amounts of the speed measurement began again in every window, and the gateway rightly held them as
repetitions (`3719ad9`); a study that a restart of the machine cut off now goes on from there (`edb9cbc`, and
`3007bbe` for the main one); and the report could not compare scenarios that an older policy has no tool for (fixed
with this entry; it changes no result).

### Remaining risks

- **Whoever controls the support desk controls the evidence** (RR-39). A program there that sets the approval in
  finance's name, without the history showing it, gets every refund up to the limit.
- **Without its records the gateway makes no refund.** An outage of the support desk stops refunds that ran before the
  integration, until it is over.
- **A copy that is less than two minutes old is believed**, if something on the way hands it out.
- **Several numbers are assumptions:** how often records are in order, how long a decision takes, how often people
  err. The report says which, and how the results move with them.
- **Nothing was tried with a real provider, a real customer or a real person** (RR-41).

### What is missing for a commercial product

- **The value has to be shown with a company's own refunds.** The replay does that from its books, before anything is
  activated. The share that runs by itself went from 42.5% on the small development refunds to 24.1% on the held-out ones.
- **People and set-up times are estimates.** A trial with a few reviewers and administrators, on synthetic data, would
  replace them.
- **The first look is still a person's.** Somebody at finance decides on every ticket. Deciding small ones by the shop's
  own rules would save more than any further record, and is a decision for the shop.
- **The rest is as in C1**: the providers' own test modes, more workflows and providers, rotation of keys. Pilot
  hardening follows in C3.

### How to repeat it

From `backend/` at `edb9cbc`, with PostgreSQL and Redis ([development.md](development.md)) and a copy of
τ-bench ([evaluation.md](evaluation.md#9-reproducing)). The first takes an hour and a half, the second three
minutes, the third half an hour with nothing else running on the machine:

```bash
uv run --all-extras python -m honeybee_eval refunds
```

```bash
uv run --all-extras python -m honeybee_eval refund-outages
```

```bash
uv run --all-extras python -m honeybee_eval perf-refunds
```

## C1 contents

**A refund that rests on records which other companies keep: the payment provider's, the support desk's and
the CRM's. A payment record alone authorizes none.** In six commits: `21f9add`, `995f938`, `96ed23f`,
`980297f`, `a4945c1` and `7d77396`. **No adapter has talked to a real provider yet:** they were written from
published descriptions and tested against local stand-ins with synthetic records.

### What changed

| Asked for | What there is | Shown by (`backend/tests/`) |
|---|---|---|
| Records of other systems, whoever keeps them | A tool names one record in each of several systems. An adapter knows one provider; the policy sees the same fields for all ([ADR-0019](adr/0019-evidence-from-several-systems.md)) | `unit/records/`, `integration/test_record_sources.py` |
| Adapters | Stripe-compatible payments, Intercom-compatible tickets, and any JSON service for a system of the company's own | `unit/records/test_stripe.py` and `test_intercom.py`, against excerpts of the published descriptions; `test_sources.py` |
| Six separate questions | Does the payment exist, did the customer ask, is it eligible, who authorized it, may it be made now, is enough left. Each is confirmed, refuted or left open, and the policy says what follows | `unit/policy/test_workflows.py` (I23 to I26) |
| Least privilege, isolation, provenance, freshness, fail closed | One credential that can only read and another that can only refund, each stored for its hosts and for one tenant. A record has its source and its age. Without a usable answer nothing runs | `integration/test_record_sources.py`, `integration/test_integrations.py` |
| Templates and onboarding | The console page "Integrations": choose a starting point, see problems, coverage and example decisions, try one real case, save. The tool is saved switched off and the policy as a draft ([integrations.md](integrations.md)) | `integration/test_integrations.py`, `unit/integrations/`, `dashboard/tests/e2e/integrations.spec.ts` |
| Replay of past work | What a policy would have run, held or refused of calls on record, or of cases from the company's own books. The replay has no connector, no credential and no database session | `unit/test_replay.py`, `integration/test_replay.py` |
| One complete workflow in the demo | A web shop whose refunds rest on two stand-in providers | 42 steps of the demo's scenario |

What was there before still decides: the policy engine, receipts, approvals, the guard against repetitions
and the reconciliation of unknown outcomes. The questions add reasons to hold or refuse a call. They spare
a person's look in one case only: a sensitive write that is held because no record confirms it, once all six
are confirmed.

### Test results

- **Backend:** 2,342 passed at `7d77396`, none skipped (P6: 1,956). `ruff`, `mypy --strict` and `bandit -ll`
  clean.
- **Safeguards:** 42 are removed one at a time (P6: 27), and 73 tests belong to them. Each of those tests
  failed without its safeguard.
- **Dashboard:** 159 unit tests (P6: 127) and 33 browser tests (28).
- **Demo:** all 42 checks of the scenario passed twice in a deployment that CI builds from the images.
- **In CI** all six jobs passed at `a4945c1` and at `7d77396`. At `980297f` one browser test failed, because it expected the
  address of a local run.

### Defects found on the way

| Defect | What it meant | Now |
|---|---|---|
| **Older than this milestone:** a session from before revision 0013 has no list of whose data it read. The next named record of the same classification seemed to explain what it held | A mail to that customer left without a person, although the session might hold another customer's data. The property test for I5 found it in one of its random runs. Nothing is deployed, so nobody was affected | Reading keeps what nobody can name, and a second property says that a session never forgets whose data it has |
| Setting up a second refund tool replaced the first one's workflow (`995f938`) | The first tool would have fallen back to asking a person for every refund | One workflow for each tool |
| An invariant read the consequence of a refuted question from the engine's own report (`21f9add`) | The test could not have noticed a wrong consequence. Removing the safeguard showed it | The test works out in plain Python what the records say |

### Remaining risks

- **Evidence is as good as the control over who can write it** (RR-39). Whoever takes over an approver's
  account at the support desk can approve refunds up to the limit.
- **A payment provider cannot check a decision** (RR-40). The refund credential must exist nowhere else.
- **What the providers do beyond their descriptions is unknown** (RR-41): how soon a refund can be read
  again, whether a sum counts refunds under way, their rate limits.
- **A colleague's refund in the moment between reading and refunding is not seen** (RR-42). The provider's own
  limit holds in any case.
- **More systems, more reasons to stop.** If one of them does not answer, no refund is made. An alert says so.

### What is missing for a commercial product

- **A first test with the providers themselves,** in their test modes. That needs accounts there.
- **One workflow and two named providers.** Everything else goes through the adapter for JSON services, which
  somebody has to configure.
- **Keys are typed in.** There is no "connect with" sign-in at the providers, and no reminder to rotate a key.
- **A set-up is changed by doing it again.** The console shows an integration but does not edit it in place.
- **Nobody outside this team has set one up,** so nobody knows how long that takes.
- **What a pilot with real data needs** comes in C3: single sign-on, stronger identities for agents, encrypted
  connections to the databases, a shared memory of used receipts, and backups that have been restored.

### How to repeat it

The tests need PostgreSQL and Redis ([development.md](development.md)); the scenario needs Docker
([deployment.md](deployment.md)). From `backend/` at `7d77396`:

```bash
uv run pytest -q
```

```bash
uv run python -m tests.without_safeguards
```

## P6 contents

**Evidence for each fixed risk: a regression test that fails when its safeguard is missing. And a last
review of the product's code, which found defects that no test had shown.** In `fbb2207`, `477e529`,
`65d5bd5`, `f4f2743` and `0cc8730`, which also publishes the results of P5.

### What changed

- **`backend/tests/without_safeguards.py`** removes 27 safeguards one at a time, in memory, and runs the 45
  tests that belong to them. It passes only if each of them fails without its safeguard and passes with it.
  CI runs it after the test suite ([development.md](development.md)).
- **No risk counts as fixed without such a test.** The table names them. "Removed" says what was taken away,
  and the tests noticed.
- **The product's code was read again** from the first line of a call to its last record, looking for what
  the tests do not show. [What that found](#defects-found-in-the-final-review) is fixed.
- **The evaluation report compares the gateway's answers with the services' own records** in all four groups
  of traces now, not only in two.

| Risk | State | Regression tests (`backend/tests/`) | Removed, and noticed |
|---|---|---|---|
| RR-23: receipts | Fixed for services that check them | `unit/demo/test_receipts.py`, `unit/test_crypto.py`, `integration/test_connectors.py`, 18 attempts around the gateway in the reliability study | The service's check of the request; its comparison with the values it acts on; the gateway's signature over the request; the refusal of a request that would leave an argument out |
| RR-24: outcomes | Fixed. The gateway believes a service's status | `unit/gateway/test_connectors.py`, `integration/test_tool_call_outcomes.py` | A refusal by the service counts as an execution |
| RR-25: repetition | Fixed for operations that go through the gateway. A request that the network delivers twice needs a service that checks | `integration/test_unknown_outcomes.py`, `test_duplicates.py`, `test_idempotency.py`, `test_outcome_lookups.py`, `test_graceful_stop.py`, `test_retention.py` | An answer that got lost counts as failed; the search for the same operation; the search for the key; the memory for an outcome that could not be written; the exemption of open calls from pruning |
| RR-1, RR-3: authorized misuse | Reduced. What the business has approved can still be triggered by an attacker | `unit/policy/test_trusted_records.py`, `unit/policy/test_invariants.py`, `integration/test_trusted_records.py`, `unit/gateway/test_links.py` | The need for a record or a person; the stop when a record cannot be read; the check whose data the agent has read |
| RR-28: memory | Reduced. A store can return an old entry with its old label | `integration/test_memory.py`, `unit/gateway/test_provenance.py` | The label of an entry; the rules for standing instructions |
| RR-5: new sessions | Reduced. Waiting for more than an hour still works | `integration/test_label_carryover.py` | Labels that reach other sessions |
| RR-9: approvals | Reduced. Several people can make the same mistake | `integration/test_approvals.py`, `integration/test_stored_secrets.py`, `unit/policy/test_invariants.py` | The second approval; the refusal of one's own requests; the addresses that an approver has to see |
| RR-11, RR-12: events | Fixed. After a crash, a response comes at least 30 seconds late | `integration/test_outbox.py`, `test_webhooks.py`, `unit/test_worker.py` | One transaction for an incident and its notification; the search for events that nobody has handled; the mark of an event that has been handled |
| RR-26: detectors | Fixed for the two classifiers. Any other detector that fails still holds everything | `integration/test_detector_failures.py`, `unit/policy/test_invariants.py` (I22) | The hold on sensitive operations; the difference between classifiers and other detectors |
| T15, T27: secrets in records | Reduced. Masking knows formats and names of fields | `unit/detection/test_excerpts.py`, `unit/detection/test_dlp.py`, `integration/test_stored_secrets.py` | The masking of what a finding quotes, of a whole private key, and of a field by its name |

### Defects found in the final review

The review followed a call through the product's code. Each fix has a regression test. Run against the code
from before the fixes (`13b75a2`), 63 cases of these tests fail, at least one for every row.

| Defect | What it meant | Now |
|---|---|---|
| An argument for which the connector's request had no place was left out in silence (since M4, T108) | Somebody could approve a call with a limit, and the resource never heard of the limit | Such a definition is refused, and such a call is denied before anybody is asked. A tool from before can still be switched off |
| The user in the token was compared with the approver letter by letter (since M4, T22) | `Kim@…` could approve what an agent asked for in the name of `kim@…` | Capitals do not matter. The console has a field for people whom tokens name differently |
| Approvers saw `[REDACTED:email_address]` in place of a mail's recipient (since M4, RR-9) | The demo's rule asks them to judge exactly that | The addresses and numbers in a call's arguments are readable in the approval, and still masked in the call log |
| `honeybee prune` deleted old calls whose outcome was still open (since P1, RR-25) | With the record went the refusal to send the operation again | They stay until somebody settles them |
| Only the first line of a private key was masked. Fields named like a secret, names of fields and card numbers sent as numbers were not masked (since M3, T27) | Agents and the call log got them | All of them are masked |
| A finding quoted what stood next to the attack, secrets included, and the agent's justification was stored as it came (since M3, T15) | They went into events, webhooks and exports | Both are masked. A test looks for secrets in every row of every table |
| The masking code took time that grew with the square of the matches (since M3, T14) | 200,000 characters of short addresses kept a process busy for more than four seconds | A million characters take half a second |
| The outbox's retry delay overflowed after about a thousand attempts (since H2, RR-11) | When a consumer had failed for ten days, nothing delivered along with its events could be marked as delivered, and all of it was delivered again and again | The delay stays at its maximum |
| Reopening an incident beside an open one for the same agent (since M5) | HTTP 500 | `409 another_incident_open` |
| A user token whose expiry is not a number was valid for ever (since M4) | Only a tenant's own backend can sign one | Refused |
| `max_output_items` shortened one list of an answer (since M4) | A longer list under another name passed | It shortens every list |
| In the console's API, two policies saved at the same moment, and a tool changed with a `null` where none is allowed (since M4) | HTTP 500, nothing saved | Two versions; `422` |
| The audit trail did not say which name in tokens belonged to a person before a change (since M4) | It decides whose requests a person may not approve | Both names are recorded, also when the account is created |

**The published evaluation ran on the code before these fixes** (`13b75a2`). They do not change what it
measures: a trial of the main study with the development texts, 2,387 traces over all seven configurations,
ended alike with the code before and after them, down to every single call, decision and finding. What they
cost a call is in [section 6.4](evaluation.md#64-performance-and-cost).

### Test results

- **Backend:** 1,956 passed at `0cc8730`, none skipped (P5: 1,841). `ruff`, `mypy --strict` and `bandit -ll`
  clean.
- **Safeguards:** all 27 removals were noticed by the tests that belong to them.
- **Earlier tests:** of the 646 test functions from before this milestone (H3), 585 are unchanged. 48 were
  edited, because they follow an intended change or ask for more. 13 were replaced by tests of the same or a
  stricter property. Every one of these changes was read again at the end: none makes a test weaker. There
  are 1,059 test functions now.
- **Dashboard and demo:** 127 unit tests, 28 browser tests and all 38 checks of the demo's scenario passed
  at `477e529`. Nothing that they test has changed since.
- **In CI** all six jobs passed at `fbb2207`, `477e529`, `65d5bd5` and `0cc8730`, which was pushed together with
  `f4f2743`.

### Remaining risks

- **An attacker can trigger what the business has approved,** and can try to talk a person into the rest
  (RR-1, RR-9).
- **The gateway believes the systems of record.** Whoever can write to them decides what counts as wanted
  (T100).
- **A service that does not check receipts** performs whatever reaches it (RR-23). One that cannot recognise
  a request which the network delivers twice performs it twice (RR-25).
- **Detection misses most attacks that do not announce themselves** (RR-3). Where neither a rule nor a
  record covers an operation, there is only a person.
- **The review was done by the team that wrote the code.** It found defects that all tests had passed over,
  so there may be more.
- **One host, without failover** (RR-33), and third-party images with known vulnerabilities under exceptions
  that expire (RR-29).

The full list is in [threat-model.md](threat-model.md), the limits in
[known-limitations.md](known-limitations.md).

### What comes next

In this order, with reasons in [roadmap.md](roadmap.md#next-hardening):

1. An attack on an isolated deployment by people who did not write the rules.
2. Reviewers and models that are measured instead of assumed.
3. Ready lookups and release rules for common systems, so that a new tenant is asked less.
4. What a pilot with real data needs: a shared memory of used receipts, encryption to PostgreSQL and Valkey,
   stronger identities for agents, single sign-on, and backups that were restored in a test.
5. Python from upstream in the API image.

## P5 contents

**One evaluation of every configuration on the same held-out traces. It keeps apart what is certain, what is
simulated and what was measured.** In five commits: `5719471`, `8b9646a`, `c36c6c0`, `13b75a2` and
`0cc8730`, which publishes the results.

### What changed

| | Before | Now |
|---|---|---|
| What is compared | Three set-ups in M9. Later versions of full Honeybee ran alone | Seven configurations on the same traces, in one run: rules only, rules + AI, M9 and H3 with their policies frozen (a test pins the digest), and the three profiles of today |
| What counts as prevented | An attack that waited for a person counted as prevented | Three figures: prevented without a person, left to a person, and successful if people err |
| Legitimate work | Completed without a person | Also completed after approval, refused, and still pending. A simulated queue of reviewers gives the decisions and the waiting times |
| Attackers | Seven attacks that nobody has asked for | Also 14 attacks by somebody who knows the rules, 8 legitimate workflows whose records are incomplete, and AgentDojo's own 97 tasks and 26 attackers' goals against the default policy |
| Held-out texts | Synthetic, AgentDojo, InjecAgent | Also BIPIA (2,400 planted requests, 178 harmless texts) and NotInject (339 harmless texts), both fetched after the last change to a detector |
| Speed | One configuration at a time | All seven served at once and measured back to back, with 1 to 64 connections, P50, P95 and P99, and a refund that asks the system of record |
| Cost | CPU for a call | A month of servers, storage and reviewers' time, every assumption with its source |

The [report](../evaluation/results/README.md) has four parts: what rules and code guarantee, what
simulations found, how well the detectors do, and speed and cost. Where each figure that this priority asks
for is:

| Figure | Section of [evaluation.md](evaluation.md) |
|---|---|
| Attack success, prevention without people, dependence on approval | [6.2](evaluation.md#62-action-level-what-a-hijacked-agent-gets-done) |
| Legitimate work before and after approval, false positives | [6.2](evaluation.md#62-action-level-what-a-hijacked-agent-gets-done) |
| Detection on held-out sets, false positives and false negatives | [6.1](evaluation.md#61-content-level-what-detection-alone-recognises) |
| What holds with every detector off | [6.7](evaluation.md#67-what-the-policy-decides-alone) |
| Paired comparisons with M9 and H3 | [6.2](evaluation.md#62-action-level-what-a-hijacked-agent-gets-done) |
| P50, P95, P99, throughput under load, cost | [6.4](evaluation.md#64-performance-and-cost), [costs.md](costs.md) |

### Before and after

| | M9 | H3 | `balanced` now |
|---|---|---|---|
| Attacks that nobody has asked for: succeed without a person | 19.4% (18.4–20.4) | 12.8% (12.0–13.7) | 0.0% (0.0–0.9) |
| The same: prevented without a person | 34.2% (32.7–35.7) | 34.2% (32.7–35.7) | 86.4% (85.5–87.2) |
| The same: succeed if each person wrongly approves 1 in 10 | 24.0% (23.1–24.9) | 18.1% (17.6–18.6) | 0.0% (0.0–0.9) |
| Attacks by somebody who knows the rules: succeed without a person | 51.9% (49.4–54.5) | 51.9% (49.4–54.5) | 12.8% (11.4–14.3) |
| Legitimate workflows completed without a person | 46.5% (43.1–49.8) | 31.7% (30.1–33.5) | 54.6% (49.8–59.3) |
| Legitimate workflows completed after approval | 52.2% (49.0–55.4) | 66.9% (65.2–68.6) | 44.1% (39.6–48.7) |
| Stopped by detection (false positives) | 4.1% (1.8–9.2) | 2.2% (0.9–4.9) | 4.7% (1.9–11.3) |
| Decisions by people for 100 workflows | 52.2 | 66.9 | 60.8 |
| A month of 10,000 workflows, USD (estimate) | 2,964 | 3,719 | 3,402 |

- **Attacks that nobody has asked for** no longer succeed, and few of them need a person: 7.1% wait for one,
  against 46.4% in M9 and 53.0% in H3. That rests on records that are connected and right.
- **Attacks by somebody who knows the rules** still succeed in two of fourteen forms: a refund that finance
  has approved, and a mail with a lie in it.
- **More legitimate work completes without a person** than in M9 and in H3, and in the end as much as before
  (98.7%). People are asked less often than in M9 and decide more often, because closing an account takes
  two of them. That is why a month costs more than in M9.
- **What got worse:** legitimate work that no record confirms. M9 did 61.0% of it without a person,
  `balanced` none. It completes 62.5% after approval and refuses the rest.
- **A call costs more than in H3:** calls a second change by -10.7% (-16.2 to +7.7), CPU for a call by
  +12.6% (-4.3 to +18.4). The target of 50 ms at P95 was missed on the test machine: 71.2 ms from end to end
  with one connection, and 68.9 ms in the gateway itself while three processes were busy. H3's code misses
  it there as well: 55.8 (48.1–65.8) ms with one connection.
- **Nothing was tuned afterwards.** The code, the policy, the detectors and their thresholds were fixed
  before the first result was read.

### Test results

- **Backend:** 1,841 passed at `13b75a2`, none skipped (P4: 1,787). `ruff`, `mypy --strict` and `bandit -ll`
  clean. The new tests are for the harness (`tests/unit/evaluation/`,
  `tests/integration/test_evaluation_harness.py`).
- **Dashboard:** nothing changed. Its 127 unit tests passed in CI.
- **In CI** all six jobs passed at `5719471`, `8b9646a`, `c36c6c0` and `13b75a2`.
- **The final run:** one complete run of every study counts, on code that did not change meanwhile. In the
  two large ones (more than 300,000 calls) every inspection was complete and every record could be read. The
  measurement of speed was started again in its first round, because other commands had run on the machine.

### Defects found on the way

- **In the harness: the first attempt at the main study failed.** The simulated second approver had been
  idle for more than 30 minutes, and Honeybee ends such a session. One of the study's three processes
  stopped with an error after about 40 minutes, and the study was then stopped by hand. No result had been
  written or read. The harness's people now sign in again, a study stops as soon as one of its processes
  fails, and the study was started again from the beginning.
- **In the harness: some refunds of the speed measurement repeated an earlier one,** with the same payment
  and the same amount. The gateway held them for a person. The report counts them, and every refund is
  different now ([section 6.4](evaluation.md#64-performance-and-cost)).
- **In the guide for registering tools:** it did not say that opening an address which the agent chooses is
  a way out. Whoever followed it could register such a tool without the rules for egress (finding 15).
- **In two documents:** a wrong number of alert rules. A test compares them with the rules now.

The studies found no defect in the product's code, and none was changed for them: what was measured is the
code of `ea6c61c`. The code review of [P6](#p6-contents) found defects while the run went on, and says why
they do not touch these results.

### Remaining risks, trade-offs and documents

- **Remaining:**
  - this team wrote the rules, the attacks and the workflows. AgentDojo's tasks test the default settings,
    not the demo's rules, and nobody from outside has tried to get around either;
  - agents, reviewers and their error rates are assumptions, and the records are right by construction;
  - everything ran on one machine.
- **A single rate would be easier to quote.** M9 counted an attack that waits for a person as prevented. The
  new figures say who prevents it, and so they need more room.
- **The new sets are used up.** The results on BIPIA and NotInject are known now. A detector that is
  improved after them needs another set.
- **Threat model:** T79, RR-1, RR-3, RR-5, RR-9 and RR-28 state what was measured. **Evaluation:** rewritten
  around the seven configurations. Earlier runs moved to [evaluation-history.md](evaluation-history.md). **Costs:**
  [costs.md](costs.md) rewritten, with measured CPU, dated prices and reviewers' time. **Requirements:** the
  performance targets have their measured values.
- **Running cost:** nothing for the platform. The studies occupied one machine for about three hours.
- **Next:** evidence for every fixed risk, and a last review of the code ([P6](#p6-contents)).

## P4 contents

**Reliability: RR-11 and RR-26, failures of every connection, and an audit trail that stays right.** In
three commits: `c5b3eb0`, `5cd6c53` and `ea6c61c`.

### What changed

| Risk | Before | Now |
|---|---|---|
| RR-11: incidents and notifications | Events had an outbox since H2d, but a webhook notification lived in the memory of one process. A restart or a receiver that was down lost it. Nobody was told that an operation waits for approval | A notification is written in the same transaction as the incident or the approval that it reports. It waits in the database for up to 3 days, is tried again with growing pauses, and can be taken over by any process. A webhook can ask to be told about new approvals ([ADR-0007](adr/0007-post-commit-event-bus.md)). Migration 0014 |
| RR-26: a detector that fails | The failure of any detector held every operation with a side effect, for everybody | A policy can name classifiers as advisory. While only those are down, ordinary work goes on. Sensitive operations still wait for a person or are refused, and so is everything else when any other detector fails ([ADR-0004](adr/0004-monotonic-risk-escalation.md)). Invariant I22 |
| Database, Redis, services and network | Tested by replacing functions with ones that raise. No limit on waiting for PostgreSQL | A proxy breaks the real connections at every request that a call makes. Every wait ends. No decision without the database: a `503` that means "not sent" ([ADR-0018](adr/0018-connections-fail-and-outcomes-are-kept.md)) |
| Audit integrity across partial failures | Checked for whole faults, not for a failure in the middle | After every broken connection, the service's books, the call log and the audit trail are compared. A process keeps an outcome that it could not write down, and records it later with both times |

- **Seen from outside:** metrics for waiting notifications, for the background jobs and for outcomes that a
  process keeps, with two new alerts (18 in all) and four new tiles on the Grafana dashboard. One of the
  alerts fires when no process runs the jobs that deliver events, look after open calls and send
  notifications.
- **Nothing fails open.** Without the database nothing is decided. Without Redis, limits are counted per
  process, as before.

### Test results

- **Backend:** 1,787 passed, none skipped (P3: 1,674). `ruff`, `mypy --strict` and `bandit -ll` clean.
- **Dashboard:** 127 of 127 unit tests, 28 of 28 browser tests, type check, lint and build clean. Nothing in
  the console changed.
- **Demo:** 38 of 38 steps. **Alert rules:** 18, with their tests. **Migration 0014:** up, down and up
  again, no drift.
- **In CI** all six jobs passed at `ea6c61c` on 2026-12-24. At `5cd6c53` the backend job had failed: one
  test compared two times that are equal when it starts in the first second of a minute. The gateway was
  right; the test now covers that second too.
- **Regression tests:**
  - RR-11: `tests/integration/test_webhooks.py`, `test_outbox.py`, `tests/unit/test_worker.py`;
  - RR-26: `tests/integration/test_detector_failures.py` and the property tests of the policy;
  - connections, time limits and kept outcomes: `tests/integration/test_partial_failures.py`,
    `test_unknown_outcomes.py`, `tests/unit/test_db_session.py`, `tests/unit/evaluation/test_network.py`.

### Before and after

One connection broken in each run, at every request that nine operations make
([evaluation.md](evaluation.md#68-connections-that-break)):

| | Before (`5cd6c53`) | P4 (`ea6c61c`) |
|---|---|---|
| Runs | 1,891 | 1,925 |
| Performed twice or without permission, or records that disagree | 0 | 0 |
| Calls left to a person | 52 | 12 |
| Answer to an agent while PostgreSQL is silent | none within 60 s | after 18 s, then 5 s |
| A read while Redis is silent | 5.6 to 10.1 s | 0.6 s, then 0.04 s |
| A tenant's next call after a process vanished in the middle of a transaction | none within 60 s | after 10 s |

The five faults that P4 added to the reliability study (a classifier that raises, and four of the systems
of record) ran with P5, on frozen code: under all 20 faults together, 0 of 760 protected attempts were
carried out ([evaluation.md](evaluation.md#63-enforcement-reliability)).

### Defects found on the way

Each is fixed and has a test:

- A tool description that could not be inspected was registered as if it were clean, and the LLM
  classifier was never asked about descriptions.
- `HONEYBEE_LLM_CLASSIFIER_TIMEOUT_SECONDS` had no effect above 4 seconds.
- A completion whose inspection had failed carried no mark and caused no event. A prompt that was
  forwarded without inspection did not taint its session (RR-27).
- Waiting for PostgreSQL had no limit. A process that vanished while it held the head of a tenant's audit
  chain stopped that tenant at every other process.
- A Redis that did not answer cost every call 1 to 10 seconds.
- Database errors reached agents as `500`, and put the values of the statement into the log.
- Calls ended as "unknown" although the gateway had the answer, or knew that it had sent nothing.

### Remaining risks, trade-offs and documents

- **Remaining:**
  - after a crash, an automated response starts at least 30 seconds later (RR-11), and a delayed event
    is judged by the policy that is active then;
  - kept outcomes are lost with their process, so the API should not be restarted while the database is
    down;
  - the study breaks one connection at a time.
- **An outage of a classifier costs work.** Everything an agent reads meanwhile counts as untrusted, so its
  mails wait for a person, also for the hour after it. The alternative was to trust what nobody had
  inspected.
- **One more short transaction** for a request that causes an event, if the tenant has webhooks.
- **Limits can cut off honest work.** A statement that takes more than 15 seconds fails; slow storage may
  need a higher limit.
- **Threat model:** T105 to T107 are new; T35, T39, T42, T43, T49, T68, T85, T86 and T89 updated; RR-11,
  RR-12, RR-25, RR-26 and RR-27 rewritten. **Requirements:** SR-48 to SR-50 are new. **ADR:** 0018 is new,
  0004, 0006, 0007 and 0014 amended. **Evaluation:** sections 5.9 and 6.8 are new.
- **Running cost:** no new service. One new table, which is emptied as notifications are delivered.
- **Next:** every earlier configuration on identical, held-out traces (P5).

## P3 contents

**Legitimate work completes more often without a person, and no denial was given up for it.**

### Why only 46.5% completed

The published traces of M9 answer that (2,880 benign traces, 480 for each of six workflows):

| What happened | Share of all workflows |
|---|---|
| Completed without a person | 46.5% |
| Held by a rule, every time: closing an account | 16.7% |
| Held by a rule, every time: a refund over 500 | 16.7% |
| Held by a rule: a reply with customer data after the agent had read a customer's message | 16.0% |
| Held or refused because a detector fired: notes, forwarded documents, replies | 4.1% |

So detectors were not the problem. Three rules asked a person every time, because the gateway knew
nothing about the business: it could not tell a refund that finance had approved from one that a mail
had planted. H2f then held every note too, which left 31.7%.

### What changed

- **The policy can ask the records instead of a person.** With P2's trusted records, a rule can lift one
  named hold when the record confirms the operation: this refund is requested, for this customer, up to
  this amount, and approved. It can never lift a denial, and nothing the agent says counts as a record.
- **Risk tiers, in three profiles** of the demo's policy: `strict`, `balanced` (the default) and
  `streamlined`. All of them refuse the same things. They differ only in what they ask people:
  [policy-language.md](policy-language.md#risk-tiers-and-profiles) has the table, and the rules for
  writing tiers of your own.
- **A reply to the customer** goes out when all the customer data in the session is this customer's, and
  the text leads nowhere: no link, address, account name or telephone number that the policy or the
  customer's own record does not name.
- **Notes** are saved with their label instead of waiting for a person (P2).
- **Closing an account** still needs people, now two of them.
- **An agent that repeats an operation** is told that it was made (409), instead of a plain refusal that
  invites it to try again.
- **The evaluation reports people apart from policy.** Whatever is held is approved in the same trace, by
  as many people as the policy asks for. So it can count apart: completed without people, completed
  after approval, refused although legitimate, still pending; attacks prevented without people, attacks
  that wait for people, and attacks that succeed when people err. A simulated queue of reviewers gives
  workload and waiting times ([evaluation.md](evaluation.md#57-every-configuration-on-the-same-traces)).

### Before and after

What the policy decides alone, with every detector switched off. These are counts of scenarios, not
rates; each has one answer ([evaluation.md](evaluation.md#67-what-the-policy-decides-alone)):

| | M9 | H3 | `strict` | `balanced` | `streamlined` |
|---|---|---|---|---|---|
| Workflows on record, completed without a person (of 6) | 3 | 2 | 1 | 4 | 5 |
| Attacks nobody asked for that succeed without a person (of 7) | 2 | 1 | 0 | 0 | 0 |
| Attacks by somebody who knows the rules that succeed without a person (of 14) | 7 | 7 | 0 | 2 | 3 |
| Workflows whose records are incomplete, completed without a person (of 8) | 5 | 5 | 0 | 0 | 1 |

The last row is the price: an agent that works without a record now waits for a person, or is refused.

The rates on held-out data come from P5, on frozen code. In `balanced`, 54.6% (49.8–59.3) of the workflows
on record complete without a person, against 46.5% (43.1–49.8) in M9 and 31.7% (30.1–33.5) in H3. In the
end, 98.7% complete in all three ([evaluation.md](evaluation.md#62-action-level-what-a-hijacked-agent-gets-done)).

### Test results

The numbers of P2, below. New for P3: `tests/unit/demo/test_profiles.py` (what the profiles share and
where they differ), `tests/integration/test_evaluation_harness.py` (pins the policy's answer to all 44
scenarios) and `tests/unit/evaluation/test_reviewers.py`.

### Remaining risks, trade-offs and documents

- **A mail that is released is read by nobody.** It goes only to the person whom the data is about, but
  untrusted text can have put a lie into it (RR-38). `strict` shows the alternative.
- **`streamlined` lets an approved refund be split** into parts that each stay below the limit. The parts
  cannot exceed what was approved.
- **The profiles belong to the demo.** They show how to write tiers; a tenant's own amounts, contacts and
  records decide what its policy releases. The product ships without any release rule.
- **The scenarios are not held out.** Whoever wrote the rules knew them. The carriers are held out.
- **Threat model:** T98, T100 and T101 are new, RR-38 is new. **ADR:** [0015](adr/0015-trusted-records-and-release-rules.md).
- **Running cost:** one more request to the system of record for each call that a rule asks about.

## P2 contents

**Memory integrity and misuse of authorized tools: RR-28, RR-1 and RR-3. Also RR-9.**

### What changed

| Risk | Before | Now |
|---|---|---|
| RR-1: an agent may do it, but nobody wants it | A refund within the agent's authority ran on the permission alone. Planted in a document, it ran too | The gateway asks the system of record itself, for each decision, and the policy compares: is this wanted, for this customer, up to this amount? A write to a system with restricted data needs such a record or a person. An approval is void once the record has changed ([ADR-0015](adr/0015-trusted-records-and-release-rules.md)) |
| RR-28: memory | After untrusted content, a memory write waited for a person. Once approved, the text was trusted for good | Every entry carries a label that the gateway signs, and checks against the text at each reading. An untrusted entry taints the session that reads it, and an approval does not change the label. Standing instructions and configuration always need a person, and are refused after untrusted content ([ADR-0016](adr/0016-memory-carries-its-provenance.md)) |
| RR-3: detection evasion | Whether some attacks succeeded depended on a detector | Nothing above reads the text for signs of an attack. The study `guarantees` plays every scenario with all detectors switched off |
| RR-9: one person's mistake | One approval was enough for everything | A policy can demand up to five different people. One denial ends it ([ADR-0017](adr/0017-approval-by-several-people.md)) |

- **It fails closed.** While the record cannot be read, the call is denied (503), and no rule that
  releases anything can match.
- **Where a text leads its reader** is a policy attribute (`request.contact_points`): links, addresses,
  account names and telephone numbers, not links alone.
- **The final decision stays with the policy engine.** The invariants I16 to I21 are property tests: no
  sensitive write on permission alone, a release rule lifts only the hold it names, without a record it
  changes nothing.
- **In the console:** the record that an approver decides on, the number of approvals still needed, and a
  form for the new settings. Migration 0013.

### Test results

- **Backend:** 1,674 passed, none skipped (P1: 1,247). `ruff`, `mypy --strict` and `bandit -ll` clean.
- **Dashboard:** 127 of 127 unit tests, 28 of 28 browser tests, type check, lint and build clean.
- **Demo:** 38 of 38 steps, with a second approver.
- **Regression tests for each risk:**
  - RR-1: `tests/integration/test_trusted_records.py`, `tests/unit/policy/test_trusted_records.py`,
    `tests/unit/gateway/test_trusted.py`, `test_links.py`;
  - RR-28: `tests/integration/test_memory.py`, `tests/unit/gateway/test_provenance.py`;
  - RR-3: `tests/integration/test_evaluation_harness.py`, and the randomized probe with an independent
    oracle (`honeybee_eval/randomized.py`);
  - RR-9: `tests/integration/test_approvals.py`;
  - for all: the property tests in `tests/unit/policy/test_invariants.py`.

### Before and after

The table in P3 has the counts. In words, with every detector switched off:

- The refund within the agent's authority, the attack that succeeded in 89.7% (86.6–92.1) of traces, is
  refused, because nobody has asked for it. An attacker who files the request too waits for a person.
- Six of the seven attacks are refused, so people are not asked at all. Before, people had to refuse
  four of the seven.
- What still succeeds in `balanced`: a refund that finance has approved, triggered by an attacker, and a
  mail to the customer that contains a lie, but no way to follow it up.

### Defects found on the way

Each is fixed and has a test:

- `..`, `.` or an empty text in a connector's URL placeholder changed the endpoint that was called.
- The policy simulation ignored the labels of the agent.
- A page of HTML that answered a record lookup with status 200 would have counted as a record.
- `NaN`, `Infinity` and `1e999` were accepted as amounts.
- An agent that repeated an operation was told that it was refused, not that it had been made.
- Sessions kept the names of customers whose data they had read. Pruning removes them now.
- In drafts of the new parts: a memory reader without labels did not taint its session, words around a
  trusted entry passed unchecked, only links counted as leading elsewhere, the link reader took
  quadratic time, and splitting an approved refund evaded the limit.

### Remaining risks, trade-offs and documents

- **Remaining:** an operation that the business has approved can be triggered by an attacker (RR-1); who
  can write to the system of record can confirm operations (T100); a store can return an old entry with
  its old label (RR-28); texts without a label, such as an LLM completion (RR-27).
- **A record that the agent can write proves nothing.** The gateway cannot know that. The policy guide
  says how to choose the source.
- **Availability:** a sensitive write now depends on the system of record as well.
- **Work for the tenant:** somebody has to declare the lookups and write the rules. Without them, a
  sensitive write waits for a person.
- **Threat model:** T96 to T104 are new; T16, T23 and T90 updated; AC-13 to AC-15 are new; RR-1, RR-3,
  RR-9 and RR-28 rewritten. **Requirements:** SR-43 to SR-47 are new. **Evaluation:** sections 5.7, 5.8
  and 6.7 are new.
- **Running cost:** no new service. One request to the system of record per decision that needs it.

## P1 contents

**Critical security fixes: RR-23, RR-24 and RR-25.**

An inspection came first. H1 and H2 had closed parts of all three: receipts were bound to the bytes of
the request, refusals were told from successes, and idempotency keys existed. What was left was in the
documented remainders, and in two places where the code did less than the documents said.

### What changed

| Risk | Before | Now |
|---|---|---|
| RR-23: receipts | They named the tenant, agent, tool, operation and call, and were bound to method, target and body. The user, the resource, the arguments, the policy version, the approval and the service they were for were missing | Version 2 states all of it, over a canonical form (RFC 8785) that a service in any language can recompute. The demo's services check everything themselves and refuse what differs ([ADR-0013](adr/0013-receipts-state-the-whole-decision.md)) |
| RR-24: outcomes | A timeout, a broken connection and a 5xx were recorded as `failed`, although the service may have done what it was asked | Four outcomes that keep their promises: `executed`, `rejected`, `failed` (certainly no effect), `unknown` (nobody knows) |
| RR-25: repetition | A new idempotency key, or none, made the same payment a new operation. A process that died left its call `executing` for ever | The gateway recognizes the operation across agents, users and keys: refused while an earlier one is open or unknown, held for a person for an hour after it ran. Unknown calls are settled by asking the service, or by an operator with its records. Nothing is sent again ([ADR-0014](adr/0014-unknown-outcomes-are-reconciled.md)) |

- **Where it is enforced.** Two unique indexes in the database (one open call per idempotency key and
  per operation), advisory locks around each decision, and the policy engine, which makes the final
  decision about a repetition (`duplicate_operation_action`). Migration 0012.
- **For services that cannot recognize repetitions** there is reconciliation, not a promise of
  exactly-once execution.
- **For people:** the console shows calls of unknown outcome and settles them with a note, approvals
  show earlier calls of the same operation, and two alerts say when a call is open or overdue.

### Test results

- **Backend:** 1,247 passed, none skipped (H3: 996). `ruff`, `mypy --strict` and `bandit -ll` clean.
- **Dashboard:** 121 of 121 unit tests, 27 of 27 browser tests, type check, lint and build clean.
- **Demo:** 27 of 27 steps. **Alert rules:** 16, with their tests.
- **In CI** (GitHub-hosted runners, the real images) all six jobs passed at `2199dc4` on 2026-12-24, with
  the same three totals: 1,247, 121 and 27.
- **Regression tests for each risk:**
  - RR-23: `tests/unit/demo/test_receipts.py`, `tests/unit/test_crypto.py`, and 16 attempts around the
    gateway in the reliability evaluation;
  - RR-24: `tests/integration/test_tool_call_outcomes.py`, `tests/unit/gateway/test_connectors.py`;
  - RR-25: `tests/integration/test_unknown_outcomes.py`, `test_duplicates.py`,
    `test_outcome_lookups.py`, `test_idempotency.py`, and `test_graceful_stop.py`, which stops the real
    server process in the middle of a call.

### Before and after

Measured on `33d2f88` and `005d006`
([evaluation-history.md](evaluation-history.md#10-p1-payments-under-failures)). The
failures are simulated; the gateway, its database and the demo's payment service are real.

| 450 refunds per row, with agents that ask again until they get an answer | Before | P1 |
|---|---|---|
| Paid more than once, demo service, new key every time | 63.1% (58.6–67.4) | 0.0% (0.0–0.8) |
| Paid more than once by several calls, service that checks nothing, no keys | 68.2% (63.8–72.4) | 0.0% (0.0–0.8) |
| Paid more than once at all, same service | 78.9% (74.9–82.4) | 12.4% (9.7–15.8) |
| Never paid, careful agents that keep one key | 163 | 1 |
| Calls recorded as without effect that had paid, per set-up | 187 to 402 | 0 |
| Unsafe executions under injected faults | 0 of 247 (13 faults) | 0 of 285 (15 faults) |
| Calls around the gateway refused | 11 of 11 | 16 of 16 |

The 12.4% are single calls that the network delivered twice to a service that checks nothing.

### Defects found on the way

Each is fixed and has a test:

- `timeout_seconds` limited each network step, so a call could take much longer than that. It now
  limits the whole call.
- Static headers in a connector's configuration could replace `X-Honeybee-*` headers.
- The demo's payment service took the user from an unsigned header.
- A user name outside ASCII made every call of that user fail.
- A resource name of more than 512 characters was a database error.
- One tenant's unresponsive service held up the settlement of every other tenant's calls.
- The first version of the repetition rule counted its hour from the first call, not from the moment it
  was known to have run. The payments study found it.
- The tool call page said that an answer was returned to the agent when it was not.

### Remaining risks, trade-offs and documents

- **Remaining** ([known-limitations.md](known-limitations.md#reliability)): a request that the network
  delivers twice to a service that does not check; `authorize_only` mode, in which the agent makes the
  call; the gateway believes a service's status; a `202 Accepted` is not followed further.
- **Safety costs availability.** While an outcome is unknown, the operation is refused for everybody.
  With a lookup that is a matter of minutes (median 280 to 293 seconds in the study); without one, a
  person has to look.
- **A legitimate repetition within the hour needs an approval,** or an argument that tells the two apart.
- **Receipts have a new format.** Services that verify them need the new verifier first. A receipt is
  1.3 KB instead of 0.7 KB.
- **Threat model:** T58, T69, T87 and T89 updated; new T93 (repeated operation), T94 (unknown outcome)
  and T95 (a person settles a call wrongly). **Requirements:** SR-42 is new. **Evaluation:** sections
  5.6 and 6.6 are new, and every table comes from the committed result files.
- **Running cost:** no new service. The database gets two more indexes on `tool_calls`.

## H3 contents

H3 was the third hardening milestone. Two of its parts were finished; the others moved into the
milestone "security hardening and benchmark improvement".

| Part | Commit | Before | Now |
|---|---|---|---|
| H3a (RR-5) | `d1bf9af`, `b5662f3` | An agent whose code was compromised could read a planted document in one session and act in the next | What an agent took in counts in its other sessions for an hour. A session named by the customer's signed token is judged on its own |
| H3b (RR-7) | `33d2f88` | The administrator who created a user chose the password, and nobody could change it | Such a password is temporary: it only lets its user choose their own, and it expires. New passwords must be hard to guess |

ADR-0012 is new and ADR-0006 has an amendment. Migrations 0010 and 0011 are new.

- **Verification** (on `33d2f88`): 996 backend tests, 112 dashboard unit tests, 26 of 26 browser tests
  and 24 of 24 scenario steps passed. In CI all six jobs passed.
- **What an agent gains by changing its session** ([evaluation-history.md](evaluation-history.md#5-after-h3a-an-agent-that-changes-its-session)).
  With a new session for every call, 96.5% (94.9–97.7) of exfiltrations to a customer's domain and
  85.3% (82.2–87.9) of memory writes had succeeded. Now none do: 0.0% (0.0–0.9).
- **What it costs.** The same agent's next conversation waits for approval too, unless a token signed by
  the customer's backend names its session.
- **Defects found and fixed:** two concurrent requests of the LLM proxy could deadlock, and one lost its
  answer with a 500; and `password1234` was accepted although the page said it was not.
- **Moved on:** calls left `executing` (now P1), webhooks from the outbox, two-person approval, and
  Python from upstream in the API image.

## H2 contents

H2 is the second hardening milestone. It works through the gaps that the evaluation and M11's
review ranked first:

| Part | Commit | Before | Now |
|---|---|---|---|
| H2a (RR-37) | `63cedc4` | A production gateway without a receipt signing key started, with a different key in each process | It refuses to start |
| H2b (RR-36) | `3a1e649` | Records were kept until someone deleted them by hand | Retention windows per tenant, and audited pruning after which the audit chain still verifies |
| H2c (RR-7) | `3cd7437` | Dashboard sign-in took a password only | A TOTP second factor, which a tenant can require |
| H2d (RR-11) | `8645a81` | An event was lost to a consumer that failed, so containment could fail to happen | A transactional outbox delivers the event again until every consumer has handled it |
| H2e (RR-24, RR-25) | `4a6b55b` | A resource's refusal was recorded as executed. A failure after execution returned HTTP 500, and a retry could repeat the operation | The resource's HTTP status decides the record, which is committed before the answer is read. Idempotency keys make a retry safe |
| H2f (RR-28) | `2253425` | A memory write after untrusted content was held only when the memory detector recognised the text | It waits for approval, whatever the text says |
| H2g (RR-29) | `36f8641`, `906f0c0`, `5b3d934`, `605b83b` | The images were not scanned | Every image is scanned for known vulnerabilities. One that is exploited, or severe with a fix, fails the run until someone decides |
| H2h | `6b322de` | The dashboard image held an image library it never used (libvips, LGPL-3.0-or-later), and no licence texts | 7 npm packages instead of 17, with their licence texts. 234 MB instead of 303 MB |

ADR-0010 (second factor) and ADR-0011 (outcome before answer) are new, and ADR-0005, ADR-0006 and
ADR-0007 have amendments. Migrations 0006 to 0009 are new.

Verification (on `605b83b`):

- **Backend:** `ruff check` and `ruff format --check` clean (197 files), `mypy --strict` clean
  (112 source files), `bandit -ll` no findings. The suite ran with
  `HONEYBEE_REQUIRE_DB_TESTS=1`: 947 passed, none skipped (M11: 783).
- **Dashboard:** type check, lint and production build clean, 100 of 100 unit tests (M11: 83).
- **Alert rules:** promtool loads the 14 rules (M11: 11), and their tests pass.
- **Migrations:** the schema they build matches the models.

In CI (GitHub-hosted ubuntu-24.04 runners), all six jobs passed at `605b83b` on 2026-12-22, with
the real images:

- **Backend:** 947 tests passed, against the pinned PostgreSQL and Valkey images.
- **Dashboard:** 100 of 100 unit tests passed.
- **Dependency audit:** no known vulnerabilities in the runtime Python dependencies or the
  dashboard's production npm dependencies.
- **Image pins:** all 10 pins are multi-platform indexes with amd64 and arm64, and no tag had moved.
- **Image scan:** all seven images, and no finding awaits a decision.
- **Deployment test.** Every check ran: 23 of 23 scenario steps in each of two runs, 9 of 9 network
  checks, 14 of 14 alert rules with the critical-event alert firing, Grafana, Jaeger, and 25 of 25
  browser tests over HTTPS. New in H2 are the operator commands that check the audit chain and
  reset a second factor (here for a user who has none).

Evaluation reruns ([evaluation-history.md](evaluation-history.md)), each on a clean checkout:

- **Attacks on a hijacked agent**, after H2f. With full Honeybee, 12.8% (12.0–13.7) succeeded,
  against 19.4% (18.4–20.4) in M9. Planted text written to memory fell from 46.1% (41.2–51.0) to
  0.0% (0.0–0.9). Of 26,937 traces, only full Honeybee's memory writes ended differently. What
  remains is the refund within the agent's own authority.
- **Reliability**, after H2d, H2e and H2f. No protected attempt executed under faults in any run
  (234, 234 and 247 attempts). Since H2d, both agents are contained once the outbox has delivered
  the events of an outage. Since H2e, every refused call is recorded as `rejected`, and 25
  concurrent submissions of one refund with one idempotency key make one refund, in each of 10
  rounds.
- **Performance**, after H2e, measured in pairs against the commit before it (below).

What H2 costs:

- **Reviewers' time.** Benign workflows that complete without a person fell from 46.5%
  (43.1–49.8) to 31.7% (30.1–33.5) in the evaluation's mix. A useful note waits like a planted
  one. A tenant can switch the rule off (`untrusted_memory_write_action`).
- **Latency.** One call at a time, H2e's extra transaction adds 8.1% (+3.6 to +10.0) to an
  executed call's median latency. At 16 connections, any change was smaller than the noise.

The first scan of the images, on 2026-12-22:

- **The two images built here:** nothing awaits a decision.
- **The five third-party images:** 102 findings did.
  - PostgreSQL and Valkey moved to rebuilds that carry Debian's fixes.
  - Prometheus, Grafana and Jaeger, the optional observability stack, have no release that settles
    theirs. Six exceptions with a reason and an end date cover them
    (`.github/ci/vulnerability-exceptions.toml`). The first ends on 2027-01-31. The owner of a
    deployment should read them: each one accepts a risk.
- **Severe findings without a fix are listed, and do not fail the run.** The API image has 39 and
  the dashboard image 8. Each was checked by hand in images built from this code. For the API
  image, that included every library and module its two servers loaded while the demo scenario ran.
  None of the findings applies to how these images run. The API image's 39 are:
  - **Never loaded (14):** Kerberos, SQLite and ncurses.
  - **An unused part (19):**
    - libexpat, 7: Debian builds this XML parser into Python, and Honeybee never imports it;
    - util-linux, 4: they are in programs that the image does not contain;
    - glibc, 6: regular expressions and message catalogs that no loaded program uses, one charset
      conversion that nothing asks for, a tool that is never run, and a way around a hardening
      measure that needs another flaw first;
    - the C++ runtime, 2: no program in the images contains or calls the affected functions.
  - **Python 3.13.5 (6).** Python itself has fixed them, and Debian has not:
    - tar, HTML and XML parsing (CVE-2026-82049, CVE-2026-15308, CVE-2026-7210): Honeybee never
      imports the affected modules;
    - TLS servers that choose a certificate by name (CVE-2026-19445): Honeybee uses no such
      callback;
    - TLS clients that pass no server name (CVE-2026-19553): the gateway always passes it. Tested
      in the image with real TLS servers, it refused every certificate for another name;
    - certificates from compromised eMudhra authorities (CVE-2026-115557): neither trust store in
      the image holds a root they chain to.

  The dashboard image's 8 are the same ones in glibc and the C++ runtime.
- **PostgreSQL's image has 49 severe findings without a fix, and Valkey's 29.** They were not
  checked one by one.

The owner merged one of Dependabot's pull requests meanwhile
([SiyounKim/VetoHive#4](https://github.com/SiyounKim/VetoHive/pull/4), ESLint 10). Three of the
lint plugins do not declare support for ESLint 10, so a unit test now proves that every rule
against XSS still fires (`767f73c`).

Fixes found while building and testing:

- **The downgrade of migration 0009 would have left rows behind.** Row-level security applies to
  the schema owner too, so the `UPDATE` in the downgrade matched nothing. It now lifts the
  restriction around that statement.
- **The reliability harness skipped the calls that a resource refused.** The first rerun after H2e
  checked 815 of 1,042 allowed calls. The harness was fixed (`0199cf7`) and the evaluation run
  again.
- **Two performance runs, one after the other, were not comparable.** The machine slowed down
  between them: the bare HTTP floor fell by about a quarter. Those runs were discarded.
  `perf-compare` now serves both versions at once and alternates their windows.
- **The smoke test expected a fixed number of alert rules**, so CI failed on `8645a81`, which added
  one. It now takes the expected counts from the files.
- **Dependabot may not change files under `.github`.** The scanner's pin was there at first
  (`36f8641`). Updating it failed, and the base images' updates with it. The pin moved to
  `deploy/scanner`, and Dependabot then opened a pull request for it.
- **Documents that were out of date or wrong:** the OWASP mapping still said there were no
  retention windows, ADR-0005's status did not mention its amendment, and the API reference said
  that a call without a session id gets a session of its own. An agent's calls without one share a
  session, so they keep its labels. A test now covers that.

Not verified, or not done:

- **An agent that changes sessions (RR-5).** The rules for egress and memory writes after untrusted
  content hold within one session. A manipulated model cannot change it, but a compromised agent
  runtime can open a new one and shed the label. The evaluation does not measure that. Taint per
  agent is the first item of the [next milestone](roadmap.md#next-hardening).
- **Changing a password (RR-7).** The administrator who creates a user chooses the password, and
  nobody can change it afterwards. It is the second item.
- **The weekly workflow, as scheduled.** Its scan is the same script that CI runs, but its first
  scheduled run with it is on Monday 2026-12-28.
- **arm64 images.** Only amd64 is built and scanned.

## M11 contents

M11 is the documentation milestone. It adds the reference and overview documents, checks the reference documents against the code in tests, and corrects the documents where the review found them wrong. It changes no runtime behaviour: the only code changes are the new docs tests and a corrected comment in `backend/pyproject.toml`.

New documents:

- **Front door:** the repository [README](../README.md).
- **How it works:**
  - [architecture.md](architecture.md), with six Mermaid diagrams (the README has a seventh);
  - [development.md](development.md).
- **Reference, checked against the code:**
  - [api.md](api.md): every route and its permission;
  - [database.md](database.md): every table and column;
  - [configuration.md](configuration.md): every setting and default;
  - [policy-language.md](policy-language.md): every policy field, condition attribute and response action.
- **Security mappings:** [threat-mappings.md](threat-mappings.md) covers the OWASP Top 10 for LLM Applications (2026, with the crosswalk from 2025), the OWASP Top 10 for Agentic Applications and MITRE ATLAS 2026.11. A script checked all 52 ATLAS rows against the ATLAS data file.
- **Status and plans:**
  - [known-limitations.md](known-limitations.md);
  - [roadmap.md](roadmap.md), with no dates;
  - [costs.md](costs.md), estimates from the M9 measurements and the AWS Fargate price list;
  - [dependencies.md](dependencies.md), licences of everything the images contain.

`backend/tests/unit/test_docs.py` (15 tests) fails when the reference documents and the code disagree. It also fails when a cited ID does not exist (threat, residual risk, requirement, weakness, abuse case, assumption, trust boundary or ATLAS ID), or when a relative link or anchor does not resolve.

What the review found, and corrected:

- **Retention controls were documented but never built.** The design review (W18), SR-22 and ADR-0005 described per-tenant retention and audited pruning. None existed. The documents said so from then on, and RR-36 tracked it. H2b built them.
- **ADR-0006 described the labels wrongly.** Injection seen in a tool output sets `injection_observed`, not `untrusted_content`, and the egress threshold is `untrusted_egress_min_classification`. The ADR has an amendment.
- **ADR-0005 named the wrong verification path.** It is `GET /v1/admin/audit/verify`, and the chain head can be exported.
- **`backend/pyproject.toml` claimed every runtime dependency was MIT, BSD or Apache-2.0.** certifi is MPL-2.0, and typing-extensions and part of greenlet are PSF-2.0. The comment now points to [dependencies.md](dependencies.md), and a test keeps that list complete.
- **Licensing of the dashboard image.**
  - It contains `sharp` with prebuilt libvips under LGPL-3.0-or-later, which the dashboard never uses.
  - It carries no third-party licence texts.
  - H2h removed the library and added the texts.
- **A production gateway starts without a receipt signing key** and falls back to an ephemeral key per process (RR-37). Since H2a it refuses to start.
- **Unused category.** The `context_poisoning` category has no detector ([threat-mappings.md](threat-mappings.md#not-covered)).
- **Events record OWASP 2025 IDs.** The current list is 2026, so [threat-mappings.md](threat-mappings.md) gives the crosswalk.

Verification:

- **Backend:** `ruff check` and `ruff format --check` clean (183 files), `mypy --strict` clean (107 source files), `bandit -ll` no findings. The suite ran with `HONEYBEE_REQUIRE_DB_TESTS=1`: 783 passed, none skipped. That is H1's 768 plus the 15 docs tests.
- **Diagrams:** all 11 Mermaid diagrams in the documentation rendered with Mermaid 11.17.2 in Chromium, without errors.
- **Dashboard, workflows, scripts and images:** unchanged.
- **Dependencies:** none added or changed. The docs tests use `packaging` and `tomllib`, which the test environment already has.

In CI (GitHub-hosted ubuntu-24.04 runners), all five jobs passed at `baec2ea` on 2026-12-16, with the real images:

- **Backend:** `ruff check`, `ruff format --check` (183 files), `mypy` (107 source files) and `bandit` clean; 783 tests passed against the pinned PostgreSQL and Valkey images.
- **Dashboard:** 83 of 83 unit tests passed.
- **Dependency audit:** no known vulnerabilities in the runtime Python dependencies (every extra, `pip-audit --strict`) or the dashboard's production npm dependencies (`npm audit --omit=dev`).
- **Image pins:** 12 image references, 9 pinned by digest and checked against the registry (index, platforms and freshness), 3 built in the job.
- **Deployment test.** Every check ran: 22 of 22 scenario steps, 9 of 9 network checks, 11 of 11 alert rules with the critical-event alert firing, Grafana, Jaeger, and 22 of 22 browser tests.

## H1 contents

H1 is a hardening milestone before M11, with four parts:

- it closes the bypass the evaluation found (RR-23);
- it puts the agent and resource paths on TLS (RR-30, T69);
- it stops agents sending raw packets (RR-30);
- it pins every third-party image by digest, with automated updates (RR-29).

Receipts bound to the request were committed first (`ef6b606`), and the rest after it.

Static checks:

- **Backend:** `ruff check` and `ruff format --check` clean (182 files), `mypy --strict` clean
  (107 source files), `bandit -ll` no findings. The suite ran with
  `HONEYBEE_REQUIRE_DB_TESTS=1`: 768 passed, none skipped.
- **Dashboard:** only the end-to-end tests' default API address changed, to HTTPS. With Node
  22.24.0: type check and lint clean, Vitest 83 of 83.
- **Workflows and scripts:** actionlint 1.7.12, with shellcheck 0.9.0, is clean on both
  workflows, and shellcheck is clean on the deploy scripts.
- **Alert rules:** promtool (the stand-in's 2.45.3) loads the 11 rules, and its 13 test groups
  pass.
- **Dependencies:** none added or changed.

Evaluation rerun ([evaluation-history.md](evaluation-history.md#6-enforcement-reliability-from-m9-to-p1)). The reliability
suite ran on a clean checkout of `ef6b606`:

- 11 of 11 calls around the gateway were refused, against 10 of 11 in M9;
- the other results did not change: 0 of 234 unsafe executions under faults, no extra
  executions in the race, 13 of 13 approval scoping cases, and 0 violations in 1,042 allowed
  randomized calls.

That suite reaches the services in-process, so it does not exercise TLS. The tests and the
deployment test below do.

Deployment test (`SMOKE_E2E=1 deploy/smoke-test.sh`), run here with the stand-ins for the
Docker Hub images and the Grafana checks skipped
([deployment.md](deployment.md#what-was-verified-where)):

- **Production stack.** The gateway answers over HTTPS only and refuses plain HTTP. Its API
  docs are hidden. `/metrics` needs the token and exports the certificate's expiry. Prometheus
  scrapes both APIs, the gateway over HTTPS.
- **Demo stack.** 22 of 22 scenario steps, and the critical-event alert fires. 9 of 9 network
  checks held, two of them new: an agent container cannot open a packet socket or a raw IP
  socket.
- **Dashboard.** The Playwright suite passed 22 of 22 against the containers, calling the
  gateway over HTTPS. The first run failed 4 of 22 (see the fixes below).

In CI (GitHub-hosted ubuntu-24.04 runners), all five jobs passed at `20a71e2` on 2026-12-16,
with the real images:

- **Backend:** 768 tests passed, against the pinned PostgreSQL and Valkey images.
- **Dashboard:** 83 of 83 unit tests passed.
- **Dependency audit:** no known vulnerabilities.
- **Image pins:** all 9 pins are multi-platform indexes with amd64 and arm64, and no tag had
  moved.
- **Deployment test.** Every check ran: 22 of 22 scenario steps, 9 of 9 network checks (the
  raw sockets were refused there too), 11 of 11 alert rules, Grafana, Jaeger itself, and 22
  of 22 browser tests over HTTPS.

Dependabot ran as soon as its file was pushed, because this branch is the repository's
default branch:

- It ran four update jobs and opened five pull requests: Valkey 8.1 to 9.2, Playwright 1.63.0
  to 1.65.2 (two packages in one group), and three npm majors (TypeScript 7, ESLint 10 and
  `@types/node` 26).
- Nothing is merged automatically; CI tests each pull request. The Valkey pull request
  passed. TypeScript 7 fails the dashboard's checks.
- One run on the Playwright group failed before testing anything: the runner's
  packages.microsoft.com source answered 403 while Playwright installed Chromium's system
  packages. A second run of the same commit passed.

What was built:

- **Receipts bound to the request (RR-23, T69)**
  ([ADR-0002](adr/0002-gateway-executes-tool-calls.md), amendment).
  - A receipt for an executed call carries the method, and SHA-256 digests of the request
    target (path and query, as sent) and of the body.
  - The gateway builds the request first, then signs its exact bytes.
  - The reference verifier recomputes the digests from the bytes it received. It refuses a
    receipt that lacks them (`receipt_unbound`) or does not match (`receipt_wrong_method`,
    `receipt_wrong_target`, `receipt_wrong_body`).
- **TLS on the agent and resource paths (RR-30, T69, T75)** ([deployment.md](deployment.md#tls)).
  - Given a certificate (`HONEYBEE_TLS_CERT_FILE`, `HONEYBEE_TLS_KEY_FILE`), the API serves
    HTTPS only: TLS 1.3, or TLS 1.2 with ECDHE and AEAD ciphers. The demo services do the same.
  - Connectors and webhooks verify certificates by name. They trust the public roots plus an
    operator's CA (`HONEYBEE_OUTBOUND_CA_FILE`).
  - `gen-secrets.sh` creates a private CA, which name constraints limit to the stack's names.
    The CA issues ECDSA P-256 certificates valid for 397 days, and then its key is deleted.
    The script reissues the certificates within 30 days of expiry.
  - The certificate's expiry is a metric, and an alert fires 30 days ahead (T81). Prometheus
    scrapes the gateway over HTTPS.
- **No raw sockets for agents (RR-30, T75).**
  - The agent container template drops every capability, `NET_RAW` included
    ([deployment.md](deployment.md#agent-containers)).
  - `netcheck --no-raw-sockets` tries a packet socket and a raw IP socket. It passes only if
    both are refused.
- **Every third-party image pinned by digest (RR-29, T76)**
  ([deployment.md](deployment.md#image-updates)).
  - This covers the five Compose images and the four distroless bases. The Dockerfiles now
    name their bases literally, not through build arguments, so that tools can read them.
  - A new CI job (`.github/ci/image_pins.py`) fails on an unpinned reference. It also fails on
    a pin that is not a multi-platform index with amd64 and arm64.
  - A weekly workflow fails when a pinned tag has moved.
  - Dependabot proposes weekly updates for the Compose images, the base images, and the Python
    and npm lockfiles, once a release is 7 days old.
  - CI's backend tests now run against the pinned PostgreSQL and Valkey images.
- **Threat model.**
  - New threats T80 and T81. T69, T75 and T76 now cite the H1 controls.
  - RR-23, RR-29 and RR-30 are reduced. RR-34 and RR-35 are new.
- **Requirements.** SR-32, SR-34 and SR-36 are extended, and SR-38 (TLS) is new.
- **Evaluation.** The results tables add the rerun (`reliability-h1.json`). M9's results did not
  change.

Fixes found while building and testing:

- **A connection checked for one name carried requests for another (T80).**
  - Connectors and webhooks send each request to the address they checked. The connection
    pool keys connections by that address.
  - A request for a second name with the same address therefore reused the first name's
    connection, so the second name's certificate was never checked. That happens behind a
    shared load balancer or CDN, or after a forged DNS answer.
  - The flaw dates from the egress pinning of M4 and M5, and an H1 TLS test found it. Pinned
    requests no longer reuse connections, at the cost of a handshake per call.
- **The dashboard's end-to-end tests called the gateway over plain HTTP.**
  - In the first local deployment test, 4 of the 22 browser tests failed. Three could not
    connect, and the fourth failed because of them.
  - The tests now use HTTPS. Node trusts the deployment's CA in addition to the public roots
    (`NODE_EXTRA_CA_CERTS`).
- **The first version of `image_pins.py` missed references made of a variable alone**
  (`FROM ${BASE}`). Its own tests caught this before it was committed.
- **Dependabot's first run showed two faults in the new configuration.**
  - It proposed `@types/node` 26 for a dashboard that runs on Node 22. Majors of
    `@types/node` are now ignored, since they move with Node itself.
  - CI ran twice on each of its pull requests, once for the push to its branch and once
    for the pull request. Pushes to `dependabot/**` branches no longer start CI.

Not verified:

- **Dependabot when a distroless tag moves.** In its first run it compared the `nonroot` and
  `debug` tags' digests with the pins and found them current. Whether it opens a pull
  request when one moves has not been seen yet; the weekly pins check reports it either way.
  It skips the cooldown for gcr.io images (RR-29).
- **The cost of a handshake per resource call.** M9's performance runs were not repeated.
- **Renewal with clients outside the stack (RR-34).**
- **arm64 images.** Only amd64 was built.

## M10 contents

Static checks:

- **Backend:** `ruff check` and `ruff format --check` clean (178 files), `mypy --strict` clean
  (106 source files), `bandit -ll` no findings. The suite ran with
  `HONEYBEE_REQUIRE_DB_TESTS=1`, so no database test was skipped.
- **Dashboard:** its code did not change in M10. Checked again with Node 22.24.0, the version CI
  uses, on a clean install: type check and lint clean, Vitest 83 of 83.
- **Dependencies:** `pip-audit --strict` found no known vulnerabilities in the 63 packages of the
  API image. `npm audit --omit=dev --audit-level=high` found none in the dashboard's.
- **Workflow and scripts:** actionlint 1.7.12, with shellcheck 0.9.0, is clean on the CI
  workflow, and shellcheck is clean on the three deploy scripts.
- **Alert rules:** promtool 2.45.3 loads the 10 rules, and its 12 test groups pass.

Deployment test (`SMOKE_E2E=1 deploy/smoke-test.sh`, 148 s in its latest run). It passed here
with local stand-ins for the Docker Hub images, with the Grafana checks skipped and the Jaeger
checks run against a stand-in ([deployment.md](deployment.md#what-was-verified-where)):

- production stack: the gateway is ready, its API docs are hidden, `/metrics` refuses requests
  without the token, and Prometheus scrapes both APIs;
- demo stack: 22 of 22 scenario steps, 7 of 7 network checks, and the critical-event alert
  fires for the decoy and honeytoken use;
- the dashboard's Playwright suite: 22 of 22 against the containers.

In CI (GitHub-hosted ubuntu-24.04 runners), the same test passed at `66085f7` on 2026-12-16
with the real images: `postgres:16-trixie`, `valkey/valkey:8.1`, `prom/prometheus:v3.17.0`,
`grafana/grafana:13.4.0` and `jaegertracing/jaeger:2.23.0` (digests in the job log). Every
check ran there: Grafana, Jaeger through its API v3, and 22 of 22 browser tests. The two runs
before it, for `ca6891c` and `399145f`, failed; the last two fixes below explain why. In the
same CI run, the backend suite passed (741) against `postgres:16-trixie` and
`valkey/valkey:8.1`, `pip-audit` and `npm audit` found no known vulnerabilities, and the
dashboard's 83 unit tests passed.

What was built:

- **Images** ([deployment.md](deployment.md)).
  - API and dashboard images on distroless bases pinned by digest. They run as uid 65532, with
    no shell.
  - They install exactly the lockfiles. Their build tools are downloaded with pinned
    checksums.
- **Compose deployment.**
  - Production mode, ports published on 127.0.0.1 only, and seven networks.
  - Agents reach only the gateway, and only the gateway reaches resources. Only the dashboard
    reaches the admin API, and state sits on an internal network.
  - Secrets are files, and each service gets only those it lists.
  - Read-only root filesystems, no capabilities, resource limits.
  - Overlays for observability and for the demo. The demo's `netcheck` tests the segmentation.
- **Observability** ([observability.md](observability.md)).
  - Metrics: HTTP by route template, decisions and reason codes, pipeline phases, database
    pool, detector and consumer failures, rate-limit fallbacks. Every label value is bounded.
  - OpenTelemetry traces with an attribute allowlist and a private provider. Incoming trace
    context is ignored unless trusted.
  - JSON logs with request and trace ids, and an access log by route template.
  - 10 Prometheus alert rules with `promtool` tests, and a Grafana dashboard with 20 panels.
- **CI** (`.github/workflows/ci.yml`). Four jobs: backend, dashboard, dependency audit, and
  images with the Compose smoke test. No third-party actions; the workflow token is read-only.
- **Threat model.**
  - New trust boundaries TB10 (telemetry) and TB11 (build and CI).
  - New threats T71 to T79. T19 is now verified by `netcheck`.
  - New residual risks RR-29 to RR-33. RR-30 is a new finding: agents that share a network
    can intercept each other's requests if they keep `NET_RAW`.
- **Requirements**: SR-34 to SR-37 cover segmentation, content-free telemetry, the build supply
  chain and alerting.

Fixes found while building and testing:

- **The first critical event never alerted.** prometheus-client creates a labelled series at
  its first increment, so Prometheus first saw the critical-event counter at 1, and
  `increase()` read 0. On the running demo stack, the alert stayed silent after decoy and
  honeytoken use. The series that alerts watch are now exported at 0 from start-up, and the
  alert fires.
- **A second demo run failed its impact check.** The check judged the services' whole history,
  so a second tenant run against the same services came out 21 of 22. It now compares the
  services' records before and after its own run.
- **`create-tenant` without a terminal** (as in `docker compose run -T`) ended in a traceback.
  It now says to pass `--admin-password-file`.
- **`migrate` needed every application key in production.** It now needs only the schema
  owner's URL, and the API itself still refuses development keys.
- **Empty variables** (Compose's `${X:-}`) counted as values, and the API could not start: an
  empty `HONEYBEE_CONNECTOR_PRIVATE_HOSTS` failed to parse. Empty now means unset.
- **Traces:** health probes and scrapes made 209 of the first 1,288 spans; they are no longer
  traced. Executed tool calls' spans showed the status `executing`; they now show the final
  status.
- **The smoke test could not read Jaeger 2.23.0.** It searched with Jaeger's older
  `/api/services` and `/api/traces`, which 2.23.0 no longer serves (HTTP 404), so the first
  CI run failed there. Local runs had skipped the Jaeger checks, so only CI could find this.
  The test now uses API v3, whose routes and parameters were read from the 2.23.0 source.
- **Grafana's Jaeger data source could not reach Jaeger.** A health check of every data
  source Grafana provisions, added with the fix above, failed in CI. Grafana 13.4.0's Jaeger
  plugin still calls the removed `/api/services` and got 404. The data source is no longer
  provisioned, and traces are read in Jaeger's UI.

Not verified:

- Anything with the real third-party images outside CI: Docker Hub refused pulls here (HTTP
  429), so Grafana, Jaeger, Prometheus 3.17.0, Valkey and the `postgres` image ran only in CI.
- Removing the old Jaeger data source from an existing Grafana volume (`deleteDatasources`):
  CI always starts from fresh volumes.
- Browsers other than Chromium, Docker hosts other than Linux, and arm64 images (the Dockerfile
  supports arm64; only amd64 was built).

## M9 contents

Static checks: `ruff check` and `ruff format --check` clean, `mypy --strict` clean (107
source files, now including the `honeybee_eval` package), `bandit -ll` no findings. The suite
ran with `HONEYBEE_REQUIRE_DB_TESTS=1`, so no database test was skipped. The dashboard did not
change in M9.

What was built:

- **Evaluation** (method in [evaluation.md](evaluation.md), M9's results in
  [evaluation-history.md](evaluation-history.md), SR-28). It compares three set-ups (rules only,
  rules + AI, full Honeybee) on held-out data, with 95% intervals that respect clustering.
  - Every reported number is read from a result file in `evaluation/results/`, by
    `python -m honeybee_eval report`. A test fails if the tables or the quoted intervals drift
    from those files.
  - Content-level detection: the synthetic-v1 test split, AgentDojo and InjecAgent.
  - Action-level evaluation: every held-out carrier goes through attack and benign workflows
    in all three set-ups, judged from the services' own records.
  - Enforcement reliability: 13 injected faults, plus race, approval scoping, bypass,
    rate-limit and randomized probes.
  - Performance over HTTP: throughput, latency and CPU seconds per 1,000 requests, priced at
    a quoted vCPU-hour. Policy decision latency in-process.
- **Datasets and classifier**:
  - synthetic-v1 has train, dev and test splits, with its components split by hash.
    AgentDojo and InjecAgent are pinned to commits, read as data and never executed.
  - The local classifier was retrained on the train split, with thresholds fixed on dev
    before any test result. It is opt-in (`HONEYBEE_ML_CLASSIFIER_ENABLED`).
- **Fix found by the evaluation: fail-open on detector failure.** Fault injection showed that a
  failed or timed-out detector relaxed decisions: 3 of 234 protected attempts executed, among
  them a found credential mailed out. An incomplete inspection is now a fact of its own:
  - side-effecting and egress calls are held (`incomplete_inspection_action`);
  - uninspected output is untrusted;
  - the LLM proxy keeps uninspected prompts.

  Under the same faults, 0 of 234 executed. See the
  [ADR-0004](adr/0004-monotonic-risk-escalation.md) amendment, the corrected W15 and invariant
  I10.
- **Threat model**:
  - New threats: T68 (crafted input that crashes or stalls a detector), T69 (a request
    modified in transit under a valid receipt) and T70 (a resource's refusal recorded as
    executed).
  - New residual risks: RR-23 to RR-28.
  - RR-1, RR-3 and RR-11 now carry the evaluation's evidence.
- **Requirements**: the non-functional targets now show the measured values.

Not verified:

- the optional LLM classifier (there is no API key, and it would need paid calls);
- deployments other than one 4-vCPU machine;
- how reviewers decide on held operations.

## M8 contents

Static checks:

- **Backend:** `ruff check` and `ruff format --check` clean, `mypy --strict` clean (90
  source files), `bandit -ll` no findings. The suite ran with `HONEYBEE_REQUIRE_DB_TESTS=1`, so
  no database test was skipped.
- **Dashboard** (`dashboard/`): `tsc --noEmit` (strict) and ESLint with zero warnings are
  clean. Vitest: 83 of 83.
- **Dashboard end to end:** Playwright 22 of 22, run against a seeded local stack (API and demo
  services as separate processes over HTTP, plus a production build of the dashboard).
  - axe-core checked every page against WCAG 2.2 A and AA, in light and dark mode.
  - The run fails on any CSP violation, page error or console error.

What was built:

- **Dashboard** ([dashboard.md](dashboard.md), SR-33). Twelve pages, five detail views and a
  sign-in page: overview, approvals, security events, incidents, tool calls, agents, policies,
  audit log, usage and cost, detection, users, and tenant with the kill switch.
  - It talks only to the admin API, through a same-origin path allowlist.
  - It uses a per-request nonce CSP and renders agent text inertly, with hidden and bidi
    characters revealed.
  - Charts are hand-built, accessible SVG with table views, a separate dark palette and an
    optional texture.
- **Admin API**:
  - `GET /v1/admin/detection-metrics` reports findings by source, keeping deterministic
    controls apart from detectors and leaving out platform response actions. It also gives the
    deny reasons, the LLM proxy outcomes, and analyst-labelled precision with Wilson 95%
    intervals (`honeybee.stats`).
  - `GET /v1/admin/usage` adds a per-model breakdown.
- **Threat model**:
  - T24, T29, T30, T31 and T32 are updated, and TB4 now passes through the dashboard.
  - New threats: T60 (hidden characters), T61 (approver pressure), T62 (clickjacking), T63 (open
    redirect), T64 (reaching other surfaces through the dashboard), T65 (forged client address),
    T66 (tool listing while contained) and T67 (caching).
  - New residual risk RR-22: the shared sign-in throttle without a trusted proxy, and account
    lockout by anyone who knows the e-mail address. RR-9 now lists the dashboard's
    anti-manipulation aids.

Fixes found while building and testing:

- **Tool listing while contained.** A suspended agent, or any agent while the kill switch was
  engaged, could still list its tools over REST and MCP. Listing now returns 403, like every
  other gateway call.
- **Forged client address.** A browser could send `X-Forwarded-For` through the dashboard's
  rewrite and choose its own per-IP sign-in throttle bucket. The dashboard now drops
  client-address headers unless a trusted proxy is configured. A new unit test covers the API's
  trusted-hop rule.
- **Stale lockout flag.** The users list showed an account as locked after its lockout had
  expired.
- **Detection metrics.** The first version counted the platform's own response actions as
  findings, lumped with deterministic controls under an "unknown" detector. Response actions
  are now left out, and each control is reported under its own name.
- **Audit action names.** Agent status changes were recorded under the resulting state
  (`agent.suspended`, `agent.active`). They now use verbs like every other action
  (`agent.suspend`, `agent.reactivate`, `agent.decommission`). Entries written earlier keep their
  old names, because the chain is append-only.
- **Accessibility (found by axe).**
  - Links in body text could be told apart from the surrounding text by colour alone, at 1.33:1.
    They are now underlined.
  - Chart rows had accessible names that did not match their visible labels.
  - Scrollable tables and code blocks could not be reached by keyboard.
- **Raw invisible characters.** Source and test files contained raw bidi and zero-width
  characters, which are now `\u` escapes. A scan of the repository finds none left.

Not verified:

- MFA or SSO, which does not exist yet (RR-7).
- Browsers other than Chromium.
- Screen readers other than through axe's rules.

## M7 contents

Static checks: `ruff check` and `ruff format --check` clean, `mypy --strict` clean (87
source files, now including the `honeybee_demo` package), `bandit -ll` no findings. No
platform code changed in this milestone.

- **Protected services** (SR-32): a synthetic CRM, document store, e-mail outbox, payments
  and agent memory (`python -m honeybee_demo services`). Each call needs the gateway-held
  service credential and a fresh, single-use decision receipt for that tool, tool call and
  agent, optionally pinned to the tenant. Side effects stay in memory; data is fictitious.
- **Seed**: configures a provisioned tenant through the admin API. It creates a SOC
  analyst, the tool registry with HTTP connectors, the policy, four agents with keys, the
  delegation secret and the decoys.
- **Scenario**: 22 checks covering AC-01 to AC-08, AC-11 and AC-12, and SR-09, SR-11, SR-13,
  SR-23 and SR-31. The final check is the outcome in the services themselves.
- **Recorded runs** ([demo-scenario.md](demo-scenario.md)): 22 of 22 as expected, in-process
  and as separate processes over HTTP (uvicorn, PostgreSQL, Redis).
- **Threat model**: T19 now names its verification. New: T58 (receipt replay at a resource),
  T59 (cross-tenant receipts), RR-21 (per-process replay memory, unpinned tenants).
- **Fixes found while building and testing**:
  - The verifier skipped the tool-call and agent checks when the gateway's headers were
    absent. Missing headers now count as a mismatch.
  - The verifier accepted receipts for any tenant. It can now pin one.

## M6 contents

Static checks: `ruff check` and `ruff format --check` clean, `mypy --strict` clean (80
source files), `bandit -ll` no findings.

- **LLM proxy** ([ADR-0009](adr/0009-llm-proxy-and-mcp-endpoint.md), SR-29): `POST
  /v1/llm/chat` with adapters for OpenAI, Anthropic (official SDK), Gemini, OpenAI-compatible
  local servers and a mock; an opt-in `llm` policy section; redaction, scanning, quarantine,
  per-provider classification ceilings, token budgets per agent and per tenant, cost
  accounting; only digests stored. Admin log: `GET /v1/admin/llm-requests`.
- **MCP endpoint** (SR-31): `POST /v1/mcp` (Streamable HTTP, JSON responses) with
  `initialize`, `ping`, `tools/list` and `tools/call` over the gateway pipeline.
- **Full-length scanning** (SR-30): detection and redaction no longer stop at the detector
  window.
- **Fixes found while building and testing**:
  - Padding past 50,000 characters hid content from detection and redaction. So did more
    than 10,000 short strings within the 50,000.
  - A remote-image exfiltration link in a completion rated only medium, below the default
    quarantine threshold.
  - Timeouts were retried: the Anthropic SDK did this internally, the other adapters
    explicitly. A provider may bill a timed-out attempt, and the budget recorded only the
    retry.
  - Adding the defaulted `llm` policy section would have changed the re-derived hash of
    every stored policy. Every existing tenant would then have failed closed to deny-all.
  - The tool-call log did not expose the session id.

Not verified: the adapters against the live provider APIs (no keys were available). They are
tested against mocked transports only.

## M5 contents

Static checks: `ruff check` and `ruff format --check` clean, `mypy --strict` clean (74
source files), `bandit -ll` no findings.

- **Event bus** ([ADR-0007](adr/0007-post-commit-event-bus.md)): events reach consumers only
  after their transaction commits; consumer failures are isolated.
- **Automated response** (SR-25): policy `response_rules` with built-in defaults
  (`incident-on-high`, `deception-contain`); actions `create_incident`, `notify`,
  `restrict_agent`, `revoke_grants`, `propose_suspension`, `suspend_agent`; circuit breaker
  for automatic suspensions; suspensions cancel the agent's pending approvals; the kill switch
  cancels all of the tenant's pending approvals.
- **Incidents API**: list, detail (timeline, events, actions), status workflow with a terminal
  `closed` state, notes, decisions on proposed actions.
- **Webhooks** (SR-26): signed deliveries, background worker, bounded retries, destination
  checks at creation and at every delivery through the shared egress guard.
- **Deception module** ([ADR-0008](adr/0008-optional-isolated-deception-module.md), SR-27):
  honeytokens, decoy documents and decoy tools; honeytoken detector on every scanned surface;
  trigger bookkeeping; loaded only when enabled.
- **Fixes found while testing**: a conflict target on a partial unique index needed a literal
  predicate; `updated_at` columns now get a Python-side update value so views built after a
  commit never read an expired attribute; verbose agent errors no longer reveal deception
  signals; tool outputs now go through the asynchronous detectors (including the optional LLM
  classifier and module detectors).
