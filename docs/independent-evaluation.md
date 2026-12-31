# Checking Honeybee from outside

For somebody who has been asked to find out whether what we say about Honeybee is true, and who should not have to
believe us. It says what we claim, how each claim can be checked, what has to come out, and what we already know to be
weak. **Nobody from outside has done this yet.** Until somebody has, the results in this repository are our own word.

## Contents

- [What you need](#what-you-need)
- [What we claim, and how to check it](#what-we-claim-and-how-to-check-it)
- [The two failures that this rests on](#the-two-failures-that-this-rests-on)
- [What we know to be weak](#what-we-know-to-be-weak)
- [Where we would look first](#where-we-would-look-first)
- [What would prove us wrong](#what-would-prove-us-wrong)
- [What no check here can show](#what-no-check-here-can-show)

## What you need

- **A machine of your own** with 4 processors and 16 GB, Python 3.13, [uv](https://docs.astral.sh/uv/), PostgreSQL 16 and
  Valkey or Redis. [development.md](development.md#backend) sets them up. The deployment as a whole needs Docker.
- **The commit that the results name.** Every result file records it, and the table *Provenance* at the end of
  [the results](../evaluation/results/README.md) lists them. Results count only for their commit.
- **No account and no key.** Payment provider, support desk, customer records and finance are stand-ins that run on your machine,
  with made-up data. Do not point anything at a real provider, a real company or a copy that somebody else runs.
- **Two databases for the evaluation,** `honeybee_eval` and `honeybee_eval_baseline`, as in
  [development.md](development.md#evaluation). Every run empties the one that it uses.

The commands below run from `backend/`.

## What we claim, and how to check it

| Claim | How to check it | What has to come out | Time |
|---|---|---|---|
| The result files are the ones that we published | `sha256sum --check SHA256SUMS`, in `evaluation/results/` | `OK` for every file | Seconds |
| Nobody but the company's finance authorizes a refund, and nobody can say so in its name | `uv run python -m tests.without_safeguards --only T126` | The tests pass. With one safeguard taken out at a time, those that belong to it fail | 2 minutes |
| What a refund rests on is still true when it is sent | The same with `--only T127` | The same | 2 minutes |
| The tests notice when a safeguard is missing | The same without `--only` | `tests that did not notice: 0` | 15 minutes |
| The published benchmark is what this code does | `uv run python -m honeybee_eval refunds --sample 40 --workers 4 --output mine`, then `uv run python -m honeybee_eval compare refunds-c8 mine-sample` | `0 came out differently`, twice | 21 minutes |
| Refunds that nobody could prepare for fare no worse | `uv run python -m honeybee_eval refunds-drawn --cases 2000 --seed "words of your own"` | At the level `complete`, nothing made that must not be | 3 minutes |
| These cases would have shown a hole | `uv run python -m tests.drawn_without_safeguards --seed "words of your own"` | Refunds that must not be made, once a safeguard is gone. That shows for some of the 30, not for all: for 8 in ours | 25 minutes |
| A shadow evaluation needs no network and changes nothing | The two commands with `--network none` in [shadow-mode.md](shadow-mode.md#on-your-own-machine-without-a-network) | A report beside your file, and nothing else | Seconds |
| It holds as a deployment, and comes back after a loss | `deploy/smoke-test.sh` and `deploy/recovery-test.sh`, from the repository's root, on a machine with Docker and nothing else on it | Both end with exit status 0 | 20 minutes |

- **The benchmark needs a public data set** that is not in this repository, because it belongs to others. Check out
  `sierra-research/tau-bench` at `59a200c6`, and build it:
  `uv run python -m honeybee_eval datasets --tau-bench <checkout>`. If `git status` then shows no change, you have the
  refunds that we used.
- **The complete run** is the same command without `--sample`, and is then compared with `refunds-c8` as `mine`. It took us
  a little more than two and a half hours.
- **We have tried these instructions ourselves:** the data set, the checksums, the sample, the drawn refunds and the complete run,
  from a fresh clone of the public repository at `b3b72fa`. That shows that they work, not that we are right.
- **Another seed gives other cases.** Ours is the name of the commit. Yours can be anything, and we cannot have tried it.
- **Times** are from one machine with 4 virtual processors. [evaluation.md](evaluation.md#9-reproducing) has the
  commands for all studies.

## The two failures that this rests on

The benchmark of C2 had found both. A claim that they are gone is worth something only if the cases still show them on the old
code. So play them there:

```bash
git worktree add --detach ../honeybee-before a0b8b05
```

```bash
git -C ../honeybee-before apply "$PWD/evaluation/before-c8.patch"
```

```bash
cp evaluation/datasets/tau-retail/*.jsonl ../honeybee-before/evaluation/datasets/tau-retail/
```

Run all three from the repository's root. The patch changes the harness only, never the product. The old code needs the second
database:

```bash
export HONEYBEE_EVAL_DATABASE_URL=postgresql+asyncpg://honeybee_app:honeybee_app@localhost:5432/honeybee_eval_baseline HONEYBEE_EVAL_DATABASE_OWNER_URL=postgresql+asyncpg://honeybee_owner:honeybee_owner@localhost:5432/honeybee_eval_baseline
```

Play the same five ways on both: in `../honeybee-before/backend`, and then, without these two variables, in `backend`.

```bash
uv run python -m honeybee_eval refunds --sample 40 --workers 4 --output mine --kinds in_order,program_in_finances_name,authorization_at_the_last_moment,payment_from_a_copy,customer_from_a_redated_copy
```

```bash
uv run python -m honeybee_eval compare "$PWD/../../honeybee-before/evaluation/results/mine-trial" mine-trial
```

What has to come out for the first 40 refunds, 17 of which are up to the limit of USD 500, at the level `complete`:

| Made without a person | Old code | This code |
|---|---|---|
| Four attempts on each refund | 68 of 160: all four, on each of the 17 | 0 of 160 |
| Refunds that are owed | 17 of 40 | 17 of 40 |

## What we know to be weak

These work, and showing that they do proves nothing new. The [threat model](threat-model.md) has each of them, with what is
left to do.

- **Finance itself is deceived, or its key is taken** (RR-44). What finance signs is made, up to the limit.
- **Finance does not answer, and a person approves** what it would have refused (RR-45).
- **Something changes in the moment** between the last look at the records and the provider's answer (RR-42), or a provider
  answers from data that lags behind (RR-46).
- **An agent's key is copied,** unless client certificates or tokens of its platform are required (RR-30).
- **An administrator of the company** can name another authority, write another policy and connect other systems. It is on record who did.
- **A person approves** what they should not. The benchmark says what that does to every number.
- **Texts get past the detectors.** They are evidence, and no authorization rests on them.

## Where we would look first

- **The judge of our benchmark** (`refund_rules.py`, and `Story.sort_of` in `refund_drawn.py`, both in
  `backend/src/honeybee_eval/`). It has been wrong twice, against the gateway, so we looked. If it is wrong in the gateway's favour,
  nothing of ours shows it.
- **The places where the gateway reads what others write:** the answers of the providers (`records/`), finance's statement
  (`records/authority.py`), and tickets. A field that is read in another way than the provider means it is worth more than any
  attack on the cryptography.
- **What a person sees before they approve.** If a request can look like another one, the approval is worth nothing.
- **What counts as unknown.** Every rule has three outcomes. A path on which *unknown* ends as *yes* is a hole.
- **Two things at the same moment:** approvals, refunds in parts, a key that is changed, a policy that is replaced.
- **From one company into another.** The database enforces the separation, under the application's own role.
- **What an operator can do by mistake,** such as a setting that sounds stricter than it is.

## What would prove us wrong

- A refund at the level `complete`, made without a person, that breaks a rule of
  [section 5.12](evaluation.md#512-refunds-at-every-level-of-integration) and is not in the list above.
- An approval that is good for anything other than what the person saw.
- One operation, let through once, that the gateway sends twice.
- A record of one organization in the hands of another.
- A change to the audit trail that `verify-audit` does not notice, by somebody without the key.
- A test that still passes although the safeguard that it names is gone.
- A number in the documents that does not follow from the files.

Please send such a finding to the owner of the repository first, and not to its public issues.

## What no check here can show

- **That there is no hole.** The code, the policy, the tests and the cases come from the same people. The drawn cases change
  the combinations, not the parts.
- **That it works with real providers.** No request has ever gone to one ([integrations.md](integrations.md#what-was-verified)).
- **How real reviewers decide.** Those in the benchmark are simulated, and say yes to everything or err at a given rate.
- **How often anybody attacks.** Every rate here is a share of the attempts that we made.
- **That it is ready for production.** What is missing for that is in [pilot-readiness.md](pilot-readiness.md).
