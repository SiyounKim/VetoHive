# ADR-0029: The audit key can be changed, and every trail is verified each day

**Status:** Accepted · **Date:** 2026-12-30 · Amends [ADR-0005](0005-tamper-evident-audit-chain.md)

## Context
The audit trail of a tenant is a chain of MACs under a key that the database does not have. Two things were missing
before anybody could rely on it for longer than a trial (RR-43):

- **A key that somebody else may have could not be replaced.** Every entry says which version of the key signed it, but
  a deployment could be given one version only. With a new key everything before it failed verification. So the choice
  was between a key that is known and a past that cannot be checked.
- **Nobody verified.** The trail showed tampering to whoever asked, and nothing asked by itself. A change could stay
  unnoticed until the entries concerned were past their retention.

## Decision
**The setting takes several versions of the key** (`1:<key>,2:<key>`), and a trail is under exactly one of them. The
head of the chain says which (`audit_chain_heads.key_version`). A process signs with the version that the head names. If
it has not got that version it records nothing, and because an entry is written in the same transaction as what it
records, it does nothing either.

**The change is an act of the operator, trail by trail** (`honeybee rotate-audit-key`). It takes the owner of the
schema. The first entry under the new version, `audit.key_changed`, covers the MAC of the entry before it, and so
all that came before: it is the seal. The command prints the entry's number and MAC. Kept outside the database, that
line proves later that the past was not replaced together with the seal.

**Versions never go down, and a trail has to end under the newest.** Otherwise the old key would still be good for
something: whoever has it could cut the trail before the change and go on under the old version. Verification
reports both (`key_went_back`, `older_key`).

**The database refuses entries under another version than the head's.** During a change, old and new processes
run side by side. A process of the version before does not know that a chain can be under a later key and would sign
with its own. A trigger on `audit_log` makes that a failed transaction instead of a trail that no longer verifies.
The application role cannot change the head's version.

**Every trail is verified once a day**, by the job that also deletes what is past its retention, because that job has the
key and the owner's access already. The result goes to where the alerts look: a broken trail is a critical alert, and a
job that has not run for two days is a warning.

**Going back to a version from before this is refused once a trail has been moved.** Such a version cannot
verify nor go on with it. `check-rollback` calls that a break and not an open door, and `update.sh` does not go
back over it, whatever it is told.

### What it is not
- **It does not find what was changed before the seal by somebody who had the key.** What the entry seals is what is
  there at that moment. Compare with copies that were sent elsewhere at the time (webhooks, SIEM) first.
- **It does not stop somebody who has the newest key and the owner's access** (RR-6). For that, the key or the heads
  of the chains have to be where that somebody is not.
- **It cannot tell a trail that was cut off together with its head** from one that ended there, unless a number and MAC from
  a later moment were kept outside. The daily run reports how many entries it has checked, and nothing compares it with
  the day before.
- **No key management service.** The versions are in the same files as before.

### Alternatives considered
- **Signing everything again with the new key.** Then nothing of the old key is left to look after. It also means that a
  program with the owner's access rewrites the whole trail, which is what the trail is there to show. And a
  change that somebody made before would come out of it with a good signature.
- **A new trail beside the old one.** Two chains, each with an end, and nothing that says that the second follows from the
  first.
- **Signatures instead of MACs.** Whoever verifies would no longer need the secret. An entry is written inside the
  transaction of every decision, and the verifier is the same deployment today. It stays an option for heads that are
  exported.
- **Letting the APIs verify.** They would need a lock among themselves for a job that is due once a day, and one of them
  is the process that an attacker would have.

## Consequences
- Each entry costs about 0.3 ms more for the check in the database, measured with 1,200 entries each way in turns on the
  development machine (mean 3.39 instead of 3.12 ms). The same machine verifies about 19,000 entries a second.
- A change takes three steps in this order, because a process that lacks the new version can do nothing for a trail that was
  moved ([recovery.md](../recovery.md#changing-the-audit-key)).
- The old version stays in the setting until retention has deleted the last entry under it. `GET /v1/admin/audit/verify`
  lists the versions that are still needed (`key_versions`).
- Tests: `tests/integration/test_audit_key.py`, with one on a deployment of its own whose APIs, job and database are
  separate processes.
