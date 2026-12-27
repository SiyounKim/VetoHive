# ADR-0024: A backup is a program that runs as superuser

**Status:** Accepted · **Date:** 2026-12-27

## Context
The reference deployment had no backups ([RR-33](../threat-model.md#8-residual-risks)). A pilot cannot start
without them: the database holds who may do what, who approved what, and the audit trail.

`pg_dump` in a nightly job is quickly written, and it leaves three holes that matter more here than in most
applications:

- **A backup is all the data in one file.** On the server it is protected by row-level security, by separate
  roles, by the network and by sign-in. In a file it is protected by whatever protects the file.
- **A backup is a program.** `pg_restore` runs what the file says, and it runs it as a superuser, who can start
  programs on the database server. Whoever can write into the directory of the backups, or replace one on its
  way back from another place, only has to wait for the day it is needed.
- **A restored gateway has forgotten decisions.** A backup from last night does not know the key that was
  revoked this morning, the agent that was suspended at noon, or the refund that was made an hour ago. Put back
  into service as it is, it lets the first two in again and makes the third a second time.

## Decision
**Two key pairs, made at set-up.**

| Key | Where | What it can do |
|---|---|---|
| Recovery key | Off the server. The server has its public part only | Read backups |
| Signing key | On the server only. Its public part is in the recovery key's file | Say that a backup comes from this server |

So whoever takes over the server gets the live database, which they have by then anyway, but no older backup,
and not what was deleted from it since. Whoever gets at the place where the backups are kept can neither read
nor forge one. `restore.sh` works on a private copy of the file, goes through **all** of it and looks for the
signature before it uses **any** of it.

**A database of its own to restore into.** The one in use is not touched until somebody says `--switch`, and it
is then renamed, not deleted. That makes an exercise cost nothing but time, and it is why exercises happen.

**A restored database has to pass, and is made harmless.** `honeybee verify-restore` checks, with the
application's own role and keys, what no `pg_restore` reports: that every tenant's rows are still walled off
from the others, that the application can change no more than it should, that the audit trail of every tenant
verifies from end to end, and that the stored secrets can be decrypted. `honeybee after-restore` then sets the
emergency stop for every tenant, ends every session and cancels every open approval, with an audit entry and a
security event that name the moment of the backup. `--switch` refuses a database that did not go through both.
An administrator releases the stop after the checks in [recovery.md](../recovery.md#after-a-restore).

**A role that can read everything and change nothing** makes the backups. It has to be exempt from row-level
security, because `pg_dump` refuses to work under it, for good reason: it would write out an empty table and
report success. It may add a row to `maintenance_runs`, which says when the last backup was made, so that an
alert can fire when none is.

**`pg_dump` and GnuPG, both from the pinned PostgreSQL image.** They are there already, so nothing new has to be
trusted, scanned or updated.

**The application's keys are not in it.** They were never in the database, for the case that somebody reads
it. `setup.sh` writes them into an encrypted file of their own, for whoever has the recovery key.

### Alternatives considered
- **`age` instead of GnuPG.** The better tool for encrypting files, but it does not sign, and it would come as one
  more third-party program (written in Go, with the findings of its runtime) in an image of our own.
- **OpenSSL's CMS.** Available everywhere, but it reads the whole message into memory to verify it.
- **Encryption without a signature.** Everybody can encrypt to a public key. A forged backup would decrypt
  perfectly.
- **A symmetric key on the server.** One key less to keep, and whoever takes over the server reads every backup
  that it ever wrote.
- **Restoring over the database in use.** Shorter, and a backup that turns out to be broken halfway leaves
  nothing.
- **Trusting the restored state and asking the operator to check afterwards.** It would be read after the
  first agent has made its first call.
- **WAL archiving and point-in-time recovery.** The next step for real operations: minutes are lost instead of
  a day. It needs storage that is reached all the time, and tooling (pgBackRest, WAL-G) that a managed database
  brings along. RR-33 keeps it open.

## Consequences
- **Up to a day is lost**, plus what a copy to another place takes. What that means for payments is the first
  step after a restore.
- **Whoever loses the recovery key has no backups.** Nobody can help. An exercise with that key is the only way
  to find out in time.
- Every tenant's agents stand still after a restore until somebody has looked. That is meant so.
- The dump is made by the server's own `pg_dump`, and an older version of PostgreSQL cannot read a newer one's.
- GnuPG's keys are elliptic curves (Ed25519 and Curve25519). Whoever collects backups today to read them with
  a quantum computer later is not kept from it.
- Tests: `tests/unit/test_backup_encryption.py` (foreign, unsigned, changed and cut files are refused) and
  `tests/integration/test_backup.py`, which runs the deployment's own scripts against a PostgreSQL server of
  its own: a restore, a lost machine, a planted backup, and eleven ways to damage a database that
  `verify-restore` has to notice. `deploy/recovery-test.sh` does the whole cycle with containers.
