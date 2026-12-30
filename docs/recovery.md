# Backups, recovery and updates

How to keep what the deployment knows, how to get it back, and how to change its version without losing it.
Everything here is for the [Compose deployment](deployment.md). With a managed database, use its own backups
and point-in-time recovery instead, and read [After a restore](#after-a-restore) all the same: what a restored
gateway does not know is the same wherever the copy comes from.

The commands are run in `deploy/`. They read which Compose files belong to the deployment from
`COMPOSE_FILE`, so set it once, with the overlays that you use:

```bash
export COMPOSE_FILE=compose.yaml:compose.backup.yaml
```

Why it is built this way is in [ADR-0024](adr/0024-a-backup-is-a-program-that-runs-as-superuser.md).

## Contents

- [Setting up backups](#setting-up-backups)
- [Practising a restore](#practising-a-restore)
- [What to do when](#what-to-do-when)
- [When somebody else may have a key](#when-somebody-else-may-have-a-key)
- [Changing the audit key](#changing-the-audit-key)
- [When an audit trail does not verify](#when-an-audit-trail-does-not-verify)
- [After a restore](#after-a-restore)
- [A machine that is lost](#a-machine-that-is-lost)
- [Updating and going back](#updating-and-going-back)
- [What can be lost, and how long it takes](#what-can-be-lost-and-how-long-it-takes)

## Setting up backups

Once, while the deployment runs:

```bash
backup/setup.sh
```

```bash
docker compose up -d --wait backup
```

`setup.sh` makes the keys, a database role that can read everything and change nothing, and the directory for
the files. The service `backup` then makes the first backup at once and one every 24 hours, and keeps the
newest 14 (`HONEYBEE_BACKUP_EVERY_HOURS`, `HONEYBEE_BACKUP_KEEP`, `HONEYBEE_BACKUP_DIR`). Each one is a
`pg_dump` of one moment, compressed, signed and encrypted before it reaches the disk. One more, now:

```bash
docker compose exec -T backup /etc/honeybee/backup/backup.sh
```

**Three things have to leave this machine**, or a backup is of no use on the day it is needed:

| What | Where it is | Where it belongs | Whoever has it |
|---|---|---|---|
| The recovery key, `honeybee-recovery-key.asc` | The directory you called `setup.sh` from | Off this machine, where few people get at it: a safe, a password manager. Then delete it here | can read every backup made for it, and the copy of the secrets |
| The copy of the secrets, `honeybee-secrets-….tar.gpg` | Next to it | With the recovery key, apart from the backups. Again after each change of `secrets/`: `backup/setup.sh --secrets` | can do nothing without the recovery key |
| The backups, `backups/honeybee-….dump.gpg` | `HONEYBEE_BACKUP_DIR` | On another machine as well, which fetches them and which this one cannot delete from: whoever takes over the server would delete them first | can do nothing without the recovery key |

The server itself cannot read its backups: it has only the public part of the recovery key. Its own key
signs them. A restore uses no file that this server has not signed, because a dump is a program that the
database runs as its superuser.

**The application's keys are in no backup.** Without `secrets/encryption_keys`, a restored database has no
webhook secrets, no credentials for your systems, no second factors and no client secret for single sign-on.
Without `secrets/audit_hmac_key` nobody can verify its audit trail, and without `secrets/api_key_pepper` no
agent's key works any more. That is why the copy of the secrets is needed as well, and why it is kept
apart.

**To use a key of your own**, for example one on a smart card, put its public part into
`secrets/backup_recipient.asc` before you call `setup.sh`. You then get `backup_signer.asc`, which belongs with
your private key: put both into one file for `restore.sh --key`.

**Whether they are made** is watched twice: the service is unhealthy when the newest file is older than 26
hours, and the alert `HoneybeeBackupOverdue` fires when none has been put on record for that long
([observability.md](observability.md#alerts)). Neither can say whether the files have left the machine, nor
whether they can be restored. Only an exercise can.

**What is not in it:** the metrics and traces of the observability overlay, rate-limit windows (Valkey stores
nothing), and the demo services' memory of used receipts. A resource that has its own
[memory of used receipts](api.md#decision-receipts) has to be backed up with that resource.

**A backup remembers what has been deleted.** Records that `honeybee prune` deleted stay in the older
backups until the last of those is gone, 14 days with the defaults. Take that into account where you promise
deletion.

**If the recovery key gets into other hands or is lost,** move `secrets/backup_recipient.asc`,
`secrets/backup_signer.asc` and `secrets/backup_signing_key.asc` away and call `setup.sh` again. It makes new
keys. Backups made before can still be read with the old key only, by whoever has it.

## Practising a restore

A backup that has never been restored is a hope. This does not touch what is in use:

```bash
backup/restore.sh --key /path/to/honeybee-recovery-key.asc backups/honeybee-20261227T021500Z.dump.gpg
```

It

1. checks the signature of the whole file, on a copy that nobody else can change, before any of it is used;
2. restores it into a new database, `honeybee_restored`;
3. applies the migrations that are newer than the backup;
4. checks it: the version of its schema, that every tenant is still walled off from the others and that the
   application can change no more than it should, the audit trail of every tenant from end to end, and that
   the stored secrets can be read with the keys in `secrets/`;
5. makes it [safe to use](#after-a-restore).

It stops at the first of these that fails, and says why. After an exercise:

```bash
backup/restore.sh --discard
```

## What to do when

| What happened | What to do |
|---|---|
| Data is damaged, or somebody deleted what was needed | Restore the newest good backup ([Practising a restore](#practising-a-restore)), look at it, then `backup/restore.sh --switch`. The database that was in use stays, under another name. Then [After a restore](#after-a-restore) |
| The machine is gone | [A machine that is lost](#a-machine-that-is-lost) |
| The new version does not work | `./update.sh` has gone back by itself. If the trouble shows only later: `./update.sh --back` ([Updating and going back](#updating-and-going-back)) |
| Nothing starts any more | [Nothing starts any more](#nothing-starts-any-more) |
| The database is up, but slow or full | Free space on its volume first: while it is full, nothing is allowed, because nothing can be recorded. Space of deleted records is reused and not returned ([database.md](database.md#retention)) |
| Valkey is gone | Nothing to restore. It holds rate-limit windows only; until it is back, each process counts for itself |
| `secrets/` is lost | `backup/restore.sh --key … --secrets honeybee-secrets-….tar.gpg` in a checkout without `secrets/` |
| Somebody has got hold of a key or a password | [When somebody else may have a key](#when-somebody-else-may-have-a-key) |
| The only administrator is locked out | `honeybee reset-password`, `reset-mfa` or `allow-passwords` ([deployment.md](deployment.md#lost-passwords-and-second-factors)) |
| An agent does harm | The emergency stop in the console first. It needs no recovery: every call is refused from then on ([dashboard.md](dashboard.md)) |

During an outage of the database, do **not** restart the gateway. Its processes keep the outcomes of calls
that they could not record, and write them down when the database is back
([ADR-0018](adr/0018-connections-fail-and-outcomes-are-kept.md)).

### Nothing starts any more

```bash
docker compose ps -a
```

```bash
docker compose logs --tail 50 postgres migrate api-gateway api-admin
```

- `migrate` has failed: its last lines say at which migration. Each one is applied whole or not at all, so
  the version that ran before still works with the database: `./update.sh --back`.
- An API says `not ready:` and why. *The database has schema …* means that `migrate` has not run, or that this
  version is too old for the database. *The database cannot be used* names what the connection failed at.
- `CERTIFICATE_VERIFY_FAILED` or an expired certificate: `./gen-secrets.sh` issues again what expires within 30
  days, and leaves the rest. Then recreate the containers. If that was the gateway's certificate, its CA is a
  new one as well: agents and resources need the new `tls_ca.crt` before they can connect
  ([deployment.md](deployment.md#tls)).
- *Refusing to start with insecure production config* names the setting.

## When somebody else may have a key

First what stops them at once, then the question of what they did: the audit trail and the resources' own
records say it, by the time and the agent or person.

| What they may have | What it is good for | How it is changed |
|---|---|---|
| An agent's API key | To be that agent, unless the key is bound to a certificate | Revoke it in the console or with the [API](api.md), and issue another. If you do not know which one it is, suspend the agent |
| A person's password or second factor | To be that person | Reset it ([deployment.md](deployment.md#lost-passwords-and-second-factors)). That ends their sessions |
| A credential for one of your systems | That system, without the gateway | Change it there first, then `PUT /v1/admin/connector-secrets/{name}` |
| The delegation secret | To say in whose name an agent acts | `POST /v1/admin/tenant/delegation-secret`, and the new one goes into your backend. Tokens signed with the old one are refused at once |
| A webhook's secret | To send your receiver false notifications | `POST /v1/admin/webhooks/{webhook_id}/rotate-secret` |
| The client secret for single sign-on | Little: a sign-in needs a code from the provider and the browser that began it as well | A new one at the provider, then `PUT /v1/admin/sso` |
| `receipt_signing_key` | To make a resource do anything that the gateway may do, for whoever can reach it | Stop the resource, or close the way to it. Delete the file, run `./gen-secrets.sh`, recreate `api-gateway`, and give the resources the new public key (`GET /v1/gateway/receipt-keys`). Until then they refuse every call |
| `encryption_keys`, together with the database or a readable backup | Every secret that is stored encrypted | Add a version, separated by a comma, and leave the old one: `1:<old>,2:<32 random bytes, base64>`. Recreate the APIs. Then change each stored secret where it is used and store the new one, because the old ones may have been read; what is stored from now on is encrypted with version 2 |
| `audit_hmac_key`, together with the owner's access to the database | To rewrite the audit trail without a trace | Compare the trail with the copies at your webhooks or SIEM first, then [change the key](#changing-the-audit-key): what is there at that moment is sealed as it is |
| `api_key_pepper`, `honeytoken_hmac_key` | Nothing by themselves: the keys that they protect are random and long | Changing the first makes every agent's key invalid, and changing the second every honeytoken |
| The database password of the APIs or of the owner | Nothing from outside: the database can be reached from the network `data` only | See below |
| `metrics_token`, `grafana_admin_password` | To read counters and the dashboards | Delete the file, run `./gen-secrets.sh` and recreate `api-gateway`, `api-admin` and `prometheus`. Grafana keeps its password in its volume: change it there |
| The recovery key of the backups | Every backup made for it, and the copy of `secrets/` | [Setting up backups](#setting-up-backups), last paragraph. Then everything in this table, because the copy of the secrets holds all of it |
| The server itself | All of the above | A new machine from a backup ([below](#a-machine-that-is-lost)), and then everything in this table |

A password of the database, here that of the APIs (`honeybee_owner`, `db_owner_password`, `database_owner_url`
and the services `migrate` and `retention` for the owner's):

```bash
rm secrets/db_app_password secrets/database_url && ./gen-secrets.sh
```

```bash
docker compose exec -T postgres psql -U postgres -v ON_ERROR_STOP=1 <<< "ALTER ROLE honeybee_app PASSWORD '$(cat secrets/db_app_password)'"
```

```bash
docker compose up -d --wait --force-recreate api-gateway api-admin
```

After a change of `secrets/`, write a new copy of it: `backup/setup.sh --secrets`.

## Changing the audit key

The audit trail of every tenant is a chain under this key, so whoever has it, and the owner's access to the database, can
rewrite the past. A new key ends that. What was written before stays, and stays verifiable
([ADR-0029](adr/0029-the-audit-key-can-be-changed.md)). **The order matters**, because a process that lacks the new key
can record nothing for a trail that is under it, and so refuses everything.

1. **Add a version** beside the one in use. That alone changes nothing:

   ```bash
   ./gen-secrets.sh --new-audit-key
   ```

2. **Give it to every process** that writes audit entries. With more than one machine, to all of them:

   ```bash
   docker compose up -d --wait --force-recreate api-gateway api-admin retention
   ```

3. **Move the trails to it**, and verify each from end to end:

   ```bash
   docker compose run --rm ops rotate-audit-key
   ```

4. **Keep the lines that begin with `{"changed"` outside of this deployment**, where nobody who can reach the database
   can change them: in a ticket, or on paper. Each names an entry by its number and its MAC, and that entry covers everything
   before it. Whoever rewrites the past later cannot have it end in the same MAC.
5. **Write a new copy of the secrets:** `backup/setup.sh --secrets`.

The exit status of `rotate-audit-key` is 0 if every trail is whole, and 2 if one is not: the change is made all the
same, and [the next section](#when-an-audit-trail-does-not-verify) says what to do. If it stops because some trails were moved before
and others were not, then either an earlier run was interrupted, or somebody has taken the end of those trails away,
and the change with it. It names them, and moves such a trail only when you name it yourself (`--tenant-id`), once you
have compared it.

**The old version stays in the file** until no entry is under it any more. `GET /v1/admin/audit/verify` lists the versions
in use (`key_versions`), and with the default retention that takes 400 days. Then take it out, and recreate the same
three services.

**After a restore** of a backup from before the change, run step 3 again. `restore.sh` names the trails concerned
(`under_an_older_key`).

**There is no way back to a version from before C9 once a trail was moved**, short of a backup from before that.
`update.sh` says so and stops. As long as a version of the key has only been added, put the first one back alone (without
`1:`), recreate the three services, and go back then.

## When an audit trail does not verify

The alert `HoneybeeAuditTrailBroken` fires, the console says "Broken", or `verify-audit` ends with status 2. Somebody or
something has changed what cannot be changed through Honeybee. The gateway goes on: what it decides does not rest on the
trail.

1. **Keep the database as it is.** Make a backup now, and leave the older ones where they are. Do not run
   `rotate-audit-key`: that would put a seal on it.
2. **Look at what was found.** The log of the service `retention` names the tenant, the finding and the entry:

   | Finding | What it means |
   |---|---|
   | `mac_mismatch` | This entry was changed, or was not written by Honeybee |
   | `broken_link` | This entry does not follow the one before it |
   | `sequence_gap` | Entries are missing here, and no retention run says that it deleted them |
   | `head_mismatch` | The newest entries are gone or were replaced |
   | `key_went_back` | An entry under an older version of the key follows one under a newer one |
   | `older_key` | The trail was moved to a newer version of the key once, and ends under the older one: everything since is gone |
   | `unknown_key_version` | This process has not got the version of the key. Look at `secrets/audit_hmac_key` before you suspect anybody |

3. **Find out what the entry said.** Restore the last backup from before it next to the database in use
   ([Practising a restore](#practising-a-restore)) and compare. Your webhooks or SIEM have the security events, each with its time.
4. **Ask who could do it.** The application's role can neither change nor delete an entry. It takes the schema owner's or the
   superuser's password, or the machine itself: go through
   [When somebody else may have a key](#when-somebody-else-may-have-a-key).

A trail stays broken until retention has deleted the entry concerned. Nothing repairs it, and that is meant so. So the alert
goes on, and it counts trails without naming them: **if you silence it, a second broken trail goes unnoticed.** Silence it
for a few days at most, and look every day at what the service `retention` logs, or at the metric
`honeybee_audit_trails_broken`.

## After a restore

`restore.sh` hands over a database in which nothing can happen by itself:

- **every agent of every tenant is stopped** by the emergency stop, whose reason names the moment of the
  backup;
- nobody is signed in;
- approvals that were pending or granted are cancelled, because what they were asked for may have been done
  since.

It has to be so, because **the gateway has forgotten everything after that moment**, and some of what it has
forgotten were decisions to keep somebody out. Before an administrator of the tenant releases the stop:

1. **Look at what the resources did in the time that is missing.** This is the step that matters most for
   payments. The gateway no longer knows which operations it let through, nor their idempotency keys, nor
   that the same refund has been made an hour ago. An agent that repeats its last requests would have
   them carried out again, unless the resource itself refuses. Compare with the resource's own records, and
   take what is done out of the agents' queues. If the old database can still be read, it has the list:

   ```bash
   docker compose exec -T postgres psql -U postgres -d honeybee_before_20261227t101500z -c "SELECT created_at, tool_name, status, args_redacted FROM tool_calls WHERE created_at > '2026-12-27 02:15' ORDER BY created_at"
   ```

2. **Shut again what has been shut since:** API keys and workloads that were revoked, agents that were
   suspended, people who were disabled or lost a role, grants that were withdrawn, webhooks and issuers that
   were removed. The audit entries of the old database, or the copies that your
   [webhooks](api.md#webhooks) or SIEM have, list all of it.
3. **Check which policy is active.** One that was published since is gone.
4. **Passwords, second factors and single sign-on are as they were then.** Whoever has changed a password
   since signs in with the old one. If it was changed because somebody knew it, reset it.
5. **Let agents begin new sessions.** What they have read since the backup is no longer marked, so a
   conversation that has gone on would count as clean.
6. **Then release the stop**, tenant by tenant. The audit trail says who did and when, right after the entry
   `database.restored`.

The audit trail of the restored database verifies up to the moment of the backup and goes on from there. The
entries in between are in the old database, if it can be read. Keep it for as long as you may need them, and
drop it then:

```bash
docker compose exec -T postgres psql -U postgres -d postgres -c 'DROP DATABASE "honeybee_before_20261227t101500z"'
```

## A machine that is lost

What it takes: the recovery key, the copy of the secrets, a backup, and a checkout of the same version of this
repository or of a later one, on a machine that meets the [prerequisites](deployment.md#quick-start). In
`deploy/`, before anything is started:

```bash
backup/restore.sh --key /path/to/honeybee-recovery-key.asc --secrets /path/to/honeybee-secrets-20261227T020000Z.tar.gpg
```

```bash
docker compose build
```

```bash
backup/restore.sh --key /path/to/honeybee-recovery-key.asc /path/to/honeybee-20261227T021500Z.dump.gpg
```

```bash
backup/restore.sh --switch
```

The last command starts everything, backups included, which the same recovery key opens. The certificates of
the TLS connections come back with the secrets, so agents and resources that trust the deployment's CA need
no change, provided that the new machine is reached by the same names. Then
[After a restore](#after-a-restore).

## Updating and going back

From version C3 on, one command does it, in a deployment that runs from a git checkout and builds its images
there:

```bash
git fetch --tags
```

```bash
./update.sh <version>
```

It makes a backup and builds the new version while the old one goes on. Then it stops the gateway, which ends
the calls under way and records them first, applies the migrations and starts everything anew. If that does
not become healthy, the script shows its last log lines and **goes back by itself** to the version before,
with the images that ran. In between, agents get no answer: until the new version is healthy, and in the worst
case for the 75 seconds more that a long call may take. What each version changes for you is in
[deployment.md](deployment.md#updating-a-deployment).

**It stops before anything is replaced if the new version takes parts of your policies for nothing.** A version can
stop honouring something that a policy rests on, because it turned out to be unsafe. Calls that ran by themselves then
wait for a person, and that should not be found out from the queue. The script lists the policies concerned, and the tools
that no longer run by themselves, and what to do. If you accept it for now, tell the people who decide, and say `--anyway` as well. The question can be asked by hand
too, of the version that runs:

```bash
docker compose run --rm ops check-policies
```

If the trouble shows only later:

```bash
./update.sh --back
```

**Going back does not touch the database.** The versions of the schema are numbered, and the first of the four
digits is their *generation*. Within a generation a migration only adds what an older version can do without,
so an older version works with a newer schema, `migrate` leaves that alone, and `/readyz` calls it `ahead`.
Two tests hold every new migration to that rule, and it was tried as a whole: the 516 integration tests of the
version before C3 (`edb9cbc`), all but those of its own migrations, passed on C3's schema on 2026-12-28. A
migration that cannot keep to the rule begins a new generation.
Going back over that takes the backup from before the update, and `update.sh` says so before it begins.

**An older version does not know the protections that came after it.** It does not refuse to run without
them: it ignores them. `update.sh` therefore asks before it goes to an older one, and stops if it finds any in
use. The question can be asked by hand as well:

```bash
docker compose run --rm ops check-rollback --to 0015
```

It names each tenant, agent and key concerned, and what the older version makes of it, for example that a key
which is bound to a certificate is good without it again. The exit status is 2 if going back would open
something that is shut now. With `--anyway`, `update.sh` goes back all the same. It is 3 if the older version could not
work with this database at all, because its audit trails are under a [key that was changed](#changing-the-audit-key).
Then `update.sh` does not go back, whatever you say.

**To take back the Python in the API image, and nothing else:** `./update.sh --back` does it right after the update
that brought it. Later, when other changes have followed, build the image as it was before, on Debian's Python, from the
file that is kept for this:

```bash
cp backend/Dockerfile.debian backend/Dockerfile
```

Commit that, and `./update.sh` to the commit. Nothing in the database depends on which Python wrote it. The recovery test
does both on every push, there and back.

**To go back from C3 to a version before it**, there is no command: those versions do not have the script,
their `migrate` fails at a schema it does not know, and they speak to PostgreSQL and Valkey without TLS. Restore
the backup from before the update with the checkout and the `secrets/` of that time.

**Without this script** (images from a registry, or an orchestrator of your own): make a backup, run `honeybee
migrate` of the new version once, then replace the processes. Old and new ones may run side by side within a
generation. Take a new process into service when its `/readyz` answers 200: it answers 503 while the schema is
older than the version needs.

## What can be lost, and how long it takes

There is no point-in-time recovery: a restore goes back to a backup, and what came after is lost to the
gateway.

`deploy/recovery-test.sh` measures the rest. This is from CI on 2026-12-27 (commit `08f6d8a`), on a machine of
GitHub's with an almost empty database:

| | Took | The gateway gave no answer for |
|---|---|---|
| A backup | 7 s | 0 s |
| An exercise: a restore with every check, next to the database in use | 9 s | 0 s |
| A new machine: the restore, then the start of everything | 14 s and 22 s | (there was none) |
| An update, with its backup and its build | 36 s | 19 s |
| Going back | 31 s | 18 s |
| An update that does not become healthy, and the way back by itself | 125 s | 108 s |

A backup and a restore take longer with more data, and a migration can. This is with the database that a study
of the evaluation had left behind (95,000 tool calls, 280,000 audit entries, 554 MB), on the development machine and
without containers, at commit `83a83df`: a backup 7 s and 67 MB, a restore with every check 59 s, the switch to it
41 s, and the migration from C2's schema 2 s. Most of the restore and nearly all of the switch goes into recomputing
every audit entry, and nothing is stopped while that runs. Your own exercise tells you how long yours take.

Not covered, and to be decided before real operations depend on the gateway: replication and failover, a
second site, and recovery to a moment between two backups. A managed PostgreSQL has these, and
[pilot-readiness.md](pilot-readiness.md#high-availability) says what to ask of it. The
[residual risk](threat-model.md#8-residual-risks) is RR-33.
