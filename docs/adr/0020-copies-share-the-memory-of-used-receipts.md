# ADR-0020: Copies of a protected service share one memory of used receipts

**Status:** Accepted · **Date:** 2026-12-26 · Adds to
[ADR-0013](0013-receipts-state-the-whole-decision.md)

## Context
A decision receipt is good for one request. The service that gets it remembers it until it expires, at
most 120 seconds later, and refuses the same receipt a second time. The reference verifier kept that memory
in its process. So whoever had captured a request could send it once more

- to **every other copy** of the service,
- and to the same copy **after a restart**.

The demo's payment service was safe all the same, because it performs an operation once per idempotency
key, on a durable record. Its mail service knows no keys: a test with two real processes sent one captured
mail twice, and a third time after a restart. Many real services are like the mail service.

## Decision
`honeybee_demo.used_receipts` separates *what* is remembered from *where*:

| Where | Good for | After a restart | Several copies |
|---|---|---|---|
| In the process | A service that runs once and does no harm by repeating a call | Forgotten | Each has its own |
| In a file (SQLite) | A service on one machine | Kept | Shared by the processes on that machine |
| In PostgreSQL | A service on several machines | Kept | Shared by all |

- **On record first, then act.** The receipt is written and committed before the service does anything. It
  is one statement, and the primary key decides: of any number of copies that get the same receipt at the
  same moment, one hears "new". The connection asks for `synchronous_commit = on`, the file for
  `synchronous = FULL`, so "committed" means on the disk whatever the default is.
- **It is the service's own database**, never Honeybee's. Protected services do not reach Honeybee's
  stores ([deployment.md](../deployment.md#network-segmentation)), and that stays so. The role needs
  `SELECT`, `INSERT` and `DELETE` on one table.
- **Not sure means no.** A memory that cannot be reached, does not answer within two seconds or is full
  refuses the call. It does so with a `403`: a `5xx` would tell the gateway that something may have
  happened, and here nothing has. A service that was told to use a database does not start without it.
- **Asked last.** Only a request that fits its receipt in every other respect uses it up. Otherwise anybody
  who has seen a receipt could spoil the genuine request.
- **Kept for an hour after it has expired**, by the database's clock. A copy whose clock is behind still
  accepts a receipt that is over for the others, and finds it there. A receipt that is older than that is
  refused, since its record may be gone.

### What it is not
- **It does not make an operation happen exactly once.** A service that stops between accepting a receipt
  and doing the work has used the receipt up and done nothing. The gateway then records the outcome as
  unknown and asks ([ADR-0014](0014-unknown-outcomes-are-reconciled.md)). What keeps a repeated *operation*
  from having a second effect is its idempotency key. A service whose effect is in the same database can put
  the receipt on record in the transaction that has the effect: both happen, or neither.
- **It is as durable as its database.** After a failover to a replica that lagged behind, the receipts of
  the last moments are forgotten, and could be used again until they expire.
- **It helps only services that check receipts** (RR-23).

### Alternatives considered
- **Valkey or Redis** (`SET NX` with an expiry). Less work per call. But when it stops it forgets what it
  has not written yet: up to a second of writes with an append-only file at its default setting, more with
  snapshots, and everything when it keeps nothing on disk (as ours). When memory runs out it may drop
  keys. Each of these is the gap that this decision closes.
- **Honeybee keeps the memory**, and services ask it. Then every service depends on Honeybee being there in
  the middle of its own operation, and needs a network path that it does not have today.
- **Shorter receipts.** They already last only as long as the request may take, plus 30 seconds for clocks
  that differ. A shorter life makes the window smaller and refuses genuine calls.

## Consequences
- A replicated service needs a table, and each call costs one insert with a write to the disk.
- The test that shows the gap stays in the suite, next to the one that shows it closed
  (`tests/integration/test_used_receipts.py`): real processes, killed without warning, with every copy sent
  the same captured request several times at once.
- Writing it showed a second defect, now fixed: of several genuine calls that reached a service which had
  just started, or for which the gateway's key had just changed, only the first waited for the key. The
  others were refused (`receipt_unknown_key`). Nothing was done without permission, but good calls failed.
- The verifier is still a reference in Python. A service in another language does the same with the
  statement in [deployment.md](../deployment.md#protected-resources).
