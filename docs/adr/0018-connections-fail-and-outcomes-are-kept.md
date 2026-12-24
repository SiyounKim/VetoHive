# ADR-0018: Every wait ends, and a process records later what it knows

**Status:** Accepted · **Date:** 2026-12-24 · Adds to
[ADR-0014](0014-unknown-outcomes-are-reconciled.md)

## Context
The fault injection of M9 replaced functions of the gateway by ones that raise. Real connections
fail in more ways: a peer can go silent without an error, act on a request and never be heard again, or
vanish while the database commits, when nobody can tell whether it did. We put a proxy that does all
this between the gateway and PostgreSQL, Redis and the protected services, and broke the connection at
every request that a call makes, one run for each
([evaluation.md](../evaluation.md#59-connections-that-break)). Nothing was performed twice or without
permission, and the audit chain stayed intact. Four things were wrong:

- **There was no limit on waiting for the database.** When it went silent, a call had no answer after
  25 seconds, when we stopped waiting; the operating system gives up after many minutes.
- **A gateway process that vanished kept its locks.** Among them is the one on the head of the
  tenant's audit chain. Every other call of that tenant waited for it, at every other process, until
  the database server noticed that the peer was gone (by default after about two hours).
- **A Redis that did not answer cost every call 1 to 10 seconds**, though no decision needs Redis.
- **Work for people that nobody needed to do.** Mails and notes, about which no service can be asked,
  ended as `unknown` although the gateway had got the answer, or knew that it had sent nothing. It just
  could not write that down at that moment.

## Decision

### Every wait has a limit
- A new database connection gets 5 seconds, a statement 15 (waiting for a lock included). The driver
  gives up a second after the server does, so a server that is alive has the last word.
- The server ends a transaction that has done nothing for **10 seconds**. The gateway never waits for
  anything but the database inside a transaction, so such a transaction has lost its process. The limit
  is below that of a statement on purpose: whoever waits for the lost process's locks gets them.
- Redis gets half a second. After a failure it is left alone for 5 seconds, then one call looks whether
  it is back. Meanwhile limits are counted per process, as before.
- Jobs that an operator starts (deleting old records, checking a whole audit trail) have no limit on a
  statement.

### A database that cannot be used is a `503`, and it means "not sent"
`DatabaseUnavailableError` tells "the database cannot be used" from "this statement is wrong". Every route
answers it with `503 temporarily_unavailable` and `Retry-After`. For a tool call it is a promise that
nothing was sent, since every failure after the decision is handled inside the pipeline. **Nothing is
decided without the database**, whatever the policy says: it holds the policy, the session's labels, the
approvals and the audit trail.

### A process keeps what it could not record
- **An outcome** that no attempt could record stays in the memory of the process that got it. The job that
  looks after open calls records it as soon as the database takes it, before it does anything else. The
  audit entry names both times: when the answer came, and when it was written down.
- **A decision whose COMMIT was not confirmed** may be on record or not. The gateway does not send the call.
  If the decision turns out to be on record, the call is recorded as `failed` (`decision_not_confirmed`)
  and gives back its key and its approval.
- If the job of another process has marked the call `unknown` in the meantime, the real outcome replaces
  that, and the event that asked for a person is closed.
- A process that stops makes one more attempt, and names in its log the calls it could not record.
- At most 1,000 outcomes are kept, without arguments or answers: only what the record needs.

### Alternatives considered
- **Write outcomes to a local file.** It would survive a crash of the process. The containers have
  read-only file systems and no volume, the file would hold data of all tenants outside the database's
  access rules, and somebody would have to bring it back after a host is lost. The calls that such a file
  would save are few, and they are not lost without it: they are asked about, or shown to a person.
- **Decide from a copy of the policy while the database is away.** Reads might go on. But a copy does not
  know about a stopped agent, an engaged kill switch or a session that has read something bad, and nothing
  it does would be in the audit trail.
- **Retry the decision when its COMMIT was not confirmed.** It might be on record twice then, or use up an
  approval that it no longer has. The agent retries with its key, which is safe.

## Consequences
- After the change, the same enumeration left nothing to a person that the gateway could know. What is left
  are answers that nobody has: the connection to a service that cannot be asked broke while the call was
  under way.
- **What remains.** Kept outcomes are lost with their process. So during a database outage, do not restart
  the API: `honeybee_tool_call_outcomes_kept` shows how many outcomes a process holds. A process without
  background tasks does not record them at all ([configuration.md](../configuration.md)).
- A statement that takes over 15 seconds fails. An installation with very slow storage can raise the limit
  (`HONEYBEE_DB_STATEMENT_TIMEOUT_SECONDS`).
- While the database is silent, a call takes up to about 18 seconds to fail (15, one more for the driver,
  two to give up the connection), and 5 once no connection is left. A caller with a shorter limit sees
  no answer and retries with its key.
