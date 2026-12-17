# ADR-0007: Post-commit event bus and synchronous automated response

**Status:** Accepted · **Date:** 2026-12-15 · **Amended:** 2026-12-17 (H2: transactional outbox)

## Context
Security events are written in the same transaction as the decision that produced them.
Consumers (automated response, webhook notifications, optional modules) must only see events
that actually committed, must not be able to break the request that produced them, and
containment (for example restricting an agent) should take effect before the agent's next
call.

## Decision
- `events.store()` records an `EventRef` for every stored event on the database session.
  `Database.tenant_tx` / `system_tx` hand the refs to the event bus **after** the commit
  succeeds. A rollback publishes nothing.
- `EventBus.publish` runs consumers in subscription order (`response`, then `webhooks`, then
  optional modules). A consumer exception is logged and does not reach the other consumers or
  the request.
- The response engine runs **inline**, after the commit and before the HTTP response is
  returned. A restriction or suspension therefore applies to the agent's next call. Requests
  that produce no events pay nothing; requests that do pay one policy read and, if a rule
  matches, one short transaction.
- Webhook delivery is never inline: the bus consumer only queues work for a background worker
  with a bounded queue. A slow receiver cannot slow the gateway.
- Events produced by responses (`event_type = "response_action"`) never trigger rules, so the
  response engine cannot feed back into itself.
- Response transactions take locks in one order (agent rows sorted by id, a per-tenant
  advisory lock, incident rows, the audit chain head), matching the admin API's
  agent → audit-head order.

## Consequences
- Delivery to consumers is **at most once**: a process crash between commit and publication
  loses the automated response for those events. The events themselves are durable and visible
  in the dashboard and the export API. A transactional outbox (an `event_outbox` table drained
  by a worker with retries) is on the roadmap and would make delivery at least once.
  *Superseded in H2 (below): delivery is now at least once.*
- Webhooks are best effort (bounded retries, drops counted in
  `honeybee_webhook_dropped_total`). The cursor-based export API is the reliable integration
  path for SIEMs.
- Automated responses on one tenant are serialized by the advisory lock. Per-tenant throughput
  of *matching* events is bounded by that lock; ordinary traffic is not affected.

## Amendment (H2): transactional outbox

### Context

M9's fault injection measured the cost of at-most-once delivery. With the consumer that runs
after a commit failing, decisions held, but no incident was opened and no agent was restricted
after a decoy tool call or a reused credential, and nothing caught up later (RR-11; finding 5
in [evaluation.md](../evaluation.md)). The same loss follows a crash between commit and
delivery.

### Decision

- **Every event gets an outbox row in its own transaction.** A statement-level trigger on
  `security_events` inserts one `event_outbox` row per new event
  ([database.md](../database.md#event_outbox)). No application code writes the rows, so no code
  path can commit an event without one: the operator CLI, which has no consumers, included. The
  rows are tenant data, under forced row-level security.
- **Delivery right after commit stays.** `Database.on_committed_events` is now
  `EventOutbox.deliver` (`honeybee/outbox.py`). It hands the events to the bus, tenant by
  tenant, as before, then deletes the rows of the events that every consumer handled. The
  response engine still acts before the HTTP response returns. When a consumer fails, the row
  keeps the consumers that did handle the event (`done`), the failed consumers' error types and
  the time of the next attempt.
- **A worker delivers what is left.** Every API process with background tasks runs it every
  10 seconds. It finds tenants with due rows through `hb_auth.outbox_due_tenants`, a
  `SECURITY DEFINER` function that returns tenant ids only. Per tenant, it claims up to 200 due
  rows with `FOR UPDATE SKIP LOCKED`, leases them for two minutes, delivers each event only to
  the consumers that have not handled it, and settles the rows as above. A new row becomes due
  30 seconds after it was written, which leaves the delivery right after commit time to finish.
  After a failure the delay is 30 seconds, doubled per attempt, at most 15 minutes. The worker
  never gives up. Scheduling uses the database clock, not the replicas'.
- **Consumers with database effects claim each event in the transaction that applies them.**
  The response engine (after its agent and advisory locks) and the deception bookkeeping add
  their name to the row's `done` list with a conditional update, and act only on the events
  they claimed. A second delivery, concurrent or later, finds the claim and does nothing. A
  consumer that fails raises once it has tried every tenant, so the outbox knows to deliver
  again; the response engine used to log the error and carry on.
- **Rows are locked in event id order** by every statement that locks several (claims,
  settling), so concurrent deliveries of the same events wait for each other rather than
  deadlock.
- **Webhooks stay best effort.** The webhook consumer only queues notifications in memory and
  claims nothing. A redelivered event can be notified twice, and a full queue still drops.
- **The backlog is measured.** The worker exports `honeybee_event_outbox_pending` and
  `honeybee_event_outbox_oldest_seconds` from `hb_auth.outbox_backlog()`, which returns counts
  only. `HoneybeeEventDeliveryBacklog` fires when an event has waited more than five minutes,
  for five minutes ([observability.md](../observability.md)).

### Consequences

- Delivery is **at least once** for every consumer. The automated response and the deception
  bookkeeping take effect **once** per event. A crash between commit and delivery, or a failing
  consumer, delays the automated response instead of losing it. After a crash the delay is at
  least 30 seconds, until a worker in any API process delivers the rows; after a failure, until
  the consumer works again.
- The outbox cannot make a broken response engine work. Decisions still hold while it is
  broken; containment waits for it.
- A delayed event is judged by the policy active when it is delivered, not when it was written.
- Requests that produce events pay one more short transaction (settling the rows). Requests
  without events pay nothing more.
- If no process runs background tasks (`HONEYBEE_BACKGROUND_TASKS_ENABLED=false` everywhere),
  nothing redelivers, and the backlog gauges stay at 0, so the backlog alert cannot fire. The
  reference deployment runs them in both API processes.
- Webhook notifications are still effectively at most once (an in-memory queue). The
  cursor-based export API remains the reliable integration path for SIEMs.
