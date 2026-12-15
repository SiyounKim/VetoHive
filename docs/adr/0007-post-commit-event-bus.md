# ADR-0007: Post-commit event bus and synchronous automated response

**Status:** Accepted · **Date:** 2026-12-15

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
- Webhooks are best effort (bounded retries, drops counted in
  `honeybee_webhook_dropped_total`). The cursor-based export API is the reliable integration
  path for SIEMs.
- Automated responses on one tenant are serialized by the advisory lock. Per-tenant throughput
  of *matching* events is bounded by that lock; ordinary traffic is not affected.
