# ADR-0003: PostgreSQL row-level security for tenant isolation

**Status:** Accepted · **Date:** 2026-12-14

## Decision
Every tenant-scoped table has `tenant_id` and an RLS policy
`tenant_id = current_setting('app.tenant_id', true)::uuid`, with `FORCE ROW LEVEL SECURITY`.
The application connects as `honeybee_app`, which owns no tables. Each request runs in a
transaction that begins with `SET LOCAL app.tenant_id`. The setting resets at transaction end,
so pooled connections cannot leak context.

Pre-tenant lookups (API-key and login resolution) go through two narrow `SECURITY DEFINER`
functions that return only the fields needed for authentication.

`honeybee_app` has `INSERT, SELECT` but not `UPDATE, DELETE` on `audit_log` (append-only, see
ADR-0005).

## Consequences
- A missing `WHERE tenant_id = …` in application code fails closed (returns no foreign rows).
- Migrations run as a separate owner role (`honeybee_owner`).
- Integration tests run on real PostgreSQL; SQLite is not supported.
