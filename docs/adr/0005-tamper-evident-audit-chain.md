# ADR-0005: Tamper-evident audit log via per-tenant HMAC chain

**Status:** Accepted · **Date:** 2026-12-14 · **Amended:** 2026-12-16 (M11)

## Decision
`audit_log` entries carry `seq`, `prev_mac` and
`mac = HMAC-SHA256(K_audit, canonical_json(entry fields) || prev_mac)`. `K_audit` is provided via
environment/secret store, never stored in the database. A per-tenant head row
(`audit_chain_heads`) is locked `FOR UPDATE` while appending, which serializes appends per tenant
and gives gap-free sequence numbers. The application role cannot `UPDATE`/`DELETE` audit rows.
`GET /v1/admin/audit/verify` (and `honeybee verify-audit`) recomputes the chain and reports the
first inconsistency. Chain heads (`seq`, `mac`) can be exported for external anchoring: the
newest entry from `GET /v1/admin/audit?limit=1` carries both. Nothing automates the anchoring.

## Consequences
- Detects modification, deletion, reordering and insertion by anyone lacking `K_audit`.
- Does not prevent tampering by an attacker holding both DB write access and `K_audit` (A6).
- Per-tenant serialization caps audit append throughput per tenant (documented; roadmap:
  batched Merkle checkpoints).
- Retention pruning requires the owner role and records a checkpoint entry. *Amendment (M11):*
  pruning is not implemented. Audit entries are kept until deleted by hand, and deleting the
  oldest entries breaks verification from the start of the chain. Tracked as RR-36 in the
  [threat model](../threat-model.md) and in [known-limitations.md](../known-limitations.md).
