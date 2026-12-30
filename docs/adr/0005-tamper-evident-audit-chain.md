# ADR-0005: Tamper-evident audit log via per-tenant HMAC chain

**Status:** Accepted · **Date:** 2026-12-14 · **Amended:** 2026-12-16 (M11), 2026-12-17 (H2), 2026-12-30 (C9)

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
  pruning was not implemented, and deleting the oldest entries by hand broke verification
  (RR-36 in the [threat model](../threat-model.md)).
- *Amendment (H2):* `honeybee prune` implements it ([database.md](../database.md#retention)).
  - A run deletes only a prefix of the chain, up to the first entry inside the window, and in
    the same transaction appends a `retention.pruned` entry naming the last deleted entry's
    `seq` and MAC.
  - Verification starts at the oldest kept entry and requires it to follow the newest
    checkpoint. The checkpoint is itself part of the verified chain, so deleting entries any
    other way, or deleting or editing the checkpoint, is detected.
  - Verification reads one snapshot, so an append or a run that commits meanwhile is not
    reported as tampering.
  - An attacker holding both owner access and `K_audit` can still forge a checkpoint (A6).
- *Amendment (C9):* `K_audit` can have several versions, each trail is under one of them and can be moved to the
  newest, and every trail is verified once a day ([ADR-0029](0029-the-audit-key-can-be-changed.md)).
