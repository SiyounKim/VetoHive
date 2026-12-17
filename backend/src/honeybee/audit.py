"""Tamper-evident audit log (ADR-0005).

Each tenant has its own hash chain. Entry ``n`` carries

    mac_n = HMAC-SHA256(K, canonical_json({fields of entry n, prev_mac = mac_{n-1}}))

with a key ``K`` that is held by the application, not the database. Properties:

* The runtime database role cannot UPDATE or DELETE ``audit_log`` (enforced by grants).
* Someone with database write access but without ``K`` (a DBA, a backup thief, an SQL
  injection) cannot modify, delete or reorder entries without breaking verification.
* Truncating the tail *and* rewriting the chain head is only detectable against an external
  anchor (exported head); see known limitations.
* Retention (``honeybee.retention``) deletes the oldest entries only together with a checkpoint
  entry, appended in the same transaction, that names the last deleted entry and its MAC.
  Verification starts from the oldest kept entry and requires it to follow that checkpoint, so
  any other deletion is still detected.

Appends serialize per tenant on the chain-head row, inside the caller's transaction, so an
entry commits atomically with the change it describes.
"""

from __future__ import annotations

import hashlib
import hmac
import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from honeybee.canonical import canonical_json, canonicalize
from honeybee.db.models import AUDIT_CHECKPOINT_ACTION, AuditChainHead, AuditLog
from honeybee.jsonutil import bounded, scrub

GENESIS_MAC = "0" * 64
# Written by a retention run. When it deleted audit entries, ``details.audit`` holds the
# checkpoint: ``through_seq`` and ``through_mac`` of the last deleted entry.
CHECKPOINT_ACTION = AUDIT_CHECKPOINT_ACTION
CHECKPOINT_ACTOR = ("system", "retention")  # actor_type, actor_id: only the pruning job


def _mac_payload(
    *,
    tenant_id: uuid.UUID,
    seq: int,
    occurred_at: datetime,
    actor_type: str,
    actor_id: str,
    action: str,
    target_type: str | None,
    target_id: str | None,
    outcome: str,
    details: Any,
    prev_mac: str,
    key_version: int,
) -> bytes:
    return canonical_json(
        {
            "v": 1,
            "tenant_id": str(tenant_id),
            "seq": seq,
            "occurred_at": occurred_at.isoformat(),
            "actor_type": actor_type,
            "actor_id": actor_id,
            "action": action,
            "target_type": target_type,
            "target_id": target_id,
            "outcome": outcome,
            "details": canonicalize(details),
            "prev_mac": prev_mac,
            "key_version": key_version,
        }
    ).encode()


@dataclass(frozen=True, slots=True)
class VerificationResult:
    ok: bool
    checked: int
    head_seq: int
    error: str | None = None
    failed_seq: int | None = None
    first_seq: int = 1  # higher once retention has deleted the oldest entries

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "checked": self.checked,
            "head_seq": self.head_seq,
            "first_seq": self.first_seq,
            "error": self.error,
            "failed_seq": self.failed_seq,
        }


class AuditLogger:
    def __init__(self, keys: dict[int, bytes]):
        if not keys:
            raise ValueError("audit key ring is empty")
        self._keys = dict(keys)
        self.active_version = max(keys)

    def _mac(self, version: int, payload: bytes) -> str:
        return hmac.new(self._keys[version], payload, hashlib.sha256).hexdigest()

    async def append(
        self,
        session: AsyncSession,
        *,
        tenant_id: uuid.UUID,
        actor_type: str,
        actor_id: str,
        action: str,
        occurred_at: datetime,
        outcome: str = "success",
        target_type: str | None = None,
        target_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> AuditLog:
        clean = canonicalize(scrub(bounded(details or {})))
        # Create-or-lock the chain head in one round trip: ON CONFLICT DO UPDATE takes the row
        # lock that serializes appends for this tenant until the transaction ends.
        last_seq, last_mac = (
            await session.execute(
                pg_insert(AuditChainHead)
                .values(tenant_id=tenant_id, last_seq=0, last_mac=GENESIS_MAC, updated_at=occurred_at)
                .on_conflict_do_update(index_elements=["tenant_id"], set_={"tenant_id": tenant_id})
                .returning(AuditChainHead.last_seq, AuditChainHead.last_mac)
            )
        ).one()
        seq = last_seq + 1
        version = self.active_version
        mac = self._mac(
            version,
            _mac_payload(
                tenant_id=tenant_id,
                seq=seq,
                occurred_at=occurred_at,
                actor_type=actor_type,
                actor_id=actor_id,
                action=action,
                target_type=target_type,
                target_id=target_id,
                outcome=outcome,
                details=clean,
                prev_mac=last_mac,
                key_version=version,
            ),
        )
        entry = AuditLog(
            tenant_id=tenant_id,
            seq=seq,
            occurred_at=occurred_at,
            actor_type=actor_type,
            actor_id=actor_id,
            action=action,
            target_type=target_type,
            target_id=target_id,
            outcome=outcome,
            details=clean,
            key_version=version,
            prev_mac=last_mac,
            mac=mac,
        )
        session.add(entry)
        await session.flush()
        await session.execute(
            update(AuditChainHead)
            .where(AuditChainHead.tenant_id == tenant_id)
            .values(last_seq=seq, last_mac=mac, updated_at=occurred_at)
        )
        return entry

    async def verify(self, session: AsyncSession, tenant_id: uuid.UUID) -> VerificationResult:
        """Recompute the kept chain for one tenant (O(n); run from an admin action or a job).

        Needs a snapshot transaction (``Database.tenant_tx(..., snapshot=True)``): the chain head,
        the oldest kept entry, the checkpoint and the entries must all be read from one state.
        Read one statement at a time, an append or a pruning run committing in between would
        look like tampering.
        """
        level = await session.scalar(select(func.current_setting("transaction_isolation")))
        if level not in ("repeatable read", "serializable"):
            raise RuntimeError("audit verification needs a snapshot: Database.tenant_tx(..., snapshot=True)")
        head = (
            await session.execute(select(AuditChainHead).where(AuditChainHead.tenant_id == tenant_id))
        ).scalar_one_or_none()
        head_seq = head.last_seq if head else 0
        expected_seq, prev = 1, GENESIS_MAC
        checkpoint: AuditLog | None = None
        first = await session.scalar(select(func.min(AuditLog.seq)).where(AuditLog.tenant_id == tenant_id))
        if first is not None and first > 1:
            # The oldest entries are gone. That is legitimate only if the newest checkpoint names
            # exactly the entry before the oldest one kept; its own MAC is verified below.
            checkpoint = await last_prune_entry(session, tenant_id, deleted_audit=True)
            point = checkpoint.details.get("audit") if checkpoint is not None else None
            if not (
                isinstance(point, dict)
                and isinstance(point.get("through_seq"), int)
                and isinstance(point.get("through_mac"), str)
            ):
                return VerificationResult(False, 0, head_seq, "sequence_gap", 1)
            expected_seq, prev = point["through_seq"] + 1, point["through_mac"]
            if first != expected_seq:
                return VerificationResult(False, 0, head_seq, "sequence_gap", expected_seq, expected_seq)
        start = expected_seq
        checked = 0
        stream = await session.stream_scalars(
            select(AuditLog).where(AuditLog.tenant_id == tenant_id).order_by(AuditLog.seq)
        )
        async for row in stream:
            if row.seq != expected_seq:
                return VerificationResult(False, checked, head_seq, "sequence_gap", expected_seq, start)
            if row.prev_mac != prev:
                return VerificationResult(False, checked, head_seq, "broken_link", row.seq, start)
            if row.key_version not in self._keys:
                return VerificationResult(False, checked, head_seq, "unknown_key_version", row.seq, start)
            # The checkpoint row comes back here as the same object (the session's identity map),
            # so the details that chose the starting point are the ones whose MAC is checked.
            payload = _mac_payload(
                tenant_id=row.tenant_id,
                seq=row.seq,
                occurred_at=row.occurred_at,
                actor_type=row.actor_type,
                actor_id=row.actor_id,
                action=row.action,
                target_type=row.target_type,
                target_id=row.target_id,
                outcome=row.outcome,
                details=row.details,
                prev_mac=row.prev_mac,
                key_version=row.key_version,
            )
            if not hmac.compare_digest(self._mac(row.key_version, payload), row.mac):
                return VerificationResult(False, checked, head_seq, "mac_mismatch", row.seq, start)
            prev = row.mac
            expected_seq += 1
            checked += 1
        if head is not None and (head.last_seq != expected_seq - 1 or head.last_mac != prev):
            return VerificationResult(False, checked, head_seq, "head_mismatch", head.last_seq, start)
        return VerificationResult(True, checked, head_seq, first_seq=start)


async def last_prune_entry(
    session: AsyncSession, tenant_id: uuid.UUID, *, deleted_audit: bool = False
) -> AuditLog | None:
    """The newest entry a retention run wrote; with ``deleted_audit``, the newest checkpoint.

    Only the pruning job writes this action as this actor. No API can append an entry with a
    chosen action, and a forged one would fail its MAC check during verification.
    """
    query = select(AuditLog).where(
        AuditLog.tenant_id == tenant_id,
        AuditLog.action == CHECKPOINT_ACTION,
        AuditLog.actor_type == CHECKPOINT_ACTOR[0],
        AuditLog.actor_id == CHECKPOINT_ACTOR[1],
    )
    if deleted_audit:  # ``details.audit`` is JSON null when the run deleted no audit entry
        query = query.where(AuditLog.details["audit"].astext.is_not(None))
    return (await session.execute(query.order_by(AuditLog.seq.desc()).limit(1))).scalar_one_or_none()
