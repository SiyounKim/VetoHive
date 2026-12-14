"""Tamper-evident audit log (ADR-0005).

Each tenant has its own hash chain. Entry ``n`` carries

    mac_n = HMAC-SHA256(K, canonical_json({fields of entry n, prev_mac = mac_{n-1}}))

with a key ``K`` that is held by the application, not the database. Properties:

* The runtime database role cannot UPDATE or DELETE ``audit_log`` (enforced by grants).
* Someone with database write access but without ``K`` (a DBA, a backup thief, an SQL
  injection) cannot modify, delete or reorder entries without breaking verification.
* Truncating the tail *and* rewriting the chain head is only detectable against an external
  anchor (exported head); see known limitations.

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

from sqlalchemy import select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from honeybee.canonical import canonical_json, canonicalize
from honeybee.db.models import AuditChainHead, AuditLog
from honeybee.jsonutil import bounded, scrub

GENESIS_MAC = "0" * 64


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

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "checked": self.checked,
            "head_seq": self.head_seq,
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
        """Recompute the whole chain for one tenant (O(n); run from an admin action or a job)."""
        head = (
            await session.execute(select(AuditChainHead).where(AuditChainHead.tenant_id == tenant_id))
        ).scalar_one_or_none()
        head_seq = head.last_seq if head else 0
        expected_seq, prev = 1, GENESIS_MAC
        checked = 0
        stream = await session.stream_scalars(
            select(AuditLog).where(AuditLog.tenant_id == tenant_id).order_by(AuditLog.seq)
        )
        async for row in stream:
            if row.seq != expected_seq:
                return VerificationResult(False, checked, head_seq, "sequence_gap", expected_seq)
            if row.prev_mac != prev:
                return VerificationResult(False, checked, head_seq, "broken_link", row.seq)
            if row.key_version not in self._keys:
                return VerificationResult(False, checked, head_seq, "unknown_key_version", row.seq)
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
                return VerificationResult(False, checked, head_seq, "mac_mismatch", row.seq)
            prev = row.mac
            expected_seq += 1
            checked += 1
        if head is not None and (head.last_seq != checked or head.last_mac != prev):
            return VerificationResult(False, checked, head_seq, "head_mismatch", head.last_seq)
        return VerificationResult(True, checked, head_seq)
