"""Entry points used by :mod:`honeybee.plugins` (the only place that loads this package)."""

from __future__ import annotations

import uuid

from sqlalchemy import select, update

from honeybee.db.models import DeceptionAsset, SecurityEvent
from honeybee.deception.api import router
from honeybee.deception.detector import HoneytokenDetector, HoneytokenIndex
from honeybee.events import EventRef
from honeybee.outbox import claim
from honeybee.services import Services

__all__ = ["install", "router"]

TRIGGER_CATEGORIES = frozenset({"honeytoken_use", "decoy_interaction"})
CONSUMER = "deception"  # its name on the event bus and in the outbox's claims


def install(services: Services) -> None:
    """Register the honeytoken detector and the trigger bookkeeping. Idempotent."""
    if "deception" in services.plugins:
        return
    index = HoneytokenIndex(services)
    services.detection.async_detectors.append(HoneytokenDetector(index))

    async def on_events(refs: list[EventRef]) -> None:
        by_tenant: dict[uuid.UUID, list[int]] = {}
        for r in refs:
            if r.category in TRIGGER_CATEGORIES:
                by_tenant.setdefault(r.tenant_id, []).append(r.id)
        failed: list[Exception] = []
        for tenant_id, ids in by_tenant.items():
            try:
                await _count_triggers(services, tenant_id, ids)
            except Exception as exc:  # noqa: BLE001 - re-raised below; the outbox delivers again
                exc.add_note(f"deception trigger count for tenant {tenant_id}")
                failed.append(exc)
        if len(failed) == 1:
            raise failed[0]
        if failed:
            raise ExceptionGroup("deception trigger count failed for several tenants", failed)

    services.bus.subscribe(CONSUMER, on_events)
    services.plugins["deception"] = index


async def _count_triggers(services: Services, tenant_id: uuid.UUID, event_ids: list[int]) -> None:
    """Count each trigger once: the claim skips events a previous delivery already counted."""
    async with services.db.tenant_tx(tenant_id) as tx:
        claimed = await claim(tx, CONSUMER, event_ids)
        if not claimed:
            return
        events = (
            (await tx.execute(select(SecurityEvent).where(SecurityEvent.id.in_(claimed)))).scalars().all()
        )
        for e in events:
            evidence = e.evidence or {}
            if e.category == "honeytoken_use" and evidence.get("asset_id"):
                where = DeceptionAsset.id == uuid.UUID(str(evidence["asset_id"]))
            elif e.category == "decoy_interaction" and evidence.get("tool"):
                where = DeceptionAsset.placement == f"tool registry: {evidence['tool']}"
            else:
                continue
            await tx.execute(
                update(DeceptionAsset)
                .where(where)
                .values(
                    trigger_count=DeceptionAsset.trigger_count + 1,
                    last_triggered_at=e.occurred_at,
                )
                .execution_options(synchronize_session=False)
            )
