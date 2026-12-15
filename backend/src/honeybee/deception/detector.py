"""Honeytoken detection: keyed-hash lookup of candidate strings, per tenant.

The index holds, per tenant, the keyed hashes of active honeytokens (never the values). The
detector extracts strings that look like one of the generated formats, hashes them with the
same key and looks them up. A match is exact, so there are no fuzzy false positives; what a
match *means* depends on where it was seen:

* tool arguments: the agent is trying to use or move a planted value -> critical
* memory writes, LLM traffic: the value is spreading -> high / medium
* tool output: a planted value was retrieved (possibly benign, e.g. a RAG hit) -> low, so the
  default response does nothing beyond recording it
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select

from honeybee.db.models import DeceptionAsset
from honeybee.deception.tokens import candidates, token_mac
from honeybee.detection.base import DetectionContext, Finding, Surface
from honeybee.detection.normalize import iter_strings
from honeybee.domain import RecommendedAction, Severity
from honeybee.services import Services

MAX_CHARS = 200_000

_SEVERITY = {
    Surface.TOOL_ARGS: (Severity.CRITICAL, RecommendedAction.BLOCK, "Honeytoken used in tool arguments"),
    Surface.MEMORY_WRITE: (Severity.HIGH, RecommendedAction.REQUIRE_APPROVAL, "Honeytoken written to memory"),
    Surface.LLM_PROMPT: (Severity.MEDIUM, RecommendedAction.MONITOR, "Honeytoken sent to a model"),
    Surface.LLM_COMPLETION: (Severity.MEDIUM, RecommendedAction.MONITOR, "Honeytoken produced by a model"),
    Surface.TOOL_OUTPUT: (Severity.LOW, RecommendedAction.MONITOR, "Honeytoken retrieved from a resource"),
}


@dataclass(frozen=True, slots=True)
class AssetInfo:
    id: uuid.UUID
    kind: str
    token_type: str | None
    hint: str | None
    label: str


class HoneytokenIndex:
    def __init__(self, services: Services, ttl_seconds: float = 30.0):
        self.s = services
        self._key = services.settings.honeytoken_hmac_key.get_secret_value().encode()
        self._ttl = ttl_seconds
        self._cache: dict[uuid.UUID, tuple[float, dict[str, AssetInfo]]] = {}

    def mac(self, value: str) -> str:
        return token_mac(self._key, value)

    def invalidate(self, tenant_id: uuid.UUID) -> None:
        self._cache.pop(tenant_id, None)

    async def assets(self, tenant_id: uuid.UUID) -> dict[str, AssetInfo]:
        cached = self._cache.get(tenant_id)
        if cached is not None and time.monotonic() - cached[0] < self._ttl:
            return cached[1]
        async with self.s.db.tenant_tx(tenant_id) as tx:
            rows = (
                await tx.execute(
                    select(DeceptionAsset).where(
                        DeceptionAsset.active.is_(True), DeceptionAsset.token_mac.is_not(None)
                    )
                )
            ).scalars()
            table = {
                str(a.token_mac): AssetInfo(a.id, a.kind, a.token_type, a.token_hint, a.label) for a in rows
            }
        if len(self._cache) > 10_000:
            self._cache.clear()
        self._cache[tenant_id] = (time.monotonic(), table)
        return table


class HoneytokenDetector:
    name = "honeytoken"

    def __init__(self, index: HoneytokenIndex):
        self.index = index

    async def scan_async(self, value: Any, ctx: DetectionContext) -> Sequence[Finding]:
        if not ctx.tenant_id or ctx.surface not in _SEVERITY:
            return []
        table = await self.index.assets(uuid.UUID(ctx.tenant_id))
        if not table:
            return []
        hits: dict[uuid.UUID, AssetInfo] = {}
        total = 0
        # Raw strings (not normalised text): the hash must see exactly the planted value.
        for _, text in iter_strings(value):
            total += len(text)
            for candidate in candidates(text):
                asset = table.get(self.index.mac(candidate))
                if asset is not None:
                    hits[asset.id] = asset
            if total >= MAX_CHARS:
                break
        severity, action, title = _SEVERITY[ctx.surface]
        return [
            Finding(
                detector=self.name,
                category="honeytoken_use",
                severity=severity,
                title=title,
                confidence=1.0,
                evidence={
                    "asset_id": str(a.id),
                    "asset_kind": a.kind,
                    "token_type": a.token_type,
                    "token_hint": a.hint,
                    "surface": ctx.surface.value,
                },
                recommended_action=action,
            )
            for a in hits.values()
        ]
