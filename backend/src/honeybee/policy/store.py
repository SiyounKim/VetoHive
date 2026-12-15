"""Active policy lookup with a per-version cache.

Each decision reads the active version's number and content hash (one indexed row) and only
re-parses the document when they change. A stored document that no longer validates fails
closed to the deny-all default instead of being partially applied.
"""

from __future__ import annotations

import logging
import uuid

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from honeybee.canonical import sha256_canonical
from honeybee.db.models import PolicyVersion
from honeybee.policy.document import DEFAULT_POLICY, PolicyDocument
from honeybee.policy.engine import CompiledPolicy

log = logging.getLogger("honeybee.policy")

DENY_ALL = CompiledPolicy.compile(DEFAULT_POLICY, version=None)


class PolicyStore:
    def __init__(self, max_entries: int = 10_000):
        self._cache: dict[uuid.UUID, tuple[int, str, CompiledPolicy]] = {}
        self._max = max_entries

    async def active(self, session: AsyncSession, tenant_id: uuid.UUID) -> CompiledPolicy:
        row = (
            await session.execute(
                select(PolicyVersion.version, PolicyVersion.document_hash).where(
                    PolicyVersion.tenant_id == tenant_id, PolicyVersion.status == "active"
                )
            )
        ).one_or_none()
        if row is None:
            return DENY_ALL
        version, doc_hash = row
        cached = self._cache.get(tenant_id)
        if cached and cached[0] == version and cached[1] == doc_hash:
            return cached[2]
        document = (
            await session.execute(
                select(PolicyVersion.document).where(
                    PolicyVersion.tenant_id == tenant_id, PolicyVersion.version == version
                )
            )
        ).scalar_one()
        # Integrity is checked on the JSON as stored, not on a re-serialization: a newer schema
        # that adds a defaulted section must not invalidate documents written by an older one.
        if sha256_canonical(document) != doc_hash:
            log.error(
                "policy v%s of tenant %s does not match its stored hash; failing closed", version, tenant_id
            )
            return DENY_ALL
        try:
            compiled = CompiledPolicy.compile(PolicyDocument.model_validate(document), version=version)
        except ValidationError:
            log.error("active policy v%s of tenant %s is invalid; failing closed", version, tenant_id)
            return DENY_ALL
        if len(self._cache) >= self._max:
            self._cache.clear()
        self._cache[tenant_id] = (version, doc_hash, compiled)
        return compiled
