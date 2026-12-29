"""What this version takes for nothing in the policies that were there before it.

A policy stays in force through an update. A later version can go by less of it, though: since ADR-0026 no
support ticket authorizes a refund, whatever the policy says about it. Then more waits for a person than on
the day before, and that should not be found out from the queue. The console says it to the organization
(:func:`honeybee.api.definitions.outdated_parts`), and this module to whoever runs the gateway. They can ask
the new version before it replaces the old one: only the policies are read, which works with the schema of
the version before (docs/recovery.md, "Updating and going back").
"""

from __future__ import annotations

from typing import Any

from pydantic import ValidationError
from sqlalchemy import select

from honeybee.db.models import PolicyVersion
from honeybee.db.session import Database
from honeybee.policy.document import PolicyDocument
from honeybee.retention import tenant_ids

UNREADABLE = "this version cannot read the policy, so it refuses every call: activate another one"


async def outdated(owner: Database) -> list[dict[str, Any]]:
    """The active policies with parts that have no effect, and which parts these are."""
    found = []
    for tenant_id in await tenant_ids(owner):
        active = select(PolicyVersion.version, PolicyVersion.document).where(
            PolicyVersion.tenant_id == tenant_id, PolicyVersion.status == "active"
        )
        async with owner.tenant_tx(tenant_id) as tx:
            policy = (await tx.execute(active)).one_or_none()
        if policy is None:
            continue
        try:
            parts = PolicyDocument.model_validate(policy.document).outdated()
        except ValidationError:
            parts = [UNREADABLE]
        if parts:
            found.append({"tenant_id": str(tenant_id), "policy_version": policy.version, "no_effect": parts})
    return found
