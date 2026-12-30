"""Every tenant's audit trail at once: verified once a day, and moved to a new version of the key (ADR-0029).

Both take the owner of the schema, which alone sees every tenant and can change the version of a trail.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from honeybee.audit import OLDER_KEY, AuditLogger, key_change
from honeybee.db.session import Database


class TrailsBehindError(RuntimeError):
    """Some trails were moved to the newest version of the key before, and these are not under it."""

    def __init__(self, version: int, moved: int, behind: Sequence[uuid.UUID]) -> None:
        super().__init__(
            f"nothing was changed. {moved} audit trails were moved to version {version} before, and these "
            f"were not, or not any more: {', '.join(map(str, behind))}. Unless this command was interrupted, "
            "somebody has taken entries away: compare them with your copies. Then name one with --tenant-id "
            "to move it"
        )


@dataclass(slots=True)
class Checked:
    """What a look at every trail came to."""

    trails: int = 0
    entries: int = 0
    broken: list[dict[str, Any]] = field(default_factory=list)
    # In order, and under an older version of the key than the newest, to which none was moved so far.
    waiting: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {"trails": self.trails, "entries": self.entries, "broken": len(self.broken)}


async def check(db: Database, audit: AuditLogger, tenants: Sequence[uuid.UUID]) -> Checked:
    """Verifies the whole trail of each, one snapshot after the other."""
    found, older, moved = Checked(), [], False
    for tenant_id in tenants:
        async with db.tenant_tx(tenant_id, snapshot=True) as tx:
            result = await audit.verify(tx, tenant_id)
            moved = moved or (await key_change(tx, tenant_id, audit.newest))[1]
        found.trails += 1
        found.entries += result.checked
        said = {"tenant_id": str(tenant_id), "error": result.error, "seq": result.failed_seq}
        if result.error == OLDER_KEY:
            older.append(said)
        elif not result.ok:
            found.broken.append(said)
    # Before the change that is as it should be. After it, what came under the new version was taken away.
    if moved:
        found.broken += older
    else:
        found.waiting = [str(said["tenant_id"]) for said in older]
    return found


async def move_to_newest_key(
    db: Database, audit: AuditLogger, tenants: Sequence[uuid.UUID], *, now: datetime, named: bool = False
) -> AsyncIterator[dict[str, Any]]:
    """Puts each trail under the newest version, and says of each change where it is on the trail.

    With the old version and the owner's access, somebody could take a change back, and everything recorded
    since. To move such a trail once more would cover that up: it takes somebody who has ``named`` it.
    """
    behind, moved = [], 0
    for tenant_id in tenants:
        async with db.tenant_tx(tenant_id) as tx:
            version, before = await key_change(tx, tenant_id, audit.newest)
        if version is not None and version != audit.newest:
            behind.append(tenant_id)
        moved += before
    if behind and moved and not named:
        raise TrailsBehindError(audit.newest, moved, behind)
    for tenant_id in behind:
        async with db.tenant_tx(tenant_id) as tx:
            entry = await audit.change_key(tx, tenant_id=tenant_id, now=now)
            said = {} if entry is None else {"seq": entry.seq, "mac": entry.mac, **entry.details}
        if said:  # another run may have been faster
            yield {"tenant_id": str(tenant_id), **said}
