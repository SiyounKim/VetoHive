"""What this version takes for nothing in the policies and tools that were there before it.

They stay in force through an update. A later version can go by less of them, though. Since ADR-0026 no
support ticket authorizes a refund, whatever the policy says about it. Since ADR-0027 nothing runs by itself
on a record that has only a date to show that it is of now. And what a support ticket says from the start
counts only if the company has said that no program can create one. Then more waits for a person than on the
day before, and that should not be found out from the queue. The console says it to the organization
(:func:`honeybee.api.definitions.outdated_parts`), and this module to whoever runs the gateway. They can ask
the new version before it replaces the old one: only policies and tools are read, which works with the
schema of the version before (docs/recovery.md, "Updating and going back").
"""

from __future__ import annotations

from typing import Any

from pydantic import ValidationError
from sqlalchemy import select

from honeybee.db.models import PolicyVersion, Tool
from honeybee.db.session import Database
from honeybee.gateway.duplicates import can_change_something
from honeybee.gateway.trusted import RECORDS, THE_RECORD, never_current
from honeybee.policy.document import PolicyDocument
from honeybee.records import Kind, SourceConfigError
from honeybee.records.intercom import leaves_open_who_creates
from honeybee.retention import tenant_ids

UNREADABLE = "this version cannot read the policy, so it refuses every call: activate another one"
NOT_READ = "this version cannot read where its records are, so it refuses every call: define the tool anew"
WHO_CREATES = (
    "what a ticket says from the start does not count, until somebody says whether only people can create "
    "tickets (only_people_create)"
)


async def outdated(owner: Database) -> list[dict[str, Any]]:
    """The active policies with parts that have no effect, and which parts these are. Then the tools in use
    whose every change waits for a person, because of records that cannot show that they are of now."""
    found: list[dict[str, Any]] = []
    for tenant_id in await tenant_ids(owner):
        active = select(PolicyVersion.version, PolicyVersion.document).where(
            PolicyVersion.tenant_id == tenant_id, PolicyVersion.status == "active"
        )
        rest_on_records = (
            select(Tool.name, Tool.facts, Tool.connector, Tool.side_effect, Tool.egress)
            .where(Tool.tenant_id == tenant_id, Tool.enabled, Tool.facts != {})
            .order_by(Tool.name)
        )
        async with owner.tenant_tx(tenant_id) as tx:
            policy = (await tx.execute(active)).one_or_none()
            tools = (await tx.execute(rest_on_records)).all()
        if policy is not None:
            try:
                parts = PolicyDocument.model_validate(policy.document).outdated()
            except ValidationError:
                parts = [UNREADABLE]
            if parts:
                found.append(
                    {"tenant_id": str(tenant_id), "policy_version": policy.version, "no_effect": parts}
                )
        for tool in tools:
            if not (tool.egress or can_change_something(tool.side_effect)):
                continue
            try:
                only_dated = sorted(never_current(tool.facts, tool.connector))
                whose = ["its" if name == THE_RECORD else f"the {name}" for name in only_dated]
                waits = [f"nothing but a date shows that {name} record is of now" for name in whose]
                if leaves_open_who_creates((tool.facts.get(RECORDS) or {}).get(Kind.TICKET.value) or {}):
                    waits.append(WHO_CREATES)
            except SourceConfigError:
                waits = [NOT_READ]
            if waits:
                found.append({"tenant_id": str(tenant_id), "tool": tool.name, "a_person_decides": waits})
    return found
