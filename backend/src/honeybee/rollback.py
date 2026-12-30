"""What an older version of Honeybee would make of this database (docs/recovery.md, "Going back").

Going back needs no change to the schema: within a generation of it, older code finds everything it knows
(:mod:`honeybee.db.schema`). But it knows only the protections that existed when it was written, and it
ignores the others without a word. An API key that is bound to a certificate is good on its own again, and a
password opens an account whose organization has refused passwords. Whoever goes back should hear that before,
and not from an incident.

``LOSSES`` lists it, by the migration that a protection came with. ``tests/unit/test_schema_version.py`` holds
that every migration since the oldest version that anybody may go back to is either in there or in
``NOTHING_LOST``.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any, Literal

from sqlalchemy import Select, select
from sqlalchemy.orm import InstrumentedAttribute

from honeybee.db.models import (
    Agent,
    AgentApiKey,
    AgentWorkload,
    ShadowStudy,
    SsoProvider,
    Tenant,
    Tool,
    User,
)
from honeybee.db.session import Database
from honeybee.retention import tenant_ids

OLDEST = "0015"  # the schema of the oldest version that this list is complete for
NOTHING_LOST = frozenset({"0018"})  # a table that says when jobs of the deployment last ran
_NAMES = 20  # how many are named; the count is of all of them


@dataclass(frozen=True, slots=True)
class Loss:
    since: str
    # "opens": a door that is shut now. "stops": something that works now, and would be refused.
    effect: Literal["opens", "stops"]
    what: str
    then: str
    of: InstrumentedAttribute[uuid.UUID]  # the tenant: the owner of the tables sees every tenant's keys
    found: Select[Any]  # one name for each


LOSSES: tuple[Loss, ...] = (
    Loss(
        "0016", "opens", "an organization where an API key alone is not enough",
        "every API key of its agents is good by itself, for whoever has got hold of it",
        Tenant.id,
        select(Tenant.slug).where(Tenant.static_keys_allowed.is_(False)),
    ),
    Loss(
        "0016", "opens", "an agent whose API key alone is not enough",
        "each of its API keys is good by itself, for whoever has got hold of it",
        Agent.tenant_id,
        select(Agent.slug).where(Agent.static_keys_allowed.is_(False), Agent.status != "decommissioned"),
    ),
    Loss(
        "0016", "opens", "an API key that is only good together with a client certificate",
        "it is good without the certificate",
        AgentApiKey.tenant_id,
        select(AgentApiKey.key_id).where(
            AgentApiKey.certificate.is_not(None), AgentApiKey.revoked_at.is_(None)
        ),
    ),
    Loss(
        "0016", "stops", "an agent that signs in with the tokens of its platform",
        "its tokens are refused: it needs an API key",
        Agent.tenant_id,
        select(Agent.slug)
        .where(Agent.id.in_(select(AgentWorkload.agent_id).where(AgentWorkload.revoked_at.is_(None)))),
    ),
    Loss(
        "0017", "opens", "an organization that refuses passwords",
        "its people's passwords are accepted again, and one that was stolen is enough to be them",
        Tenant.id,
        select(Tenant.slug)
        .where(Tenant.id.in_(select(SsoProvider.tenant_id).where(SsoProvider.passwords_allowed.is_(False)))),
    ),
    Loss(
        "0017", "opens", "an organization whose people sign in at their identity provider",
        "whoever is signed in stays so until the session ends, whatever becomes of the connection. Nobody "
        "else can sign in without a password",
        Tenant.id,
        select(Tenant.slug).where(Tenant.id.in_(select(SsoProvider.tenant_id).where(SsoProvider.enabled))),
    ),
    Loss(
        "0017", "stops", "a person without a password",
        "they cannot sign in: an administrator has to give them one",
        User.tenant_id,
        select(User.id).where(User.password_hash.is_(None), User.status == "active"),
    ),
    # Of ADR-0026, which came without a migration, and of ADR-0027.
    Loss(
        "0019", "stops", "a tool that asks a financial authority",
        "each of its calls is refused: that version does not know what a financial authority is",
        Tool.tenant_id,
        select(Tool.name).where(Tool.enabled, Tool.facts["records"].has_key("authorization")),
    ),
    Loss(
        "0019", "opens", "a tool that is decided on with records",
        "nobody asks for them again before anything is sent, an answer that a cache has kept for two "
        "minutes is believed, an approval that somebody has noted on a ticket counts as one, and two tools "
        "can be let through for the same payment at the same time",
        Tool.tenant_id,
        select(Tool.name).where(
            Tool.enabled, Tool.facts != {}, Tool.side_effect.not_in(("none", "read")),
            Tool.facts["records"].has_key("authorization").is_not(True),
        ),
    ),
    Loss(
        "0020", "opens", "a shadow evaluation that is to be deleted when its time has passed",
        "it stays in the database: that version does not know of it",
        ShadowStudy.tenant_id,
        select(ShadowStudy.id),
    ),
    Loss(
        "0020", "stops", "an organization that only evaluates",
        "its people cannot sign in",
        Tenant.id,
        select(Tenant.slug).where(Tenant.status == "evaluation"),
    ),
)  # fmt: skip


async def losses(owner: Database, to: str) -> list[dict[str, Any]]:
    """What is set up in this database that a version whose newest migration is ``to`` does not know."""
    found: list[dict[str, Any]] = []
    for tenant_id in await tenant_ids(owner):
        found += await _of_tenant(owner, tenant_id, to)
    return found


async def _of_tenant(owner: Database, tenant_id: uuid.UUID, to: str) -> list[dict[str, Any]]:
    found = []
    async with owner.tenant_tx(tenant_id) as tx:
        for loss in LOSSES:
            if loss.since <= to:
                continue
            of_tenant = loss.found.where(loss.of == tenant_id)
            names = sorted(str(name) for name in (await tx.execute(of_tenant)).scalars())
            if names:
                found.append(
                    {
                        "tenant_id": str(tenant_id),
                        "since": loss.since,
                        "effect": loss.effect,
                        "what": loss.what,
                        "then": loss.then,
                        "count": len(names),
                        "names": names[:_NAMES],
                    }
                )
    return found
