"""``honeybee check-policies``: an operator hears which policies say something that this version takes for
nothing, and hears it before the update that makes it so (docs/recovery.md, "Updating and going back")."""

from __future__ import annotations

import json
from typing import Any

import pytest
from sqlalchemy import update

from honeybee.db.models import PolicyVersion
from honeybee.db.session import Database
from honeybee.outdated import UNREADABLE, outdated
from honeybee.rollback import OLDEST
from honeybee.services import Services
from tests.integration.conftest import Session, TenantInfo, publish_policy
from tests.integration.test_cli import DEVELOPMENT, _cli
from tests.integration.test_financial_authority import old_policy
from tests.integration.test_migrations import alembic

pytestmark = pytest.mark.db


async def test_an_operator_hears_which_policies_have_parts_without_effect(
    services: Services, admin: Session, tenant: TenantInfo, owner_database: Database
) -> None:
    async def of_tenant() -> list[dict[str, Any]]:
        return [found for found in await outdated(owner_database) if found["tenant_id"] == str(tenant.id)]

    assert await of_tenant() == []  # no policy, nothing to say
    await publish_policy(admin, {"agent_roles": {"clerk": {"capabilities": []}}})
    assert await of_tenant() == []
    await old_policy(services, admin, tenant)
    named = await of_tenant()
    assert [policy["policy_version"] for policy in named] == [77]
    found = named[0]
    assert any("an approval on a support ticket authorizes nothing" in part for part in found["no_effect"])

    def said(command: str) -> tuple[int, list[dict[str, Any]], str]:
        done = _cli([command], DEVELOPMENT)
        lines = [line for line in done.stdout.splitlines() if str(tenant.id) in line]
        return done.returncode, [json.loads(line) for line in lines], done.stdout

    assert said("check-policies")[:2] == (2, [found])
    # Before the update, the new version is asked about a database that has the older version's schema.
    await owner_database.dispose()
    try:
        await alembic("downgrade", OLDEST)
        assert said("check-policies")[:2] == (2, [found])
    finally:
        await alembic("upgrade", "head")
    # Whoever updates without the script has it in the log of the migrations, which have succeeded.
    status, lines, text = said("migrate")
    assert (status, lines) == (0, [found]) and "parts without effect" in text

    # What this version cannot read is not passed over.
    async with owner_database.tenant_tx(tenant.id) as tx:
        active = update(PolicyVersion).where(
            PolicyVersion.tenant_id == tenant.id, PolicyVersion.version == 77
        )
        await tx.execute(active.values(document={"schema_version": "of the future"}))
    [found] = await of_tenant()
    assert found["no_effect"] == [UNREADABLE]
