"""``honeybee check-policies``: an operator hears which policies say something that this version takes for
nothing, and hears it before the update that makes it so (docs/recovery.md, "Updating and going back")."""

from __future__ import annotations

import json
from typing import Any

import pytest
from sqlalchemy import update

from honeybee.db.models import PolicyVersion, Tool
from honeybee.db.session import Database
from honeybee.outdated import NOT_READ, UNREADABLE, WHO_CREATES, outdated
from honeybee.rollback import OLDEST
from honeybee.services import Services
from tests.integration.conftest import Session, TenantInfo, publish_policy
from tests.integration.refund_desk import COMPLETE, SECRETS, TICKET, TOOL, template
from tests.integration.test_cli import DEVELOPMENT, _cli
from tests.integration.test_evidence_freshness import CRM_RECORD
from tests.integration.test_financial_authority import old_policy
from tests.integration.test_migrations import alembic
from tests.integration.test_trusted_records import TOOLS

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


async def test_an_operator_hears_which_tools_no_longer_go_by_themselves(
    services: Services, admin: Session, tenant: TenantInfo, owner_database: Database
) -> None:
    """Their records have nothing but a date to show that they are of now (ADR-0027). After the update a
    person decides on every one of their changes, and that is said before it."""

    async def named() -> dict[str, list[str]]:
        found = [found for found in await outdated(owner_database) if found["tenant_id"] == str(tenant.id)]
        assert all(set(tool) == {"tenant_id", "tool", "a_person_decides"} for tool in found)
        return {tool["tool"]: tool["a_person_decides"] for tool in found}

    for name, value in (SECRETS | {"crm-read": "a-key-of-the-crm"}).items():
        await admin.ok("put", f"/v1/admin/connector-secrets/{name}", {"value": value})
    refund, _ = template(COMPLETE | {"customer": CRM_RECORD})
    await admin.ok("post", "/v1/admin/tools", refund)
    assert await named() == {}  # the providers number their answers, the others repeat the question's value
    without = {name: value for name, value in CRM_RECORD.items() if name != "echo"}
    records = {"records": COMPLETE | {"customer": without}}
    await admin.ok("patch", f"/v1/admin/tools/{TOOL}", {"facts": records})
    of_customer = "nothing but a date shows that the customer record is of now"
    assert await named() == {TOOL: [of_customer]}
    # A support desk from before anybody was asked who can create tickets there. Either answer will do.
    not_asked = {name: value for name, value in TICKET.items() if name != "only_people_create"}
    for ticket, waits in (
        (not_asked, [of_customer, WHO_CREATES]),
        (not_asked | {"bots_may_file": True}, [of_customer]),
        (not_asked | {"only_people_create": False}, [of_customer]),
    ):
        facts = {"records": records["records"] | {"ticket": ticket}}
        await admin.ok("patch", f"/v1/admin/tools/{TOOL}", {"facts": facts})
        assert await named() == {TOOL: waits}

    # The company's own record: whoever gets a receipt compares it, and another company does not.
    own = TOOLS[-1] | {"name": "billing.own"}
    elsewhere = own | {"name": "billing.elsewhere", "connector": own["connector"] | {"third_party": True}}
    reads = elsewhere | {"name": "billing.show", "side_effect": "read"}
    for tool in (own, elsewhere, reads):
        await admin.ok("post", "/v1/admin/tools", tool)
    of_record = "nothing but a date shows that its record is of now"
    assert await named() == {TOOL: [of_customer], "billing.elsewhere": [of_record]}

    done = _cli(["check-policies"], DEVELOPMENT)
    told = [json.loads(line) for line in done.stdout.splitlines() if str(tenant.id) in line]
    assert (done.returncode, [tool["tool"] for tool in told]) == (2, ["billing.elsewhere", TOOL])

    # A tool that is switched off makes nobody wait, and what cannot be read is not passed over.
    await admin.ok("patch", "/v1/admin/tools/billing.elsewhere", {"enabled": False})
    async with owner_database.tenant_tx(tenant.id) as tx:
        damaged = update(Tool).where(Tool.tenant_id == tenant.id, Tool.name == TOOL)
        await tx.execute(damaged.values(facts={"records": {"payment": {"provider": "of the future"}}}))
    assert await named() == {TOOL: [NOT_READ]}
