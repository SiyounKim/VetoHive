"""Going back to an older version (docs/recovery.md): it can work with the newer schema, and what it would no
longer keep to is said beforehand."""

from __future__ import annotations

import json
import re
import uuid
from typing import Any

import pytest
from sqlalchemy import text, update

from honeybee.bootstrap import provision_tenant
from honeybee.db.models import AgentApiKey, SsoProvider
from honeybee.db.schema import REVISION
from honeybee.db.session import Database
from honeybee.rollback import LOSSES, OLDEST, losses
from honeybee.services import Services
from tests.conftest import BACKEND_DIR
from tests.integration import refund_desk
from tests.integration.conftest import (
    ADMIN_PASSWORD,
    Session,
    TenantInfo,
    create_agent,
    login,
    publish_policy,
    tool_def,
)
from tests.integration.test_cli import DEVELOPMENT, _cli
from tests.integration.test_migrations import alembic, back_to_head  # noqa: F401 - a fixture

pytestmark = pytest.mark.db

COLUMNS = """
SELECT table_name, column_name, data_type, is_nullable = 'YES' AS nullable, column_default IS NOT NULL
FROM information_schema.columns WHERE table_schema = 'public' ORDER BY table_name, column_name
"""


async def columns(owner: Database) -> dict[tuple[str, str], tuple[Any, ...]]:
    async with owner.system_tx() as tx:
        return {(row[0], row[1]): tuple(row[2:]) for row in await tx.execute(text(COLUMNS))}


async def test_an_older_version_finds_everything_it_knows_in_the_newest_schema(
    owner_database: Database,
) -> None:
    """Within a generation, migrations only add, and what they add an older version can leave out."""
    before = {}
    now = await columns(owner_database)
    try:
        await alembic("downgrade", OLDEST)
        await owner_database.dispose()
        before = await columns(owner_database)
    finally:
        await alembic("upgrade", "head")
        await owner_database.dispose()
    assert await columns(owner_database) == now
    for place, (kind, nullable, default) in before.items():
        assert place in now, f"{place} is gone"
        kind_now, nullable_now, default_now = now[place]
        assert kind_now == kind, place
        # It writes what it always wrote: nothing that it leaves empty may be needed now.
        assert nullable_now or not nullable, place
        assert default_now or not default, place
    tables = {table for table, _ in before}
    for (table, column), (_, nullable, default) in now.items():
        if table in tables and (table, column) not in before:
            assert nullable or default, f"an older version cannot write a row of {table} without {column}"


def test_no_migration_of_this_generation_takes_anything_away() -> None:
    """What the test above cannot see, because it looks at an empty schema: a rule that old rows or old code
    would break. Each new one is looked at, and listed here with the reason why older code keeps to it."""
    looked_at = {
        ("0017", "password_hash"),  # may be NULL now. Older code answers 401 for such a user
        # Older code leaves these columns alone, and all three hold for what is in them then.
        ("0017", "ck_users_sso_identity"),
        ("0017", "uq_users_sso_identity"),
        ("0017", "ck_user_sessions_method"),
        # A column of its own with a default. Older code does not know it, and writes no value.
        ("0020", "ck_tenant_retention_shadow_days_range"),
        # It allows one more value than before.
        ("0021", "ck_maintenance_runs_task"),
    }
    found = set()
    for path in sorted((BACKEND_DIR / "migrations" / "versions").glob("*.py")):
        revision = path.name[:4]
        if revision <= OLDEST:
            continue
        upgrade = path.read_text(encoding="utf-8").split("def upgrade()")[1].split("def downgrade()")[0]
        for call in re.findall(r"op\.(drop_\w+|rename_\w+|alter_column|create_check_constraint|"
                               r"create_unique_constraint|create_foreign_key)\(([^)]*)", upgrade):  # fmt: skip
            arguments = re.findall(r'"([^"]+)"', call[1])
            found.add((revision, arguments[1] if call[0] == "alter_column" else arguments[0]))
    assert found == looked_at


async def test_what_an_older_version_would_ignore_is_said_before_going_back(
    admin: Session, tenant: TenantInfo, stranger: Session, owner_database: Database
) -> None:
    await publish_policy(admin, {"agent_roles": {"clerk": {"capabilities": []}}})
    agent = await create_agent(admin, ["clerk"])

    async def lost(to: str) -> list[dict[str, Any]]:
        return [found for found in await losses(owner_database, to) if found["tenant_id"] == str(tenant.id)]

    assert await lost(OLDEST) == []
    # What another organization has set up is not said of this one, although the owner of the tables sees both.
    await stranger.ok("put", "/v1/admin/tenant/static-keys", {"allowed": False})
    assert await lost(OLDEST) == []

    await admin.ok("patch", f"/v1/admin/agents/{agent.id}", {"static_keys_allowed": False})
    async with owner_database.tenant_tx(tenant.id) as tx:
        bound = update(AgentApiKey).where(AgentApiKey.tenant_id == tenant.id)
        await tx.execute(bound.values(certificate="sha256:" + "0" * 64))
        tx.add(
            SsoProvider(
                tenant_id=tenant.id, name="Example", issuer="https://id.example.com",
                client_id="console", client_secret_enc="v1:ciphertext",
                authorization_endpoint="https://id.example.com/a", token_endpoint="https://id.example.com/t",
                jwks_url="https://id.example.com/k", client_authentication="client_secret_basic",
                passwords_allowed=False, updated_by="test",
            )
        )  # fmt: skip

    found = await lost(OLDEST)
    assert {(f["since"], f["effect"], f["what"]) for f in found} == {
        ("0016", "opens", "an agent whose API key alone is not enough"),
        ("0016", "opens", "an API key that is only good together with a client certificate"),
        ("0017", "opens", "an organization that refuses passwords"),
        ("0017", "opens", "an organization whose people sign in at their identity provider"),
    }
    [of_agent] = [f for f in found if f["what"].startswith("an agent whose")]
    assert of_agent["names"] == [agent.slug] and of_agent["count"] == 1
    # A version that has the certificates but no single sign-on.
    assert {f["since"] for f in await lost("0016")} == {"0017"}
    assert await losses(owner_database, REVISION) == []

    said = _cli(["check-rollback", "--to", OLDEST], DEVELOPMENT)
    assert said.returncode == 2, said.stderr
    assert [json.loads(line) for line in said.stdout.splitlines() if str(tenant.id) in line] == found
    assert _cli(["check-rollback", "--to", REVISION], DEVELOPMENT).returncode == 0
    for unknown in ("0014", "1.0", "0999"):
        refused = _cli(["check-rollback", "--to", unknown], DEVELOPMENT)
        assert refused.returncode == 1 and "from 0015 to" in refused.stderr


async def test_what_an_older_version_does_with_the_records_of_a_tool_is_said(
    admin: Session, tenant: TenantInfo, owner_database: Database
) -> None:
    """It does not know the financial authority, and it asks no record for a second time."""
    tool, _ = refund_desk.template()
    await admin.ok("post", "/v1/admin/tools", tool)
    own = {"url": "https://books.example/requests/{payment_id}", "fields": {"status": "status"}}
    schema = {"type": "object", "properties": {"payment_id": {"type": "string"}}, "required": ["payment_id"]}
    more: dict[str, Any] = {"input_schema": schema, "facts": own}
    for name, how in (
        ("billing.refund", {"side_effect": "write"}),
        ("billing.show", {"side_effect": "read"}),
    ):
        await admin.ok("post", "/v1/admin/tools", tool_def(name, **more, **how))
    found = [f for f in await losses(owner_database, "0017") if f["tenant_id"] == str(tenant.id)]
    assert {(f["since"], f["effect"], tuple(f["names"])) for f in found} == {
        ("0019", "stops", ("payments.refund",)),
        ("0019", "opens", ("billing.refund",)),
    }


async def test_an_organization_that_only_evaluates_is_shut_on_the_way_back(
    services: Services,
    tenant: TenantInfo,
    owner_database: Database,
    back_to_head: None,  # noqa: F811
) -> None:
    """An older version has no word for it. It must not take it for one that may connect its systems, and what
    was evaluated there is named as well: that version would keep it for ever."""
    slug, email = f"trial-{uuid.uuid4().hex[:8]}", "lead@prospect.example"
    made = await provision_tenant(
        owner_database, services.audit, slug=slug, name="A prospect", admin_email=email,
        admin_password=ADMIN_PASSWORD, temporary_password_hours=None, evaluation=True, clock=services.clock,
    )  # fmt: skip
    session = await login(services, slug, email, ADMIN_PASSWORD)
    study = {"name": "One", "limits": {"currency": "usd", "person_above": 1}}
    table = {"columns": ["at", "amount", "outcome"], "lines": [[2, "2026-01-01", "1.00", "made"]]}
    await session.ok("post", "/v1/admin/shadow/studies", {"study": study, **table})
    found = [f for f in await losses(owner_database, "0019") if f["tenant_id"] == str(made.tenant_id)]
    assert {(f["since"], f["effect"], f["count"]) for f in found} == {
        ("0020", "opens", 1),
        ("0020", "stops", 1),
    }

    async def status_of(tenant_id: uuid.UUID) -> str:
        async with owner_database.tenant_tx(tenant_id) as tx:
            found = await tx.execute(text("SELECT status FROM tenants WHERE id = :id"), {"id": tenant_id})
            return str(found.scalar_one())

    assert await status_of(made.tenant_id) == "evaluation"
    await alembic("downgrade", "0019")
    await owner_database.dispose()
    assert (await status_of(made.tenant_id), await status_of(tenant.id)) == ("suspended", "active")
    async with owner_database.system_tx() as tx:  # and every table is as well kept apart as before
        forced = "SELECT relforcerowsecurity FROM pg_class WHERE oid = 'tenants'::regclass"
        assert await tx.scalar(text(forced)) is True


def test_the_command_can_ask_for_all_of_it(migrated_db: str) -> None:
    """Every question on the list is one that the database can answer."""
    assert {loss.since for loss in LOSSES} == {"0016", "0017", "0019", "0020", "0021"}
    assert _cli(["check-rollback", "--to", OLDEST], DEVELOPMENT).returncode in (0, 2)
