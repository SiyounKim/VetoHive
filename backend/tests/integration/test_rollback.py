"""Going back to an older version (docs/recovery.md): it can work with the newer schema, and what it would no
longer keep to is said beforehand."""

from __future__ import annotations

import json
import re
from typing import Any

import pytest
from sqlalchemy import text, update

from honeybee.db.models import AgentApiKey, SsoProvider
from honeybee.db.schema import REVISION
from honeybee.db.session import Database
from honeybee.rollback import LOSSES, OLDEST, losses
from tests.conftest import BACKEND_DIR
from tests.integration import refund_desk
from tests.integration.conftest import Session, TenantInfo, create_agent, publish_policy, tool_def
from tests.integration.test_cli import DEVELOPMENT, _cli
from tests.integration.test_migrations import alembic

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


def test_the_command_can_ask_for_all_of_it(migrated_db: str) -> None:
    """Every question on the list is one that the database can answer."""
    assert {loss.since for loss in LOSSES} == {"0016", "0017", "0019"}
    assert _cli(["check-rollback", "--to", OLDEST], DEVELOPMENT).returncode in (0, 2)
