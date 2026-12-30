"""What a deployment still lacks for a pilot is said, and what it has is not (docs/pilot-readiness.md)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest

from honeybee.clock import FixedClock
from honeybee.config import Settings
from honeybee.db.models import Tenant
from honeybee.db.session import Database
from honeybee.maintenance import record_run
from honeybee.readiness import readiness
from honeybee_demo.providers import Providers
from tests import authority
from tests.conftest import TEST_DB_URL
from tests.integration import refund_desk
from tests.integration.conftest import Session, TenantInfo, create_agent, publish_policy
from tests.integration.test_cli import DEVELOPMENT, _cli

pytestmark = pytest.mark.db

DEPLOYMENT = {"connections", "backups", "retention", "audit_trails"}
OF_TENANT = {
    "agents_prove_who_they_are", "people_prove_who_they_are", "money_is_authorized", "somebody_is_told",
    "policies_have_effect",
}  # fmt: skip


@pytest.fixture
def providers(clock: FixedClock) -> Providers:
    return Providers(lambda: clock.now().timestamp(), signer=authority.FINANCE)


async def missing(
    owner: Database, settings: Settings, tenant: TenantInfo, now: datetime | None = None
) -> dict[str, dict[str, Any]]:
    now = now or datetime.now(UTC)
    found = await readiness(owner, settings, tenants=[tenant.id], now=now)
    assert {finding.check for finding in found} in (DEPLOYMENT, DEPLOYMENT | OF_TENANT)
    return {finding.check: finding.as_dict() for finding in found if not finding.ok}


async def test_what_an_organization_lacks_is_said_until_it_is_there(
    client: httpx.AsyncClient, admin: Session, owner_database: Database, settings: Settings,
    tenant: TenantInfo, providers: Providers, clock: FixedClock,
) -> None:  # fmt: skip
    without_authority = {k: v for k, v in refund_desk.COMPLETE.items() if k != "authorization"}
    await refund_desk.open_desk(client, admin, providers, clock, without_authority)
    lacks = await missing(owner_database, settings, tenant)
    assert set(lacks) >= OF_TENANT - {"policies_have_effect"}
    assert lacks["agents_prove_who_they_are"]["usable_keys_alone"] == 1
    assert lacks["money_is_authorized"]["tools_without_authority"] == [refund_desk.TOOL]
    assert all(lacks[check]["do"] for check in lacks)

    complete, document = refund_desk.template()
    await admin.ok("patch", f"/v1/admin/tools/{refund_desk.TOOL}", {"facts": complete["facts"]})
    await publish_policy(admin, document)
    await admin.ok("put", "/v1/admin/tenant/static-keys", {"allowed": False})
    await admin.ok("post", "/v1/admin/webhooks", {"name": "soc", "url": "https://siem.example/h"})
    async with owner_database.tenant_tx(tenant.id) as tx:
        (await tx.get_one(Tenant, tenant.id)).mfa_required = True
    assert not set(await missing(owner_database, settings, tenant)) & OF_TENANT


async def test_whoever_runs_it_can_answer_for_every_organization(
    admin: Session, owner_database: Database, settings: Settings, tenant: TenantInfo
) -> None:
    await create_agent(admin, ["support"])
    assert "agents_prove_who_they_are" in await missing(owner_database, settings, tenant)
    settings.static_keys_allowed = False
    assert "agents_prove_who_they_are" not in await missing(owner_database, settings, tenant)
    # One that only evaluates past refunds has nothing to connect, and nothing to lack.
    async with owner_database.tenant_tx(tenant.id) as tx:
        (await tx.get_one(Tenant, tenant.id)).status = "evaluation"
    assert not set(await missing(owner_database, settings, tenant)) & OF_TENANT


async def test_the_jobs_that_nobody_would_miss_are_asked_for(
    owner_database: Database, settings: Settings, tenant: TenantInfo
) -> None:
    now = datetime.now(UTC)

    async def done(task: str, at: datetime, **details: Any) -> None:
        async with owner_database.system_tx() as tx:
            await record_run(tx, task, started_at=at, finished_at=at, details=details)

    for task in ("backup", "prune"):
        await done(task, now)
    await done("audit", now, trails=3, entries=9, broken=0)
    jobs = {"backups", "retention", "audit_trails"}
    assert not set(await missing(owner_database, settings, tenant, now)) & jobs
    later = await missing(owner_database, settings, tenant, now + timedelta(hours=27))
    assert set(later) & jobs == {"backups"}  # which has to be made more often
    assert set(await missing(owner_database, settings, tenant, now + timedelta(hours=51))) >= jobs
    # Verified just now, and found broken.
    await done("audit", now + timedelta(seconds=1), trails=3, entries=9, broken=2)
    found = await missing(owner_database, settings, tenant, now + timedelta(seconds=2))
    assert set(found) & jobs == {"audit_trails"} and found["audit_trails"]["broken"] == 2


def test_the_command_ends_with_an_error_while_anything_is_missing(tenant: TenantInfo) -> None:
    said = _cli(
        ["check-readiness", "--tenant-id", str(tenant.id)],
        DEVELOPMENT | {"HONEYBEE_DATABASE_URL": TEST_DB_URL},
    )
    assert said.returncode == 2, said.stderr
    lines = {line["check"]: line for line in map(json.loads, said.stdout.splitlines())}
    assert set(lines) == DEPLOYMENT | OF_TENANT
    assert lines["connections"] == {
        "check": "connections", "ok": False, "env": "development", "database": "off", "redis": None,
        "do": "HONEYBEE_ENV=production, with HONEYBEE_DATABASE_TLS and HONEYBEE_REDIS_TLS=verify-full",
    }  # fmt: skip
