"""The key of the audit trail can be changed, and the change seals what came before (ADR-0029, RR-43)."""

from __future__ import annotations

import json
import time
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
from sqlalchemy import delete, select, text, update
from sqlalchemy.exc import DBAPIError

from honeybee.audit import (
    KEY_CHANGED_ACTION,
    AuditKeyError,
    AuditLogger,
    VerificationResult,
    _mac_payload,
)
from honeybee.config import audit_key_ring
from honeybee.db.models import AuditChainHead, AuditLog
from honeybee.db.session import Database
from honeybee.maintenance import MaintenanceWatch
from honeybee.metrics import Metrics
from honeybee.services import Services
from honeybee.tls import database_ssl
from honeybee.trails import TrailsBehindError, check, move_to_newest_key
from tests.conftest import TEST_DB_URL
from tests.integration.conftest import Recorder, Session, TenantInfo, call, create_agent, standard_setup
from tests.integration.deployment import new_deployment
from tests.integration.test_cli import DEVELOPMENT, _cli

pytestmark = pytest.mark.db

NEW = b"the second version of the audit key for tests only"
MOVED: set[uuid.UUID] = set()  # whose trail the running test has moved


@pytest.fixture(autouse=True)
async def put_back(owner_database: Database) -> AsyncIterator[None]:
    """The database outlives the test, and other tests ask about every tenant in it, with the first version."""
    yield
    while MOVED:
        tenant_id = MOVED.pop()
        async with owner_database.tenant_tx(tenant_id) as tx:
            of_tenant = update(AuditChainHead).where(AuditChainHead.tenant_id == tenant_id)
            await tx.execute(of_tenant.values(key_version=1))


@pytest.fixture
def old(services: Services) -> bytes:
    """What every process has before the change."""
    return audit_key_ring(services.settings.audit_hmac_key)[1]


@pytest.fixture
def both(old: bytes) -> AuditLogger:
    """What every process has after it."""
    return AuditLogger({1: old, 2: NEW})


async def verified(db: Database, audit: AuditLogger, tenant: TenantInfo) -> VerificationResult:
    async with db.tenant_tx(tenant.id, snapshot=True) as tx:
        return await audit.verify(tx, tenant.id)


async def change(
    owner: Database, audit: AuditLogger, *tenants: TenantInfo, **how: Any
) -> list[dict[str, Any]]:
    ids = [tenant.id for tenant in tenants]
    MOVED.update(ids)
    now = how.pop("now", None) or datetime.now(UTC)
    return [said async for said in move_to_newest_key(owner, audit, ids, now=now, **how)]


def mac(audit: AuditLogger, entry: AuditLog, version: int) -> str:
    names = ("tenant_id", "seq", "occurred_at", "actor_type", "actor_id", "action", "target_type", "target_id",
             "outcome", "details", "prev_mac")  # fmt: skip
    return audit._mac(version, _mac_payload(**{n: getattr(entry, n) for n in names}, key_version=version))


async def test_a_new_version_of_the_key_seals_what_came_before(
    admin: Session, services: Services, owner_database: Database, tenant: TenantInfo, both: AuditLogger
) -> None:
    before = (await verified(services.db, services.audit, tenant)).head_seq
    # Every process gets the new version first. That alone changes nothing: each goes on as the trail says.
    first, services.audit = services.audit, both
    await create_agent(admin, ["support"])
    assert (await verified(services.db, first, tenant)).ok
    result = await verified(services.db, both, tenant)
    assert (result.ok, result.error, result.key_versions) == (False, "older_key", (1,))
    assert (await admin.ok("get", "/v1/admin/audit/verify"))["error"] == "older_key"

    [said] = await change(owner_database, both, tenant)
    assert (said["from"], said["to"]) == (1, 2) and said["seq"] > before
    [entry] = (await admin.ok("get", f"/v1/admin/audit?action={KEY_CHANGED_ACTION}"))["entries"]
    assert (entry["seq"], entry["mac"], entry["key_version"]) == (said["seq"], said["mac"], 2)
    assert (entry["actor_id"], entry["details"]) == ("system:cli", {"from": 1, "to": 2})
    await create_agent(admin, ["support"])
    result = await verified(services.db, both, tenant)
    assert (result.ok, result.key_versions) == (True, (1, 2)) and result.head_seq > said["seq"]
    # Once is enough, and without the new version nobody can verify it.
    assert await change(owner_database, both, tenant) == []
    assert (await verified(services.db, first, tenant)).error == "unknown_key_version"


async def forge(tx: Any, audit: AuditLogger, tenant: TenantInfo, what: str, *, until: int) -> tuple[int, str]:
    """Somebody with the old version and the owner's access changes the second entry, and every MAC after
    it, up to the entry ``until``."""
    of_tenant = AuditLog.tenant_id == tenant.id
    entries = (await tx.scalars(select(AuditLog).where(of_tenant).order_by(AuditLog.seq))).all()
    prev = entries[0].mac
    for entry in entries[1 : until - 1]:
        if entry.seq == 2:
            entry.details = {"forged": what}
        entry.prev_mac = prev
        prev = entry.mac = mac(audit, entry, 1)
    await tx.flush()
    return until - 1, prev


@pytest.mark.parametrize(
    ("then", "error"),
    [
        ("nothing", "broken_link"),  # the change names the entry that was there
        ("the change follows it", "mac_mismatch"),  # which takes the new version to say otherwise
        ("the change is taken away", "older_key"),
        ("and its end still says the new version", "head_mismatch"),
        ("the old version goes on after the change", "key_went_back"),
    ],
)
async def test_the_past_cannot_be_rewritten_with_the_old_version_of_the_key(
    admin: Session, services: Services, owner_database: Database, tenant: TenantInfo, both: AuditLogger,
    then: str, error: str,
) -> None:  # fmt: skip
    first, services.audit = services.audit, both
    # Without a change, nobody notices: that is what it is for.
    async with owner_database.tenant_tx(tenant.id) as tx:
        head = await tx.get_one(AuditChainHead, tenant.id)
        head.last_seq, head.last_mac = await forge(tx, first, tenant, "before", until=head.last_seq + 1)
    assert (await verified(services.db, first, tenant)).ok

    [said] = await change(owner_database, both, tenant)
    await create_agent(admin, ["support"])
    assert (await verified(services.db, both, tenant)).ok
    async with owner_database.tenant_tx(tenant.id) as tx:
        of_tenant = AuditLog.tenant_id == tenant.id
        last_seq, last_mac = await forge(tx, first, tenant, "after", until=said["seq"])
        entry = await tx.scalar(select(AuditLog).where(of_tenant, AuditLog.seq == said["seq"]))
        if then == "the change follows it":
            entry.prev_mac = last_mac
        elif then != "nothing":
            await tx.execute(delete(AuditLog).where(of_tenant, AuditLog.seq > said["seq"]))
        if then in ("the change is taken away", "and its end still says the new version"):
            await tx.delete(entry)
            end = {"last_seq": last_seq, "last_mac": last_mac}
            if then == "the change is taken away":
                end["key_version"] = 1
            await tx.execute(
                update(AuditChainHead).where(AuditChainHead.tenant_id == tenant.id).values(**end)
            )
        elif then == "the old version goes on after the change":
            # The change as it was, on a past that is as it was, and then an entry of their own.
            await tx.rollback()
    if then == "the old version goes on after the change":
        async with owner_database.tenant_tx(tenant.id) as tx:
            of_tenant = AuditLog.tenant_id == tenant.id
            entry = await tx.scalar(select(AuditLog).where(of_tenant, AuditLog.seq == said["seq"] + 1))
            entry.key_version, entry.details = 1, {"forged": True}
            entry.mac = mac(first, entry, 1)
    result = await verified(services.db, both, tenant)
    assert (result.ok, result.error) == (False, error)


async def test_a_process_without_the_new_version_can_record_nothing_and_so_does_nothing(
    client: httpx.AsyncClient, admin: Session, services: Services, owner_database: Database, tenant: TenantInfo,
    both: AuditLogger, recorder: Recorder,
) -> None:  # fmt: skip
    await standard_setup(admin)
    agent = await create_agent(admin, ["support"])
    await change(owner_database, both, tenant)
    mail = {"to": "a@acme.example", "subject": "s", "body": "b"}
    head = (await verified(services.db, both, tenant)).head_seq
    sent = len(recorder.calls)

    refused = await call(client, agent, "email.send", mail)
    assert refused.status_code >= 500, refused.text
    changed = await admin.post("/v1/admin/agents", {"slug": "one-more-agent", "name": "One more"})
    assert changed.status_code >= 500, changed.text
    assert len(recorder.calls) == sent
    assert "one-more-agent" not in str(await admin.ok("get", "/v1/admin/agents"))
    result = await verified(services.db, both, tenant)
    assert (result.ok, result.head_seq) == (True, head)
    async with services.db.tenant_tx(tenant.id) as tx:
        with pytest.raises(AuditKeyError, match="under version 2 of the key"):
            await services.audit.append(
                tx, tenant_id=tenant.id, actor_type="system", actor_id="test", action="test",
                occurred_at=services.clock.now(),
            )  # fmt: skip

    services.audit = both  # it is started again, with the new version
    assert (await call(client, agent, "email.send", mail)).status_code == 200


async def test_the_database_refuses_an_entry_under_another_version(
    services: Services, owner_database: Database, tenant: TenantInfo, admin: Session, both: AuditLogger
) -> None:
    """An older version of Honeybee knows one key only and would go on with it."""
    first = services.audit

    async def as_before(tx: Any) -> None:
        head = await tx.get_one(AuditChainHead, tenant.id)
        entry = AuditLog(
            tenant_id=tenant.id, seq=head.last_seq + 1, occurred_at=services.clock.now(), actor_type="system",
            actor_id="test", action="test", target_type=None, target_id=None, outcome="success", details={},
            key_version=1, prev_mac=head.last_mac,
        )  # fmt: skip
        entry.mac = mac(first, entry, 1)
        tx.add(entry)
        head.last_seq, head.last_mac = entry.seq, entry.mac

    async with services.db.tenant_tx(tenant.id) as tx:
        await as_before(tx)
    assert (await verified(services.db, first, tenant)).ok
    await change(owner_database, both, tenant)
    with pytest.raises(DBAPIError, match="under version 2 of the audit key, and not under version 1"):
        async with services.db.tenant_tx(tenant.id) as tx:
            await as_before(tx)
    assert (await verified(services.db, both, tenant)).ok


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE audit_chain_heads SET key_version = 2 WHERE tenant_id = :t",
        "DELETE FROM audit_chain_heads WHERE tenant_id = :t",
    ],
)
async def test_the_application_cannot_move_a_trail_to_another_version(
    database: Database, admin: Session, tenant: TenantInfo, statement: str
) -> None:
    with pytest.raises(DBAPIError, match="permission denied"):
        async with database.tenant_tx(tenant.id) as tx:
            await tx.execute(text(statement), {"t": tenant.id})


def test_the_command_moves_a_trail_and_says_where(tenant: TenantInfo, old: bytes) -> None:
    keys = f"1:{old.decode()},2:{NEW.decode()}"
    with_both = DEVELOPMENT | {"HONEYBEE_AUDIT_HMAC_KEY": keys, "HONEYBEE_DATABASE_URL": TEST_DB_URL}
    one = ["--tenant-id", str(tenant.id)]

    MOVED.add(tenant.id)
    done = _cli(["rotate-audit-key", *one], with_both)
    assert done.returncode == 0, done.stderr
    changed, verified = [json.loads(line) for line in done.stdout.splitlines()]
    assert {**changed["changed"], "mac": ""} == {
        "tenant_id": str(tenant.id), "from": 1, "to": 2, "seq": verified["verified"]["head_seq"], "mac": "",
    }  # fmt: skip
    assert verified["verified"]["ok"] is True and verified["verified"]["key_versions"] == [1, 2]
    again = _cli(["rotate-audit-key", *one], with_both)
    assert again.returncode == 0 and [*map(json.loads, again.stdout.splitlines())] == [verified]
    assert _cli(["verify-audit", *one], with_both).returncode == 0

    with_new = DEVELOPMENT | {"HONEYBEE_AUDIT_HMAC_KEY": f"3:{'x' * 40}"}
    missing = _cli(["rotate-audit-key", *one], with_new)
    assert missing.returncode == 1
    assert "under version 2, which is not here. Name every version" in missing.stderr


async def test_a_trail_that_was_taken_back_is_not_moved_again_unless_somebody_names_it(
    admin: Session, stranger: Session, tenant: TenantInfo, services: Services, owner_database: Database,
    both: AuditLogger,
) -> None:  # fmt: skip
    """With the old version and the owner's access, somebody takes away the change, and what was recorded since.
    To run the command once more must not cover that up."""
    other = TenantInfo(uuid.UUID(stranger.user["tenant_id"]), "", "", None)  # type: ignore[arg-type]
    assert len(await change(owner_database, both, tenant, other)) == 2
    first = services.audit
    async with owner_database.tenant_tx(tenant.id) as tx:
        of_tenant = AuditLog.tenant_id == tenant.id
        moved = await tx.scalar(select(AuditLog).where(of_tenant, AuditLog.action == KEY_CHANGED_ACTION))
        last_seq, last_mac = moved.seq - 1, moved.prev_mac
        await tx.execute(delete(AuditLog).where(of_tenant, AuditLog.seq > last_seq))
        end = {"last_seq": last_seq, "last_mac": last_mac, "key_version": 1}
        await tx.execute(update(AuditChainHead).where(AuditChainHead.tenant_id == tenant.id).values(**end))
    assert (await verified(services.db, first, tenant)).ok  # as far as the old version can tell
    assert (await verified(services.db, both, tenant)).error == "older_key"

    with pytest.raises(TrailsBehindError, match=f"or not any more: {tenant.id}. Unless"):
        await change(owner_database, both, tenant, other)
    # The daily look at every trail finds it too, because another one is under the new version.
    found = await check(owner_database, both, [tenant.id, other.id])
    assert [(trail["tenant_id"], trail["error"]) for trail in found.broken] == [(str(tenant.id), "older_key")]
    assert found.waiting == []
    assert len(await change(owner_database, both, tenant, named=True)) == 1
    assert (await check(owner_database, both, [tenant.id, other.id])).broken == []


async def test_every_trail_is_looked_at_and_what_is_not_whole_is_counted(
    admin: Session, stranger: Session, tenant: TenantInfo, services: Services, owner_database: Database,
    both: AuditLogger,
) -> None:  # fmt: skip
    other = uuid.UUID(stranger.user["tenant_id"])
    whole = await check(owner_database, services.audit, [tenant.id, other])
    assert whole.as_dict() == {"trails": 2, "entries": whole.entries, "broken": 0} and whole.entries > 2
    # There is a new version, and no trail has been moved to it yet: that is no alarm.
    waiting = await check(owner_database, both, [tenant.id, other])
    assert (waiting.broken, waiting.waiting) == ([], [str(tenant.id), str(other)])

    async with owner_database.tenant_tx(tenant.id) as tx:
        forged = update(AuditLog).where(AuditLog.tenant_id == tenant.id, AuditLog.seq == 2)
        await tx.execute(forged.values(details={"forged": True}))
    found = await check(owner_database, services.audit, [tenant.id, other])
    assert found.broken == [{"tenant_id": str(tenant.id), "error": "mac_mismatch", "seq": 2}]


async def test_the_whole_change_in_a_deployment_and_a_backup_from_before_it() -> None:
    """What docs/recovery.md says to do, with the scripts and commands that it names."""
    with new_deployment() as deployed:
        deployed.start_database()
        ops = ("run", "--rm", "-T", "ops")
        deployed.compose("run", "--rm", "-T", "migrate")
        deployed.compose(
            *ops, "create-tenant", "--slug", "acme-keys", "--name", "Acme (synthetic)",
            "--admin-email", "admin@acme-keys.example",
            "--admin-password-file", "/run/secrets/tenant_admin_password",
        )  # fmt: skip
        [tenant_id] = deployed.superuser("SELECT id FROM tenants").split()

        def lines(*command: str, check: bool = True) -> tuple[list[dict[str, Any]], str]:
            done = deployed.compose(*ops, *command, check=check)
            return [
                json.loads(line) for line in done.stdout.splitlines() if line.startswith("{")
            ], done.stderr

        def audit_check(database: str = "honeybee") -> dict[str, Any]:
            found, _ = lines("verify-restore", "--database", database)
            [audit] = [check for check in found if check["check"] == "audit"]
            assert audit["ok"] is True
            return audit

        assert audit_check()["under_an_older_key"] == []
        said, _ = lines("prune")
        assert said[-1]["audit"] == {"trails": 1, "entries": 1, "broken": 0, "waiting": 0}
        deployed.superuser("CREATE DATABASE from_before TEMPLATE honeybee", "postgres")

        # The key gets a second version. Until the trails are moved to it, that changes nothing.
        deployed.run(deployed.root / "gen-secrets.sh", "--new-audit-key")
        said, warned = lines("prune")
        assert said[-1]["audit"] == {"trails": 1, "entries": 1, "broken": 0, "waiting": 1}
        assert "1 audit trails wait for honeybee rotate-audit-key" in warned
        [moved, whole], _ = lines("rotate-audit-key")
        assert (moved["changed"]["tenant_id"], moved["changed"]["seq"]) == (tenant_id, 2)
        assert whole["verified"]["ok"] is True and whole["verified"]["key_versions"] == [1, 2]
        said, warned = lines("prune")
        assert said[-1]["audit"] == {"trails": 1, "entries": 2, "broken": 0, "waiting": 0} and warned == ""

        # A backup from before it is whole. Once it is in use, the change is made again.
        assert audit_check()["under_an_older_key"] == []
        assert audit_check("from_before")["under_an_older_key"] == [tenant_id]

        # Going back to a version that knows one key only is out of the question, and somebody is told of harm.
        back = deployed.compose(*ops, "check-rollback", "--to", "0020", check=False)
        found = [json.loads(line) for line in back.stdout.splitlines()]
        assert back.returncode == 3 and [loss["effect"] for loss in found] == ["breaks", "breaks"]
        deployed.superuser("UPDATE audit_log SET details = '{}' WHERE seq = 2")
        said, warned = lines("prune")
        assert said[-1]["audit"]["broken"] == 1 and "this audit trail is not whole" in warned
        db = Database(deployed.url(), ssl_context=database_ssl(deployed.settings(), deployed.url()))
        metrics = Metrics()
        try:
            await MaintenanceWatch(db, metrics).run_pass()
        finally:
            await db.dispose()
        assert metrics.registry.get_sample_value("honeybee_audit_trails_broken") == 1
        looked = {"task": "audit"}
        name = "honeybee_maintenance_last_success_timestamp_seconds"
        assert metrics.registry.get_sample_value(name, looked) == pytest.approx(time.time(), abs=60)
