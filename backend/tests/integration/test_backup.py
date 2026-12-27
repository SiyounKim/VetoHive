"""Backups that only the recovery key opens, and a deployment that is brought back from one (RR-33, T123,
ADR-0024).

The deployment's own scripts, on a database server of its own (``deployment.py``). The gateway runs in this
process, with that database and that deployment's keys.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import re
import shutil
import signal
import time
import uuid
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from honeybee.app import create_app
from honeybee.audit import AuditLogger
from honeybee.auth.sso import secret_context
from honeybee.clock import FixedClock
from honeybee.config import Settings, parse_key_ring
from honeybee.db.models import Base, SsoProvider
from honeybee.db.schema import REVISION
from honeybee.db.session import Database
from honeybee.maintenance import MaintenanceWatch
from honeybee.restore import Check, stored_secrets, verify_database
from honeybee.security.crypto import KeyRing
from honeybee.services import Services
from honeybee.tls import database_ssl
from tests.integration.conftest import (
    ADMIN_PASSWORD,
    AgentInfo,
    Recorder,
    Session,
    TenantInfo,
    build_connectors,
    call,
    codes,
    create_agent,
    delegation_secret,
    new_user,
    standard_setup,
    user_token,
)
from tests.integration.deployment import Deployment, new_deployment
from tests.integration.test_mfa import code_now, enable_mfa, sign_in_with_code
from tests.integration.test_webhooks import add_webhook

pytestmark = pytest.mark.db

BACKUP_NOW = ("exec", "-T", "backup", "/etc/honeybee/backup/backup.sh")
RECOVERY_KEY = "honeybee-recovery-key.asc"
WITH_KEY = ("--key", RECOVERY_KEY)
REFUND = {"payment_id": "p-100", "amount": 900}  # above the limit from which a person has to approve


def backups(deployment: Deployment) -> list[Path]:
    return sorted((deployment.root / "backups").glob("honeybee-*.dump.gpg"))


def make_backup(deployment: Deployment, **env: str) -> Path:
    before = set(backups(deployment))
    time.sleep(1 - time.time() % 1)  # its name says in which second it was started
    deployment.compose(*BACKUP_NOW, **env)
    [new] = set(backups(deployment)) - before
    return new


@pytest.fixture(scope="module")
def deployed() -> Iterator[Deployment]:
    """A deployment that runs, with backups set up."""
    with new_deployment() as deployment:
        deployment.start_database()
        deployment.compose("run", "--rm", "-T", "migrate")
        deployment.compose("up", "-d", "--wait")
        said = deployment.script("setup.sh").stdout
        assert said.endswith("next: docker compose up -d --wait backup\n")
        yield deployment


@pytest.fixture
def settings(deployed: Deployment) -> Settings:
    return deployed.settings()


def connection(settings: Settings, url: str) -> Database:
    return Database(url, pool_size=2, max_overflow=3, ssl_context=database_ssl(settings, url))


# Of this server, and for one test: some tests put another database in its place.
@pytest.fixture
async def database(deployed: Deployment, settings: Settings) -> AsyncIterator[Database]:
    db = connection(settings, deployed.url())
    yield db
    await db.dispose()


@pytest.fixture
async def owner_database(deployed: Deployment, settings: Settings) -> AsyncIterator[Database]:
    db = connection(settings, deployed.url("owner"))
    yield db
    await db.dispose()


@dataclass
class Busy:
    agent: AgentInfo
    token: str
    approved: str
    pending: str
    factor: str  # of the administrator, who signs in with a code


@pytest.fixture
async def busy(
    client: httpx.AsyncClient, admin: Session, tenant: TenantInfo, services: Services, clock: FixedClock
) -> Busy:
    """A tenant with something in every place where a secret or a permission is kept."""
    await standard_setup(admin)
    agent = await create_agent(admin, ["finance"])
    token = user_token(await delegation_secret(admin), agent, clock, ["finance_manager"], ttl_seconds=900)
    approvals = []
    for payment in ("p-100", "p-200"):
        r = await call(
            client, agent, "payments.refund", {**REFUND, "payment_id": payment}, user_context=token
        )
        assert r.status_code == 202, r.text
        approvals.append(r.json()["approval"]["id"])
    await admin.ok("post", f"/v1/admin/approvals/{approvals[0]}/decision", {"approve": True})
    small = {"payment_id": "p-300", "amount": 5}
    r = await call(client, agent, "payments.refund", small, user_context=token, idempotency_key="order-7")
    assert r.status_code == 200, r.text
    credential = {"value": "sk_test_synthetic", "hosts": ["api.payments.example"]}
    await admin.ok("put", "/v1/admin/connector-secrets/payments", credential)
    await add_webhook(admin)
    sealed = services.keyring.encrypt("synthetic", context=secret_context(tenant.id))
    async with services.db.tenant_tx(tenant.id) as tx:
        tx.add(
            SsoProvider(
                id=uuid.uuid4(),
                tenant_id=tenant.id,
                name="Acme",
                issuer="https://login.acme.example",
                client_id="honeybee",
                client_secret_enc=sealed,
                client_authentication="client_secret_basic",
                authorization_endpoint="https://login.acme.example/authorize",
                token_endpoint="https://login.acme.example/token",
                jwks_url="https://login.acme.example/keys",
                enabled=False,
                updated_by="test",
            )
        )
    factor = await enable_mfa(admin, ADMIN_PASSWORD, clock)
    return Busy(agent, token, approvals[0], approvals[1], factor)


def restore_by_hand(deployment: Deployment, backup: Path, database: str) -> None:
    """As restore.sh does it, and without what comes after."""
    deployment.superuser(f"CREATE DATABASE {database} OWNER honeybee_owner TEMPLATE template0", "postgres")
    restore = (
        'set -euo pipefail; backup/crypt.sh decrypt "$1" < "$2" | docker compose exec -T postgres '
        'pg_restore -U postgres -d "$3" --exit-on-error --single-transaction'
    )
    deployment.run("bash", "-c", restore, "restore", deployment.home / RECOVERY_KEY, backup, database)


def as_read(dump: str) -> list[str]:
    """PostgreSQL writes the list in ``CHECK (x IN (...))`` in another way once it has read what it wrote."""
    return [
        re.sub(r"[()]|::character varying|::text(\[\])?", "", line) if " = ANY (" in line else line
        for line in dump.splitlines()
    ]


# --- Backups ---


async def test_a_backup_holds_everything_and_can_be_read_by_nobody_where_it_is(
    deployed: Deployment, busy: Busy, tenant: TenantInfo
) -> None:
    before = deployed.dump()
    backup = make_backup(deployed)
    restore_by_hand(deployed, backup, "by_hand")
    try:
        # Definitions, owners, rights, policies, functions, sequences, and every row of every tenant.
        assert as_read(deployed.dump("by_hand")) == as_read(before)
        assert before.count("CREATE POLICY tenant_isolation") > 20 and tenant.slug in before
    finally:
        deployed.superuser("DROP DATABASE by_hand", "postgres")

    content = backup.read_bytes()
    assert tenant.slug.encode() not in content and b"PGDMP" not in content
    # Nor with any of the files that are on the server.
    assert not {path.name for path in deployed.secrets.iterdir()} & {"recovery_key.asc", RECOVERY_KEY}
    for name in ("backup_signing_key.asc", "backup_recipient.asc", "backup_signer.asc"):
        read = 'backup/crypt.sh decrypt "$1" < "$2"'
        done = deployed.run("bash", "-c", read, "read", deployed.secrets / name, backup, check=False)
        assert done.returncode != 0 and done.stdout == ""


def test_the_role_that_makes_backups_can_do_nothing_else_and_no_other_role_can_make_one(
    deployed: Deployment,
) -> None:
    def as_role(role: str, *argv: str) -> str:
        password = (deployed.secrets / f"db_{role}_password").read_text().strip()
        server = {"PGHOST": "localhost", "PGPORT": str(deployed.port), "PGDATABASE": "honeybee"}
        done = deployed.run(*argv, check=False, PGUSER=f"honeybee_{role}", PGPASSWORD=password, **server)
        assert done.returncode != 0
        return done.stderr

    for statement in (
        "DELETE FROM audit_log",
        "UPDATE tenants SET kill_switch = false",
        "INSERT INTO agents DEFAULT VALUES",
        "DELETE FROM maintenance_runs",
        "UPDATE maintenance_runs SET finished_at = now()",
        "CREATE TABLE t (i int)",
        "SET ROLE honeybee_owner",
    ):
        assert "permission denied" in as_role("backup", "psql", "-X", "-c", statement)
    for role in ("app", "owner"):
        # Row-level security holds for both. A dump would lack every tenant's rows, so there is none.
        assert re.search("permission denied|row-level security", as_role(role, "pg_dump", "-f", "/dev/null"))


async def test_a_backup_is_put_on_record_where_the_alert_looks(
    deployed: Deployment, services: Services, owner_database: Database
) -> None:
    def last(task: str) -> float | None:
        name = "honeybee_maintenance_last_success_timestamp_seconds"
        return services.metrics.registry.get_sample_value(name, {"task": task})

    deployed.superuser("DELETE FROM maintenance_runs")
    watch = MaintenanceWatch(services.db, services.metrics)
    await watch.run_pass()
    assert (last("backup"), last("prune")) == (0, 0)  # never, which an alert can tell from "no such metric"

    started = datetime.now(UTC).timestamp()
    backup = make_backup(deployed)
    await watch.run_pass()
    at = last("backup")
    assert at is not None and started - 1 <= at <= datetime.now(UTC).timestamp() + 1
    assert last("prune") == 0
    details = json.loads(deployed.superuser("SELECT details FROM maintenance_runs"))
    assert details == {"file": backup.name, "bytes": backup.stat().st_size}


def test_a_backup_that_fails_leaves_the_others_alone_and_is_not_put_on_record(deployed: Deployment) -> None:
    make_backup(deployed)
    kept = backups(deployed)
    on_record = deployed.superuser("SELECT count(*) FROM maintenance_runs")
    wrong = deployed.directory / "wrong_password"
    wrong.write_text("wrong\n")
    for damage in ({"PGDATABASE": "no_such_database"}, {"HONEYBEE_BACKUP_SIGNING_KEY_FILE": "/dev/null"}):
        # The environment of the service, with one thing wrong in it.
        compose = (deployed.root / "compose.backup.yaml").read_text()
        [(name, value)] = damage.items()
        broken, n = re.subn(rf"(\n      {name}: ).*", rf"\g<1>{value}", compose)
        assert n == 1
        (deployed.root / "compose.broken.yaml").write_text(broken)
        done = deployed.compose(*BACKUP_NOW, check=False, COMPOSE_FILE="compose.yaml:compose.broken.yaml")
        assert done.returncode != 0, damage
        assert backups(deployed) == kept
        assert deployed.superuser("SELECT count(*) FROM maintenance_runs") == on_record
    # What it had begun is not taken for a backup, and is gone after the next one.
    unfinished = deployed.root / "backups" / ".honeybee-20260101T000000Z.dump.gpg.partial"
    unfinished.write_bytes(b"half")
    make_backup(deployed)
    assert not unfinished.exists()


def test_only_the_newest_backups_are_kept_and_nothing_else_is_touched(deployed: Deployment) -> None:
    directory = deployed.root / "backups"
    for path in backups(deployed):
        path.unlink()
    old = [f"honeybee-2026010{day}T030000Z.dump.gpg" for day in range(1, 5)]
    for name in (*old, "notes.txt", "honeybee-before-the-move.dump.gpg"):
        (directory / name).write_text("synthetic")
    new = make_backup(deployed, HONEYBEE_BACKUP_KEEP="3")
    assert {path.name for path in directory.iterdir()} == {
        *old[2:], new.name, "notes.txt", "honeybee-before-the-move.dump.gpg",
    }  # fmt: skip
    for wrong in ("0", "00", "-1", "three"):
        done = deployed.compose(*BACKUP_NOW, check=False, HONEYBEE_BACKUP_KEEP=wrong)
        assert done.returncode == 2 and "has to be a whole number above 0" in done.stderr
    assert len(list(directory.iterdir())) == 5


def test_the_health_check_says_when_the_newest_backup_is_too_old(deployed: Deployment) -> None:
    fresh = (*BACKUP_NOW, "--fresh", "24")
    for path in backups(deployed):
        path.unlink()
    assert deployed.compose(*fresh, check=False).returncode == 1  # there is none
    for hours, status in ((27, 1), (25, 0), (1, 0)):  # two hours to spare, for the time that one takes
        at = datetime.now(UTC) - timedelta(hours=hours)
        (deployed.root / "backups" / f"honeybee-{at:%Y%m%dT%H%M%SZ}.dump.gpg").write_text("synthetic")
        assert deployed.compose(*fresh, check=False).returncode == status


async def test_the_service_makes_a_backup_when_the_newest_is_a_day_old(deployed: Deployment) -> None:
    for path in backups(deployed):
        path.unlink()
    yesterday = datetime.now(UTC) - timedelta(hours=25)
    (deployed.root / "backups" / f"honeybee-{yesterday:%Y%m%dT%H%M%SZ}.dump.gpg").write_text("synthetic")
    service = await asyncio.create_subprocess_exec(  # as the Compose file starts it
        "docker", "compose", "run", "--rm", "-T", "backup",
        cwd=deployed.root, env=deployed.env, stderr=asyncio.subprocess.PIPE, start_new_session=True,
    )  # fmt: skip
    try:
        assert service.stderr is not None
        said = await asyncio.wait_for(service.stderr.readline(), 30)
        assert re.search(rb"honeybee-\d{8}T\d{6}Z\.dump\.gpg: \d+ bytes in \d+ s", said)
        with pytest.raises(TimeoutError):  # and not another one right away
            await asyncio.wait_for(service.stderr.readline(), 1.5)
        assert service.returncode is None and len(backups(deployed)) == 2
    finally:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(service.pid, signal.SIGKILL)  # and whatever it waits for
        await service.wait()


# --- Restoring ---


async def test_a_restored_deployment_waits_until_somebody_has_looked_at_what_the_backup_does_not_know(
    deployed: Deployment, client: httpx.AsyncClient, admin: Session, busy: Busy, tenant: TenantInfo,
    services: Services, recorder: Recorder, clock: FixedClock,
) -> None:  # fmt: skip
    leaver = await new_user(admin, services, tenant, f"leaver@{tenant.slug}.example", ["admin"])
    backup = make_backup(deployed)

    # After the backup, the approval is used, the agent's key is revoked, and somebody leaves.
    async def refund(**more: Any) -> httpx.Response:
        return await call(client, busy.agent, "payments.refund", REFUND, user_context=busy.token, **more)

    r = await refund(approval_id=busy.approved)
    assert r.status_code == 200, r.text
    paid = len(recorder.calls)
    [key] = (await admin.ok("get", f"/v1/admin/agents/{busy.agent.id}"))["keys"]
    await admin.ok("post", f"/v1/admin/agents/{busy.agent.id}/keys/{key['key_id']}/revoke")
    await admin.ok("patch", f"/v1/admin/users/{leaver.user['user_id']}", {"status": "disabled"})
    assert (await refund()).status_code == 401
    assert (await leaver.get("/v1/auth/me")).status_code == 401

    in_use, databases = deployed.dump(), deployed.databases()
    done = deployed.script("restore.sh", *WITH_KEY, backup)
    assert "signed on 20" in done.stderr and "Nothing in use has changed" in done.stdout
    assert deployed.dump() == in_use
    assert deployed.databases() - databases == {"honeybee_restored"}
    lines = [json.loads(line) for line in done.stdout.splitlines() if line.startswith("{")]
    made_safe = [
        (line["stopped_before"], line["approvals_cancelled"], line["sessions_ended"])
        for line in lines
        if line.get("tenant_id") == str(tenant.id)
    ]
    assert made_safe == [(False, 2, 2)]

    # The one that is there is looked at first: a second restore does not take its place.
    again = deployed.script("restore.sh", *WITH_KEY, backup, check=False)
    assert again.returncode == 1 and "--switch to it or --discard it first" in again.stderr

    running = deployed.running()
    said = deployed.script("restore.sh", "--switch").stdout
    [kept] = deployed.databases() - databases
    assert re.fullmatch(r"honeybee_before_\d{8}t\d{6}z", kept) and kept in said
    assert deployed.dump(kept) == in_use
    assert deployed.running() == running
    stopped = next(line for line in reversed(deployed.asked()) if line.startswith("compose stop"))
    assert {"api-gateway", "api-admin", "backup"} <= set(stopped.split())

    await services.db.dispose()  # as a process that was stopped and started again
    # As far as the backup knows, this key is good, the approval has not been used, and nobody has left.
    for more in ({}, {"approval_id": busy.approved}):
        r = await refund(**more)
        assert (r.status_code, codes(r)) == (403, ["tenant_kill_switch"])
    for session in (admin, leaver):
        assert (await session.get("/v1/auth/me")).status_code == 401

    admin = await sign_in_with_code(
        services, tenant.slug, tenant.admin_email, ADMIN_PASSWORD, code_now(busy.factor, clock)
    )
    said = (await admin.ok("get", "/v1/admin/tenant"))["kill_switch_reason"]
    assert said.startswith("Restored from a backup. Nothing after 20")
    await admin.ok("post", "/v1/admin/tenant/kill-switch", {"enabled": False, "reason": "compared"})
    r = await refund(approval_id=busy.approved)  # what was open is not open any more
    assert r.status_code == 403, r.text
    assert len(recorder.calls) == paid
    assert (await admin.ok("get", "/v1/admin/audit/verify"))["ok"] is True


async def test_a_deployment_whose_machine_is_gone_is_brought_back(
    deployed: Deployment, busy: Busy, tenant: TenantInfo, clock: FixedClock, recorder: Recorder
) -> None:
    """With the recovery key, the copy of ``secrets/`` and a backup, and nothing else."""
    deployed.script("setup.sh", "--secrets")
    copy = max(deployed.home.glob("honeybee-secrets-*.tar.gpg"))
    backup = make_backup(deployed)

    with new_deployment(secrets=False) as machine:
        for path in (deployed.home / RECOVERY_KEY, copy, backup):
            shutil.copy(path, machine.home)
        machine.script("restore.sh", *WITH_KEY, "--secrets", copy.name)
        for path in deployed.secrets.iterdir():
            assert (machine.secrets / path.name).read_bytes() == path.read_bytes()
        again = machine.script("restore.sh", *WITH_KEY, "--secrets", copy.name, check=False)
        assert again.returncode == 1 and "secrets/ is there already" in again.stderr

        machine.start_database()  # what comes up on a new machine: the roles, and an empty database
        machine.script("restore.sh", *WITH_KEY, backup.name)
        assert machine.running() == {"postgres"}
        machine.script("restore.sh", "--switch")
        # Nothing ran before, so everything is started.
        assert {"api-gateway", "api-admin", "dashboard", "backup"} <= machine.running()
        assert "migrate" not in machine.running()

        connectors = build_connectors(recorder)
        services = Services.from_settings(machine.settings(), clock=clock, connectors=connectors)
        try:
            admin = await sign_in_with_code(
                services, tenant.slug, tenant.admin_email, ADMIN_PASSWORD, code_now(busy.factor, clock)
            )
            assert (await admin.ok("get", "/v1/admin/tenant"))["kill_switch"] is True
            [entry] = (await admin.ok("get", "/v1/admin/audit?action=database.restored"))["entries"]
            assert (entry["actor_id"], entry["details"]["approvals_cancelled"]) == ("system:cli", 2)
            events = (await admin.ok("get", "/v1/admin/events?event_type=response_action"))["events"]
            assert any(e["title"].startswith("Database restored from a backup") for e in events)
            await admin.ok("post", "/v1/admin/tenant/kill-switch", {"enabled": False, "reason": "compared"})
            transport = httpx.ASGITransport(app=create_app(services.settings, services))
            async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
                small = {"payment_id": "p-301", "amount": 5}
                r = await call(client, busy.agent, "payments.refund", small, user_context=busy.token)
            assert r.status_code == 200, r.text  # the same agent, with its key and the delegation secret
        finally:
            await connectors.aclose()
            await services.aclose()
        # From here on the new machine makes the backups, and the same recovery key opens them.
        assert "Done." in machine.script("restore.sh", *WITH_KEY, make_backup(machine)).stdout


def test_a_backup_from_somebody_else_never_reaches_the_database(deployed: Deployment) -> None:
    """Restored, a dump runs whatever is in it, as the superuser. What encrypts is no secret: this file was
    made by somebody who has it, and has keys of their own to sign with."""
    theirs = deployed.directory / "theirs"
    theirs.mkdir()
    deployed.run("backup/crypt.sh", "new-keys", theirs)
    planted = deployed.home / "honeybee-20270101T030000Z.dump.gpg"
    make = 'pg_dump -Fc -U postgres -d postgres | backup/crypt.sh encrypt "$1" "$2" > "$3"'
    server = json.loads((Path(deployed.env["STAND_IN_STATE"]) / "server.json").read_text())
    deployed.run(
        "bash", "-c", make, "make", deployed.secrets / "backup_recipient.asc", theirs / "backup_signing_key.asc",
        planted, PGHOST=server["socket"], PGPORT=server["port"],
    )  # fmt: skip
    asked = len(deployed.asked())
    done = deployed.script("restore.sh", *WITH_KEY, planted.name, check=False)
    assert done.returncode != 0 and "not a whole backup from the server" in done.stderr
    assert all(" backup-tools " in line for line in deployed.asked()[asked:])  # nothing else was started
    assert "honeybee_restored" not in deployed.databases()


def test_what_the_restore_script_refuses(deployed: Deployment) -> None:
    def refused(*args: str | Path) -> str:
        done = deployed.script("restore.sh", *args, check=False)
        assert done.returncode == 1
        return done.stderr

    backup = make_backup(deployed)
    assert "there is no database honeybee_restored" in refused("--switch")
    assert "usage: restore.sh" in refused(backup)
    assert "usage: restore.sh" in refused()
    assert "cannot read" in refused("--key", "no-such-file", backup)
    deployed.script("restore.sh", *WITH_KEY, backup)
    try:
        # Damaged, or changed by somebody, after it was checked.
        deployed.superuser("ALTER TABLE approvals NO FORCE ROW LEVEL SECURITY", "honeybee_restored")
        assert "is not whole or not safe to use" in refused("--switch")
    finally:
        deployed.script("restore.sh", "--discard")
    assert "honeybee_restored" not in deployed.databases()
    deployed.script("restore.sh", "--discard")  # nothing to do, and no error


# --- Checking a database that was restored ---


@dataclass
class Restored:
    """Copies of one restored database, to damage."""

    deployment: Deployment
    settings: Settings

    async def checks(
        self, damage: str = "", *, made_safe: bool = False, audit_key: str = "", ring: str = ""
    ) -> dict[str, Check]:
        create = "CREATE DATABASE damaged TEMPLATE sample OWNER honeybee_owner"
        self.deployment.superuser(create, "postgres")
        owner = connection(self.settings, self.deployment.url("owner", "damaged"))
        app = connection(self.settings, self.deployment.url("app", "damaged"))
        audit_key = audit_key or self.settings.audit_hmac_key.get_secret_value()
        ring = ring or self.settings.encryption_keys.get_secret_value()
        try:
            if damage:
                self.deployment.superuser(damage, "damaged")
            found = await verify_database(
                owner, app, AuditLogger({1: audit_key.encode()}), KeyRing(parse_key_ring(ring)),
                made_safe=made_safe,
            )  # fmt: skip
        finally:
            await app.dispose()
            await owner.dispose()
            self.deployment.superuser("DROP DATABASE damaged", "postgres")
        return {check.name: check for check in found}


@pytest.fixture
def restored(deployed: Deployment, settings: Settings, request: pytest.FixtureRequest) -> Restored:
    if "sample" not in deployed.databases():
        request.getfixturevalue("busy")
        restore_by_hand(deployed, make_backup(deployed), "sample")
    return Restored(deployed, settings)


async def test_a_restored_database_is_whole(
    busy: Busy, restored: Restored, services: Services, tenant: TenantInfo
) -> None:
    checks = await restored.checks()
    assert [name for name, check in checks.items() if not check.ok] == []
    assert list(checks) == ["schema", "isolation", "audit", "secrets"]
    assert checks["schema"].detail == {"revision": REVISION, "expected": REVISION}
    assert checks["audit"].detail["entries"] > 10 and checks["audit"].detail["newest_entry_at"]
    assert checks["secrets"].detail["checked"] >= 5
    assert not (await restored.checks(made_safe=True))["made_safe"].ok  # nobody has seen to that yet

    # Whatever is stored encrypted is asked for. A new place for a secret has to be added there.
    async with services.db.tenant_tx(tenant.id) as tx:
        asked = {column for column, _, _ in await stored_secrets(tx, tenant.id)}
    tables = Base.metadata.tables.values()
    assert asked == {f"{t.name}.{c.name}" for t in tables for c in t.c if c.name.endswith("_enc")}


DAMAGES: dict[str, tuple[str, str, str]] = {
    "from an older version": (
        "UPDATE alembic_version SET version_num = '0017'", "schema", "'revision': '0017'"),
    "rows of every tenant for the owner": (
        "ALTER TABLE approvals NO FORCE ROW LEVEL SECURITY", "isolation", "approvals does not keep tenants apart"),
    "no policy": (
        "DROP POLICY tenant_isolation ON tool_calls", "isolation", "tool_calls does not keep tenants apart"),
    "a table that is not there": ("DROP TABLE usage_daily", "isolation", "usage_daily is missing"),
    "the API owns a table": (
        "ALTER TABLE webhooks OWNER TO honeybee_app", "isolation", "webhooks belongs to the role of the API"),
    "the API can change the audit log": (
        "GRANT UPDATE ON audit_log TO honeybee_app", "isolation", "can change the audit log"),
    "the API cannot read a table": (
        "REVOKE SELECT ON agents FROM honeybee_app", "isolation", "cannot read the table agents"),
    "nobody can sign in": (
        "REVOKE EXECUTE ON FUNCTION hb_auth.resolve_session(text) FROM honeybee_app", "isolation",
        "cannot use the function resolve_session"),
    "a policy that lets everybody see everything": (
        "ALTER POLICY tenant_isolation ON tenants USING (true)", "isolation", "without having said for which tenant"),
    "an audit entry is gone": (
        "DELETE FROM audit_log WHERE seq = 3", "audit", "'sequence_gap', 'seq': 3"),
    "an audit entry was changed": (
        "UPDATE audit_log SET action = 'nothing.happened' WHERE seq = 3", "audit", "'seq': 3"),
}  # fmt: skip


@pytest.mark.parametrize("damage", DAMAGES)
async def test_a_database_that_the_gateway_cannot_rely_on_is_not_accepted(
    restored: Restored, damage: str
) -> None:
    sql, name, says = DAMAGES[damage]
    checks = await restored.checks(sql)
    assert not checks[name].ok
    assert says in str(checks[name].detail)


async def test_a_database_without_its_keys_is_not_accepted(restored: Restored) -> None:
    """The keys are in no backup of the database. With new ones it opens, and is of no use."""
    checks = await restored.checks(ring="1:" + "A" * 43 + "=", audit_key="another-audit-key-" + "x" * 32)
    assert (checks["schema"].ok, checks["isolation"].ok) == (True, True)
    assert not checks["audit"].ok and not checks["secrets"].ok
    detail = checks["secrets"].detail
    assert len(detail["unreadable"]) == detail["checked"]


def test_the_command_says_what_is_wrong_and_ends_with_an_error(deployed: Deployment) -> None:
    command = ("run", "--rm", "-T", "ops", "verify-restore")  # without --database: of the one in use
    done = deployed.compose(*command)
    assert [json.loads(line)["ok"] for line in done.stdout.splitlines()] == [True] * 4
    deployed.superuser("ALTER ROLE honeybee_app BYPASSRLS", "postgres")
    try:
        done = deployed.compose(*command, check=False)
        assert done.returncode == 2 and "bypasses row-level security" in done.stdout
    finally:
        deployed.superuser("ALTER ROLE honeybee_app NOBYPASSRLS", "postgres")
