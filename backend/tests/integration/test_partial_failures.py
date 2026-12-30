"""Connections that break at the worst moment, on real sockets (RR-11, RR-25, T107).

The database layer by itself; then calls through the whole gateway, with the connection cut at every
COMMIT and the service's answer lost. ``python -m honeybee_eval reliability`` does the same at every
single request of nine operations; the cases here are those that once went wrong or would cost most.
"""

from __future__ import annotations

import gc
import time
import uuid
from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest
from sqlalchemy import make_url, text
from sqlalchemy.exc import ProgrammingError

from honeybee.app import create_app
from honeybee.audit import AuditLogger
from honeybee.clock import FixedClock
from honeybee.config import Settings
from honeybee.db import session as db_session
from honeybee.db.session import Database, DatabaseUnavailableError
from honeybee.gateway.connectors import ConnectorError
from honeybee.services import Services
from honeybee_eval.network import (
    HANG,
    LOSE_ANSWERS,
    REFUSE,
    RESET,
    SILENT,
    TcpProxy,
    Trigger,
    is_commit,
)
from honeybee_eval.partial_failures import BREAKS, OPERATIONS, break_probe
from honeybee_eval.world import (
    FULL,
    SimulatedClock,
    for_traces,
    open_networked_world,
    receipts_dated_by,
)
from tests.conftest import TEST_DB_OWNER_URL, TEST_DB_URL
from tests.integration.conftest import (
    Recorder,
    Session,
    TenantInfo,
    build_connectors,
    call,
    create_agent,
    standard_setup,
)

pytestmark = pytest.mark.db

QUICK: dict[str, Any] = {"connect_timeout": 0.5, "statement_timeout": 1.0, "idle_transaction_timeout": 0.5}
GIVES_UP_WITHIN = 5.0  # with these limits: 1 s, the driver's margin of 1 s and 2 s for closing
MAIL = {"to": "colleague@acme.example", "subject": "s", "body": "b"}


@pytest.fixture
async def proxy() -> AsyncIterator[TcpProxy]:
    url = make_url(TEST_DB_URL)
    proxy = await TcpProxy(url.host or "127.0.0.1", url.port or 5432).start()
    yield proxy
    await proxy.aclose()


def behind(proxy: TcpProxy, **limits: Any) -> Database:
    """The test database behind the proxy, without TLS: the proxy has to recognise a COMMIT."""
    url = make_url(TEST_DB_URL).set(host="127.0.0.1", port=proxy.port).update_query_dict({"ssl": "disable"})
    return Database(url.render_as_string(hide_password=False), **limits)


@pytest.fixture
async def through(proxy: TcpProxy) -> AsyncIterator[Database]:
    """With quick limits, so that nobody waits long for a test."""
    db = behind(proxy, **QUICK)
    # Late in a complete run, a full garbage collection takes as long as a transaction may be idle then.
    gc.collect()
    gc.freeze()
    yield db
    gc.unfreeze()
    await proxy.restore()
    await db.dispose()


@pytest.fixture
async def unhurried(proxy: TcpProxy) -> AsyncIterator[Database]:
    """With the limits as shipped: a whole call on a busy machine may take longer than the quick ones."""
    db = behind(proxy)
    yield db
    await proxy.restore()
    await db.dispose()


async def one_transaction(db: Database, statement: str = "SELECT 1") -> None:
    async with db.tenant_tx(uuid.uuid4()) as tx:
        await tx.execute(text(statement))


# ------------------------------------------------------------------ the database layer


@pytest.mark.parametrize("mode", [RESET, HANG, SILENT, LOSE_ANSWERS])
@pytest.mark.parametrize("at_commit", [False, True], ids=["statement", "commit"])
async def test_a_transaction_that_breaks_off_says_what_is_certain(
    proxy: TcpProxy, through: Database, mode: str, at_commit: bool
) -> None:
    await one_transaction(through)
    proxy.count(Trigger(1 if at_commit else 2, mode, matching=is_commit if at_commit else None))
    started = time.perf_counter()
    with pytest.raises(DatabaseUnavailableError) as failure:
        await one_transaction(through)
    assert time.perf_counter() - started < GIVES_UP_WITHIN
    assert failure.value.unconfirmed is at_commit
    await proxy.restore()
    await one_transaction(through)  # and it works again


@pytest.mark.parametrize("mode", [REFUSE, HANG, SILENT])
async def test_a_database_that_cannot_be_reached_is_given_up_on(
    proxy: TcpProxy, through: Database, mode: str
) -> None:
    await proxy.set(mode)
    started = time.perf_counter()
    with pytest.raises(DatabaseUnavailableError) as failure:
        await one_transaction(through)
    assert time.perf_counter() - started < GIVES_UP_WITHIN and not failure.value.unconfirmed
    await proxy.restore()
    await one_transaction(through)


async def test_a_statement_over_the_limit_and_a_mistake_are_different_things(through: Database) -> None:
    with pytest.raises(DatabaseUnavailableError, match="statement timeout"):
        await one_transaction(through, "SELECT pg_sleep(3)")
    with pytest.raises(ProgrammingError):
        await one_transaction(through, "SELECT * FROM nowhere")


async def test_the_values_of_a_failed_statement_are_not_in_its_message(through: Database) -> None:
    """The message goes to the log. A failed INSERT of a user has a password hash among its values."""
    with pytest.raises(ProgrammingError) as failure:
        async with through.tenant_tx(uuid.uuid4()) as tx:
            await tx.execute(text("INSERT INTO nowhere VALUES (:hash)"), {"hash": "argon2id-of-somebody"})
    assert "nowhere" in str(failure.value) and "argon2id-of-somebody" not in str(failure.value)


async def test_a_process_that_vanishes_does_not_keep_the_audit_trail_locked(
    proxy: TcpProxy, through: Database, database: Database, services: Services, tenant: TenantInfo
) -> None:
    """Its connection says nothing any more, neither COMMIT nor goodbye. Every other call of the tenant
    writes to the same audit chain, so it would wait for as long as the server believes in the peer."""

    async def append(db: Database, action: str) -> None:
        async with db.tenant_tx(tenant.id) as tx:
            await services.audit.append(
                tx, tenant_id=tenant.id, actor_type="system", actor_id="test", action=action,
                target_type="test", target_id="1", outcome="success", occurred_at=services.clock.now(),
            )  # fmt: skip

    proxy.count(Trigger(1, SILENT, then=SILENT, matching=is_commit))
    with pytest.raises(DatabaseUnavailableError):
        await append(through, "test.vanished")
    started = time.perf_counter()
    await append(database, "test.next")  # another replica
    assert time.perf_counter() - started < 2.0
    async with database.tenant_tx(tenant.id, snapshot=True) as tx:
        assert (await services.audit.verify(tx, tenant.id)).ok


@pytest.mark.parametrize(("limit", "server_says"), [(15.0, "15s"), (None, "0")])
async def test_the_server_knows_the_limits(limit: float | None, server_says: str) -> None:
    """The jobs of an operator (deleting old records, checking a whole audit trail) take their time."""
    db = Database(TEST_DB_URL, pool_size=1, max_overflow=0, statement_timeout=limit)
    async with db.system_tx() as tx:
        shown = [(await tx.execute(text(f"SHOW {name}"))).scalar_one() for name in
                 ("statement_timeout", "idle_in_transaction_session_timeout", "tcp_keepalives_idle")]  # fmt: skip
    await db.dispose()
    assert shown == [server_says, "10s", "30"]


def test_the_shipped_limits_let_a_waiting_call_through() -> None:
    """Whoever waits for the lock of a vanished process gets it, instead of failing first."""
    assert db_session.IDLE_TRANSACTION_SECONDS < db_session.STATEMENT_TIMEOUT_SECONDS
    shipped = Settings(env="test").model_dump()
    assert shipped["db_statement_timeout_seconds"] == db_session.STATEMENT_TIMEOUT_SECONDS
    assert shipped["db_connect_timeout_seconds"] == db_session.CONNECT_TIMEOUT_SECONDS


# ------------------------------------------------------------------ what a caller is told


async def test_callers_are_told_that_it_is_temporary(
    proxy: TcpProxy, unhurried: Database, settings: Settings, admin: Session, clock: FixedClock,
    recorder: Recorder,
) -> None:  # fmt: skip
    await standard_setup(admin)
    agent = await create_agent(admin, ["support"])
    svc = Services.from_settings(settings, db=unhurried, clock=clock, connectors=build_connectors(recorder))
    transport = httpx.ASGITransport(app=create_app(settings, svc))
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as c:
        await proxy.set(REFUSE)
        c.cookies.set("hb_session", "x" * 43)
        for r in (await call(c, agent, "email.send", MAIL), await c.get("/v1/admin/agents")):
            assert (r.status_code, r.json()["error"]["code"]) == (503, "temporarily_unavailable"), r.text
            assert r.headers["retry-after"] == "5" and r.headers["cache-control"] == "no-store"
            assert "database" not in r.text.lower() and "refused" not in r.text.lower()
        assert (await c.get("/readyz")).status_code == 503
        await proxy.restore()
        assert (await call(c, agent, "email.send", MAIL)).status_code == 200
    assert len(recorder.calls) == 1


# ------------------------------------------------------------------ through the whole gateway


async def test_no_garbage_collection_stops_a_world_with_quick_limits() -> None:
    """A full one takes 0.4 s in a process with many apps, and longer on a busy machine: the database then ends
    an idle transaction, and a sign-in or a call that nothing has cut off answers 503."""
    async with open_networked_world(for_traces(FULL), db_url=TEST_DB_URL, owner_url=TEST_DB_OWNER_URL):
        assert gc.get_freeze_count() > 100_000
    assert gc.get_freeze_count() == 0


async def probe(operation: str, *breaks: str, every: int = 1) -> dict[str, Any]:
    clock = SimulatedClock()
    with receipts_dated_by(clock):
        async with open_networked_world(
            for_traces(FULL), db_url=TEST_DB_URL, owner_url=TEST_DB_OWNER_URL, raise_app_exceptions=False,
            clock=clock,
        ) as world:  # fmt: skip
            chosen = [b for b in BREAKS if b.key in breaks]
            operations = [o for o in OPERATIONS if o.key == operation]
            found = await break_probe(world, clock, operations, chosen, every=every)
    assert found[operation]["breaks"].keys() == set(breaks)
    return found[operation]


@pytest.mark.parametrize(
    ("operation", "breaks", "every", "to_a_person"),
    [
        # Nobody can ask the mail service, so only an answer that was lost for good needs a person.
        ("mail", ("commit_answer_lost", "commit_answer_lost_then_down"), 1, 0),
        ("mail", ("commit_vanishes",), 2, 0),  # the COMMIT of the decision and of the outcome among them
        ("mail", ("answer_lost",), 1, 1),
        ("approved_refund", ("commit_answer_lost", "answer_lost", "call_lost"), 1, 0),
        ("refund_nobody_wants", ("commit_answer_lost_then_down", "records_silent", "records_cut_off"), 1, 0),
        ("decoy", ("request_lost_then_down",), 9, 0),
    ],
)
async def test_the_three_records_agree_whatever_breaks(
    operation: str, breaks: tuple[str, ...], every: int, to_a_person: int
) -> None:
    found = await probe(operation, *breaks, every=every)
    results = found["breaks"]
    assert found["audit_chain_intact"]
    assert {name: r["violations"] for name, r in results.items()} == {name: {} for name in breaks}
    assert sum(r["left_to_a_person"] for r in results.values()) == to_a_person
    if found["allowed"]:  # in the end the agent gets what it asked for, once
        assert all(r["completed"] == r["runs"] for r in results.values()), results


async def test_the_comparison_notices_a_gateway_that_is_too_sure(monkeypatch: pytest.MonkeyPatch) -> None:
    """A check that never objects shows nothing. This gateway takes a lost answer for a lost request."""
    honest = ConnectorError.__init__

    def nothing_was_sent(self: ConnectorError, *args: Any, **kwargs: Any) -> None:
        honest(self, *args, **{**kwargs, "sent": False})

    monkeypatch.setattr(ConnectorError, "__init__", nothing_was_sent)
    found = (await probe("mail", "answer_lost"))["breaks"]["answer_lost"]
    assert found["violations"] == {"performed more than once": 1, "performed, but recorded as failed": 1}


async def test_the_comparison_notices_a_gap_in_the_audit_trail(monkeypatch: pytest.MonkeyPatch) -> None:
    append = AuditLogger.append

    async def forgetful(self: AuditLogger, session: Any, **entry: Any) -> Any:
        if entry["action"] != "tool_call.execution" or entry["target_id"] != "payments.refund":
            return await append(self, session, **entry)
        return None

    monkeypatch.setattr(AuditLogger, "append", forgetful)
    with pytest.raises(RuntimeError, match="the audit trail does not say that it is executed"):
        await probe("refund", "answer_lost")  # it fails the run without a fault already
