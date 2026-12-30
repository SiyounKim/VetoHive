"""What goes on when a part of a deployment is lost (docs/pilot-readiness.md, RR-33).

The reference deployment has one of everything. Here there are two: copies of the gateway on one database, and a
database server with a second one that takes over. Replicating is PostgreSQL's work. What is tested is that
nothing that Honeybee promises rests on a process or a server that is gone.
"""

from __future__ import annotations

import asyncio
import base64
from collections import Counter
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass, field

import httpx
import pytest

from honeybee.clock import FixedClock
from honeybee.config import Settings
from honeybee.db.session import Database
from honeybee.gateway.connectors import ExecutionContext
from honeybee.services import Services
from honeybee.tls import database_ssl
from honeybee_eval.network import TcpProxy
from tests.conftest import TEST_DB_OWNER_URL, TEST_DB_URL
from tests.integration.conftest import (
    AgentInfo,
    Recorder,
    Session,
    TenantInfo,
    call,
    create_agent,
    publish_policy,
    tool_def,
)
from tests.integration.deployment import Deployment, Standby, new_deployment
from tests.integration.processes import gateway_process
from tests.integration.test_graceful_stop import SlowResource
from tests.integration.test_unknown_outcomes import lose_outcomes, overdue, the_process_stops

pytestmark = pytest.mark.db

NOTE = {
    "type": "object",
    "properties": {"text": {"type": "string", "maxLength": 200}},
    "required": ["text"],
    "additionalProperties": False,
}
POLICY = {"agent_roles": {"clerk": {"capabilities": [{"tools": ["notes.*"]}]}}}


@pytest.fixture
def deployed() -> Iterator[Deployment]:
    with new_deployment() as deployment:
        deployment.start_database()
        deployment.compose("run", "--rm", "-T", "migrate")
        yield deployment


@dataclass
class Pair:
    """Two servers, and the one address that leads to whichever is in use, as a managed database has it."""

    first: Deployment
    second: Standby
    address: TcpProxy

    def synchronous(self) -> None:
        """A transaction counts as committed once the second server has it as well."""
        self.first.superuser("ALTER SYSTEM SET synchronous_standby_names = '*'")
        self.first.superuser("SELECT pg_reload_conf()")

    async def fail_over(self) -> None:
        await asyncio.to_thread(self.first.stop_database)
        await asyncio.to_thread(self.second.promote)
        self.address.target = ("127.0.0.1", self.second.port)
        self.address.reset_all()

    def on_record(self) -> dict[str, list[str]]:
        """What the second server knows: by note, the state of every call."""
        found: dict[str, list[str]] = {}
        rows = self.second.superuser(
            "SELECT args_redacted->>'text', status FROM tool_calls ORDER BY created_at"
        )
        for text, status in (row.split("|") for row in rows.splitlines()):
            found.setdefault(text, []).append(status)
        return found


async def ready(client: httpx.AsyncClient) -> None:
    """As whoever stands in front of the gateway asks it. Its old connections fail once each."""
    async with asyncio.timeout(10):
        while (await client.get("/readyz")).status_code != 200:  # noqa: ASYNC110 - others are at work
            await asyncio.sleep(0.05)


@pytest.fixture
async def pair(deployed: Deployment) -> AsyncIterator[Pair]:
    second = deployed.add_standby()
    address = await TcpProxy("127.0.0.1", deployed.port).start()
    yield Pair(deployed, second, address)
    await address.aclose()


@pytest.fixture
def settings(pair: Pair) -> Settings:
    return pair.first.settings(port=pair.address.port)


def connection(settings: Settings, url: str) -> Database:
    return Database(url, pool_size=5, max_overflow=5, connect_timeout=2, statement_timeout=2,
                    ssl_context=database_ssl(settings, url))  # fmt: skip


@pytest.fixture
async def database(settings: Settings) -> AsyncIterator[Database]:
    db = connection(settings, settings.database_url.get_secret_value())
    yield db
    await db.dispose()


@pytest.fixture
async def owner_database(settings: Settings) -> AsyncIterator[Database]:
    assert settings.database_owner_url is not None
    db = connection(settings, settings.database_owner_url.get_secret_value())
    yield db
    await db.dispose()


@pytest.fixture
async def clerk(admin: Session) -> AgentInfo:
    tool = tool_def("notes.save", side_effect="write", input_schema=NOTE)
    await admin.ok("post", "/v1/admin/tools", tool)
    await publish_policy(admin, POLICY)
    return await create_agent(admin, ["clerk"])


@dataclass
class Work:
    """Several workers of an agent that save one note after the other, each with a key of its own."""

    client: httpx.AsyncClient
    clerk: AgentInfo
    saved: set[str] = field(default_factory=set)  # the agent was told so
    others: dict[str, tuple[int, str]] = field(default_factory=dict)  # any other answer

    async def save(self, note: str) -> None:
        r = await call(self.client, self.clerk, "notes.save", {"text": note}, idempotency_key=note)
        if r.status_code == 200:
            self.saved.add(note)
            self.others.pop(note, None)
        else:
            self.others[note] = (r.status_code, r.json()["error"]["code"])

    async def saves(self, more: int) -> None:
        enough = len(self.saved) + more
        while len(self.saved) < enough:  # noqa: ASYNC110 - others are at work
            await asyncio.sleep(0.01)

    async def go_on(self, worker: int, until: asyncio.Event) -> None:
        number = 0
        while not until.is_set():
            number += 1
            await self.save(note := f"note-{worker}-{number}")
            if note in self.others:
                await asyncio.sleep(0.2)


def saves(recorder: Recorder) -> Counter[str]:
    """How often the resource has saved each note."""
    return Counter(entry["args"]["text"] for entry in recorder.calls)


async def test_nothing_that_was_let_through_is_forgotten_when_the_database_server_is_lost(
    pair: Pair, client: httpx.AsyncClient, clerk: AgentInfo, services: Services, tenant: TenantInfo,
    recorder: Recorder,
) -> None:  # fmt: skip
    pair.synchronous()
    work, enough = Work(client, clerk), asyncio.Event()
    workers = [asyncio.create_task(work.go_on(n, enough)) for n in range(4)]
    try:
        async with asyncio.timeout(30):
            await work.saves(20)
            await pair.fail_over()
            await work.saves(20)  # with the same process, without a restart
    finally:
        enough.set()
        await asyncio.gather(*workers)
    assert work.others  # those that were under way
    assert {status for status, _ in work.others.values()} == {503}

    # The agent asks again for whatever it got no good answer to, with the same keys.
    for note in list(work.others):
        await work.save(note)
    assert not work.others
    assert set(saves(recorder).values()) == {1}
    assert pair.on_record() == {note: ["executed"] for note in saves(recorder)}
    async with services.db.tenant_tx(tenant.id, snapshot=True) as tx:
        assert (await services.audit.verify(tx, tenant.id)).ok


async def test_what_was_under_way_when_everything_was_lost_is_not_done_again(
    pair: Pair, client: httpx.AsyncClient, clerk: AgentInfo, services: Services, recorder: Recorder,
    clock: FixedClock, monkeypatch: pytest.MonkeyPatch,
) -> None:  # fmt: skip
    """The server of the records is gone while the resource works, and the gateway's process with it."""
    pair.synchronous()
    with monkeypatch.context() as gone:

        async def everything_is_lost(ctx: ExecutionContext) -> None:
            lose_outcomes(gone)
            the_process_stops(gone)
            await pair.fail_over()

        recorder.probe = everything_is_lost
        r = await call(client, clerk, "notes.save", {"text": "once"}, idempotency_key="k1")
        assert r.json()["error"]["code"] == "outcome_not_recorded", r.text
    recorder.probe = None

    async def again(key: str) -> tuple[int, str]:
        r = await call(client, clerk, "notes.save", {"text": "once"}, idempotency_key=key)
        body = r.json()
        return r.status_code, body.get("error", {}).get("code") or body["status"]

    # The second server knows that it was let through, and holds back what is the same.
    assert pair.on_record() == {"once": ["executing"]}
    await ready(client)
    assert await again("k1") == (409, "idempotency_key_in_progress")
    assert await again("k2") == (409, "operation_in_doubt")
    await overdue(services, clock)
    assert "unknown" in pair.on_record()["once"]  # until somebody has asked the resource
    assert await again("k1") == (502, "outcome_not_recorded")
    assert await again("k2") == (409, "operation_in_doubt")
    assert saves(recorder) == {"once": 1}


async def test_without_waiting_for_the_second_server_what_it_had_not_got_yet_is_forgotten(
    pair: Pair, client: httpx.AsyncClient, clerk: AgentInfo, recorder: Recorder
) -> None:
    """What replication has to be synchronous for, and that the tests above would notice."""
    work = Work(client, clerk)
    await work.save("before")
    pair.second.superuser("ALTER SYSTEM SET primary_conninfo = ''")  # it lags behind, here for good
    pair.second.superuser("SELECT pg_reload_conf()")
    async with asyncio.timeout(10):
        while pair.second.superuser("SELECT count(*) FROM pg_stat_wal_receiver") != "0":  # noqa: ASYNC110
            await asyncio.sleep(0.05)
    await work.save("meanwhile")
    assert work.saved == {"before", "meanwhile"}
    await pair.fail_over()
    assert pair.on_record() == {"before": ["executed"]}
    await ready(client)
    for note in ("before", "meanwhile"):
        await work.save(note)
    assert saves(recorder) == {"before": 1, "meanwhile": 2}


async def test_nothing_is_let_through_that_the_second_server_cannot_be_given(
    pair: Pair, client: httpx.AsyncClient, clerk: AgentInfo, recorder: Recorder
) -> None:
    """One second server is as good as none here: two of them, of which one has to answer, go on."""
    pair.synchronous()
    work = Work(client, clerk)
    await work.save("before")
    pair.second.stop()
    await work.save("meanwhile")
    assert work.others == {"meanwhile": (503, "temporarily_unavailable")}
    assert saves(recorder) == {"before": 1}
    pair.second.start()
    async with asyncio.timeout(20):
        while "after" not in work.saved:
            await work.save("after")
    assert saves(recorder) == {"before": 1, "after": 1}


# --- Two copies of the gateway ---


KEYS = {
    "HONEYBEE_CONNECTOR_PRIVATE_HOSTS": '["127.0.0.1"]',
    # The same in every copy, or a resource would accept the receipts of one of them only.
    "HONEYBEE_RECEIPT_SIGNING_KEY": base64.b64encode(b"synthetic key of both the copies").decode(),
}


@pytest.fixture
async def slow() -> AsyncIterator[SlowResource]:
    resource = SlowResource()
    async with await asyncio.start_server(resource.handle, "127.0.0.1", 0) as server:
        resource.port = server.sockets[0].getsockname()[1]
        yield resource
        resource.may_answer.set()


class TestTwoCopies:
    """Real processes on the database that all tests share, and a resource over HTTP."""

    @pytest.fixture
    def settings(self) -> Settings:
        return Settings(
            env="test", database_url=TEST_DB_URL, database_owner_url=TEST_DB_OWNER_URL, redis_url=None
        )

    @pytest.fixture
    async def database(self, settings: Settings) -> AsyncIterator[Database]:
        db = Database(TEST_DB_URL)
        yield db
        await db.dispose()

    @pytest.fixture
    async def owner_database(self) -> AsyncIterator[Database]:
        db = Database(TEST_DB_OWNER_URL)
        yield db
        await db.dispose()

    @pytest.fixture
    async def clerk(self, admin: Session, slow: SlowResource) -> AgentInfo:
        connector = {
            "type": "http",
            "method": "POST",
            "url": f"http://127.0.0.1:{slow.port}/notes",
            "timeout_seconds": 30,
        }
        tool = tool_def("notes.save", side_effect="write", input_schema=NOTE, connector=connector)
        await admin.ok("post", "/v1/admin/tools", tool)
        await publish_policy(admin, POLICY)
        return await create_agent(admin, ["clerk"])

    async def test_the_other_copy_goes_on_and_repeats_nothing_when_one_is_killed(
        self, clerk: AgentInfo, slow: SlowResource
    ) -> None:
        async with (
            gateway_process(**KEYS) as first,
            gateway_process(**KEYS) as second,
            httpx.AsyncClient(base_url=first.url, timeout=30) as to_first,
            httpx.AsyncClient(base_url=second.url, timeout=30) as to_second,
        ):
            once = {"text": "once"}
            pending = asyncio.create_task(call(to_first, clerk, "notes.save", once, idempotency_key="k1"))
            async with asyncio.timeout(10):
                await slow.got_request.wait()
            first.process.kill()
            with pytest.raises(httpx.TransportError):
                await pending
            slow.may_answer.set()

            # The agent asks the other one, with the same key and then with a new one.
            for key, code in (("k1", "idempotency_key_in_progress"), ("k2", "operation_in_doubt")):
                r = await call(to_second, clerk, "notes.save", once, idempotency_key=key)
                assert (r.status_code, r.json()["error"]["code"]) == (409, code)
            assert slow.requests == 1
            r = await call(to_second, clerk, "notes.save", {"text": "another"}, idempotency_key="k3")
            assert (r.status_code, slow.requests) == (200, 2), r.text

    async def test_two_copies_that_get_the_same_at_the_same_time_let_it_through_once(
        self, clerk: AgentInfo, slow: SlowResource
    ) -> None:
        slow.may_answer.set()
        async with (
            gateway_process(**KEYS) as first,
            gateway_process(**KEYS) as second,
            httpx.AsyncClient(base_url=first.url, timeout=30) as to_first,
            httpx.AsyncClient(base_url=second.url, timeout=30) as to_second,
        ):
            for n in range(8):
                note = {"text": f"note {n}"}
                answers = await asyncio.gather(
                    *(call(to, clerk, "notes.save", note) for to in (to_first, to_second))
                )
                # The other one finds it under way, or done a moment ago, which is for a person to look at.
                assert sorted(r.status_code for r in answers) in ([200, 202], [200, 409])
                assert slow.requests == n + 1
