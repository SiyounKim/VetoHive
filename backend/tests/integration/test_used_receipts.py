"""Copies of a protected service share what they know about used receipts (RR-21, ADR-0020).

The copies are real processes of the demo services, with a real PostgreSQL of their own behind them. They
are killed, not stopped, and what somebody captured on the network is sent to all of them at once. The
mail service is the one to look at: it ignores idempotency keys, so nothing but the receipt keeps a
captured request from having its effect again.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import time
import uuid
from collections import Counter
from collections.abc import AsyncIterator
from contextlib import AsyncExitStack
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import asyncpg
import httpx
import pytest

from honeybee_demo.__main__ import _used_receipts
from honeybee_demo.used_receipts import KEPT_AFTER_EXPIRY_SECONDS, InPostgres, MemoryUnavailableError
from honeybee_eval.network import FORWARD, HANG, LOSE_ANSWERS, REFUSE, SILENT, TcpProxy
from tests.conftest import TEST_DB_OWNER_URL, TEST_DB_URL
from tests.unit.demo.test_services import ADMIN_TOKEN, OPERATOR, SERVICE_TOKEN, SIGNER, error, signed
from tests.unit.demo.test_used_receipts import digest, soon

pytestmark = pytest.mark.db

BACKEND = Path(__file__).resolve().parents[2]


def dsn(url: str, schema: str) -> str:
    return url.replace("postgresql+asyncpg://", "postgresql://") + f"?search_path={schema}"


@pytest.fixture
async def schema() -> AsyncIterator[str]:
    """The protected service's own database: here, a schema that Honeybee's tables are not in."""
    name = f"shop_{uuid.uuid4().hex[:12]}"
    owner = await asyncpg.connect(TEST_DB_OWNER_URL.replace("+asyncpg", ""))
    try:
        await owner.execute(f"CREATE SCHEMA {name}")
        yield name
        await owner.execute(f"DROP SCHEMA {name} CASCADE")
    finally:
        await owner.close()


@pytest.fixture
async def stack() -> AsyncIterator[AsyncExitStack]:
    async with AsyncExitStack() as stack:
        yield stack


@pytest.fixture
async def memory(schema: str, stack: AsyncExitStack) -> InPostgres:
    memory = InPostgres(dsn(TEST_DB_OWNER_URL, schema))
    stack.push_async_callback(memory.close)
    await memory.create_table()
    return memory


# ------------------------------------------------------------------------------------ the memory itself


async def test_of_many_who_ask_at_once_one_hears_that_the_receipt_is_new(
    schema: str, memory: InPostgres, stack: AsyncExitStack
) -> None:
    other = InPostgres(dsn(TEST_DB_OWNER_URL, schema))
    stack.push_async_callback(other.close)
    asked = [(copy, digest(n)) for n in range(40) for copy in (memory, other) for _ in range(4)]
    answers = await asyncio.gather(*(copy.first_use(d, soon()) for copy, d in asked))
    accepted = Counter(d for (_, d), first in zip(asked, answers, strict=True) if first)
    assert accepted == {digest(n): 1 for n in range(40)}


async def test_the_services_role_needs_no_more_than_three_rights(
    schema: str, memory: InPostgres, stack: AsyncExitStack
) -> None:
    owner = await asyncpg.connect(dsn(TEST_DB_OWNER_URL, schema))
    stack.push_async_callback(owner.close)
    app = await asyncpg.connect(TEST_DB_URL.replace("+asyncpg", ""))
    role = await app.fetchval("SELECT current_user")
    await app.close()
    await owner.execute(f"GRANT USAGE ON SCHEMA {schema} TO {role}")
    await owner.execute(f"GRANT SELECT, INSERT, DELETE ON used_receipts TO {role}")
    old = int(time.time()) - KEPT_AFTER_EXPIRY_SECONDS - 1
    await owner.execute("INSERT INTO used_receipts VALUES ($1, to_timestamp($2::bigint))", digest(0), old)

    service = InPostgres(dsn(TEST_DB_URL, schema))
    stack.push_async_callback(service.close)
    assert await service.first_use(digest(1), soon())  # and it removes what is over for long
    assert not await service.first_use(digest(1), soon())
    assert [r["digest"] for r in await owner.fetch("SELECT digest FROM used_receipts")] == [digest(1)]


async def test_the_databases_clock_decides_what_is_over(memory: InPostgres) -> None:
    kept = int(time.time()) - KEPT_AFTER_EXPIRY_SECONDS
    # Over, but by less than any clock should be wrong: it has to be on record, and so it is found there.
    assert await memory.first_use(digest(1), kept + 60)
    assert not await memory.first_use(digest(1), kept + 60)
    # Whether this one was used, nobody can say any more. So nobody says that it is new.
    with pytest.raises(MemoryUnavailableError, match="clock"):
        await memory.first_use(digest(2), kept - 60)


async def test_no_answer_is_never_a_yes(schema: str, memory: InPostgres, stack: AsyncExitStack) -> None:
    there = urlsplit(dsn(TEST_DB_OWNER_URL, schema))
    link = await TcpProxy(there.hostname or "127.0.0.1", there.port or 5432).start()
    stack.push_async_callback(link.aclose)
    userinfo = there.netloc.rpartition("@")[0]
    through_link = urlunsplit(there._replace(netloc=f"{userinfo}@127.0.0.1:{link.port}"))
    service = InPostgres(through_link, wait_seconds=0.5)
    stack.push_async_callback(service.close)
    assert await service.first_use(digest(0), soon())

    # Whether the question arrived although nobody heard an answer: then the receipt is used up.
    still_new = {REFUSE: {True}, LOSE_ANSWERS: {False}, SILENT: {True, False}, HANG: {True, False}}
    for n, mode in enumerate(still_new, start=1):
        await link.set(mode)
        started = time.monotonic()
        with pytest.raises(MemoryUnavailableError):
            await service.first_use(digest(n), soon())
        assert time.monotonic() - started < 2, mode
        await link.set(FORWARD)
        assert await service.first_use(digest(n), soon()) in still_new[mode], mode
        assert not await memory.first_use(digest(n), soon())


# -------------------------------------------------------------------------------- copies of a service


class Copies:
    """Processes of the demo services, and what they were sent."""

    def __init__(self, stack: AsyncExitStack, keys_url: str) -> None:
        self._stack = stack
        self._keys_url = keys_url
        self.running: list[tuple[asyncio.subprocess.Process, httpx.AsyncClient]] = []

    async def start(self, count: int, used_receipts: str | None) -> None:
        env = {
            "PATH": os.environ.get("PATH", ""),
            "DEMO_SERVICE_TOKEN": SERVICE_TOKEN,
            "DEMO_ADMIN_TOKEN": ADMIN_TOKEN,
            "DEMO_RECEIPT_KEYS_URL": self._keys_url,
        }
        if used_receipts is not None:
            env["DEMO_USED_RECEIPTS"] = used_receipts
        ports = [free_port() for _ in range(count)]
        await asyncio.gather(*(self._start(port, env) for port in ports))

    async def _start(self, port: int, env: dict[str, str]) -> None:
        process = await asyncio.create_subprocess_exec(
            sys.executable, "-m", "honeybee_demo", "services", "--port", str(port),
            cwd=BACKEND, env=env, stdout=asyncio.subprocess.DEVNULL,
        )  # fmt: skip
        client = await self._stack.enter_async_context(httpx.AsyncClient(base_url=f"http://127.0.0.1:{port}"))
        self.running.append((process, client))
        async with asyncio.timeout(30):
            while True:
                assert process.returncode is None, "the service did not start"
                try:
                    if (await client.get("/health")).status_code == 200:
                        return
                except httpx.TransportError:
                    await asyncio.sleep(0.05)

    async def kill(self) -> None:
        for process, _ in self.running:
            if process.returncode is None:
                process.kill()
            await process.wait()
        self.running.clear()

    async def send(self, captured: httpx.Request, times: int = 1) -> list[tuple[int, str]]:
        """To every copy, ``times`` times, at once: the same bytes with the same headers."""
        skip = ("host", "content-length")
        headers = [(k, v) for k, v in captured.headers.multi_items() if k.lower() not in skip]
        path = captured.url.raw_path.decode()
        requests = [
            client.request(captured.method, path, headers=headers, content=captured.content)
            for _, client in self.running
            for _ in range(times)
        ]
        answers = await asyncio.gather(*requests)
        for refused in (a for a in answers if a.status_code != 200):
            assert refused.headers["X-Honeybee-Receipt-Error"] == refused.json()["error"]["code"]
        return [(200, "sent") if a.status_code == 200 else error(a) for a in answers]

    async def mails(self) -> list[str]:
        states = [(await client.get("/admin/state", headers=OPERATOR)).json() for _, client in self.running]
        return sorted(mail["subject"] for state in states for mail in state["outbox"])


def free_port() -> int:
    import socket

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture
async def copies(stack: AsyncExitStack) -> AsyncIterator[Copies]:
    keys = json.dumps({"keys": [SIGNER.public_jwk()]}).encode()

    async def publish(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readuntil(b"\r\n\r\n")
        head = f"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {len(keys)}\r\n"
        writer.write(head.encode() + b"connection: close\r\n\r\n" + keys)
        await writer.drain()
        writer.close()

    async with await asyncio.start_server(publish, "127.0.0.1", 0) as server:
        copies = Copies(stack, f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}/keys")
        try:
            yield copies
        finally:
            await copies.kill()


def mail(subject: str) -> httpx.Request:
    """What the gateway sent, as somebody on the network has seen it."""
    args = {"to": "ada@example.com", "subject": subject, "body": "Hello"}
    with httpx.Client(base_url="http://services.test") as client:
        return signed(client, "email.send", "POST", "/email/send", args, json=args)  # type: ignore[arg-type]


REPLAYED = (403, "receipt_replayed")


async def test_a_captured_request_works_once_however_many_copies_there_are_and_after_they_were_killed(
    schema: str, copies: Copies
) -> None:
    shared = dsn(TEST_DB_OWNER_URL, schema)
    captured = [mail(f"No. {n}") for n in range(4)]
    await copies.start(3, shared)  # at the same time, with an empty database
    for request in captured:
        answers = await copies.send(request, times=3)
        assert Counter(answers) == {(200, "sent"): 1, REPLAYED: 8}
    assert await copies.mails() == [f"No. {n}" for n in range(4)]

    await copies.kill()
    await copies.start(2, shared)
    for request in captured:
        assert set(await copies.send(request)) == {REPLAYED}
    assert await copies.mails() == []  # the copies keep their mails in memory: these are new ones
    assert Counter(await copies.send(mail("new"))) == {(200, "sent"): 1, REPLAYED: 1}


async def test_without_a_shared_memory_every_copy_accepts_it_once_and_again_after_a_restart(
    copies: Copies,
) -> None:
    """What the memory above is for, and that the test above would notice its absence."""
    captured = mail("again")
    await copies.start(2, None)
    assert Counter(await copies.send(captured, times=2)) == {(200, "sent"): 2, REPLAYED: 2}
    await copies.kill()
    await copies.start(1, None)
    assert await copies.send(captured) == [(200, "sent")]


async def test_a_copy_that_cannot_ask_does_nothing(
    schema: str, copies: Copies, stack: AsyncExitStack
) -> None:
    there = urlsplit(dsn(TEST_DB_OWNER_URL, schema))
    link = await TcpProxy(there.hostname or "127.0.0.1", there.port or 5432).start()
    stack.push_async_callback(link.aclose)
    userinfo = there.netloc.rpartition("@")[0]
    await copies.start(1, urlunsplit(there._replace(netloc=f"{userinfo}@127.0.0.1:{link.port}")))
    assert await copies.send(mail("before")) == [(200, "sent")]

    captured = mail("later")
    await link.set(REFUSE)
    # A 4xx: the gateway may record that nothing was done, and need not ask what became of the call.
    assert await copies.send(captured) == [(403, "receipt_memory_unavailable")]
    assert await copies.mails() == ["before"]
    await link.set(FORWARD)
    assert await copies.send(captured) == [(200, "sent")]
    assert await copies.send(captured) == [REPLAYED]


async def test_the_services_do_not_start_without_the_memory_they_were_told_to_use(
    schema: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DEMO_USED_RECEIPTS", f"postgresql://shop@127.0.0.1:{free_port()}/shop")
    with pytest.raises(SystemExit, match="DEMO_USED_RECEIPTS"):
        await asyncio.to_thread(_used_receipts)
