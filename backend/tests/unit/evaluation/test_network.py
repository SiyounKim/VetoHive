"""The misbehaving network of the failure studies does what its modes say: on real sockets, with a
server that answers every line in capitals and counts what it was asked."""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncIterator
from dataclasses import dataclass, field

import pytest

from honeybee_eval.network import (
    CUT_ANSWERS,
    HANG,
    HOST,
    LOSE_ANSWERS,
    REFUSE,
    RESET,
    SILENT,
    SLOW,
    TcpProxy,
    Trigger,
    is_commit,
)

SILENCE = 0.15  # after so many seconds nothing is taken to come any more
ANSWER = 10.0  # for what does come: a busy machine may take its time


@dataclass
class Peer:
    proxy: TcpProxy
    asked: list[bytes] = field(default_factory=list)


@pytest.fixture
async def peer() -> AsyncIterator[Peer]:
    async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while line := await reader.readline():
                found.asked.append(line)
                writer.write(line.upper())
                await writer.drain()
        except ConnectionError:
            pass
        finally:
            writer.close()

    server = await asyncio.start_server(serve, HOST, 0)
    found = Peer(await TcpProxy(HOST, server.sockets[0].getsockname()[1]).start())
    yield found
    await found.proxy.aclose()
    server.close()


class Client:
    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.reader, self.writer = reader, writer

    @classmethod
    async def connect(cls, proxy: TcpProxy, seconds: float = ANSWER) -> Client:
        return cls(*await asyncio.wait_for(asyncio.open_connection(HOST, proxy.port), seconds))

    async def ask(self, line: bytes = b"hello\n", seconds: float = ANSWER) -> bytes | str:
        """The answer; "reset", or "nothing" when none came in time."""
        try:
            self.writer.write(line)
            return await asyncio.wait_for(self.reader.readline(), seconds) or "reset"
        except TimeoutError:
            return "nothing"
        except ConnectionError:
            return "reset"


@pytest.mark.parametrize(
    ("mode", "answer", "arrived"),
    [
        (RESET, "reset", 1),  # the peer never sees the request
        (HANG, "nothing", 1),
        (SILENT, "nothing", 1),
        (REFUSE, "reset", 1),
        (LOSE_ANSWERS, "nothing", 2),  # the peer acts on it
        (CUT_ANSWERS, "reset", 2),
    ],
)
async def test_a_mode_applies_to_open_connections(peer: Peer, mode: str, answer: str, arrived: int) -> None:
    client = await Client.connect(peer.proxy)
    assert await client.ask() == b"HELLO\n"
    await peer.proxy.set(mode)
    assert await client.ask(seconds=SILENCE if answer == "nothing" else ANSWER) == answer
    assert len(peer.asked) == arrived
    await peer.proxy.restore()
    assert await (await Client.connect(peer.proxy)).ask() == b"HELLO\n"  # a new connection works again


@pytest.mark.parametrize(
    ("mode", "error"), [(REFUSE, ConnectionRefusedError), (SILENT, TimeoutError)], ids=["refuse", "silent"]
)
async def test_a_peer_that_is_gone_cannot_be_reached(peer: Peer, mode: str, error: type[Exception]) -> None:
    await peer.proxy.set(mode)
    with pytest.raises(error):
        await Client.connect(peer.proxy, SILENCE if error is TimeoutError else ANSWER)


async def test_only_the_named_request_breaks(peer: Peer) -> None:
    trigger = Trigger(2, RESET, matching=lambda data: data.startswith(b"x"))
    first, second = await Client.connect(peer.proxy), await Client.connect(peer.proxy)
    peer.proxy.count(trigger)
    assert await first.ask(b"x1\n") == b"X1\n"
    assert await first.ask(b"other\n") == b"OTHER\n"
    assert not trigger.hit
    assert await second.ask(b"x2\n") == "reset"  # counted over all connections
    assert trigger.hit and peer.proxy.requests == 2
    assert await first.ask(b"x3\n") == b"X3\n"  # the others go on


async def test_afterwards_the_peer_can_stay_away(peer: Peer) -> None:
    client, other = await Client.connect(peer.proxy), await Client.connect(peer.proxy)
    peer.proxy.count(Trigger(1, CUT_ANSWERS, then=REFUSE))
    assert await client.ask() == "reset"
    assert len(peer.asked) == 1  # it did act on it
    assert await other.ask() == "reset"
    with pytest.raises(ConnectionRefusedError):
        await Client.connect(peer.proxy)
    await peer.proxy.restore()
    assert await (await Client.connect(peer.proxy)).ask() == b"HELLO\n"


async def test_an_answer_can_break_off_in_the_middle(peer: Peer) -> None:
    client = await Client.connect(peer.proxy)
    await peer.proxy.set(CUT_ANSWERS, answer_bytes=3)
    client.writer.write(b"hello\n")
    with pytest.raises((ConnectionError, asyncio.IncompleteReadError)) as broken:
        await asyncio.wait_for(client.reader.readexactly(6), 1)
    if isinstance(broken.value, asyncio.IncompleteReadError):
        assert broken.value.partial == b"HEL"


async def test_a_slow_network_delays_both_directions(peer: Peer) -> None:
    client = await Client.connect(peer.proxy)
    await peer.proxy.set(SLOW, delay=0.03)
    started = time.perf_counter()
    assert await client.ask() == b"HELLO\n"
    assert time.perf_counter() - started >= 0.06


def test_a_commit_is_recognised() -> None:
    assert is_commit(b"Q\x00\x00\x00\x0cCOMMIT;\x00")
    assert not is_commit(b"Q\x00\x00\x00\x0eROLLBACK;\x00")
    assert not is_commit(b"P\x00\x00\x00\x0cCOMMIT;\x00")
