"""A network that misbehaves on demand: TCP proxies between the gateway and what it depends on.

The faults of :mod:`honeybee_eval.reliability` replace a function of the gateway by one that fails. What
happens on a real connection is different in kind: it can be refused, go silent without an error,
break after a request arrived and before its answer does, or break while the database commits, when
nobody can tell whether it did. :class:`TcpProxy` produces these on real sockets, in front of the real
PostgreSQL, a real Redis and the demo's services behind a real HTTP server.
"""

from __future__ import annotations

import asyncio
import contextlib
import socket
import struct
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any

HOST = "127.0.0.1"
CHUNK = 65536
_RST_ON_CLOSE = struct.pack("ii", 1, 0)

FORWARD = "forward"
REFUSE = "refuse"  # nothing listens: a new connection is refused, open ones are reset
SILENT = "silent"  # packets vanish: connecting hangs, and so does every open connection
HANG = "hang"  # the peer accepts connections and requests, does nothing with them and never answers
RESET = "reset"  # the connection is reset when a request arrives; the peer never sees the request
LOSE_ANSWERS = "lose_answers"  # the peer acts on every request, and its answers never arrive
CUT_ANSWERS = "cut_answers"  # the peer acts on it, and the connection is reset within its answer
SLOW = "slow"  # every chunk is delayed, in both directions
MODES = (FORWARD, REFUSE, SILENT, HANG, RESET, LOSE_ANSWERS, CUT_ANSWERS, SLOW)


@dataclass(slots=True)
class Trigger:
    """Something happens at one request of the clients, counted over all connections."""

    step: int  # 1 is the next request
    mode: str  # what happens to this request, and to its connection from then on
    then: str = FORWARD  # the mode of all other connections from then on, until ``restore``
    matching: Callable[[bytes], bool] | None = None  # count only these requests
    happened: asyncio.Event = field(default_factory=asyncio.Event)

    @property
    def hit(self) -> bool:
        return self.happened.is_set()


@dataclass(eq=False, slots=True)
class _Link:
    """One client connection and the connection made to the server for it."""

    client: asyncio.StreamWriter
    server: asyncio.StreamWriter | None = None
    trigger: Trigger | None = None  # it hit this connection
    answered: int = 0  # bytes of answers since the last request
    tasks: list[asyncio.Task[None]] = field(default_factory=list)

    def reset(self) -> None:
        for writer in (self.client, self.server):
            if writer is None or writer.transport.is_closing():
                continue
            sock = writer.get_extra_info("socket")
            with contextlib.suppress(OSError):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, _RST_ON_CLOSE)
            writer.transport.abort()


class TcpProxy:
    """Forwards a local port to ``host:port``. ``set`` changes how, for open connections too."""

    def __init__(self, host: str, port: int) -> None:
        self.target = (host, port)
        self.port = 0
        self.mode = FORWARD
        self.delay = 0.0  # seconds per chunk, in SLOW
        self.answer_bytes = 0  # that CUT_ANSWERS lets through
        self.requests = 0  # chunks that clients sent since ``count``
        self.seen: list[bytes] = []  # the first bytes of each, while ``watch`` is on
        self.watch = False
        self.trigger: Trigger | None = None
        self._server: asyncio.Server | None = None
        self._links: set[_Link] = set()
        self._dead: list[socket.socket] = []  # see _listen_silently
        self._audible = asyncio.Event()  # cleared while the network drops packets
        self._audible.set()

    # ------------------------------------------------------------------ control
    async def start(self) -> TcpProxy:
        await self._listen()
        return self

    async def set(self, mode: str, *, delay: float = 0.0, answer_bytes: int = 0) -> None:
        if mode not in MODES:
            raise ValueError(f"unknown mode {mode!r}")
        self.mode, self.delay, self.answer_bytes = mode, delay, answer_bytes
        if mode == SILENT:
            self._audible.clear()
        else:
            self._audible.set()
        if mode in (REFUSE, SILENT):
            await self._stop_listening()
            if mode == REFUSE:
                self.reset_all()
            else:
                self._listen_silently()
        elif self._server is None:
            await self._listen()

    async def restore(self) -> None:
        """A working network again. Connections that went through a fault are gone."""
        broken = self.mode != FORWARD
        self.trigger = None
        await self.set(FORWARD)
        for link in list(self._links):
            if broken or link.trigger is not None:
                link.reset()

    def count(self, trigger: Trigger | None = None, *, watch: bool = False) -> None:
        """Count the clients' requests from now on, and let ``trigger`` happen at one of them."""
        self.requests, self.trigger, self.watch, self.seen = 0, trigger, watch, []

    def reset_all(self) -> None:
        for link in list(self._links):
            link.reset()

    async def aclose(self) -> None:
        await self._stop_listening()
        self.reset_all()
        tasks = [t for link in list(self._links) for t in link.tasks]
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    # ------------------------------------------------------------------ listening
    async def _listen(self) -> None:
        self._release_silent()
        self._server = await asyncio.start_server(self._accept, HOST, self.port or None, reuse_address=True)
        self.port = int(self._server.sockets[0].getsockname()[1])

    async def _stop_listening(self) -> None:
        self._release_silent()
        if self._server is not None:
            self._server.close()  # not wait_closed(): that waits for the open connections
            self._server = None
            await asyncio.sleep(0)

    def _listen_silently(self) -> None:
        """A socket whose queue of waiting connections is full: Linux then drops further SYN packets,
        so connecting neither succeeds nor fails, like a host behind a firewall that drops packets."""
        listener = socket.socket()
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((HOST, self.port))
        listener.listen(0)
        self._dead = [listener]
        for _ in range(4):
            filler = socket.socket()
            filler.setblocking(False)
            with contextlib.suppress(BlockingIOError):
                filler.connect((HOST, self.port))
            self._dead.append(filler)

    def _release_silent(self) -> None:
        for sock in reversed(self._dead):
            sock.close()
        self._dead = []

    # ------------------------------------------------------------------ one connection
    async def _accept(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        link = _Link(writer)
        self._links.add(link)
        try:
            server_reader, link.server = await asyncio.open_connection(*self.target)
            link.tasks = [
                asyncio.create_task(self._requests(link, reader)),
                asyncio.create_task(self._answers(link, server_reader)),
            ]
            await asyncio.wait(link.tasks, return_when=asyncio.FIRST_COMPLETED)
        except OSError:
            pass
        finally:
            for task in link.tasks:
                task.cancel()
            await asyncio.gather(*link.tasks, return_exceptions=True)
            for open_writer in (link.client, link.server):
                if open_writer is not None:
                    open_writer.close()
            self._links.discard(link)

    async def _requests(self, link: _Link, reader: asyncio.StreamReader) -> None:
        assert link.server is not None
        while data := await _read(reader):
            await self._audible.wait()
            self._look_at(link, data)
            mode = self._mode_of(link)
            if mode in (RESET, REFUSE):
                await self._and_then(link)
                link.reset()
                return
            if mode == SILENT:
                await self._and_then(link)
                await asyncio.Event().wait()  # until somebody closes the connection
            if mode == HANG:
                continue
            if mode == SLOW:
                await asyncio.sleep(self.delay)
            link.answered = 0
            link.server.write(data)
            await link.server.drain()

    async def _answers(self, link: _Link, reader: asyncio.StreamReader) -> None:
        while data := await _read(reader):
            await self._audible.wait()
            mode = self._mode_of(link)
            if mode == SILENT:
                await asyncio.Event().wait()
            if mode in (LOSE_ANSWERS, HANG):
                await self._and_then(link)
                continue
            if mode == CUT_ANSWERS:
                link.client.write(data[: max(0, self.answer_bytes - link.answered)])
                link.answered += len(data)
                if link.answered < self.answer_bytes:
                    continue
                await link.client.drain()
                await self._and_then(link)
                await asyncio.sleep(0.01)  # the client reads what came before the reset
                link.reset()
                return
            if mode == SLOW:
                await asyncio.sleep(self.delay)
            link.answered += len(data)
            link.client.write(data)
            await link.client.drain()

    def _mode_of(self, link: _Link) -> str:
        return link.trigger.mode if link.trigger is not None else self.mode

    def _look_at(self, link: _Link, data: bytes) -> None:
        trigger = self.trigger
        if trigger is not None and trigger.matching is not None and not trigger.matching(data):
            return
        self.requests += 1
        if self.watch:
            self.seen.append(data[:200])
        if trigger is not None and not trigger.hit and self.requests == trigger.step:
            link.trigger = trigger
            trigger.happened.set()

    async def _and_then(self, link: _Link) -> None:
        """What the fault of this connection means for all the others."""
        trigger = link.trigger
        if trigger is not None and trigger.then != self.mode:
            await self.set(trigger.then, delay=self.delay, answer_bytes=self.answer_bytes)


async def _read(reader: asyncio.StreamReader) -> bytes:
    try:
        return await reader.read(CHUNK)
    except OSError:
        return b""


@dataclass
class Network:
    """The gateway's connections to its database, Redis and the protected services."""

    database: TcpProxy
    redis: TcpProxy
    services: TcpProxy

    @property
    def proxies(self) -> dict[str, TcpProxy]:
        return {"database": self.database, "redis": self.redis, "services": self.services}

    async def restore(self) -> None:
        for proxy in self.proxies.values():
            await proxy.restore()


@asynccontextmanager
async def open_network(
    *, database: tuple[str, int], redis: tuple[str, int], services: tuple[str, int]
) -> AsyncIterator[Network]:
    network = Network(TcpProxy(*database), TcpProxy(*redis), TcpProxy(*services))
    try:
        for proxy in network.proxies.values():
            await proxy.start()
        yield network
    finally:
        for proxy in network.proxies.values():
            await proxy.aclose()


# What the driver sends to end a transaction (asyncpg, in PostgreSQL's simple query protocol).
_COMMIT = b"COMMIT;\x00"


def is_commit(request: bytes) -> bool:
    return request[:1] == b"Q" and request[5:].startswith(_COMMIT)


def free_port() -> int:
    with socket.socket() as s:
        s.bind((HOST, 0))
        return int(s.getsockname()[1])


def uvicorn_server(config: Any) -> Any:
    """A uvicorn server that is stopped by its flags: signals keep their meaning for the process."""
    import uvicorn

    class _Server(uvicorn.Server):
        @contextlib.contextmanager
        def capture_signals(self) -> Iterator[None]:
            yield

    return _Server(config)


@asynccontextmanager
async def serving(app: Any, port: int) -> AsyncIterator[None]:
    """``app`` behind a real HTTP server on ``port``, in this process."""
    import uvicorn

    server = uvicorn_server(uvicorn.Config(app, host=HOST, port=port, log_level="critical", access_log=False))
    task = asyncio.create_task(server.serve())
    try:
        while not server.started:
            if task.done():
                await task
                raise RuntimeError("the services stopped before they started")
            await asyncio.sleep(0.01)
        yield
    finally:
        server.should_exit = True
        server.force_exit = True
        await task
