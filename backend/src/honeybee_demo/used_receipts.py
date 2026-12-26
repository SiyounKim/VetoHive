"""Which decision receipts a protected service has used (ADR-0020).

A receipt is good for one request. A service has to remember the ones that it has accepted until they
expire, or somebody who has captured a request could send it once more. What that memory is worth depends
on where it is kept:

* :class:`InProcess`: in the process itself. For a service that runs once. A restart forgets it, and a
  second replica has a memory of its own.
* :class:`InSqlite`: in a file. It outlives a restart, and all processes on one machine share it.
* :class:`InPostgres`: in the service's own PostgreSQL. All replicas share it, on any number of hosts.

The two that are shared put a receipt on record, for good, before they say that it is new, so of any
number of replicas that get the same receipt at the same moment one hears "new". They raise
:class:`MemoryUnavailableError` when they cannot be sure, and the service then does nothing. It says so
with a 4xx status: with a 5xx, the gateway would have to assume that something may have happened.

This is about receipts and not about effects. A service that fails between accepting a receipt and doing
the work has done nothing, and the receipt is used up. What makes an operation happen once is its
idempotency key (:mod:`honeybee_demo.ledger`).
"""

from __future__ import annotations

import asyncio
import logging
import sqlite3
import time
from collections import OrderedDict
from collections.abc import Callable
from typing import Any, Protocol

import asyncpg

log = logging.getLogger("honeybee_demo.used_receipts")

# A receipt stays on record for this long after it has expired. Replicas do not agree on the time: one whose
# clock is behind still takes a receipt that is over for the others, and must find it here. One that is
# older than this is refused, as it may have been removed.
KEPT_AFTER_EXPIRY_SECONDS = 3600
WAIT_SECONDS = 2.0  # for the shared memory; then the call is refused
CLEAN_UP_EVERY_SECONDS = 600.0
CLEAN_UP_AT_MOST = 10_000  # rows at a time

# For the service's own migrations. Its role needs INSERT, SELECT and DELETE here, and nothing else.
# (Replicas that start together would get in each other's way without the lock.)
POSTGRES_SCHEMA = """
SELECT pg_advisory_xact_lock(hashtext('used_receipts'));
CREATE TABLE IF NOT EXISTS used_receipts (
    digest text PRIMARY KEY,
    expires_at timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS used_receipts_expires_at ON used_receipts (expires_at);
"""

# One statement: put it there unless it is, and say which it was. NULL when it is too old to tell.
_FIRST_USE = """
WITH wanted AS (
    SELECT $1 AS digest, to_timestamp($2::bigint) AS expires_at
    WHERE to_timestamp($2::bigint) > now() - make_interval(secs => $3)
), put AS (
    INSERT INTO used_receipts (digest, expires_at) SELECT digest, expires_at FROM wanted
    ON CONFLICT DO NOTHING RETURNING digest
)
SELECT EXISTS (SELECT FROM put) FROM wanted
"""
# One copy at a time, so that they do not wait for each other. (A row lock would need the right to UPDATE.)
_CLEAN_UP = """
WITH turn AS MATERIALIZED (SELECT pg_try_advisory_xact_lock(hashtext('used_receipts clean-up')) AS mine)
DELETE FROM used_receipts USING turn WHERE turn.mine AND digest IN (
    SELECT digest FROM used_receipts WHERE expires_at <= now() - make_interval(secs => $1) LIMIT $2
)
"""
TOO_OLD = "the receipt is over for longer than used ones are kept: is a clock wrong?"

_SQLITE_SCHEMA = """
CREATE TABLE IF NOT EXISTS used_receipts (digest TEXT PRIMARY KEY, expires_at INTEGER NOT NULL) WITHOUT ROWID
"""


class MemoryUnavailableError(Exception):
    """Nobody can say whether the receipt is new. The service must not act on it."""


class MemoryFullError(MemoryUnavailableError):
    """No room for another receipt: refused, as forgetting one would allow it to be used again."""


class UsedReceipts(Protocol):
    async def first_use(self, digest: str, expires_at: int) -> bool:
        """Put a receipt on record as used. True: it was not there before, so this call may go on.
        False: it was. Raises :class:`MemoryUnavailableError` when neither is certain."""


class InProcess:
    def __init__(self, *, clock: Callable[[], float] = time.time, max_remembered: int = 100_000):
        self._clock = clock
        self._seen: OrderedDict[str, int] = OrderedDict()  # digest -> expiry
        self._max_remembered = max_remembered

    async def first_use(self, digest: str, expires_at: int) -> bool:
        now = self._clock()
        while self._seen and next(iter(self._seen.values())) < now:  # roughly time-ordered
            self._seen.popitem(last=False)
        if digest in self._seen:
            return False
        if len(self._seen) >= self._max_remembered:
            raise MemoryFullError
        self._seen[digest] = expires_at
        return True


class InSqlite:
    """Every write is on the disk before the answer (``synchronous = FULL``)."""

    def __init__(self, path: str, *, clock: Callable[[], float] = time.time):
        self._clock = clock
        # One connection, used from the service's event loop only, as the ledger's.
        self._db = sqlite3.connect(path, isolation_level=None, check_same_thread=False, timeout=WAIT_SECONDS)
        self._db.execute("PRAGMA journal_mode = WAL")
        self._db.execute("PRAGMA synchronous = FULL")
        self._db.execute(_SQLITE_SCHEMA)
        self._next_clean_up = 0.0

    async def first_use(self, digest: str, expires_at: int) -> bool:
        kept_since = int(self._clock()) - KEPT_AFTER_EXPIRY_SECONDS
        if expires_at <= kept_since:
            raise MemoryUnavailableError(TOO_OLD)
        try:
            put = self._db.execute(
                "INSERT INTO used_receipts (digest, expires_at) VALUES (?, ?) ON CONFLICT DO NOTHING",
                (digest, expires_at),
            )
            first = put.rowcount == 1
        except sqlite3.Error as exc:
            raise MemoryUnavailableError(type(exc).__name__) from exc
        self._clean_up(kept_since)
        return first

    def _clean_up(self, before: int) -> None:
        now = time.monotonic()
        if now < self._next_clean_up:
            return
        self._next_clean_up = now + CLEAN_UP_EVERY_SECONDS
        try:
            self._db.execute(
                "DELETE FROM used_receipts WHERE digest IN "
                "(SELECT digest FROM used_receipts WHERE expires_at <= ? LIMIT ?)",
                (before, CLEAN_UP_AT_MOST),
            )
        except sqlite3.Error:
            log.warning("expired receipts could not be removed; trying again later", exc_info=True)

    async def close(self) -> None:
        self._db.close()


class InPostgres:
    """``dsn`` names the service's own database, never Honeybee's: protected services do not get there.
    Ask for a verified connection in it (``sslmode=verify-full&sslrootcert=...``) unless it is local.

    The database's clock decides what is over, so it does not matter whose clock is wrong. A database that
    loses transactions which it has confirmed (a failover to a replica that lags behind) forgets receipts,
    too: those of its last moments could be used again until they expire, 120 s at most."""

    def __init__(self, dsn: str, *, wait_seconds: float = WAIT_SECONDS, connections: int = 4):
        self._dsn = dsn
        self._wait = wait_seconds
        self._connections = connections
        self._pool: Any = None
        self._opening = asyncio.Lock()
        self._next_clean_up = 0.0

    async def create_table(self) -> None:
        """For a service without migrations of its own."""
        await self._run("execute", POSTGRES_SCHEMA)

    async def first_use(self, digest: str, expires_at: int) -> bool:
        first = await self._run("fetchval", _FIRST_USE, digest, expires_at, float(KEPT_AFTER_EXPIRY_SECONDS))
        if first is None:
            raise MemoryUnavailableError(TOO_OLD)
        await self._clean_up()
        return bool(first)

    async def _clean_up(self) -> None:
        now = time.monotonic()
        if now < self._next_clean_up:
            return
        self._next_clean_up = now + CLEAN_UP_EVERY_SECONDS
        try:
            await self._run(
                "execute",
                _CLEAN_UP,
                float(KEPT_AFTER_EXPIRY_SECONDS),
                CLEAN_UP_AT_MOST,
            )
        except MemoryUnavailableError:
            log.warning("expired receipts could not be removed; trying again later")

    async def _run(self, method: str, statement: str, *values: Any) -> Any:
        """One statement, which is one transaction: when this returns, it is committed."""
        try:
            async with asyncio.timeout(self._wait):
                async with self._opening:
                    if self._pool is None:
                        self._pool = await asyncpg.create_pool(
                            self._dsn,
                            min_size=0,
                            max_size=self._connections,
                            # Confirmed means on the disk, whatever the server's default is.
                            server_settings={"synchronous_commit": "on"},
                        )
                async with self._pool.acquire() as connection:
                    try:
                        return await getattr(connection, method)(statement, *values)
                    except BaseException:
                        # Otherwise the driver waits here until the server has confirmed that it gave up,
                        # which takes minutes when nothing comes back at all.
                        connection.terminate()
                        raise
        except (OSError, TimeoutError, asyncpg.PostgresError, asyncpg.InterfaceError) as exc:
            raise MemoryUnavailableError(type(exc).__name__) from exc

    async def close(self) -> None:
        if self._pool is not None:
            self._pool.terminate()  # nothing is under way that somebody still waits for


def open_memory(url: str | None) -> UsedReceipts:
    """``None``: in the process. ``postgresql://...``: there. Anything else is the path of a file."""
    if not url:
        return InProcess()
    if url.startswith(("postgresql://", "postgres://")):
        return InPostgres(url)
    return InSqlite(url)
