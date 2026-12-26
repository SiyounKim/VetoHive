"""Database engine and tenant-scoped transactions.

Every tenant-scoped unit of work runs in a transaction that starts with
``set_config('app.tenant_id', <uuid>, true)`` (transaction-local), so the row-level-security
policies created in the initial migration filter every statement (ADR-0003). The setting is
discarded at commit/rollback, so pooled connections never carry tenant context over.

Every wait has an end. A database that has gone silent (a cut network, a host that is gone) gives no
error, and a request that waits for it would wait for hours. So connecting, each statement and the wait
for a free connection are limited, and a request fails closed instead. The other direction matters
more: a process that vanishes in the middle of a transaction leaves its locks behind, among them the
one on the head of the tenant's audit chain, for which every other call of that tenant then waits. The
server ends such a transaction after ``IDLE_TRANSACTION_SECONDS`` and finds dead peers by itself.

A transaction that fails because the database cannot be used raises :class:`DatabaseUnavailableError`,
which says whether it may have been committed all the same.
"""

from __future__ import annotations

import logging
import ssl
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.exc import DBAPIError
from sqlalchemy.exc import TimeoutError as PoolTimeoutError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine

log = logging.getLogger("honeybee.db")

# Session.info key under which ``events.store`` records the security events a transaction wrote.
COMMITTED_EVENTS_KEY = "hb_events"
# ... and under which code leaves functions to call after the commit (never on rollback). They must
# not wait or raise: waking a worker for the rows just written, say.
AFTER_COMMIT_KEY = "hb_after_commit"
EventPublisher = Callable[[list[Any]], Awaitable[None]]

CONNECT_TIMEOUT_SECONDS = 5.0
STATEMENT_TIMEOUT_SECONDS = 15.0
# How long a transaction may do nothing. Nothing here waits for anything else than the database inside a
# transaction, so one that is idle for this long has lost its process. Shorter than the limit of a
# statement: whoever waits for its locks gets them instead of failing.
IDLE_TRANSACTION_SECONDS = 10.0
# The driver gives up later than the server does: as long as the network works, the server's error counts.
_DRIVER_MARGIN_SECONDS = 1.0
# The server asks a silent peer for a sign of life after 30 s, and drops it 30 s later.
_KEEPALIVE = {"tcp_keepalives_idle": "30", "tcp_keepalives_interval": "10", "tcp_keepalives_count": "3"}


class DatabaseUnavailableError(Exception):
    """The database cannot be used right now. ``unconfirmed``: the transaction was complete and its
    COMMIT was sent, but not confirmed, so nobody can say from here whether it is on record."""

    def __init__(self, cause: BaseException, *, unconfirmed: bool) -> None:
        super().__init__(f"{type(cause).__name__}: {cause}")
        self.unconfirmed = unconfirmed


class Database:
    def __init__(
        self,
        url: str,
        *,
        pool_size: int = 10,
        max_overflow: int = 10,
        echo: bool = False,
        pre_ping: bool = False,
        connect_timeout: float = CONNECT_TIMEOUT_SECONDS,
        statement_timeout: float | None = STATEMENT_TIMEOUT_SECONDS,  # None: no limit (jobs of an operator)
        idle_transaction_timeout: float = IDLE_TRANSACTION_SECONDS,
        ssl_context: ssl.SSLContext | None = None,  # honeybee.tls.database_ssl
    ):
        # No per-checkout ping by default (it costs one round trip per transaction, and a tool
        # call runs several). Connections are recycled; after a database restart the first
        # use of a dead connection fails closed and SQLAlchemy invalidates the stale pool.
        self.engine: AsyncEngine = create_async_engine(
            url,
            pool_size=pool_size,
            max_overflow=max_overflow,
            pool_pre_ping=pre_ping,
            pool_recycle=1800,
            pool_timeout=statement_timeout or STATEMENT_TIMEOUT_SECONDS,
            echo=echo,
            hide_parameters=True,  # an error message goes to the log: the values do not
            connect_args=_limits(connect_timeout, statement_timeout, idle_transaction_timeout)
            | connection_security(ssl_context),
        )
        self.sessionmaker = async_sessionmaker(self.engine, expire_on_commit=False, autoflush=False)
        self.pool_capacity = pool_size + max_overflow  # reported by honeybee_db_pool_max_connections
        # Called with the events a transaction wrote, only after it committed (never on rollback).
        self.on_committed_events: EventPublisher | None = None

    @asynccontextmanager
    async def tenant_tx(self, tenant_id: uuid.UUID, *, snapshot: bool = False) -> AsyncIterator[AsyncSession]:
        """Transaction bound to one tenant. RLS hides every other tenant's rows.

        With ``snapshot``, every statement reads the same snapshot (REPEATABLE READ): what other
        transactions commit meanwhile stays invisible. Audit verification needs this.
        """
        if not isinstance(tenant_id, uuid.UUID):  # defensive: never interpolate untyped input
            raise TypeError("tenant_id must be a UUID")
        async with self.sessionmaker() as session:
            async with _transaction(session):
                if snapshot:  # before the first statement; reverted when the connection is returned
                    await session.connection(execution_options={"isolation_level": "REPEATABLE READ"})
                await session.execute(select(func.set_config("app.tenant_id", str(tenant_id), True)))
                yield session
            committed = session.info.pop(COMMITTED_EVENTS_KEY, None)
            for call in session.info.pop(AFTER_COMMIT_KEY, ()):
                call()
        await self._publish(committed)

    @asynccontextmanager
    async def system_tx(self) -> AsyncIterator[AsyncSession]:
        """Transaction without tenant context.

        Under RLS this session sees no tenant rows at all; it is only useful for calling the
        narrow ``SECURITY DEFINER`` authentication lookup functions.
        """
        async with self.sessionmaker() as session:
            async with _transaction(session):
                yield session
            committed = session.info.pop(COMMITTED_EVENTS_KEY, None)
        await self._publish(committed)

    async def _publish(self, committed: list[Any] | None) -> None:
        if not committed or self.on_committed_events is None:
            return
        try:
            await self.on_committed_events(committed)
        except Exception:  # the transaction is already committed; consumers must not undo that
            log.exception("committed-event consumer failed")

    @staticmethod
    async def bind_tenant(session: AsyncSession, tenant_id: uuid.UUID) -> None:
        """Bind an open system transaction to a tenant after an authentication lookup.

        Saves a second transaction on hot paths (lookup, then tenant-scoped reads). The setting
        is transaction-local, exactly as in ``tenant_tx``.
        """
        if not isinstance(tenant_id, uuid.UUID):
            raise TypeError("tenant_id must be a UUID")
        await session.execute(select(func.set_config("app.tenant_id", str(tenant_id), True)))

    async def dispose(self) -> None:
        await self.engine.dispose()


@asynccontextmanager
async def _transaction(session: AsyncSession) -> AsyncIterator[None]:
    complete = False
    try:
        async with session.begin():
            yield
            complete = True
    except Exception as exc:
        if _unavailable(exc):
            raise DatabaseUnavailableError(exc, unconfirmed=complete) from exc
        raise


# SQLSTATE classes: connection exception, insufficient resources, operator intervention (a shutdown, a
# statement over its time limit), and a transaction that the server ended because it was idle.
_UNAVAILABLE = ("08", "53", "57", "25P03")


def _unavailable(exc: BaseException) -> bool:
    """Whether the database is the trouble, and not the statement or the data. Inside a transaction
    nothing else than the database is waited for, so an ``OSError`` or a timeout there is its own."""
    if isinstance(exc, (OSError, PoolTimeoutError)):  # not reached, or silent; no connection was free
        return True
    lost = isinstance(exc, DBAPIError) and exc.connection_invalidated
    state = getattr(exc.orig if isinstance(exc, DBAPIError) else exc, "sqlstate", None)
    return lost or str(state or "").startswith(_UNAVAILABLE)


def _limits(
    connect_timeout: float, statement_timeout: float | None, idle_transaction_timeout: float
) -> dict[str, Any]:
    """What the driver (asyncpg) is given for a connection."""
    server = _KEEPALIVE | {"idle_in_transaction_session_timeout": _milliseconds(idle_transaction_timeout)}
    if statement_timeout is None:
        return {"timeout": connect_timeout, "server_settings": server}
    return {
        "timeout": connect_timeout,
        "command_timeout": statement_timeout + _DRIVER_MARGIN_SECONDS,
        "server_settings": server | {"statement_timeout": _milliseconds(statement_timeout)},
    }


def connection_security(ssl_context: ssl.SSLContext | None) -> dict[str, Any]:
    """With a context, the driver connects only to a server that this context accepts, and sends nothing
    of value before. Without one it takes encryption if it is offered, from anybody."""
    return {} if ssl_context is None else {"ssl": ssl_context}


def _milliseconds(seconds: float) -> str:
    return str(round(seconds * 1000))
