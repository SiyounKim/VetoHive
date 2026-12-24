"""Database engine and tenant-scoped transactions.

Every tenant-scoped unit of work runs in a transaction that starts with
``set_config('app.tenant_id', <uuid>, true)`` (transaction-local), so the row-level-security
policies created in the initial migration filter every statement (ADR-0003). The setting is
discarded at commit/rollback, so pooled connections never carry tenant context over.
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine

log = logging.getLogger("honeybee.db")

# Session.info key under which ``events.store`` records the security events a transaction wrote.
COMMITTED_EVENTS_KEY = "hb_events"
# ... and under which code leaves functions to call after the commit (never on rollback). They must
# not wait or raise: waking a worker for the rows just written, say.
AFTER_COMMIT_KEY = "hb_after_commit"
EventPublisher = Callable[[list[Any]], Awaitable[None]]


class Database:
    def __init__(
        self,
        url: str,
        *,
        pool_size: int = 10,
        max_overflow: int = 10,
        echo: bool = False,
        pre_ping: bool = False,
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
            echo=echo,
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
            async with session.begin():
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
            async with session.begin():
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
