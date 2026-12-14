"""Database engine and tenant-scoped transactions.

Every tenant-scoped unit of work runs in a transaction that starts with
``set_config('app.tenant_id', <uuid>, true)`` (transaction-local), so the row-level-security
policies created in the initial migration filter every statement (ADR-0003). The setting is
discarded at commit/rollback, so pooled connections never carry tenant context over.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine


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

    @asynccontextmanager
    async def tenant_tx(self, tenant_id: uuid.UUID) -> AsyncIterator[AsyncSession]:
        """Transaction bound to one tenant. RLS hides every other tenant's rows."""
        if not isinstance(tenant_id, uuid.UUID):  # defensive: never interpolate untyped input
            raise TypeError("tenant_id must be a UUID")
        async with self.sessionmaker() as session, session.begin():
            await session.execute(select(func.set_config("app.tenant_id", str(tenant_id), True)))
            yield session

    @asynccontextmanager
    async def system_tx(self) -> AsyncIterator[AsyncSession]:
        """Transaction without tenant context.

        Under RLS this session sees no tenant rows at all; it is only useful for calling the
        narrow ``SECURITY DEFINER`` authentication lookup functions.
        """
        async with self.sessionmaker() as session, session.begin():
            yield session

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
