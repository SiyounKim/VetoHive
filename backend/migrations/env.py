"""Alembic environment: async migrations executed as the schema owner role."""

from __future__ import annotations

import asyncio
import os

from alembic import context
from sqlalchemy.ext.asyncio import create_async_engine

from honeybee.db.models import Base

config = context.config
target_metadata = Base.metadata


def _owner_url() -> str:
    url = os.environ.get("HONEYBEE_DATABASE_OWNER_URL") or config.get_main_option("sqlalchemy.url")
    if not url:
        raise RuntimeError("Set HONEYBEE_DATABASE_OWNER_URL to run migrations")
    return url


def run_migrations_offline() -> None:
    context.configure(url=_owner_url(), target_metadata=target_metadata, literal_binds=True)
    with context.begin_transaction():
        context.run_migrations()


def _do_run(connection) -> None:  # type: ignore[no-untyped-def]
    context.configure(connection=connection, target_metadata=target_metadata, compare_type=True)
    with context.begin_transaction():
        context.run_migrations()


async def run_migrations_online() -> None:
    engine = create_async_engine(_owner_url())
    async with engine.connect() as connection:
        await connection.run_sync(_do_run)
    await engine.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    asyncio.run(run_migrations_online())
