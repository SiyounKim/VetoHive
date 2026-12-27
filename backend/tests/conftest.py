"""Shared test fixtures.

Database tests run against a real PostgreSQL (RLS cannot be emulated). Configure with:

* ``HONEYBEE_TEST_DATABASE_URL``: runtime app role (default: local ``honeybee_app``)
* ``HONEYBEE_TEST_DATABASE_OWNER_URL``: owner role used for migrations
* ``HONEYBEE_REQUIRE_DB_TESTS=1``: fail instead of skip when the database is unreachable (CI)
"""

from __future__ import annotations

import asyncio
import os
import subprocess
import sys
import uuid
from collections.abc import AsyncIterator
from pathlib import Path

import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1]
DEPLOY_DIR = BACKEND_DIR.parent / "deploy"  # the scripts that the tests of backups and updates run

os.environ.setdefault("HONEYBEE_ENV", "test")
os.environ.setdefault("HONEYBEE_BACKGROUND_TASKS_ENABLED", "false")

TEST_DB_URL = os.environ.get(
    "HONEYBEE_TEST_DATABASE_URL",
    "postgresql+asyncpg://honeybee_app:honeybee_app@localhost:5432/honeybee_test",
)
TEST_DB_OWNER_URL = os.environ.get(
    "HONEYBEE_TEST_DATABASE_OWNER_URL",
    "postgresql+asyncpg://honeybee_owner:honeybee_owner@localhost:5432/honeybee_test",
)
REQUIRE_DB = os.environ.get("HONEYBEE_REQUIRE_DB_TESTS") == "1"


def _db_available() -> bool:
    import asyncpg

    async def probe() -> bool:
        dsn = TEST_DB_OWNER_URL.replace("postgresql+asyncpg://", "postgresql://")
        try:
            conn = await asyncpg.connect(dsn, timeout=3)
        except (OSError, asyncpg.PostgresError):
            return False
        await conn.close()
        return True

    return asyncio.run(probe())


_DB_OK: bool | None = None


def db_available() -> bool:
    global _DB_OK
    if _DB_OK is None:
        _DB_OK = _db_available()
    return _DB_OK


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    db_items = [i for i in items if "db" in i.keywords]
    if not db_items or db_available():
        return
    if REQUIRE_DB:
        raise pytest.UsageError("HONEYBEE_REQUIRE_DB_TESTS=1 but the test database is unreachable")
    skip = pytest.mark.skip(reason="PostgreSQL test database not reachable")
    for item in db_items:
        item.add_marker(skip)


@pytest.fixture(scope="session")
def migrated_db() -> str:
    """Reset the test database to a fresh schema by running all migrations."""
    env = {**os.environ, "HONEYBEE_DATABASE_OWNER_URL": TEST_DB_OWNER_URL}
    for args in (["downgrade", "base"], ["upgrade", "head"]):
        subprocess.run(  # noqa: S603 - fixed argv, test-only
            [sys.executable, "-m", "alembic", *args],
            cwd=BACKEND_DIR,
            env=env,
            check=True,
            capture_output=True,
        )
    return TEST_DB_URL


@pytest.fixture(scope="session")
async def database(migrated_db: str) -> AsyncIterator[object]:
    from honeybee.db.session import Database

    db = Database(migrated_db, pool_size=5, max_overflow=5)
    yield db
    await db.dispose()


@pytest.fixture(scope="session")
async def owner_database(migrated_db: str) -> AsyncIterator[object]:
    from honeybee.db.session import Database

    db = Database(TEST_DB_OWNER_URL, pool_size=2, max_overflow=2)
    yield db
    await db.dispose()


def unique_slug(prefix: str = "t") -> str:
    return f"{prefix}-{uuid.uuid4().hex[:10]}"
