"""Which version of the database schema this code was written for, and which others it can work with.

A migration has a number of four digits, and a later one is greater. The first digit is the generation.
Within a generation, a migration only adds what the versions of Honeybee before it can do without: a table, a
column that may be empty or has a default. So a version that finds a *later* schema of its own generation
works with it, which is what makes going back to the version before possible without touching the data
(docs/recovery.md). A migration that older versions cannot live with starts a new generation, "1001" for
example, and an older version then refuses to run instead of guessing.

``tests/unit/test_schema_version.py`` holds these rules against the migrations.
"""

from __future__ import annotations

from typing import Literal

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

REVISION = "0021"

# "behind": migrations are missing, so this code would ask for what is not there yet. "ahead": a later version
# was here, and this one works. What it does not do is to keep the promises that it does not know of
# (``honeybee check-rollback`` lists them). "incompatible": a later generation, or no number of ours.
SchemaState = Literal["ok", "behind", "ahead", "incompatible"]


def schema_state(revision: str | None) -> SchemaState:
    if revision is None:
        return "behind"
    if len(revision) != len(REVISION) or not revision.isdigit():
        return "incompatible"
    if revision <= REVISION:
        return "ok" if revision == REVISION else "behind"
    return "ahead" if revision[0] == REVISION[0] else "incompatible"


async def current_revision(tx: AsyncSession) -> str | None:
    """None: no migration has ever been applied."""
    if await tx.scalar(text("SELECT to_regclass('public.alembic_version') IS NULL")):
        return None
    revision = await tx.scalar(text("SELECT version_num FROM public.alembic_version"))
    return None if revision is None else str(revision)
