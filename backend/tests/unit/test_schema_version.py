"""The version of the schema that the code was written for, and what it makes of others (docs/recovery.md).

``tests/integration/test_rollback.py`` holds that an older version can work with the newest one."""

from __future__ import annotations

import pytest
from alembic.config import Config
from alembic.script import ScriptDirectory

from honeybee.db.schema import REVISION, schema_state
from honeybee.rollback import LOSSES, NOTHING_LOST, OLDEST
from tests.conftest import BACKEND_DIR


def migrations() -> ScriptDirectory:
    config = Config()
    config.set_main_option("script_location", str(BACKEND_DIR / "migrations"))
    return ScriptDirectory.from_config(config)


def test_the_code_names_the_newest_migration() -> None:
    script = migrations()
    assert script.get_heads() == [REVISION]
    revisions = [migration.revision for migration in script.walk_revisions()]
    # One line of numbers of four digits, so that a later one is greater: schema_state compares them.
    assert revisions == sorted(revisions, reverse=True)
    assert all(len(number) == 4 and number.isdigit() for number in revisions)


@pytest.mark.parametrize(
    ("revision", "state"),
    [
        (REVISION, "ok"),
        (None, "behind"),
        ("0001", "behind"),
        (f"{int(REVISION) - 1:04}", "behind"),
        (f"{int(REVISION) + 1:04}", "ahead"),
        ("0999", "ahead"),
        ("1001", "incompatible"),  # a later generation: a migration that this code cannot live with
        ("a1b2c3d4e5f6", "incompatible"),
        ("", "incompatible"),
    ],
)
def test_what_the_code_makes_of_a_version(revision: str | None, state: str) -> None:
    assert schema_state(revision) == state


def test_every_migration_says_what_an_older_version_would_ignore() -> None:
    """A protection that is added has to be added to LOSSES, too: an older version drops it without a word."""
    later = {migration.revision for migration in migrations().walk_revisions() if migration.revision > OLDEST}
    listed = {loss.since for loss in LOSSES}
    assert listed | NOTHING_LOST == later
    assert not listed & NOTHING_LOST
