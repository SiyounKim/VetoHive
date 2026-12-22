"""Passwords that someone else chose have to be changed (RR-7, ADR-0012).

* ``users.password_change_required``: the API refuses everything but the change itself. True for
  every existing user too: until this revision nobody could change a password, so whoever created
  the account still knows it.
* ``users.password_expires_at``: when a password that someone else chose stops working. Not set for
  existing users, whose passwords keep working until they change them at their next sign-in.

The application role's existing grants on ``users`` cover the new columns.

Revision ID: 0011
Revises: 0010
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0011"
down_revision: str | None = "0010"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # The default fills the existing rows: an UPDATE would not see them (FORCE ROW LEVEL SECURITY).
    # It stays, so a user inserted without a word on the matter has to change the password as well.
    op.add_column(
        "users", sa.Column("password_change_required", sa.Boolean(), server_default=sa.true(), nullable=False)
    )
    op.add_column("users", sa.Column("password_expires_at", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    op.drop_column("users", "password_expires_at")
    op.drop_column("users", "password_change_required")
