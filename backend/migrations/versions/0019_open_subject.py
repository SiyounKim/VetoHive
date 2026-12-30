"""One operation at a time on a payment, whichever tool it comes with (ADR-0027).

``tool_calls.subject_sha256`` names the payment that a call can change something of. While such a call has no
known outcome, no other call about the same payment is let through. The unique index holds that also when two
decisions are made at the same moment.

Revision ID: 0019
Revises: 0018
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0019"
down_revision: str | None = "0018"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("tool_calls", sa.Column("subject_sha256", sa.String(64), nullable=True))
    op.create_index(
        "uq_tool_calls_open_subject",
        "tool_calls",
        ["tenant_id", "subject_sha256"],
        unique=True,
        postgresql_where=sa.text("status IN ('executing', 'unknown') AND subject_sha256 IS NOT NULL"),
    )


def downgrade() -> None:
    op.drop_index("uq_tool_calls_open_subject", table_name="tool_calls")
    op.drop_column("tool_calls", "subject_sha256")
