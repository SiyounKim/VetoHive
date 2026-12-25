"""Connector secrets that say where they may be sent (ADR-0019).

``connector_secrets.hosts``: the hosts that a credential is meant for. The gateway sends it to no other,
whatever a tool's definition says. Empty, as for every credential stored before: any host that a tool names.

Revision ID: 0015
Revises: 0014
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0015"
down_revision: str | None = "0014"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "connector_secrets",
        sa.Column("hosts", postgresql.ARRAY(sa.Text()), server_default=sa.text("'{}'"), nullable=False),
    )
    op.alter_column("connector_secrets", "hosts", server_default=None)  # new rows: the application's


def downgrade() -> None:
    op.drop_column("connector_secrets", "hosts")
