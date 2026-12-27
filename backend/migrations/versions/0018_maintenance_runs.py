"""Backups and the retention job leave a trace (RR-33, RR-36, ADR-0024).

``maintenance_runs`` has a row for every backup and every run of ``honeybee prune`` that succeeded. It is
about the deployment and not about a tenant, so it has no ``tenant_id`` and no row-level security, and it must
never hold anything of a tenant's. The runtime role can read it, for the metric that the alerts use, and cannot
write it: a compromised API cannot pretend that there is a backup. The role that makes backups may add to it
(``deploy/backup/role.sql`` gives it that right, because it exists only where backups are set up).

Revision ID: 0018
Revises: 0017
"""

from __future__ import annotations

import os
import re
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0018"
down_revision: str | None = "0017"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _identifier(name: str) -> str:
    """Role names are interpolated into DDL, so accept plain identifiers only."""
    if not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", name):
        raise ValueError(f"invalid database role name: {name!r}")
    return name


APP_ROLE = _identifier(os.environ.get("HONEYBEE_DB_APP_ROLE", "honeybee_app"))


def upgrade() -> None:
    op.create_table(
        "maintenance_runs",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=True), nullable=False),
        sa.Column("task", sa.String(16), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("details", postgresql.JSONB(), nullable=False),
        sa.CheckConstraint("task IN ('backup', 'prune')", name=op.f("ck_maintenance_runs_task")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_maintenance_runs")),
    )
    op.create_index("ix_maintenance_runs_task_finished", "maintenance_runs", ["task", "finished_at"])
    op.execute(f"GRANT SELECT ON maintenance_runs TO {APP_ROLE}")


def downgrade() -> None:
    op.drop_table("maintenance_runs")
