"""Integrity constraints for automated response.

* at most one open incident per correlation key (concurrent event batches attach to the same
  incident instead of opening duplicates)
* at most one pending proposal per agent and action type (no approval fatigue from repeats)
* webhook secret fingerprints, so administrators can tell which secret a receiver holds

Revision ID: 0004
Revises: 0003
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_index(
        "uq_incidents_open_dedupe",
        "incidents",
        ["tenant_id", "dedupe_key"],
        unique=True,
        postgresql_where=sa.text(
            "status IN ('open', 'investigating', 'contained') AND dedupe_key IS NOT NULL"
        ),
    )
    op.create_index(
        "uq_response_actions_pending",
        "response_actions",
        ["tenant_id", "target_agent_id", "action_type"],
        unique=True,
        postgresql_where=sa.text("status = 'proposed'"),
    )
    op.create_index(
        "ix_response_actions_tenant_time", "response_actions", ["tenant_id", "action_type", "proposed_at"]
    )
    op.add_column("webhooks", sa.Column("secret_fingerprint", sa.String(16), nullable=True))


def downgrade() -> None:
    op.drop_column("webhooks", "secret_fingerprint")
    op.drop_index("ix_response_actions_tenant_time", table_name="response_actions")
    op.drop_index("uq_response_actions_pending", table_name="response_actions")
    op.drop_index("uq_incidents_open_dedupe", table_name="incidents")
