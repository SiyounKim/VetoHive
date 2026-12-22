"""Labels that outlive a session (RR-5, ADR-0006).

``agent_exposures`` holds, per agent, when it last took in untrusted content or an injection and
when it last read data of each classification, in any of its sessions. For the policy's
``label_carryover_minutes`` these count in the agent's other sessions, so that opening a new
session sheds nothing. The table starts empty: what an agent took in before this revision counts
only in the session where it did.

Revision ID: 0010
Revises: 0009
"""

from __future__ import annotations

import os
import re
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0010"
down_revision: str | None = "0009"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APP_ROLE = os.environ.get("HONEYBEE_DB_APP_ROLE", "honeybee_app")
if not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", APP_ROLE):
    raise ValueError(f"invalid database role name: {APP_ROLE!r}")

TENANT_EXPR = "NULLIF(current_setting('app.tenant_id', true), '')::uuid"

TIMES = (
    "untrusted_content_at",
    "injection_observed_at",
    "internal_read_at",
    "confidential_read_at",
    "restricted_read_at",
)


def upgrade() -> None:
    op.create_table(
        "agent_exposures",
        sa.Column("agent_id", sa.UUID(), nullable=False),
        sa.Column("tenant_id", sa.UUID(), nullable=False),
        *(sa.Column(name, sa.DateTime(timezone=True), nullable=True) for name in TIMES),
        sa.ForeignKeyConstraint(
            ["agent_id"], ["agents.id"], name=op.f("fk_agent_exposures_agent_id_agents"), ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"], ["tenants.id"], name=op.f("fk_agent_exposures_tenant_id_tenants"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("agent_id", name=op.f("pk_agent_exposures")),
    )
    op.create_index(op.f("ix_agent_exposures_tenant_id"), "agent_exposures", ["tenant_id"])
    op.execute("ALTER TABLE agent_exposures ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE agent_exposures FORCE ROW LEVEL SECURITY")
    op.execute(
        "CREATE POLICY tenant_isolation ON agent_exposures "
        f"USING (tenant_id = {TENANT_EXPR}) WITH CHECK (tenant_id = {TENANT_EXPR})"
    )
    # No DELETE: nothing in the application makes an agent forget what it took in.
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON agent_exposures TO {APP_ROLE}")  # validated identifier


def downgrade() -> None:
    op.drop_table("agent_exposures")
