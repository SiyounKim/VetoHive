"""Connector secrets (credential brokering) and a decision-log index.

Revision ID: 0003
Revises: 0002
"""

from __future__ import annotations

import os
import re
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _identifier(name: str) -> str:
    if not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", name):
        raise ValueError(f"invalid database role name: {name!r}")
    return name


APP_ROLE = _identifier(os.environ.get("HONEYBEE_DB_APP_ROLE", "honeybee_app"))
TENANT_EXPR = "NULLIF(current_setting('app.tenant_id', true), '')::uuid"


def upgrade() -> None:
    op.create_table(
        "connector_secrets",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE", name="fk_connector_secrets_tenant_id_tenants"),
            nullable=False,
        ),
        sa.Column("name", sa.String(63), nullable=False),
        sa.Column("secret_enc", sa.Text(), nullable=False),
        sa.Column("hint", sa.String(16), nullable=False),
        sa.Column("created_by", sa.String(128), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("rotated_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("tenant_id", "name", name="uq_connector_secrets_tenant_name"),
        sa.CheckConstraint("name ~ '^[a-z0-9][a-z0-9_.-]{0,62}$'", name="ck_connector_secrets_name_format"),
        sa.PrimaryKeyConstraint("id", name="pk_connector_secrets"),
    )
    op.create_index("ix_connector_secrets_tenant_id", "connector_secrets", ["tenant_id"])
    op.create_index("ix_tool_calls_agent_tool", "tool_calls", ["agent_id", "tool_name"])

    op.execute("ALTER TABLE connector_secrets ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE connector_secrets FORCE ROW LEVEL SECURITY")
    op.execute(
        "CREATE POLICY tenant_isolation ON connector_secrets "
        f"USING (tenant_id = {TENANT_EXPR}) WITH CHECK (tenant_id = {TENANT_EXPR})"
    )
    op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON connector_secrets TO {APP_ROLE}")


def downgrade() -> None:
    op.drop_index("ix_tool_calls_agent_tool", table_name="tool_calls")
    op.drop_table("connector_secrets")
