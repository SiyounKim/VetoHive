"""Agents that sign in without a stored secret, and keys that are worth nothing alone (RR-30, ADR-0022).

* ``identity_issuers``: whose tokens a tenant accepts from its agents, and where their keys are published.
* ``agent_workloads``: which workload, named by one of those issuers, is which agent.
* ``certificate`` on workloads and API keys: the client certificate that has to come with them.
* ``static_keys_allowed`` on tenants and agents: whether an API key alone is enough. It is until somebody says
  otherwise, so nothing changes for agents that exist.

Revision ID: 0016
Revises: 0015
"""

from __future__ import annotations

import os
import re
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0016"
down_revision: str | None = "0015"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _identifier(name: str) -> str:
    """Role names are interpolated into DDL, so accept plain identifiers only."""
    if not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", name):
        raise ValueError(f"invalid database role name: {name!r}")
    return name


APP_ROLE = _identifier(os.environ.get("HONEYBEE_DB_APP_ROLE", "honeybee_app"))
TENANT_EXPR = "NULLIF(current_setting('app.tenant_id', true), '')::uuid"


def upgrade() -> None:
    op.create_table(
        "identity_issuers",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("tenant_id", sa.UUID(), nullable=False),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("issuer", sa.String(512), nullable=False),
        sa.Column("jwks_url", sa.String(2048), nullable=True),
        sa.Column("jwks", postgresql.JSONB(), nullable=True),
        sa.Column("max_lifetime_minutes", sa.Integer(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("created_by", sa.String(128), nullable=False),
        sa.CheckConstraint(
            "(jwks_url IS NULL) <> (jwks IS NULL)", name=op.f("ck_identity_issuers_one_source_of_keys")
        ),
        sa.CheckConstraint(
            "max_lifetime_minutes BETWEEN 1 AND 1440", name=op.f("ck_identity_issuers_lifetime")
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"], ["tenants.id"], name=op.f("fk_identity_issuers_tenant_id_tenants"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_identity_issuers")),
        sa.UniqueConstraint("tenant_id", "issuer", name="uq_identity_issuers_tenant_issuer"),
    )  # fmt: skip
    op.create_index(op.f("ix_identity_issuers_tenant_id"), "identity_issuers", ["tenant_id"])

    op.create_table(
        "agent_workloads",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("tenant_id", sa.UUID(), nullable=False),
        sa.Column("agent_id", sa.UUID(), nullable=False),
        sa.Column("issuer_id", sa.UUID(), nullable=False),
        sa.Column("workload_id", sa.String(32), nullable=False),
        sa.Column("subject", sa.String(512), nullable=False),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("scopes", postgresql.ARRAY(sa.Text()), nullable=False),
        sa.Column("certificate", sa.String(512), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("created_by", sa.String(128), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_by", sa.String(128), nullable=True),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["tenant_id"], ["tenants.id"], name=op.f("fk_agent_workloads_tenant_id_tenants"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["agent_id"], ["agents.id"], name=op.f("fk_agent_workloads_agent_id_agents"), ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["issuer_id"], ["identity_issuers.id"], name=op.f("fk_agent_workloads_issuer_id_identity_issuers"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_agent_workloads")),
        sa.UniqueConstraint("workload_id", name=op.f("uq_agent_workloads_workload_id")),
    )  # fmt: skip
    op.create_index(op.f("ix_agent_workloads_tenant_id"), "agent_workloads", ["tenant_id"])
    op.create_index(op.f("ix_agent_workloads_agent_id"), "agent_workloads", ["agent_id"])
    # A workload is one agent at a time.
    op.create_index(
        "uq_agent_workloads_issuer_subject",
        "agent_workloads",
        ["issuer_id", "subject"],
        unique=True,
        postgresql_where=sa.text("revoked_at IS NULL"),
    )

    for table in ("identity_issuers", "agent_workloads"):
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY tenant_isolation ON {table} "
            f"USING (tenant_id = {TENANT_EXPR}) WITH CHECK (tenant_id = {TENANT_EXPR})"
        )
        # No DELETE: a workload is revoked and an issuer switched off, and both stay on record.
        op.execute(f"GRANT SELECT, INSERT, UPDATE ON {table} TO {APP_ROLE}")

    op.add_column("agent_api_keys", sa.Column("certificate", sa.String(512), nullable=True))
    for table in ("tenants", "agents"):
        op.add_column(
            table,
            sa.Column("static_keys_allowed", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        )


def downgrade() -> None:
    for table in ("agents", "tenants"):
        op.drop_column(table, "static_keys_allowed")
    op.drop_column("agent_api_keys", "certificate")
    op.drop_table("agent_workloads")
    op.drop_table("identity_issuers")
