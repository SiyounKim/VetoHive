"""Data retention: per-tenant retention windows (RR-36).

``tenant_retention`` holds how many days each kind of record is kept. The bounds are repeated
here as CHECK constraints, so even a bug in the API cannot store a window outside them. The
application role reads and sets windows; ``honeybee prune``, run as the schema owner, deletes
what is older (``honeybee.retention``). A partial index finds a pruning run's audit entries
(its checkpoints) without reading the whole chain.

Revision ID: 0006
Revises: 0005
"""

from __future__ import annotations

import os
import re
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0006"
down_revision: str | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APP_ROLE = os.environ.get("HONEYBEE_DB_APP_ROLE", "honeybee_app")
if not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", APP_ROLE):
    raise ValueError(f"invalid database role name: {APP_ROLE!r}")

TENANT_EXPR = "NULLIF(current_setting('app.tenant_id', true), '')::uuid"

# (minimum, maximum) days, as in honeybee.db.models.RETENTION_BOUNDS when this was written.
BOUNDS: dict[str, tuple[int, int]] = {
    "decisions": (30, 3650),
    "events": (30, 3650),
    "incidents": (90, 3650),
    "llm_requests": (7, 3650),
    "usage": (35, 3650),
    "audit": (90, 3650),
    "sign_ins": (1, 365),
}


def upgrade() -> None:
    op.create_table(
        "tenant_retention",
        sa.Column("tenant_id", sa.UUID(), nullable=False),
        *(sa.Column(f"{name}_days", sa.Integer(), nullable=False) for name in BOUNDS),
        sa.Column("updated_by", sa.String(128), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        *(
            sa.CheckConstraint(
                f"{name}_days BETWEEN {low} AND {high}",
                name=op.f(f"ck_tenant_retention_{name}_days_range"),
            )
            for name, (low, high) in BOUNDS.items()
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"], ["tenants.id"], name=op.f("fk_tenant_retention_tenant_id_tenants"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("tenant_id", name=op.f("pk_tenant_retention")),
    )
    op.execute("ALTER TABLE tenant_retention ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE tenant_retention FORCE ROW LEVEL SECURITY")
    op.execute(
        "CREATE POLICY tenant_isolation ON tenant_retention "
        f"USING (tenant_id = {TENANT_EXPR}) WITH CHECK (tenant_id = {TENANT_EXPR})"
    )
    # No DELETE: a tenant changes its windows, it does not remove the row.
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON tenant_retention TO {APP_ROLE}")  # validated identifier
    # A pruning run's entries (the checkpoints), found without reading the whole chain.
    op.create_index(
        "ix_audit_log_checkpoints",
        "audit_log",
        ["tenant_id", "seq"],
        postgresql_where=sa.text("action = 'retention.pruned'"),
    )


def downgrade() -> None:
    op.drop_index("ix_audit_log_checkpoints", table_name="audit_log")
    op.drop_table("tenant_retention")
