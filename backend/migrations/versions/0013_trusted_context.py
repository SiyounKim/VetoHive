"""Trusted records, provenance of memory, and approval by several people (RR-1, RR-9, RR-28).

* ``tools.facts``: where the gateway looks up what the customer's own records say about a call,
  before each decision. ``tools.privileged``: what the tool writes is trusted or followed later.
  ``tools.memory``: the memory store behind the tool keeps the gateway's provenance labels.
* ``agent_sessions.resources``: whose data a session has read. Sessions from before this revision
  have an empty list next to a classification above public, which counts as data of an unnamed
  owner: nothing is released for them.
* ``approvals.facts`` and ``facts_sha256``: the records the approvers are shown, and their digest.
  ``approvals.approvers_required`` and the table ``approval_decisions``: how many different people
  have to approve, and what each of them decided. Decisions made before this revision are copied
  there, so approvals that are still open stay valid. ``user_id`` is no foreign key: who approved
  what stays on record when the user is deleted.

Revision ID: 0013
Revises: 0012
"""

from __future__ import annotations

import os
import re
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0013"
down_revision: str | None = "0012"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APP_ROLE = os.environ.get("HONEYBEE_DB_APP_ROLE", "honeybee_app")
if not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", APP_ROLE):
    raise ValueError(f"invalid database role name: {APP_ROLE!r}")

TENANT_EXPR = "NULLIF(current_setting('app.tenant_id', true), '')::uuid"
OBJECT = postgresql.JSONB()


def _add(table: str, *columns: sa.Column) -> None:
    """NOT NULL columns get their value for existing rows here; for new rows it is the application's."""
    for column in columns:
        op.add_column(table, column)
        if column.server_default is not None:
            op.alter_column(table, column.name, server_default=None)


def upgrade() -> None:
    _add(
        "tools",
        sa.Column("facts", OBJECT, nullable=False, server_default="{}"),
        sa.Column("privileged", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("memory", OBJECT, nullable=False, server_default="{}"),
    )
    _add("agent_sessions", sa.Column("resources", OBJECT, nullable=False, server_default="{}"))
    _add(
        "approvals",
        sa.Column("facts", OBJECT, nullable=False, server_default="{}"),
        sa.Column("facts_sha256", sa.String(64), nullable=True),
        sa.Column("approvers_required", sa.SmallInteger(), nullable=False, server_default="1"),
    )
    op.create_check_constraint(
        op.f("ck_approvals_approvers_required"), "approvals", "approvers_required BETWEEN 1 AND 5"
    )

    op.create_table(
        "approval_decisions",
        sa.Column("approval_id", sa.UUID(), nullable=False),
        sa.Column("user_id", sa.UUID(), nullable=False),
        sa.Column("tenant_id", sa.UUID(), nullable=False),
        sa.Column("user_email", sa.String(320), nullable=False),
        sa.Column("decision", sa.String(16), nullable=False),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("decision IN ('approved', 'denied')", name=op.f("ck_approval_decisions_decision")),
        sa.ForeignKeyConstraint(
            ["approval_id"], ["approvals.id"], name=op.f("fk_approval_decisions_approval_id_approvals"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"], ["tenants.id"], name=op.f("fk_approval_decisions_tenant_id_tenants"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("approval_id", "user_id", name=op.f("pk_approval_decisions")),
    )  # fmt: skip
    op.create_index(op.f("ix_approval_decisions_tenant_id"), "approval_decisions", ["tenant_id"])
    # The schema owner reads all tenants' approvals for this one copy (see migration 0012).
    op.execute("ALTER TABLE approvals NO FORCE ROW LEVEL SECURITY")
    op.execute(
        "INSERT INTO approval_decisions "
        "(approval_id, user_id, tenant_id, user_email, decision, note, decided_at) "
        "SELECT id, decided_by, tenant_id, COALESCE(decided_by_email, ''), "
        "CASE WHEN status = 'denied' THEN 'denied' ELSE 'approved' END, decision_note, decided_at "
        "FROM approvals WHERE decided_by IS NOT NULL AND decided_at IS NOT NULL"
    )
    op.execute("ALTER TABLE approvals FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE approval_decisions ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE approval_decisions FORCE ROW LEVEL SECURITY")
    op.execute(
        "CREATE POLICY tenant_isolation ON approval_decisions "
        f"USING (tenant_id = {TENANT_EXPR}) WITH CHECK (tenant_id = {TENANT_EXPR})"
    )
    # No UPDATE and no DELETE: a decision stands. Rows go only with their approval (cascade).
    op.execute(f"GRANT SELECT, INSERT ON approval_decisions TO {APP_ROLE}")  # validated identifier


def downgrade() -> None:
    op.drop_table("approval_decisions")
    op.drop_constraint(op.f("ck_approvals_approvers_required"), "approvals", type_="check")
    for column in ("approvers_required", "facts_sha256", "facts"):
        op.drop_column("approvals", column)
    op.drop_column("agent_sessions", "resources")
    for column in ("memory", "privileged", "facts"):
        op.drop_column("tools", column)
