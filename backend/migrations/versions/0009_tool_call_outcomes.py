"""What the resource answered, and idempotency keys (RR-24, RR-25).

* ``tool_calls.upstream_status``: the HTTP status of the protected resource's answer, for
  connectors that speak HTTP. A call the resource answered with a 3xx or 4xx is now recorded
  as ``rejected``, not ``executed``: the resource reports that it did not perform it.
* ``tool_calls.idempotency_key_sha256``: the SHA-256 of the key an agent may send with a
  call (the key is the agent's text, so only its digest is kept). It is stored only on a call
  the gateway let through (executing, executed, rejected, failed or authorized), and a partial
  unique index allows one such call per agent and key, so a retry with the same key never
  reaches the resource twice.

Revision ID: 0009
Revises: 0008
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0009"
down_revision: str | None = "0008"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

OLD_STATUSES = ("denied", "pending_approval", "executing", "executed", "failed", "authorized")
NEW_STATUSES = (*OLD_STATUSES, "rejected")


def _status_check(statuses: tuple[str, ...]) -> None:
    quoted = ", ".join(f"'{v}'" for v in statuses)
    op.create_check_constraint(op.f("ck_tool_calls_status"), "tool_calls", f"status IN ({quoted})")


def upgrade() -> None:
    op.add_column("tool_calls", sa.Column("upstream_status", sa.SmallInteger(), nullable=True))
    op.add_column("tool_calls", sa.Column("idempotency_key_sha256", sa.String(64), nullable=True))
    op.create_index(
        "uq_tool_calls_agent_idempotency_key",
        "tool_calls",
        ["agent_id", "idempotency_key_sha256"],
        unique=True,
        postgresql_where=sa.text("idempotency_key_sha256 IS NOT NULL"),
    )
    op.drop_constraint(op.f("ck_tool_calls_status"), "tool_calls", type_="check")
    _status_check(NEW_STATUSES)


def downgrade() -> None:
    # Rows recorded as rejected were recorded as executed before this revision. Row-level security
    # applies to the schema owner too (FORCE), so it is lifted for this one update; the table is
    # locked until the migration's transaction ends, so nothing else reads it meanwhile.
    op.execute("ALTER TABLE tool_calls NO FORCE ROW LEVEL SECURITY")
    op.execute("UPDATE tool_calls SET status = 'executed' WHERE status = 'rejected'")
    op.execute("ALTER TABLE tool_calls FORCE ROW LEVEL SECURITY")
    op.drop_constraint(op.f("ck_tool_calls_status"), "tool_calls", type_="check")
    _status_check(OLD_STATUSES)
    op.drop_index("uq_tool_calls_agent_idempotency_key", table_name="tool_calls")
    op.drop_column("tool_calls", "idempotency_key_sha256")
    op.drop_column("tool_calls", "upstream_status")
