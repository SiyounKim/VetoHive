"""Calls whose outcome the gateway does not know, and operations it must not repeat (RR-25).

Outcomes:

* ``tool_calls.status`` may be ``unknown``: the call was let through, and it may or may not have
  had its effect, because the resource gave no conclusive answer or the gateway could not record
  it. ``failed`` now says that a call certainly had no effect. Rows from before this revision
  that failed after they may have been sent become ``unknown``.
* ``reconciled_at``, ``reconciled_by`` and ``reconciliation_note``: what the resource's own
  records show about such a call, and who looked. ``next_lookup_at`` and ``lookup_attempts``: when
  the gateway asks the resource itself next.
* ``hb_auth.open_calls`` lets the job in ``honeybee.gateway.outcomes`` find the tenants that have
  overdue calls or due lookups without seeing their rows: it returns tenant ids and counts. As for
  the event outbox, the ``honeybee_auth`` role can read only the columns the function needs, and
  only the rows without a known outcome.

Operations:

* ``tool_calls.effect_sha256`` identifies the operation a call performs. The unique index
  ``uq_tool_calls_open_operation`` allows one call per operation without a known outcome, so the
  database itself refuses a second one while the first may still run.
* ``tools.requires_idempotency_key``, ``duplicate_protection`` and ``identity_arguments``.

Revision ID: 0012
Revises: 0011
"""

from __future__ import annotations

import os
import re
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0012"
down_revision: str | None = "0011"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _identifier(name: str) -> str:
    """Role names are interpolated into DDL, so accept plain identifiers only."""
    if not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", name):
        raise ValueError(f"invalid database role name: {name!r}")
    return name


APP_ROLE = _identifier(os.environ.get("HONEYBEE_DB_APP_ROLE", "honeybee_app"))
AUTH_ROLE = _identifier(os.environ.get("HONEYBEE_DB_AUTH_ROLE", "honeybee_auth"))

OLD_STATUSES = ("denied", "pending_approval", "executing", "executed", "failed", "authorized", "rejected")
NEW_STATUSES = (*OLD_STATUSES, "unknown")

# Tenants with calls let through before p_overdue that still have no outcome, or with lookups due
# at p_now, the longest-waiting first, and how many of each.
OPEN_CALLS = "hb_auth.open_calls(p_overdue timestamptz, p_now timestamptz, p_limit integer)"
READABLE = "tenant_id, status, created_at, next_lookup_at"

# Error codes under which a call failed although it may have been sent.
AMBIGUOUS = ("upstream_error", "upstream_timeout", "upstream_unreachable")


def _status_check(statuses: tuple[str, ...]) -> None:
    op.drop_constraint(op.f("ck_tool_calls_status"), "tool_calls", type_="check")
    quoted = ", ".join(f"'{v}'" for v in statuses)
    op.create_check_constraint(op.f("ck_tool_calls_status"), "tool_calls", f"status IN ({quoted})")


def _update_all_tenants(statement: str, *tables: str) -> None:
    """Row-level security applies to the schema owner too (FORCE), so it is lifted for this one
    update; the tables stay locked until the migration's transaction ends, so nothing else reads
    them meanwhile."""
    for table in tables:
        op.execute(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY")
    op.execute(statement)
    for table in tables:
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")


def upgrade() -> None:
    timestamp = sa.DateTime(timezone=True)
    for column in (
        sa.Column("requires_idempotency_key", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("duplicate_protection", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("identity_arguments", postgresql.ARRAY(sa.Text()), nullable=False, server_default="{}"),
    ):
        op.add_column("tools", column)
        op.alter_column("tools", column.name, server_default=None)  # new rows: the application's

    _status_check(NEW_STATUSES)
    op.add_column("tool_calls", sa.Column("effect_sha256", sa.String(64), nullable=True))
    op.add_column(
        "tool_calls", sa.Column("lookup_attempts", sa.SmallInteger(), nullable=False, server_default="0")
    )
    op.alter_column("tool_calls", "lookup_attempts", server_default=None)
    op.add_column("tool_calls", sa.Column("next_lookup_at", timestamp, nullable=True))
    op.add_column("tool_calls", sa.Column("reconciled_at", timestamp, nullable=True))
    op.add_column("tool_calls", sa.Column("reconciled_by", sa.String(320), nullable=True))
    op.add_column("tool_calls", sa.Column("reconciliation_note", sa.Text(), nullable=True))
    codes = ", ".join(f"'{code}'" for code in AMBIGUOUS)
    _update_all_tenants(
        f"UPDATE tool_calls c SET status = 'unknown' WHERE c.status = 'failed' AND c.error_code IN ({codes}) "
        "AND NOT EXISTS (SELECT FROM tools t WHERE t.id = c.tool_id AND t.side_effect IN ('none', 'read'))",
        "tool_calls",
        "tools",
    )
    # A call that had no effect no longer holds its idempotency key.
    _update_all_tenants(
        "UPDATE tool_calls SET idempotency_key_sha256 = NULL "
        "WHERE status = 'failed' AND idempotency_key_sha256 IS NOT NULL",
        "tool_calls",
    )
    op.create_index(
        "ix_tool_calls_executing", "tool_calls", ["created_at"],
        postgresql_where=sa.text("status = 'executing'"),
    )  # fmt: skip
    op.create_index(
        "ix_tool_calls_lookup", "tool_calls", ["next_lookup_at"],
        postgresql_where=sa.text("status = 'unknown'"),
    )  # fmt: skip
    op.create_index(
        "ix_tool_calls_effect", "tool_calls", ["tenant_id", "effect_sha256"],
        postgresql_where=sa.text("effect_sha256 IS NOT NULL"),
    )  # fmt: skip
    op.create_index(
        "uq_tool_calls_open_operation", "tool_calls", ["tenant_id", "effect_sha256"], unique=True,
        postgresql_where=sa.text("status IN ('executing', 'unknown') AND effect_sha256 IS NOT NULL"),
    )  # fmt: skip

    op.execute(f"GRANT SELECT ({READABLE}) ON tool_calls TO {AUTH_ROLE}")
    op.execute(
        f"CREATE POLICY auth_lookup ON tool_calls FOR SELECT TO {AUTH_ROLE} "
        "USING (status IN ('executing', 'unknown'))"
    )
    op.execute(
        f"""
        CREATE FUNCTION {OPEN_CALLS} RETURNS TABLE (tenant_id uuid, overdue bigint, lookups bigint)
        LANGUAGE sql STABLE SECURITY DEFINER
        SET search_path = pg_catalog, pg_temp
        AS $$
            SELECT c.tenant_id, count(*) FILTER (WHERE c.status = 'executing'),
                   count(*) FILTER (WHERE c.status = 'unknown')
            FROM public.tool_calls c
            WHERE (c.status = 'executing' AND c.created_at < p_overdue)
               OR (c.status = 'unknown' AND c.next_lookup_at <= p_now)
            GROUP BY c.tenant_id ORDER BY min(c.created_at) LIMIT p_limit
        $$
        """
    )
    op.execute(f"ALTER FUNCTION {OPEN_CALLS} OWNER TO {AUTH_ROLE}")
    op.execute(f"REVOKE ALL ON FUNCTION {OPEN_CALLS} FROM PUBLIC")
    op.execute(f"GRANT EXECUTE ON FUNCTION {OPEN_CALLS} TO {APP_ROLE}")


def downgrade() -> None:
    op.execute(f"DROP FUNCTION IF EXISTS {OPEN_CALLS}")
    op.execute("DROP POLICY IF EXISTS auth_lookup ON tool_calls")
    op.execute(f"REVOKE SELECT ({READABLE}) ON tool_calls FROM {AUTH_ROLE}")
    for index in ("uq_tool_calls_open_operation", "ix_tool_calls_effect", "ix_tool_calls_lookup",
                  "ix_tool_calls_executing"):  # fmt: skip
        op.drop_index(index, table_name="tool_calls")
    # Before this revision such calls had failed, whatever the resource had done with them.
    _update_all_tenants("UPDATE tool_calls SET status = 'failed' WHERE status = 'unknown'", "tool_calls")
    _status_check(OLD_STATUSES)
    for column in ("reconciliation_note", "reconciled_by", "reconciled_at", "next_lookup_at",
                   "lookup_attempts", "effect_sha256"):  # fmt: skip
        op.drop_column("tool_calls", column)
    for column in ("identity_arguments", "duplicate_protection", "requires_idempotency_key"):
        op.drop_column("tools", column)
