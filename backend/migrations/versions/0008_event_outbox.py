"""Transactional outbox for security events (RR-11, ADR-0007).

* ``event_outbox``: one row per committed security event that not every consumer has handled
  yet. ``done`` lists the consumers that have. Delivery right after commit deletes the row; a
  row that stays (the process stopped, a consumer failed, the event came from the CLI) is
  delivered again by the API's outbox worker, with backoff.
* A statement-level trigger on ``security_events`` writes the rows, in the same transaction as
  the events, so no code path can commit an event without its outbox row. A new row becomes
  due after 30 seconds, which leaves the delivery right after commit time to finish first.
* Two ``SECURITY DEFINER`` functions let the worker find work across tenants without seeing
  their rows: ``hb_auth.outbox_due_tenants`` returns tenant ids, ``hb_auth.outbox_backlog``
  a count and the oldest row's age. As for the sign-in lookups, the ``honeybee_auth`` role has
  column-level SELECT on just the columns they read.

Revision ID: 0008
Revises: 0007
"""

from __future__ import annotations

import os
import re
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0008"
down_revision: str | None = "0007"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _identifier(name: str) -> str:
    """Role names are interpolated into DDL, so accept plain identifiers only."""
    if not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", name):
        raise ValueError(f"invalid database role name: {name!r}")
    return name


APP_ROLE = _identifier(os.environ.get("HONEYBEE_DB_APP_ROLE", "honeybee_app"))
AUTH_ROLE = _identifier(os.environ.get("HONEYBEE_DB_AUTH_ROLE", "honeybee_auth"))

TENANT_EXPR = "NULLIF(current_setting('app.tenant_id', true), '')::uuid"

FUNCTIONS = {
    # Tenants with outbox rows due by p_due, the longest-waiting first.
    "hb_auth.outbox_due_tenants(p_due timestamptz, p_limit integer)": (
        "RETURNS SETOF uuid",
        "SELECT o.tenant_id FROM public.event_outbox o WHERE o.next_attempt_at <= p_due "
        "GROUP BY o.tenant_id ORDER BY min(o.next_attempt_at) LIMIT p_limit",
    ),
    # Across all tenants: how many rows wait, and the oldest one's age in seconds by the
    # database clock (0 when none wait). Counts only, no tenant data.
    "hb_auth.outbox_backlog()": (
        "RETURNS TABLE (pending bigint, oldest_seconds double precision)",
        "SELECT count(*), COALESCE(EXTRACT(EPOCH FROM now() - min(o.created_at))::double precision, 0) "
        "FROM public.event_outbox o",
    ),
}


def upgrade() -> None:
    op.create_table(
        "event_outbox",
        sa.Column("event_id", sa.BigInteger(), nullable=False),
        sa.Column("tenant_id", sa.UUID(), nullable=False),
        sa.Column("done", postgresql.ARRAY(sa.Text()), server_default=sa.text("'{}'"), nullable=False),
        sa.Column("attempts", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column(
            "next_attempt_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now() + interval '30 seconds'"),
            nullable=False,
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("last_error", sa.String(200), nullable=True),
        sa.ForeignKeyConstraint(
            ["event_id"],
            ["security_events.id"],
            name=op.f("fk_event_outbox_event_id_security_events"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"], ["tenants.id"], name=op.f("fk_event_outbox_tenant_id_tenants"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("event_id", name=op.f("pk_event_outbox")),
    )
    op.create_index(op.f("ix_event_outbox_tenant_id"), "event_outbox", ["tenant_id"])
    op.create_index(op.f("ix_event_outbox_next_attempt_at"), "event_outbox", ["next_attempt_at"])
    op.execute("ALTER TABLE event_outbox ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE event_outbox FORCE ROW LEVEL SECURITY")
    op.execute(
        "CREATE POLICY tenant_isolation ON event_outbox "
        f"USING (tenant_id = {TENANT_EXPR}) WITH CHECK (tenant_id = {TENANT_EXPR})"
    )
    op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON event_outbox TO {APP_ROLE}")

    # Every inserted event gets its row in the same statement's transaction. The function runs
    # with the inserting role's rights (the application role may insert outbox rows), and
    # row-level security holds the rows to the tenant the events were written for. The 30
    # seconds count from the insert (clock_timestamp), not from the start of the transaction.
    op.execute(
        """
        CREATE FUNCTION public.honeybee_enqueue_events() RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, pg_temp
        AS $$
        BEGIN
            INSERT INTO public.event_outbox (event_id, tenant_id, next_attempt_at)
            SELECT n.id, n.tenant_id, clock_timestamp() + interval '30 seconds' FROM new_events n;
            RETURN NULL;
        END
        $$
        """
    )
    op.execute("REVOKE ALL ON FUNCTION public.honeybee_enqueue_events() FROM PUBLIC")
    op.execute(
        "CREATE TRIGGER security_events_outbox AFTER INSERT ON security_events "
        "REFERENCING NEW TABLE AS new_events "
        "FOR EACH STATEMENT EXECUTE FUNCTION public.honeybee_enqueue_events()"
    )

    op.execute(f"GRANT SELECT (tenant_id, next_attempt_at, created_at) ON event_outbox TO {AUTH_ROLE}")
    op.execute(f"CREATE POLICY auth_lookup ON event_outbox FOR SELECT TO {AUTH_ROLE} USING (true)")
    for signature, (returns, body) in FUNCTIONS.items():
        op.execute(
            f"""
            CREATE FUNCTION {signature} {returns}
            LANGUAGE sql STABLE SECURITY DEFINER
            SET search_path = pg_catalog, pg_temp
            AS $$ {body} $$
            """
        )
        op.execute(f"ALTER FUNCTION {signature} OWNER TO {AUTH_ROLE}")
        op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM PUBLIC")
        op.execute(f"GRANT EXECUTE ON FUNCTION {signature} TO {APP_ROLE}")


def downgrade() -> None:
    for signature in FUNCTIONS:
        op.execute(f"DROP FUNCTION IF EXISTS {signature}")
    op.execute("DROP TRIGGER IF EXISTS security_events_outbox ON security_events")
    op.execute("DROP FUNCTION IF EXISTS public.honeybee_enqueue_events()")
    op.drop_table("event_outbox")
