"""Webhook notifications that survive a restart (RR-12, ADR-0007).

* ``webhook_deliveries``: one row per notification and webhook that has not taken it yet, written in
  the transaction of what it reports. The API's webhook worker sends the rows and deletes each once
  the receiver has taken it. Nothing in memory is needed for that, so any process can send them.
* ``webhooks.retry_at``: a receiver that does not answer is left alone until then.
* Two ``SECURITY DEFINER`` functions let the worker find work across tenants without seeing their
  rows, as for the event outbox (migration 0008): ``hb_auth.webhooks_due`` returns ids,
  ``hb_auth.webhook_backlog`` a count and the oldest row's age.

Revision ID: 0014
Revises: 0013
"""

from __future__ import annotations

import os
import re
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0014"
down_revision: str | None = "0013"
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
    # Webhooks with a notification to send by p_due, or one whose time is up; the one that was tried
    # longest ago first.
    "hb_auth.webhooks_due(p_due timestamptz, p_limit integer)": (
        "RETURNS TABLE (tenant_id uuid, webhook_id uuid)",
        "SELECT w.tenant_id, w.id FROM public.webhooks w "
        "WHERE (w.enabled AND (w.retry_at IS NULL OR w.retry_at <= p_due) AND EXISTS ("
        "SELECT 1 FROM public.webhook_deliveries d WHERE d.webhook_id = w.id AND d.next_attempt_at <= p_due)) "
        "OR EXISTS (SELECT 1 FROM public.webhook_deliveries d "
        "WHERE d.webhook_id = w.id AND d.expires_at <= now()) "
        "ORDER BY w.last_delivery_at NULLS FIRST, w.id LIMIT p_limit",
    ),
    # Across all tenants: how many notifications wait, and the oldest one's age in seconds by the
    # database clock (0 when none wait). Counts only, no tenant data.
    "hb_auth.webhook_backlog()": (
        "RETURNS TABLE (pending bigint, oldest_seconds double precision)",
        "SELECT count(*), COALESCE(EXTRACT(EPOCH FROM now() - min(d.created_at))::double precision, 0) "
        "FROM public.webhook_deliveries d JOIN public.webhooks w ON w.id = d.webhook_id WHERE w.enabled",
    ),
}


def upgrade() -> None:
    op.add_column("webhooks", sa.Column("retry_at", sa.DateTime(timezone=True), nullable=True))
    op.create_table(
        "webhook_deliveries",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("tenant_id", sa.UUID(), nullable=False),
        sa.Column("webhook_id", sa.UUID(), nullable=False),
        sa.Column("type", sa.String(64), nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("refusals", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column(
            "next_attempt_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["tenant_id"], ["tenants.id"], name=op.f("fk_webhook_deliveries_tenant_id_tenants"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["webhook_id"], ["webhooks.id"], name=op.f("fk_webhook_deliveries_webhook_id_webhooks"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_webhook_deliveries")),
    )  # fmt: skip
    op.create_index(op.f("ix_webhook_deliveries_tenant_id"), "webhook_deliveries", ["tenant_id"])
    op.create_index("ix_webhook_deliveries_due", "webhook_deliveries", ["webhook_id", "next_attempt_at"])
    op.create_index("ix_webhook_deliveries_expiry", "webhook_deliveries", ["webhook_id", "expires_at"])
    op.execute("ALTER TABLE webhook_deliveries ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE webhook_deliveries FORCE ROW LEVEL SECURITY")
    op.execute(
        "CREATE POLICY tenant_isolation ON webhook_deliveries "
        f"USING (tenant_id = {TENANT_EXPR}) WITH CHECK (tenant_id = {TENANT_EXPR})"
    )
    op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON webhook_deliveries TO {APP_ROLE}")

    op.execute(
        f"GRANT SELECT (webhook_id, next_attempt_at, created_at, expires_at) ON webhook_deliveries TO {AUTH_ROLE}"
    )
    op.execute(f"GRANT SELECT (id, tenant_id, enabled, retry_at, last_delivery_at) ON webhooks TO {AUTH_ROLE}")
    for table in ("webhook_deliveries", "webhooks"):
        op.execute(f"CREATE POLICY auth_lookup ON {table} FOR SELECT TO {AUTH_ROLE} USING (true)")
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
    op.execute("DROP POLICY IF EXISTS auth_lookup ON webhooks")
    op.execute(
        f"REVOKE SELECT (id, tenant_id, enabled, retry_at, last_delivery_at) ON webhooks FROM {AUTH_ROLE}"
    )
    op.drop_table("webhook_deliveries")
    op.drop_column("webhooks", "retry_at")
