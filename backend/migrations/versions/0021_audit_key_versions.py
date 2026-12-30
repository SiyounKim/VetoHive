"""Which version of the audit key each tenant's trail is under, and that all are verified (ADR-0029).

``audit_chain_heads.key_version`` says it, and only the owner of the schema can change it (``honeybee
rotate-audit-key``). The database refuses an entry under any other version: a process that has been forgotten,
or an older version of Honeybee, which knows one key only, cannot go on writing with a key that has been
replaced. It can record nothing, so it does nothing.

The application role keeps what it needs of ``audit_chain_heads``: to move the end of a trail forward. It
could delete that row as well, which it has never done.

``maintenance_runs`` takes a third job: every trail has been verified, and so many were not whole.

Revision ID: 0021
Revises: 0020
"""

from __future__ import annotations

import os
import re
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0021"
down_revision: str | None = "0020"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APP_ROLE = os.environ.get("HONEYBEE_DB_APP_ROLE", "honeybee_app")
if not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", APP_ROLE):
    raise ValueError(f"invalid database role name: {APP_ROLE!r}")


def upgrade() -> None:
    op.add_column(
        "audit_chain_heads",
        sa.Column("key_version", sa.Integer(), server_default=sa.text("1"), nullable=False),
    )
    op.execute(f"REVOKE UPDATE, DELETE ON audit_chain_heads FROM {APP_ROLE}")
    op.execute(f"GRANT UPDATE (tenant_id, last_seq, last_mac, updated_at) ON audit_chain_heads TO {APP_ROLE}")
    # Runs as whoever inserts, and so within that tenant.
    op.execute(
        """
        CREATE FUNCTION public.honeybee_audit_key_in_use() RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, pg_temp
        AS $$
        DECLARE
            in_use integer;
        BEGIN
            SELECT h.key_version INTO in_use FROM public.audit_chain_heads h WHERE h.tenant_id = NEW.tenant_id;
            IF NEW.key_version IS DISTINCT FROM in_use THEN
                RAISE EXCEPTION 'this audit trail is under version % of the audit key, and not under version %',
                    in_use, NEW.key_version;
            END IF;
            RETURN NEW;
        END
        $$
        """
    )
    op.execute("REVOKE ALL ON FUNCTION public.honeybee_audit_key_in_use() FROM PUBLIC")
    op.execute(
        "CREATE TRIGGER audit_log_key_in_use BEFORE INSERT ON audit_log "
        "FOR EACH ROW EXECUTE FUNCTION public.honeybee_audit_key_in_use()"
    )
    op.drop_constraint(op.f("ck_maintenance_runs_task"), "maintenance_runs", type_="check")
    op.create_check_constraint(
        op.f("ck_maintenance_runs_task"), "maintenance_runs", "task IN ('backup', 'prune', 'audit')"
    )


def downgrade() -> None:
    op.execute("DELETE FROM maintenance_runs WHERE task = 'audit'")
    op.drop_constraint(op.f("ck_maintenance_runs_task"), "maintenance_runs", type_="check")
    op.create_check_constraint(
        op.f("ck_maintenance_runs_task"), "maintenance_runs", "task IN ('backup', 'prune')"
    )
    op.execute("DROP TRIGGER IF EXISTS audit_log_key_in_use ON audit_log")
    op.execute("DROP FUNCTION IF EXISTS public.honeybee_audit_key_in_use()")
    op.execute(f"GRANT UPDATE, DELETE ON audit_chain_heads TO {APP_ROLE}")
    op.drop_column("audit_chain_heads", "key_version")
