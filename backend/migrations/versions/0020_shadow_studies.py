"""Shadow evaluations, and organizations that do nothing else (ADR-0028).

``shadow_studies`` holds what the ready-made policy would have decided on refunds of the past. Its lines are
numbers in the company's own file: no name of a payment or a customer is in it. The application role can add
and delete rows, and cannot change one. They are kept for ``tenant_retention.shadow_days``.

``tenants.status`` can be ``evaluation``: people sign in, agents do not, and nothing can be connected
(``honeybee.auth.rbac.EVALUATION``). The application role can no longer change the status of an organization, nor
its name in web addresses or its plan. It never did; now a compromised API could not, either. ``honeybee
activate-tenant`` does it, as the owner of the schema.

Revision ID: 0020
Revises: 0019
"""

from __future__ import annotations

import os
import re
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0020"
down_revision: str | None = "0019"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APP_ROLE = os.environ.get("HONEYBEE_DB_APP_ROLE", "honeybee_app")
if not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", APP_ROLE):
    raise ValueError(f"invalid database role name: {APP_ROLE!r}")

TENANT_EXPR = "NULLIF(current_setting('app.tenant_id', true), '')::uuid"
# All that the application has ever changed of an organization, and what could be next to it.
CHANGEABLE = (
    "name, kill_switch, kill_switch_reason, kill_switch_changed_at, settings, delegation_secret_enc, "
    "mfa_required, static_keys_allowed, updated_at"
)


def _statuses(allowed: tuple[str, ...], *, sign_in: tuple[str, ...]) -> None:
    op.drop_constraint(op.f("ck_tenants_status"), "tenants", type_="check")
    op.create_check_constraint(
        op.f("ck_tenants_status"), "tenants", f"status IN ({', '.join(f"'{s}'" for s in allowed)})"
    )
    # Replaced, so its owner and who may call it stay as they are.
    op.execute(
        f"""
        CREATE OR REPLACE FUNCTION hb_auth.resolve_tenant(p_slug text) RETURNS uuid
        LANGUAGE sql STABLE SECURITY DEFINER
        SET search_path = pg_catalog, pg_temp
        AS $$
          SELECT t.id FROM public.tenants t
          WHERE t.slug = lower(p_slug) AND t.status IN ({", ".join(f"'{s}'" for s in sign_in)})
        $$
        """  # noqa: S608
    )


def upgrade() -> None:
    op.create_table(
        "shadow_studies",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("tenant_id", sa.UUID(), nullable=False),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("created_by", sa.String(128), nullable=False),
        sa.Column("study", postgresql.JSONB(), nullable=False),
        sa.Column("report", postgresql.JSONB(), nullable=False),
        sa.Column("lines", postgresql.JSONB(), nullable=False),
        sa.ForeignKeyConstraint(
            ["tenant_id"], ["tenants.id"], name=op.f("fk_shadow_studies_tenant_id_tenants"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_shadow_studies")),
    )
    op.create_index("ix_shadow_studies_tenant_created", "shadow_studies", ["tenant_id", "created_at"])
    op.execute("ALTER TABLE shadow_studies ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE shadow_studies FORCE ROW LEVEL SECURITY")
    op.execute(
        "CREATE POLICY tenant_isolation ON shadow_studies "
        f"USING (tenant_id = {TENANT_EXPR}) WITH CHECK (tenant_id = {TENANT_EXPR})"
    )
    op.execute(f"GRANT SELECT, INSERT, DELETE ON shadow_studies TO {APP_ROLE}")

    op.add_column(
        "tenant_retention",
        sa.Column("shadow_days", sa.Integer(), server_default=sa.text("30"), nullable=False),
    )
    op.create_check_constraint(
        op.f("ck_tenant_retention_shadow_days_range"), "tenant_retention", "shadow_days BETWEEN 1 AND 365"
    )

    _statuses(("active", "suspended", "evaluation"), sign_in=("active", "evaluation"))
    op.execute(f"REVOKE UPDATE ON tenants FROM {APP_ROLE}")
    op.execute(f"GRANT UPDATE ({CHANGEABLE}) ON tenants TO {APP_ROLE}")


def downgrade() -> None:
    op.execute(f"GRANT UPDATE ON tenants TO {APP_ROLE}")
    # What the older schema has no word for is shut, not opened. The owner is subject to FORCE as well, and an
    # UPDATE that sees no row says nothing.
    op.execute("ALTER TABLE tenants NO FORCE ROW LEVEL SECURITY")
    op.execute("UPDATE tenants SET status = 'suspended' WHERE status = 'evaluation'")
    op.execute("ALTER TABLE tenants FORCE ROW LEVEL SECURITY")
    _statuses(("active", "suspended"), sign_in=("active",))
    op.drop_column("tenant_retention", "shadow_days")
    op.drop_table("shadow_studies")
