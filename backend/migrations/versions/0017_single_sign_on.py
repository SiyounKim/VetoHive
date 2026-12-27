"""People sign in at their company's identity provider (RR-7, ADR-0023).

* ``sso_providers``: who signs a tenant's people in, and what is made of what it says about them.
* ``sso_issuer`` and ``sso_subject`` on users: who somebody is there. A user who only comes that way has no
  password, so ``password_hash`` can be empty.
* ``method`` and ``factor`` on sessions, ``mfa_challenge_method`` on users: how a session began, or is about to.
  All sessions that exist began with a password.

Revision ID: 0017
Revises: 0016
"""

from __future__ import annotations

import os
import re
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0017"
down_revision: str | None = "0016"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _identifier(name: str) -> str:
    """Role names are interpolated into DDL, so accept plain identifiers only."""
    if not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", name):
        raise ValueError(f"invalid database role name: {name!r}")
    return name


APP_ROLE = _identifier(os.environ.get("HONEYBEE_DB_APP_ROLE", "honeybee_app"))
TENANT_EXPR = "NULLIF(current_setting('app.tenant_id', true), '')::uuid"


def _in_every_tenant(table: str, change: str) -> None:
    """Row-level security holds for the owner of the tables as well, who would change nothing here."""
    op.execute(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY")
    op.execute(change)
    op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")


def upgrade() -> None:
    op.create_table(
        "sso_providers",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("tenant_id", sa.UUID(), nullable=False),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("issuer", sa.String(512), nullable=False),
        sa.Column("client_id", sa.String(512), nullable=False),
        sa.Column("client_secret_enc", sa.Text(), nullable=False),
        sa.Column("authorization_endpoint", sa.String(2048), nullable=False),
        sa.Column("token_endpoint", sa.String(2048), nullable=False),
        sa.Column("jwks_url", sa.String(2048), nullable=False),
        sa.Column("client_authentication", sa.String(32), nullable=False),
        sa.Column("scopes", postgresql.ARRAY(sa.Text()), nullable=False),
        sa.Column("email_domains", postgresql.ARRAY(sa.Text()), nullable=False),
        sa.Column("required_claims", postgresql.JSONB(), nullable=False),
        sa.Column("role_claim", sa.String(200), nullable=True),
        sa.Column("roles", postgresql.JSONB(), nullable=False),
        sa.Column("create_users", sa.Boolean(), nullable=False),
        sa.Column("asks_second_factor", sa.Boolean(), nullable=False),
        sa.Column("passwords_allowed", sa.Boolean(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_by", sa.String(128), nullable=False),
        sa.CheckConstraint(
            "client_authentication IN ('client_secret_basic', 'client_secret_post')",
            name=op.f("ck_sso_providers_client_authentication"),
        ),
        sa.CheckConstraint("enabled OR passwords_allowed", name=op.f("ck_sso_providers_a_way_in")),
        sa.CheckConstraint(
            "role_claim IS NOT NULL OR NOT create_users", name=op.f("ck_sso_providers_roles_of_new_users")
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"], ["tenants.id"], name=op.f("fk_sso_providers_tenant_id_tenants"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_sso_providers")),
        sa.UniqueConstraint("tenant_id", name="uq_sso_providers_tenant"),
    )
    op.create_index(op.f("ix_sso_providers_tenant_id"), "sso_providers", ["tenant_id"])
    op.execute("ALTER TABLE sso_providers ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE sso_providers FORCE ROW LEVEL SECURITY")
    op.execute(
        "CREATE POLICY tenant_isolation ON sso_providers "
        f"USING (tenant_id = {TENANT_EXPR}) WITH CHECK (tenant_id = {TENANT_EXPR})"
    )
    # No DELETE: a provider is switched off, or replaced.
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON sso_providers TO {APP_ROLE}")

    op.alter_column("users", "password_hash", existing_type=sa.Text(), nullable=True)
    op.add_column("users", sa.Column("mfa_challenge_method", sa.String(16), nullable=True))
    op.add_column("users", sa.Column("sso_issuer", sa.String(512), nullable=True))
    op.add_column("users", sa.Column("sso_subject", sa.String(512), nullable=True))
    op.create_check_constraint(
        op.f("ck_users_sso_identity"), "users", "(sso_issuer IS NULL) = (sso_subject IS NULL)"
    )
    op.create_unique_constraint("uq_users_sso_identity", "users", ["tenant_id", "sso_issuer", "sso_subject"])

    op.add_column(
        "user_sessions",
        sa.Column("method", sa.String(16), server_default=sa.text("'password'"), nullable=False),
    )
    op.add_column("user_sessions", sa.Column("factor", sa.String(16), nullable=True))
    op.create_check_constraint(
        op.f("ck_user_sessions_method"), "user_sessions", "method IN ('password', 'sso')"
    )
    # Until now there has been one second factor.
    _in_every_tenant("user_sessions", "UPDATE user_sessions SET factor = 'totp' WHERE mfa_verified")


def downgrade() -> None:
    # Whoever came through the provider signs in again, if they have a password.
    _in_every_tenant(
        "user_sessions",
        "UPDATE user_sessions SET revoked_at = now() WHERE method = 'sso' AND revoked_at IS NULL",
    )
    op.drop_column("user_sessions", "factor")
    op.drop_constraint(op.f("ck_user_sessions_method"), "user_sessions")
    op.drop_column("user_sessions", "method")
    op.drop_constraint("uq_users_sso_identity", "users")
    op.drop_constraint(op.f("ck_users_sso_identity"), "users")
    for column in ("sso_subject", "sso_issuer", "mfa_challenge_method"):
        op.drop_column("users", column)
    # No password has this hash.
    _in_every_tenant("users", "UPDATE users SET password_hash = '!' WHERE password_hash IS NULL")
    op.alter_column("users", "password_hash", existing_type=sa.Text(), nullable=False)
    op.drop_table("sso_providers")
