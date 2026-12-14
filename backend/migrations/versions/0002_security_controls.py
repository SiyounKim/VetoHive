"""Security controls: row-level security, least-privilege grants, auth lookup functions.

Revision ID: 0002
Revises: 0001

See ADR-0003 (tenant isolation) and ADR-0005 (append-only audit log).

* Every tenant-scoped table gets ``ENABLE`` + ``FORCE ROW LEVEL SECURITY`` and a
  ``tenant_isolation`` policy keyed on the transaction-local ``app.tenant_id`` setting.
  ``NULLIF(..., '')`` matters: once a custom setting has been used in a session,
  ``current_setting(name, true)`` returns '' (not NULL) outside the transaction that set it.
* The runtime role (``honeybee_app``) owns nothing, cannot UPDATE/DELETE the audit log, and
  cannot create or delete tenants.
* Pre-authentication lookups (credential -> tenant) go through three ``SECURITY DEFINER``
  functions owned by the NOLOGIN ``honeybee_auth`` role. That role has column-level SELECT on
  exactly the columns needed, and the functions return only a tenant id. All further reads
  happen under RLS.
"""

from __future__ import annotations

import os
import re
from collections.abc import Sequence

from alembic import op

revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _identifier(name: str) -> str:
    """Role names are interpolated into DDL, so accept plain identifiers only."""
    if not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", name):
        raise ValueError(f"invalid database role name: {name!r}")
    return name


APP_ROLE = _identifier(os.environ.get("HONEYBEE_DB_APP_ROLE", "honeybee_app"))
AUTH_ROLE = _identifier(os.environ.get("HONEYBEE_DB_AUTH_ROLE", "honeybee_auth"))

TENANT_SCOPED = (
    "users",
    "user_sessions",
    "agents",
    "agent_api_keys",
    "agent_grants",
    "tools",
    "policy_versions",
    "agent_sessions",
    "tool_calls",
    "approvals",
    "security_events",
    "incidents",
    "incident_timeline",
    "response_actions",
    "audit_log",
    "audit_chain_heads",
    "webhooks",
    "usage_daily",
    "llm_requests",
    "deception_assets",
)

TENANT_EXPR = "NULLIF(current_setting('app.tenant_id', true), '')::uuid"


def _require_roles() -> None:
    # Role names are validated identifiers (see _identifier), so interpolation is safe here.
    check = f"""
        DO $$
        BEGIN
          IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{APP_ROLE}') THEN
            RAISE EXCEPTION 'database role {APP_ROLE} must be provisioned before migrating '
                            '(see deploy/postgres/init/01-roles.sh)';
          END IF;
          IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{AUTH_ROLE}') THEN
            RAISE EXCEPTION 'database role {AUTH_ROLE} must be provisioned before migrating';
          END IF;
        END $$;
    """  # noqa: S608
    op.execute(check)


def upgrade() -> None:
    _require_roles()

    # ---- Row-level security ------------------------------------------------------------
    op.execute("ALTER TABLE tenants ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE tenants FORCE ROW LEVEL SECURITY")
    op.execute(
        "CREATE POLICY tenant_isolation ON tenants "
        f"USING (id = {TENANT_EXPR}) WITH CHECK (id = {TENANT_EXPR})"
    )
    for table in TENANT_SCOPED:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY tenant_isolation ON {table} "
            f"USING (tenant_id = {TENANT_EXPR}) WITH CHECK (tenant_id = {TENANT_EXPR})"
        )

    # ---- Runtime role privileges ---------------------------------------------------------
    op.execute(f"GRANT USAGE ON SCHEMA public TO {APP_ROLE}, {AUTH_ROLE}")
    tables = ", ".join(TENANT_SCOPED)
    op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON {tables} TO {APP_ROLE}")
    # Append-only audit log, enforced by the database rather than application code.
    op.execute(f"REVOKE UPDATE, DELETE, TRUNCATE ON audit_log FROM {APP_ROLE}")
    # Tenants are created and removed by the platform (owner role / CLI), not by the app role.
    op.execute(f"GRANT SELECT, UPDATE ON tenants TO {APP_ROLE}")
    op.execute(f"GRANT SELECT ON alembic_version TO {APP_ROLE}")
    op.execute(f"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {APP_ROLE}")

    # ---- Authentication lookups (credential -> tenant id only) ---------------------------
    op.execute(f"GRANT SELECT (id, slug, status) ON tenants TO {AUTH_ROLE}")
    op.execute(f"GRANT SELECT (key_id, tenant_id) ON agent_api_keys TO {AUTH_ROLE}")
    op.execute(f"GRANT SELECT (token_hash, tenant_id) ON user_sessions TO {AUTH_ROLE}")
    for table in ("tenants", "agent_api_keys", "user_sessions"):
        op.execute(f"CREATE POLICY auth_lookup ON {table} FOR SELECT TO {AUTH_ROLE} USING (true)")

    # The functions live in a dedicated schema owned by the auth role, so that role never
    # needs CREATE on ``public``.
    op.execute(f"CREATE SCHEMA hb_auth AUTHORIZATION {AUTH_ROLE}")
    op.execute("REVOKE ALL ON SCHEMA hb_auth FROM PUBLIC")
    op.execute(f"GRANT USAGE ON SCHEMA hb_auth TO {APP_ROLE}")
    functions = {
        "hb_auth.resolve_api_key(p_key_id text)": (
            "SELECT k.tenant_id FROM public.agent_api_keys k WHERE k.key_id = p_key_id"
        ),
        "hb_auth.resolve_session(p_token_hash text)": (
            "SELECT s.tenant_id FROM public.user_sessions s WHERE s.token_hash = p_token_hash"
        ),
        "hb_auth.resolve_tenant(p_slug text)": (
            "SELECT t.id FROM public.tenants t WHERE t.slug = lower(p_slug) AND t.status = 'active'"
        ),
    }
    for signature, body in functions.items():
        op.execute(
            f"""
            CREATE FUNCTION {signature} RETURNS uuid
            LANGUAGE sql STABLE SECURITY DEFINER
            SET search_path = pg_catalog, pg_temp
            AS $$ {body} $$
            """
        )
        op.execute(f"ALTER FUNCTION {signature} OWNER TO {AUTH_ROLE}")
        op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM PUBLIC")
        op.execute(f"GRANT EXECUTE ON FUNCTION {signature} TO {APP_ROLE}")


def downgrade() -> None:
    op.execute("DROP SCHEMA IF EXISTS hb_auth CASCADE")
    for table in ("tenants", "agent_api_keys", "user_sessions"):
        op.execute(f"DROP POLICY IF EXISTS auth_lookup ON {table}")
    for table in ("tenants", *TENANT_SCOPED):
        op.execute(f"DROP POLICY IF EXISTS tenant_isolation ON {table}")
        op.execute(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY")
    op.execute(f"REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {APP_ROLE}, {AUTH_ROLE}")
