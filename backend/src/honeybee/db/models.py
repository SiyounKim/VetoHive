"""SQLAlchemy ORM models.

Every table except ``tenants`` and ``maintenance_runs`` carries ``tenant_id`` and is protected by a
PostgreSQL row-level-security policy created with it (ADR-0003). ``tenants`` has such a policy on its own id;
``maintenance_runs`` is about the deployment and holds nothing of a tenant's. Status-like columns use CHECK
constraints instead of PostgreSQL enums to keep migrations simple.
"""

from __future__ import annotations

import uuid
from datetime import UTC, date, datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    Float,
    ForeignKey,
    Identity,
    Index,
    Integer,
    MetaData,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
    false,
    func,
    text,
    true,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

NAMING_CONVENTION = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


def _utcnow() -> datetime:
    """Python-side ``onupdate``: the new value is known after a flush.

    A SQL ``now()`` default leaves the attribute expired after the UPDATE, and reading it once the
    session has closed fails. Code that has the injected clock sets ``updated_at`` itself; this only
    fills the column when it did not (or set it to its current value).
    """
    return datetime.now(UTC)


class Base(DeclarativeBase):
    metadata = MetaData(naming_convention=NAMING_CONVENTION)
    type_annotation_map = {  # noqa: RUF012 - SQLAlchemy class-level configuration
        dict[str, Any]: JSONB,
        list[str]: ARRAY(Text),
        uuid.UUID: UUID(as_uuid=True),
        datetime: DateTime(timezone=True),
    }


def _uuid_pk() -> Mapped[uuid.UUID]:
    return mapped_column(primary_key=True, default=uuid.uuid4)


def _tenant_fk() -> Mapped[uuid.UUID]:
    return mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)


def _created() -> Mapped[datetime]:
    return mapped_column(server_default=func.now())


def _check_in(column: str, values: tuple[str, ...], name: str) -> CheckConstraint:
    quoted = ", ".join(f"'{v}'" for v in values)
    return CheckConstraint(f"{column} IN ({quoted})", name=name)


SEVERITIES = ("info", "low", "medium", "high", "critical")
CLASSIFICATIONS = ("public", "internal", "confidential", "restricted")


# --------------------------------------------------------------------------------------
# Tenancy and identity
# --------------------------------------------------------------------------------------


class Tenant(Base):
    __tablename__ = "tenants"
    __table_args__ = (
        _check_in("status", ("active", "suspended", "evaluation"), "status"),
        CheckConstraint("slug ~ '^[a-z0-9][a-z0-9-]{1,62}$'", name="slug_format"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    slug: Mapped[str] = mapped_column(String(63), unique=True)
    name: Mapped[str] = mapped_column(String(200))
    status: Mapped[str] = mapped_column(String(16), default="active")
    kill_switch: Mapped[bool] = mapped_column(Boolean, default=False)
    kill_switch_reason: Mapped[str | None] = mapped_column(Text)
    kill_switch_changed_at: Mapped[datetime | None]
    plan: Mapped[str] = mapped_column(String(32), default="trial")
    settings: Mapped[dict[str, Any]] = mapped_column(default=dict)
    # AES-GCM encrypted HS256 secret for verifying user-context (delegation) tokens.
    delegation_secret_enc: Mapped[str | None] = mapped_column(Text)
    # Every dashboard session must pass a second factor (TOTP) before using the admin API.
    mfa_required: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    # Whether an agent may sign in with an API key and nothing else (ADR-0022).
    static_keys_allowed: Mapped[bool] = mapped_column(Boolean, default=True, server_default=true())
    created_at: Mapped[datetime] = _created()
    updated_at: Mapped[datetime] = mapped_column(server_default=func.now(), onupdate=_utcnow)


class User(Base):
    """Dashboard / admin API user (security team members)."""

    __tablename__ = "users"
    __table_args__ = (
        UniqueConstraint("tenant_id", "email", name="uq_users_tenant_email"),
        UniqueConstraint("tenant_id", "sso_issuer", "sso_subject", name="uq_users_sso_identity"),
        CheckConstraint("(sso_issuer IS NULL) = (sso_subject IS NULL)", name="sso_identity"),
        _check_in("status", ("active", "disabled"), "status"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = _tenant_fk()
    email: Mapped[str] = mapped_column(String(320))
    display_name: Mapped[str] = mapped_column(String(200))
    # None: this person signs in at the identity provider and has no password here (ADR-0023).
    password_hash: Mapped[str | None] = mapped_column(Text)
    # Someone else chose the password, whoever created the account or reset it, and so knows it. Its
    # owner has to choose another before the API lets them do anything else, and before it expires.
    password_change_required: Mapped[bool] = mapped_column(Boolean, default=True, server_default=true())
    password_expires_at: Mapped[datetime | None]
    roles: Mapped[list[str]] = mapped_column(default=list)
    status: Mapped[str] = mapped_column(String(16), default="active")
    # Optional link to the end-user subject used in delegation tokens (separation of duties).
    external_subject: Mapped[str | None] = mapped_column(String(256))
    failed_login_count: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None]
    last_login_at: Mapped[datetime | None]
    # Second factor (TOTP, ADR-0010). The secret is AES-GCM encrypted; set but not enabled while
    # the user is setting it up. The last accepted time step makes each code single-use.
    totp_secret_enc: Mapped[str | None] = mapped_column(Text)
    totp_enabled_at: Mapped[datetime | None]
    totp_last_step: Mapped[int | None] = mapped_column(BigInteger)
    # Between the first step (a correct password, or the identity provider) and the code: SHA-256 of the
    # one-time challenge, its expiry, and which first step it was.
    mfa_challenge_hash: Mapped[str | None] = mapped_column(String(64))
    mfa_challenge_expires_at: Mapped[datetime | None]
    mfa_challenge_method: Mapped[str | None] = mapped_column(String(16))
    # Who this is at the identity provider: the "iss" and "sub" of its ID tokens (ADR-0023).
    sso_issuer: Mapped[str | None] = mapped_column(String(512))
    sso_subject: Mapped[str | None] = mapped_column(String(512))
    created_at: Mapped[datetime] = _created()
    updated_at: Mapped[datetime] = mapped_column(server_default=func.now(), onupdate=_utcnow)


class UserSession(Base):
    __tablename__ = "user_sessions"
    __table_args__ = (_check_in("method", ("password", "sso"), "method"),)

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = _tenant_fk()
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    csrf_token_hash: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = _created()
    last_seen_at: Mapped[datetime] = mapped_column(server_default=func.now())
    expires_at: Mapped[datetime]
    revoked_at: Mapped[datetime | None]
    method: Mapped[str] = mapped_column(String(16), default="password", server_default="password")
    mfa_verified: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    factor: Mapped[str | None] = mapped_column(String(16))  # which second factor: "totp" or "provider"
    ip: Mapped[str | None] = mapped_column(String(64))
    user_agent: Mapped[str | None] = mapped_column(String(256))


class SsoProvider(Base):
    """Who signs a tenant's people in (OpenID Connect, ADR-0023). Whoever controls it can be every user who is
    connected with it."""

    __tablename__ = "sso_providers"
    __table_args__ = (
        UniqueConstraint("tenant_id", name="uq_sso_providers_tenant"),  # one address for its answers
        _check_in(
            "client_authentication", ("client_secret_basic", "client_secret_post"), "client_authentication"
        ),
        CheckConstraint("enabled OR passwords_allowed", name="a_way_in"),
        CheckConstraint("role_claim IS NOT NULL OR NOT create_users", name="roles_of_new_users"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = _tenant_fk()
    name: Mapped[str] = mapped_column(String(100))
    issuer: Mapped[str] = mapped_column(String(512))  # exactly the "iss" of its ID tokens
    client_id: Mapped[str] = mapped_column(String(512))
    client_secret_enc: Mapped[str] = mapped_column(Text)  # AES-GCM, bound to the tenant
    # What it said of itself when it was set up.
    authorization_endpoint: Mapped[str] = mapped_column(String(2048))
    token_endpoint: Mapped[str] = mapped_column(String(2048))
    jwks_url: Mapped[str] = mapped_column(String(2048))
    client_authentication: Mapped[str] = mapped_column(String(32))
    scopes: Mapped[list[str]] = mapped_column(default=list)  # besides openid, email and profile
    email_domains: Mapped[list[str]] = mapped_column(default=list)
    required_claims: Mapped[dict[str, Any]] = mapped_column(default=dict)
    role_claim: Mapped[str | None] = mapped_column(String(200))
    roles: Mapped[dict[str, Any]] = mapped_column(default=dict)  # value of the claim -> roles
    create_users: Mapped[bool] = mapped_column(Boolean, default=False)
    asks_second_factor: Mapped[bool] = mapped_column(Boolean, default=False)
    passwords_allowed: Mapped[bool] = mapped_column(Boolean, default=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = _created()
    updated_at: Mapped[datetime] = mapped_column(server_default=func.now(), onupdate=_utcnow)
    updated_by: Mapped[str] = mapped_column(String(128))


class Agent(Base):
    __tablename__ = "agents"
    __table_args__ = (
        UniqueConstraint("tenant_id", "slug", name="uq_agents_tenant_slug"),
        _check_in("status", ("active", "suspended", "decommissioned"), "status"),
        _check_in("environment", ("production", "staging", "development"), "environment"),
        CheckConstraint("slug ~ '^[a-z0-9][a-z0-9._-]{1,62}$'", name="slug_format"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = _tenant_fk()
    slug: Mapped[str] = mapped_column(String(63))
    name: Mapped[str] = mapped_column(String(200))
    description: Mapped[str] = mapped_column(Text, default="")
    owner_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    environment: Mapped[str] = mapped_column(String(16), default="production")
    status: Mapped[str] = mapped_column(String(16), default="active")
    status_reason: Mapped[str | None] = mapped_column(Text)
    status_changed_at: Mapped[datetime | None]
    status_changed_by: Mapped[str | None] = mapped_column(String(128))
    roles: Mapped[list[str]] = mapped_column(default=list)
    # Restricted mode: every side-effecting call needs approval (graduated response).
    restricted_mode: Mapped[bool] = mapped_column(Boolean, default=False)
    requires_user_context: Mapped[bool] = mapped_column(Boolean, default=False)
    # False: a stolen API key is of no use for this agent (ADR-0022). The tenant's switch counts as well.
    static_keys_allowed: Mapped[bool] = mapped_column(Boolean, default=True, server_default=true())
    labels: Mapped[dict[str, Any]] = mapped_column(default=dict)
    rate_limit_per_minute: Mapped[int | None] = mapped_column(Integer)
    daily_token_budget: Mapped[int | None] = mapped_column(Integer)
    created_at: Mapped[datetime] = _created()
    updated_at: Mapped[datetime] = mapped_column(server_default=func.now(), onupdate=_utcnow)


class AgentApiKey(Base):
    __tablename__ = "agent_api_keys"

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = _tenant_fk()
    agent_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("agents.id", ondelete="CASCADE"), index=True)
    key_id: Mapped[str] = mapped_column(String(32), unique=True)
    secret_hash: Mapped[str] = mapped_column(String(64))
    name: Mapped[str] = mapped_column(String(200), default="")
    scopes: Mapped[list[str]] = mapped_column(default=list)
    created_at: Mapped[datetime] = _created()
    created_by: Mapped[str | None] = mapped_column(String(128))
    expires_at: Mapped[datetime | None]
    revoked_at: Mapped[datetime | None]
    revoked_by: Mapped[str | None] = mapped_column(String(128))
    last_used_at: Mapped[datetime | None]
    # The client certificate that has to come with the key (honeybee.security.certificates).
    certificate: Mapped[str | None] = mapped_column(String(512))


class IdentityIssuer(Base):
    """Somebody whose signed tokens a tenant accepts from its agents: a Kubernetes cluster, a cloud, a SPIFFE
    trust domain (ADR-0022). Whoever controls it can be every agent that is registered with it."""

    __tablename__ = "identity_issuers"
    __table_args__ = (
        UniqueConstraint("tenant_id", "issuer", name="uq_identity_issuers_tenant_issuer"),
        CheckConstraint("(jwks_url IS NULL) <> (jwks IS NULL)", name="one_source_of_keys"),
        CheckConstraint("max_lifetime_minutes BETWEEN 1 AND 1440", name="lifetime"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = _tenant_fk()
    name: Mapped[str] = mapped_column(String(200))
    issuer: Mapped[str] = mapped_column(String(512))  # exactly the token's "iss"
    # Where its public keys are, or the keys themselves for an issuer that we cannot reach.
    jwks_url: Mapped[str | None] = mapped_column(String(2048))
    jwks: Mapped[dict[str, Any] | None] = mapped_column(JSONB(none_as_null=True))
    max_lifetime_minutes: Mapped[int] = mapped_column(Integer)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = _created()
    created_by: Mapped[str] = mapped_column(String(128))


class AgentWorkload(Base):
    """A workload that signs in as an agent with the tokens of its issuer, and stores no secret."""

    __tablename__ = "agent_workloads"
    __table_args__ = (
        Index(  # a workload is one agent at a time
            "uq_agent_workloads_issuer_subject",
            "issuer_id",
            "subject",
            unique=True,
            postgresql_where=text("revoked_at IS NULL"),
        ),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = _tenant_fk()
    agent_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("agents.id", ondelete="CASCADE"), index=True)
    issuer_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("identity_issuers.id", ondelete="CASCADE"))
    # Where records name the credential that a call came with, next to the key ids of API keys.
    workload_id: Mapped[str] = mapped_column(String(32), unique=True)
    subject: Mapped[str] = mapped_column(String(512))  # exactly the token's "sub"
    name: Mapped[str] = mapped_column(String(200), default="")
    scopes: Mapped[list[str]] = mapped_column(default=list)
    certificate: Mapped[str | None] = mapped_column(String(512))
    created_at: Mapped[datetime] = _created()
    created_by: Mapped[str] = mapped_column(String(128))
    revoked_at: Mapped[datetime | None]
    revoked_by: Mapped[str | None] = mapped_column(String(128))
    last_used_at: Mapped[datetime | None]


class AgentGrant(Base):
    """Time-limited, agent-specific capability (just-in-time access)."""

    __tablename__ = "agent_grants"

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = _tenant_fk()
    agent_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("agents.id", ondelete="CASCADE"), index=True)
    tools: Mapped[list[str]] = mapped_column()
    resources: Mapped[list[str]] = mapped_column(default=lambda: ["*"])
    reason: Mapped[str] = mapped_column(Text)
    granted_by: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = _created()
    expires_at: Mapped[datetime]
    revoked_at: Mapped[datetime | None]
    revoked_by: Mapped[str | None] = mapped_column(String(128))
    revoke_reason: Mapped[str | None] = mapped_column(Text)


# --------------------------------------------------------------------------------------
# Tools and policy
# --------------------------------------------------------------------------------------


class Tool(Base):
    __tablename__ = "tools"
    __table_args__ = (
        UniqueConstraint("tenant_id", "name", name="uq_tools_tenant_name"),
        _check_in("side_effect", ("none", "read", "write", "irreversible"), "side_effect"),
        _check_in("data_classification", CLASSIFICATIONS, "data_classification"),
        _check_in("execution_mode", ("execute", "authorize_only"), "execution_mode"),
        CheckConstraint("name ~ '^[a-z][a-z0-9_]*(\\.[a-z][a-z0-9_]*)*$'", name="name_format"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = _tenant_fk()
    name: Mapped[str] = mapped_column(String(128))
    description: Mapped[str] = mapped_column(Text, default="")
    input_schema: Mapped[dict[str, Any]] = mapped_column()
    side_effect: Mapped[str] = mapped_column(String(16))
    data_classification: Mapped[str] = mapped_column(String(16), default="confidential")
    egress: Mapped[bool] = mapped_column(Boolean, default=False)
    ingests_untrusted: Mapped[bool] = mapped_column(Boolean, default=False)
    category: Mapped[str] = mapped_column(String(32), default="general")
    required_user_permission: Mapped[str | None] = mapped_column(String(128))
    resource_template: Mapped[str | None] = mapped_column(String(256))
    execution_mode: Mapped[str] = mapped_column(String(16), default="execute")
    connector: Mapped[dict[str, Any]] = mapped_column(default=dict)
    egress_allowed_domains: Mapped[list[str]] = mapped_column(default=list)
    # Never the same operation twice by mistake (honeybee.gateway.duplicates).
    requires_idempotency_key: Mapped[bool] = mapped_column(Boolean, default=False)
    duplicate_protection: Mapped[bool] = mapped_column(Boolean, default=True)
    identity_arguments: Mapped[list[str]] = mapped_column(default=list)
    # What the customer's records say about a call, looked up before each decision (honeybee.gateway.trusted).
    facts: Mapped[dict[str, Any]] = mapped_column(default=dict)
    # What it writes is trusted or followed later: standing instructions, configuration, permissions.
    privileged: Mapped[bool] = mapped_column(Boolean, default=False)
    # A memory store that keeps the gateway's labels with its entries (honeybee.gateway.provenance).
    memory: Mapped[dict[str, Any]] = mapped_column(default=dict)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    is_decoy: Mapped[bool] = mapped_column(Boolean, default=False)
    definition_hash: Mapped[str] = mapped_column(String(64))
    version: Mapped[int] = mapped_column(Integer, default=1)
    description_findings: Mapped[dict[str, Any]] = mapped_column(default=dict)
    created_at: Mapped[datetime] = _created()
    updated_at: Mapped[datetime] = mapped_column(server_default=func.now(), onupdate=_utcnow)


class ConnectorSecret(Base):
    """Credential the gateway uses to call a protected resource (credential brokering, ADR-0002).

    Stored AES-256-GCM encrypted with the tenant and secret name bound as associated data.
    Agents never receive it; the admin API never returns it after creation. ``hosts``: where it may be
    sent. Empty: to any host that a tool's connector or records name.
    """

    __tablename__ = "connector_secrets"
    __table_args__ = (
        UniqueConstraint("tenant_id", "name", name="uq_connector_secrets_tenant_name"),
        CheckConstraint("name ~ '^[a-z0-9][a-z0-9_.-]{0,62}$'", name="name_format"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = _tenant_fk()
    name: Mapped[str] = mapped_column(String(63))
    secret_enc: Mapped[str] = mapped_column(Text)
    hint: Mapped[str] = mapped_column(String(16), default="")
    hosts: Mapped[list[str]] = mapped_column(default=list)
    created_by: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = _created()
    rotated_at: Mapped[datetime | None]


class PolicyVersion(Base):
    __tablename__ = "policy_versions"
    __table_args__ = (
        UniqueConstraint("tenant_id", "version", name="uq_policy_versions_tenant_version"),
        _check_in("status", ("draft", "active", "archived"), "status"),
        Index(
            "uq_policy_versions_one_active",
            "tenant_id",
            unique=True,
            postgresql_where=text("status = 'active'"),
        ),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = _tenant_fk()
    version: Mapped[int] = mapped_column(Integer)
    document: Mapped[dict[str, Any]] = mapped_column()
    document_hash: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(16), default="draft")
    comment: Mapped[str] = mapped_column(Text, default="")
    created_by: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = _created()
    activated_by: Mapped[str | None] = mapped_column(String(128))
    activated_at: Mapped[datetime | None]


# --------------------------------------------------------------------------------------
# Gateway runtime state
# --------------------------------------------------------------------------------------


class AgentSession(Base):
    """Per-session information-flow labels (ADR-0006). Labels only ever grow. What counts for a call
    can be more: see :class:`AgentExposure`. ``resources`` names whose data the session has read, each
    with its highest classification (ADR-0015)."""

    __tablename__ = "agent_sessions"
    __table_args__ = (
        UniqueConstraint("tenant_id", "agent_id", "external_id", name="uq_agent_sessions_external"),
        _check_in("max_classification", CLASSIFICATIONS, "max_classification"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = _tenant_fk()
    agent_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("agents.id", ondelete="CASCADE"), index=True)
    external_id: Mapped[str] = mapped_column(String(128))
    labels: Mapped[list[str]] = mapped_column(default=list)
    max_classification: Mapped[str] = mapped_column(String(16), default="public")
    resources: Mapped[dict[str, Any]] = mapped_column(default=dict)
    tool_call_count: Mapped[int] = mapped_column(Integer, default=0)
    denied_count: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = _created()
    last_seen_at: Mapped[datetime] = mapped_column(server_default=func.now())


class AgentExposure(Base):
    """When an agent, in any of its sessions, last took in untrusted content or read classified data
    (ADR-0006): what its other sessions count for ``label_carryover_minutes``. Times are rounded up
    to the minute, and never go back."""

    __tablename__ = "agent_exposures"

    agent_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("agents.id", ondelete="CASCADE"), primary_key=True)
    tenant_id: Mapped[uuid.UUID] = _tenant_fk()
    untrusted_content_at: Mapped[datetime | None]
    injection_observed_at: Mapped[datetime | None]
    internal_read_at: Mapped[datetime | None]
    confidential_read_at: Mapped[datetime | None]
    restricted_read_at: Mapped[datetime | None]


class ToolCall(Base):
    """Decision log: one row per gateway tool-call request. Arguments are stored redacted."""

    __tablename__ = "tool_calls"
    __table_args__ = (
        _check_in("decision", ("allow", "deny", "require_approval"), "decision"),
        _check_in(
            "status",
            (
                "denied",
                "pending_approval",
                "executing",
                "executed",
                "failed",
                "authorized",
                "rejected",
                "unknown",
            ),
            "status",
        ),
        Index("ix_tool_calls_tenant_created", "tenant_id", "created_at"),
        Index("ix_tool_calls_agent_created", "agent_id", "created_at"),
        Index("ix_tool_calls_agent_tool", "agent_id", "tool_name"),
        # One call let through per agent and idempotency key: a retry never reaches the resource twice.
        Index(
            "uq_tool_calls_agent_idempotency_key",
            "agent_id",
            "idempotency_key_sha256",
            unique=True,
            postgresql_where=text("idempotency_key_sha256 IS NOT NULL"),
        ),
        # What the job in ``honeybee.gateway.outcomes`` looks through: calls without an outcome yet,
        # and calls of unknown outcome that it is due to ask the resource about.
        Index("ix_tool_calls_executing", "created_at", postgresql_where=text("status = 'executing'")),
        Index("ix_tool_calls_lookup", "next_lookup_at", postgresql_where=text("status = 'unknown'")),
        # Earlier calls of the same operation; and at most one of them may be without a known outcome.
        Index(
            "ix_tool_calls_effect",
            "tenant_id",
            "effect_sha256",
            postgresql_where=text("effect_sha256 IS NOT NULL"),
        ),
        Index(
            "uq_tool_calls_open_operation",
            "tenant_id",
            "effect_sha256",
            unique=True,
            postgresql_where=text("status IN ('executing', 'unknown') AND effect_sha256 IS NOT NULL"),
        ),
        # Nor may two calls be under way that change something of the same payment, whichever tools they use.
        Index(
            "uq_tool_calls_open_subject",
            "tenant_id",
            "subject_sha256",
            unique=True,
            postgresql_where=text("status IN ('executing', 'unknown') AND subject_sha256 IS NOT NULL"),
        ),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    seq: Mapped[int] = mapped_column(BigInteger, Identity(), unique=True)
    tenant_id: Mapped[uuid.UUID] = _tenant_fk()
    agent_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("agents.id", ondelete="CASCADE"))
    session_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("agent_sessions.id", ondelete="SET NULL"))
    api_key_id: Mapped[str | None] = mapped_column(String(32))
    user_subject: Mapped[str | None] = mapped_column(String(256))
    user_roles: Mapped[list[str]] = mapped_column(default=list)
    tool_name: Mapped[str] = mapped_column(String(128))
    tool_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("tools.id", ondelete="SET NULL"))
    operation_hash: Mapped[str] = mapped_column(String(64), index=True)
    args_redacted: Mapped[dict[str, Any]] = mapped_column(default=dict)
    args_sha256: Mapped[str] = mapped_column(String(64))
    resource: Mapped[str | None] = mapped_column(String(512))
    decision: Mapped[str] = mapped_column(String(20))
    reason_codes: Mapped[list[str]] = mapped_column(default=list)
    decision_detail: Mapped[dict[str, Any]] = mapped_column(default=dict)
    policy_version: Mapped[int | None] = mapped_column(Integer)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0)
    risk_level: Mapped[str] = mapped_column(String(16), default="info")
    findings_count: Mapped[int] = mapped_column(Integer, default=0)
    approval_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    status: Mapped[str] = mapped_column(String(20))
    error_code: Mapped[str | None] = mapped_column(String(64))
    # The HTTP status of the resource's answer (HTTP connectors only).
    upstream_status: Mapped[int | None] = mapped_column(SmallInteger)
    # Digest of the key the agent sent; only on calls let through (see the unique index above).
    idempotency_key_sha256: Mapped[str | None] = mapped_column(String(64))
    # The operation, whoever asks for it: digest of the tool and its identifying arguments. Only for
    # tools that can change something and have duplicate protection (honeybee.gateway.duplicates).
    effect_sha256: Mapped[str | None] = mapped_column(String(64))
    # The payment that the call can change something of, by the name that its provider has for it. Only for
    # tools that name the payment's record.
    subject_sha256: Mapped[str | None] = mapped_column(String(64))
    output_sha256: Mapped[str | None] = mapped_column(String(64))
    output_findings_count: Mapped[int] = mapped_column(Integer, default=0)
    output_quarantined: Mapped[bool] = mapped_column(Boolean, default=False)
    gateway_latency_ms: Mapped[float | None] = mapped_column(Float)
    upstream_latency_ms: Mapped[float | None] = mapped_column(Float)
    created_at: Mapped[datetime] = _created()
    completed_at: Mapped[datetime | None]
    # A call of unknown outcome was compared with the resource's own records (RR-25): by the gateway,
    # which asks the resource a few times when the tool says how, or by an operator.
    lookup_attempts: Mapped[int] = mapped_column(SmallInteger, default=0)
    next_lookup_at: Mapped[datetime | None]
    reconciled_at: Mapped[datetime | None]
    reconciled_by: Mapped[str | None] = mapped_column(String(320))  # e-mail address, or system:lookup
    reconciliation_note: Mapped[str | None] = mapped_column(Text)


class Approval(Base):
    __tablename__ = "approvals"
    __table_args__ = (
        _check_in(
            "status",
            ("pending", "approved", "denied", "expired", "consumed", "cancelled"),
            "status",
        ),
        CheckConstraint("approvers_required BETWEEN 1 AND 5", name="approvers_required"),
        Index("ix_approvals_tenant_status", "tenant_id", "status"),
        Index("ix_approvals_operation", "tenant_id", "operation_hash"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = _tenant_fk()
    agent_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("agents.id", ondelete="CASCADE"), index=True)
    tool_call_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("tool_calls.id", ondelete="SET NULL"))
    session_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    operation_hash: Mapped[str] = mapped_column(String(64))
    tool_name: Mapped[str] = mapped_column(String(128))
    args_redacted: Mapped[dict[str, Any]] = mapped_column(default=dict)
    resource: Mapped[str | None] = mapped_column(String(512))
    user_subject: Mapped[str | None] = mapped_column(String(256))
    reasons: Mapped[dict[str, Any]] = mapped_column(default=dict)
    risk: Mapped[dict[str, Any]] = mapped_column(default=dict)
    justification: Mapped[str | None] = mapped_column(Text)  # agent-provided: UNTRUSTED
    # The trusted records the approvers are shown, and their digest: the approval holds for these only.
    facts: Mapped[dict[str, Any]] = mapped_column(default=dict)
    facts_sha256: Mapped[str | None] = mapped_column(String(64))
    approvers_required: Mapped[int] = mapped_column(SmallInteger, default=1)  # different people
    status: Mapped[str] = mapped_column(String(16), default="pending")
    requested_at: Mapped[datetime] = _created()
    expires_at: Mapped[datetime]
    decided_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    decided_by_email: Mapped[str | None] = mapped_column(String(320))
    decided_at: Mapped[datetime | None]
    decision_note: Mapped[str | None] = mapped_column(Text)
    execute_before: Mapped[datetime | None]
    consumed_at: Mapped[datetime | None]
    consumed_by_tool_call_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))


class ApprovalDecision(Base):
    """What one person decided about an approval. The primary key lets each person decide once, so
    ``approvers_required`` counts different people whatever the application does. The user is no foreign
    key: the decision stays on record when the user is deleted."""

    __tablename__ = "approval_decisions"
    __table_args__ = (_check_in("decision", ("approved", "denied"), "decision"),)

    approval_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("approvals.id", ondelete="CASCADE"), primary_key=True
    )
    user_id: Mapped[uuid.UUID] = mapped_column(primary_key=True)
    tenant_id: Mapped[uuid.UUID] = _tenant_fk()
    user_email: Mapped[str] = mapped_column(String(320))
    decision: Mapped[str] = mapped_column(String(16))
    note: Mapped[str | None] = mapped_column(Text)
    decided_at: Mapped[datetime]


# --------------------------------------------------------------------------------------
# Events, incidents, response
# --------------------------------------------------------------------------------------


class SecurityEvent(Base):
    __tablename__ = "security_events"
    __table_args__ = (
        _check_in("severity", SEVERITIES, "severity"),
        _check_in("status", ("new", "acknowledged", "resolved", "false_positive"), "status"),
        Index("ix_security_events_tenant_time", "tenant_id", "occurred_at"),
        Index("ix_security_events_tenant_cursor", "tenant_id", "id"),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    event_uid: Mapped[uuid.UUID] = mapped_column(default=uuid.uuid4, unique=True)
    tenant_id: Mapped[uuid.UUID] = _tenant_fk()
    occurred_at: Mapped[datetime] = mapped_column(server_default=func.now())
    event_type: Mapped[str] = mapped_column(String(32))
    category: Mapped[str] = mapped_column(String(48))
    severity: Mapped[str] = mapped_column(String(16))
    confidence: Mapped[float | None] = mapped_column(Float)
    title: Mapped[str] = mapped_column(String(300))
    description: Mapped[str] = mapped_column(Text, default="")
    agent_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("agents.id", ondelete="SET NULL"), index=True
    )
    session_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    tool_call_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    user_subject: Mapped[str | None] = mapped_column(String(256))
    detector: Mapped[str | None] = mapped_column(String(64))
    evidence: Mapped[dict[str, Any]] = mapped_column(default=dict)
    recommended_action: Mapped[str | None] = mapped_column(String(32))
    action_taken: Mapped[str | None] = mapped_column(String(32))
    atlas_techniques: Mapped[list[str]] = mapped_column(default=list)
    owasp_categories: Mapped[list[str]] = mapped_column(default=list)
    incident_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), index=True)
    status: Mapped[str] = mapped_column(String(20), default="new")


class EventOutbox(Base):
    """A committed security event that not every consumer has handled yet (RR-11, ADR-0007).

    Rows are written by a trigger on ``security_events`` (migration 0008), in the same
    transaction as the event, never by application code. ``honeybee.outbox`` deletes a row once
    every consumer has handled its event and delivers the rest again, with backoff.
    """

    __tablename__ = "event_outbox"

    event_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("security_events.id", ondelete="CASCADE"), primary_key=True
    )
    tenant_id: Mapped[uuid.UUID] = _tenant_fk()
    done: Mapped[list[str]] = mapped_column(server_default=text("'{}'"))  # consumers that handled it
    attempts: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    # The trigger makes it due 30 s after the insert, so the delivery right after commit can
    # finish first; after a failure, 30 s doubled per attempt, at most 15 minutes.
    next_attempt_at: Mapped[datetime] = mapped_column(
        server_default=text("now() + interval '30 seconds'"), index=True
    )
    created_at: Mapped[datetime] = _created()
    last_error: Mapped[str | None] = mapped_column(String(200))  # consumer names and exception types


class Incident(Base):
    __tablename__ = "incidents"
    __table_args__ = (
        _check_in("severity", SEVERITIES, "severity"),
        _check_in("status", ("open", "investigating", "contained", "resolved", "closed"), "status"),
        UniqueConstraint("tenant_id", "number", name="uq_incidents_tenant_number"),
        Index(
            "uq_incidents_open_dedupe",
            "tenant_id",
            "dedupe_key",
            unique=True,
            postgresql_where=text(
                "status IN ('open', 'investigating', 'contained') AND dedupe_key IS NOT NULL"
            ),
        ),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = _tenant_fk()
    number: Mapped[int] = mapped_column(Integer)
    title: Mapped[str] = mapped_column(String(300))
    severity: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(20), default="open")
    summary: Mapped[str] = mapped_column(Text, default="")
    agent_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("agents.id", ondelete="SET NULL"))
    assignee_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    dedupe_key: Mapped[str | None] = mapped_column(String(200), index=True)
    evidence: Mapped[dict[str, Any]] = mapped_column(default=dict)
    event_count: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = _created()
    updated_at: Mapped[datetime] = mapped_column(server_default=func.now(), onupdate=_utcnow)
    resolved_at: Mapped[datetime | None]


class IncidentTimelineEntry(Base):
    __tablename__ = "incident_timeline"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    tenant_id: Mapped[uuid.UUID] = _tenant_fk()
    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), index=True)
    occurred_at: Mapped[datetime] = mapped_column(server_default=func.now())
    actor_type: Mapped[str] = mapped_column(String(16))
    actor_id: Mapped[str | None] = mapped_column(String(128))
    kind: Mapped[str] = mapped_column(String(32))
    message: Mapped[str] = mapped_column(Text)
    data: Mapped[dict[str, Any]] = mapped_column(default=dict)


class ResponseAction(Base):
    __tablename__ = "response_actions"
    __table_args__ = (
        _check_in(
            "action_type",
            ("suspend_agent", "restrict_agent", "revoke_grants", "revoke_keys", "notify"),
            "action_type",
        ),
        _check_in("status", ("proposed", "executed", "rejected", "failed", "skipped"), "status"),
        Index(
            "uq_response_actions_pending",
            "tenant_id",
            "target_agent_id",
            "action_type",
            unique=True,
            postgresql_where=text("status = 'proposed'"),
        ),
        Index("ix_response_actions_tenant_time", "tenant_id", "action_type", "proposed_at"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = _tenant_fk()
    incident_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"), index=True
    )
    action_type: Mapped[str] = mapped_column(String(32))
    target_agent_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    status: Mapped[str] = mapped_column(String(16))
    reason: Mapped[str] = mapped_column(Text)
    automatic: Mapped[bool] = mapped_column(Boolean, default=False)
    triggered_by_event_id: Mapped[int | None] = mapped_column(BigInteger)
    proposed_at: Mapped[datetime] = _created()
    decided_by: Mapped[str | None] = mapped_column(String(128))
    decided_at: Mapped[datetime | None]
    executed_at: Mapped[datetime | None]
    result: Mapped[dict[str, Any]] = mapped_column(default=dict)


# --------------------------------------------------------------------------------------
# Audit (tamper-evident, append-only at the database level)
# --------------------------------------------------------------------------------------


# The action of a retention run's entry, its checkpoint when it deleted audit entries
# (honeybee.audit, honeybee.retention).
AUDIT_CHECKPOINT_ACTION = "retention.pruned"


class AuditLog(Base):
    __tablename__ = "audit_log"
    __table_args__ = (
        UniqueConstraint("tenant_id", "seq", name="uq_audit_log_tenant_seq"),
        _check_in("actor_type", ("user", "agent", "system"), "actor_type"),
        # Finds the newest checkpoint without reading the whole chain (verification, settings).
        Index(
            "ix_audit_log_checkpoints",
            "tenant_id",
            "seq",
            postgresql_where=text(f"action = '{AUDIT_CHECKPOINT_ACTION}'"),
        ),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    tenant_id: Mapped[uuid.UUID] = _tenant_fk()
    seq: Mapped[int] = mapped_column(BigInteger)
    occurred_at: Mapped[datetime]
    actor_type: Mapped[str] = mapped_column(String(16))
    actor_id: Mapped[str] = mapped_column(String(128))
    action: Mapped[str] = mapped_column(String(64))
    target_type: Mapped[str | None] = mapped_column(String(32))
    target_id: Mapped[str | None] = mapped_column(String(128))
    outcome: Mapped[str] = mapped_column(String(16))
    details: Mapped[dict[str, Any]] = mapped_column(default=dict)
    key_version: Mapped[int] = mapped_column(Integer, default=1)
    prev_mac: Mapped[str] = mapped_column(String(64))
    mac: Mapped[str] = mapped_column(String(64))


class AuditChainHead(Base):
    __tablename__ = "audit_chain_heads"

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"), primary_key=True
    )
    last_seq: Mapped[int] = mapped_column(BigInteger, default=0)
    last_mac: Mapped[str] = mapped_column(String(64))
    # The version of the audit key that this chain is under. A trigger refuses an entry under any other, and
    # only the owner of the schema can change it (migration 0021).
    key_version: Mapped[int] = mapped_column(Integer, default=1, server_default=text("1"))
    updated_at: Mapped[datetime] = mapped_column(server_default=func.now())


# --------------------------------------------------------------------------------------
# Data retention (RR-36, honeybee.retention)
# --------------------------------------------------------------------------------------

# Days each kind of record is kept: (default, minimum, maximum). The minimums stop an
# administrator, or someone holding an administrator's session, from cutting the evidence of
# recent actions short. Migration 0006 repeats them as CHECK constraints.
RETENTION_BOUNDS: dict[str, tuple[int, int, int]] = {
    "decisions": (400, 30, 3650),
    "events": (400, 30, 3650),
    "incidents": (730, 90, 3650),
    "llm_requests": (90, 7, 3650),
    "usage": (400, 35, 3650),
    "audit": (400, 90, 3650),
    "sign_ins": (30, 1, 365),
    "shadow": (30, 1, 365),
}


class TenantRetention(Base):
    """A tenant's retention windows, in days. A tenant without a row keeps the defaults."""

    __tablename__ = "tenant_retention"
    __table_args__ = tuple(
        CheckConstraint(f"{name}_days BETWEEN {low} AND {high}", name=f"{name}_days_range")
        for name, (_, low, high) in RETENTION_BOUNDS.items()
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"), primary_key=True
    )
    decisions_days: Mapped[int] = mapped_column(Integer)
    events_days: Mapped[int] = mapped_column(Integer)
    incidents_days: Mapped[int] = mapped_column(Integer)
    llm_requests_days: Mapped[int] = mapped_column(Integer)
    usage_days: Mapped[int] = mapped_column(Integer)
    audit_days: Mapped[int] = mapped_column(Integer)
    sign_ins_days: Mapped[int] = mapped_column(Integer)
    shadow_days: Mapped[int] = mapped_column(Integer, server_default="30")
    updated_by: Mapped[str] = mapped_column(String(128))
    updated_at: Mapped[datetime] = mapped_column(server_default=func.now())


# --------------------------------------------------------------------------------------
# Shadow evaluations
# --------------------------------------------------------------------------------------


class ShadowStudy(Base):
    """What the ready-made policy would have decided on refunds of the past (ADR-0028). ``lines`` names them
    by their number in the company's own file: nothing here says whose payment any of them was."""

    __tablename__ = "shadow_studies"
    __table_args__ = (Index("ix_shadow_studies_tenant_created", "tenant_id", "created_at"),)

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"))
    name: Mapped[str] = mapped_column(String(200))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
    created_by: Mapped[str] = mapped_column(String(128))
    study: Mapped[dict[str, Any]]
    report: Mapped[dict[str, Any]]
    lines: Mapped[list[dict[str, Any]]] = mapped_column(JSONB)


# --------------------------------------------------------------------------------------
# Integrations, usage, deception
# --------------------------------------------------------------------------------------


class Webhook(Base):
    __tablename__ = "webhooks"
    __table_args__ = (_check_in("min_severity", SEVERITIES, "min_severity"),)

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = _tenant_fk()
    name: Mapped[str] = mapped_column(String(200))
    url: Mapped[str] = mapped_column(String(2048))
    secret_enc: Mapped[str] = mapped_column(Text)
    secret_fingerprint: Mapped[str | None] = mapped_column(String(16))
    min_severity: Mapped[str] = mapped_column(String(16), default="high")
    event_types: Mapped[list[str]] = mapped_column(default=list)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_by: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = _created()
    last_delivery_at: Mapped[datetime | None]  # the last attempt, whatever came of it
    last_status: Mapped[str | None] = mapped_column(String(64))
    failure_count: Mapped[int] = mapped_column(Integer, default=0)  # attempts that failed in a row
    retry_at: Mapped[datetime | None]  # the receiver did not answer: nothing is sent before then


class WebhookDelivery(Base):
    """A notification that a webhook has not taken yet (RR-12, ADR-0007).

    Written in the transaction of what it reports. ``honeybee.webhooks`` sends it and deletes the
    row once the receiver has taken it, or when its time is up.
    """

    __tablename__ = "webhook_deliveries"
    __table_args__ = (
        Index("ix_webhook_deliveries_due", "webhook_id", "next_attempt_at"),
        Index("ix_webhook_deliveries_expiry", "webhook_id", "expires_at"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()  # the same at every attempt: receivers recognize repeats by it
    tenant_id: Mapped[uuid.UUID] = _tenant_fk()
    webhook_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("webhooks.id", ondelete="CASCADE"))
    type: Mapped[str] = mapped_column(String(64))
    body: Mapped[str] = mapped_column(Text)  # the JSON that is signed and sent
    refusals: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    next_attempt_at: Mapped[datetime] = mapped_column(server_default=func.now())
    created_at: Mapped[datetime] = _created()
    expires_at: Mapped[datetime]


class UsageDaily(Base):
    __tablename__ = "usage_daily"

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"), primary_key=True
    )
    agent_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("agents.id", ondelete="CASCADE"), primary_key=True)
    day: Mapped[date] = mapped_column(Date, primary_key=True)
    tool_calls: Mapped[int] = mapped_column(BigInteger, default=0)
    allowed: Mapped[int] = mapped_column(BigInteger, default=0)
    denied: Mapped[int] = mapped_column(BigInteger, default=0)
    approvals_requested: Mapped[int] = mapped_column(BigInteger, default=0)
    llm_requests: Mapped[int] = mapped_column(BigInteger, default=0)
    llm_input_tokens: Mapped[int] = mapped_column(BigInteger, default=0)
    llm_output_tokens: Mapped[int] = mapped_column(BigInteger, default=0)
    llm_cost_micros: Mapped[int] = mapped_column(BigInteger, default=0)
    classifier_tokens: Mapped[int] = mapped_column(BigInteger, default=0)


LLM_OUTCOMES = ("pending", "completed", "quarantined", "failed", "denied", "blocked", "budget_exceeded")


class LlmRequest(Base):
    """One proxied LLM call. Neither prompt nor completion is stored: only hashes and counts."""

    __tablename__ = "llm_requests"
    __table_args__ = (
        Index("ix_llm_requests_tenant_created", "tenant_id", "created_at"),
        Index("ix_llm_requests_agent_created", "agent_id", "created_at"),
        _check_in("outcome", LLM_OUTCOMES, "outcome"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    seq: Mapped[int] = mapped_column(BigInteger, Identity(), unique=True)
    tenant_id: Mapped[uuid.UUID] = _tenant_fk()
    agent_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("agents.id", ondelete="CASCADE"))
    session_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    api_key_id: Mapped[str | None] = mapped_column(String(32))
    provider: Mapped[str] = mapped_column(String(32))
    model: Mapped[str] = mapped_column(String(128))
    max_tokens: Mapped[int] = mapped_column(Integer, default=0)
    # Budget held at decision time (estimated input + max_tokens), reconciled on completion.
    reserved_tokens: Mapped[int] = mapped_column(Integer, default=0)
    input_tokens: Mapped[int] = mapped_column(Integer, default=0)
    output_tokens: Mapped[int] = mapped_column(Integer, default=0)
    cost_micros: Mapped[int] = mapped_column(BigInteger, default=0)
    latency_ms: Mapped[float | None] = mapped_column(Float)
    outcome: Mapped[str] = mapped_column(String(32))
    reason_codes: Mapped[list[str]] = mapped_column(default=list)
    risk_level: Mapped[str] = mapped_column(String(16), default="info")
    finish_reason: Mapped[str | None] = mapped_column(String(32))
    error_code: Mapped[str | None] = mapped_column(String(64))
    findings_count: Mapped[int] = mapped_column(Integer, default=0)
    redactions_count: Mapped[int] = mapped_column(Integer, default=0)
    prompt_sha256: Mapped[str] = mapped_column(String(64))  # of the prompt as forwarded (redacted)
    completion_sha256: Mapped[str | None] = mapped_column(String(64))  # before redaction
    created_at: Mapped[datetime] = _created()
    completed_at: Mapped[datetime | None]


class DeceptionAsset(Base):
    __tablename__ = "deception_assets"
    __table_args__ = (
        _check_in("kind", ("honeytoken", "decoy_document", "decoy_tool"), "kind"),
        UniqueConstraint("tenant_id", "token_mac", name="uq_deception_assets_token_mac"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = _tenant_fk()
    kind: Mapped[str] = mapped_column(String(32))
    label: Mapped[str] = mapped_column(String(200))
    token_type: Mapped[str | None] = mapped_column(String(32))
    # Keyed hash of the honeytoken value; the raw value is shown once at creation only.
    token_mac: Mapped[str | None] = mapped_column(String(64))
    token_hint: Mapped[str | None] = mapped_column(String(32))
    placement: Mapped[str] = mapped_column(Text, default="")
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_by: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = _created()
    trigger_count: Mapped[int] = mapped_column(Integer, default=0)
    last_triggered_at: Mapped[datetime | None]


MAINTENANCE_TASKS = ("backup", "prune", "audit")


class MaintenanceRun(Base):
    """A backup, a run of the retention job, or a look at every audit trail, that was made to the end
    (:mod:`honeybee.maintenance`)."""

    __tablename__ = "maintenance_runs"
    __table_args__ = (
        _check_in("task", MAINTENANCE_TASKS, "task"),
        Index("ix_maintenance_runs_task_finished", "task", "finished_at"),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(always=True), primary_key=True)
    task: Mapped[str] = mapped_column(String(16))
    started_at: Mapped[datetime]
    finished_at: Mapped[datetime]
    # Of a backup its file and size, of the retention job the rows deleted, of "audit" the trails not whole.
    details: Mapped[dict[str, Any]]


TENANT_SCOPED_TABLES: tuple[str, ...] = tuple(
    t.name for t in Base.metadata.sorted_tables if "tenant_id" in t.c
)
