"""Runtime configuration.

All secrets come from the environment (``HONEYBEE_*``) or from files referenced by
``HONEYBEE_<NAME>_FILE`` (Docker/Kubernetes secrets). In production the process refuses to
start with development defaults or weak keys: misconfiguration fails closed.
"""

from __future__ import annotations

import base64
import os
import re
from functools import lru_cache
from pathlib import Path
from typing import Literal
from urllib.parse import parse_qsl, urlsplit

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Development-only defaults. They are deliberately recognizable so that the production
# check below can reject them.
_DEV_MARKER = "dev-insecure-"
_DEV_AUDIT_KEY = _DEV_MARKER + "audit-hmac-key-change-me-00000000000"
_SECRET_FIELDS = (
    "api_key_pepper",
    "audit_hmac_key",
    "encryption_keys",
    "receipt_signing_key",
    "honeytoken_hmac_key",
    "openai_api_key",
    "anthropic_api_key",
    "gemini_api_key",
    "local_llm_api_key",
    "database_url",
    "database_owner_url",
    "redis_url",
    "metrics_token",
)


def load_file_secrets() -> None:
    """Populate ``HONEYBEE_X`` from ``HONEYBEE_X_FILE`` when the latter is set."""
    for field in _SECRET_FIELDS:
        env_name = f"HONEYBEE_{field.upper()}"
        file_var = f"{env_name}_FILE"
        path = os.environ.get(file_var)
        if path and env_name not in os.environ:
            os.environ[env_name] = Path(path).read_text(encoding="utf-8").strip()


StoreTlsMode = Literal["verify-full", "off"]


class StoreSettings(BaseSettings):
    """How a process connects to PostgreSQL and Valkey (:mod:`honeybee.tls`, ADR-0021). Apart from the
    other settings because ``honeybee migrate`` needs these, and is given no keys."""

    # An empty variable counts as unset, so Compose-style ``HONEYBEE_X=${X:-}`` keeps the default.
    # List values in the environment are JSON, e.g. HONEYBEE_CONNECTOR_PRIVATE_HOSTS='["crm"]'.
    # What is wrong is said without the values: among them are the keys, and this ends up in a log.
    model_config = SettingsConfigDict(
        env_prefix="HONEYBEE_",
        env_file=None,
        extra="ignore",
        env_ignore_empty=True,
        hide_input_in_errors=True,
    )

    env: Literal["development", "test", "production"] = "development"
    # "verify-full": the connection is encrypted, and the server has shown a certificate for the name in the
    # URL. "off": neither is asked for. Unset: verify-full in production, else off.
    database_tls: StoreTlsMode | None = None
    redis_tls: StoreTlsMode | None = None  # unset: also verify-full wherever the URL is rediss://
    # PEM files with the only CA certificates that count for these servers. Unset: the public roots.
    database_ca_file: Path | None = None
    redis_ca_file: Path | None = None

    @model_validator(mode="after")
    def _store_defaults(self) -> StoreSettings:
        if self.database_tls is None:
            self.database_tls = "verify-full" if self.env == "production" else "off"
        for name in ("database_ca_file", "redis_ca_file"):
            path = getattr(self, name)
            if path is not None and not path.is_file():
                raise ValueError(f"{name}: no such file: {path}")
        return self


class JobSettings(StoreSettings):
    """What ``honeybee prune`` needs. It may run all the time in a container of its own, as the owner of the
    schema, so it neither asks for nor is given any other key of the application."""

    database_owner_url: SecretStr
    audit_hmac_key: SecretStr = SecretStr(_DEV_AUDIT_KEY)  # each run that deletes leaves an entry

    @model_validator(mode="after")
    def _production_guard(self) -> JobSettings:
        check_database_url(self.database_owner_url.get_secret_value())
        if _weak_audit_key(self.audit_hmac_key) and self.env == "production":
            raise ValueError(
                f"Refusing to start with insecure production config: {_too_weak('audit_hmac_key')}"
            )
        return self


class Settings(StoreSettings):
    # Which API surface this process serves. Running "gateway" and "admin" as separate
    # processes on separate networks keeps agents away from administrative endpoints.
    api_surface: Literal["all", "gateway", "admin"] = "all"

    database_url: SecretStr = SecretStr(
        "postgresql+asyncpg://honeybee_app:honeybee_app@localhost:5432/honeybee"
    )
    database_owner_url: SecretStr | None = None
    db_pool_size: int = 10
    db_max_overflow: int = 10
    db_connect_timeout_seconds: float = Field(default=5.0, gt=0, le=60)
    # Of one statement, the wait for a lock included, and of the wait for a free connection.
    db_statement_timeout_seconds: float = Field(default=15.0, ge=1, le=600)
    redis_url: SecretStr | None = None

    # --- Keys -------------------------------------------------------------------------
    api_key_pepper: SecretStr = SecretStr(_DEV_MARKER + "api-key-pepper-change-me-0000000000")
    # One key, or with its versions "1:<key>,2:<key>" (audit_key_ring).
    audit_hmac_key: SecretStr = SecretStr(_DEV_AUDIT_KEY)
    honeytoken_hmac_key: SecretStr = SecretStr(_DEV_MARKER + "honeytoken-key-change-me-0000000000")
    # Comma-separated "version:base64(32 bytes)" list; the highest version encrypts.
    encryption_keys: SecretStr = SecretStr(
        "1:" + base64.b64encode(b"dev-insecure-encryption-key-32b!").decode()
    )
    # Base64 raw Ed25519 private key (32 bytes) used for authorize-only decision receipts.
    receipt_signing_key: SecretStr | None = None

    # --- Dashboard sessions -----------------------------------------------------------
    # Where people open the console, e.g. https://console.example.com. Identity providers send them back
    # there, so single sign-on needs it (ADR-0023).
    console_url: str | None = None
    cookie_secure: bool = False
    session_idle_minutes: int = 30
    session_absolute_hours: int = 12
    login_max_failures: int = 5
    login_lockout_minutes: int = 15
    # How long a dashboard password that someone other than its owner chose keeps working (ADR-0012).
    temporary_password_hours: int = Field(default=7 * 24, ge=1, le=90 * 24)
    cors_origins: list[str] = Field(default_factory=list)

    # --- Gateway ----------------------------------------------------------------------
    verbose_agent_errors: bool | None = None  # default: True outside production
    max_request_bytes: int = 256 * 1024
    max_json_depth: int = 32
    connector_timeout_seconds: float = Field(default=10.0, gt=0, le=60)  # of a whole call
    # Private-network hosts the gateway may call (self-hosted resources behind the gateway).
    # Everything else must resolve to public addresses; link-local/metadata is always refused.
    connector_private_hosts: list[str] = Field(default_factory=list)
    default_agent_rate_per_minute: int = 120
    default_tenant_rate_per_minute: int = 2400
    max_pending_approvals_per_agent: int = 20
    trusted_proxy_count: int = 0

    # --- Detection --------------------------------------------------------------------
    llm_classifier_provider: str | None = None  # e.g. "anthropic", "openai", "local", "mock"
    llm_classifier_model: str | None = None
    llm_classifier_timeout_seconds: float = 4.0
    llm_classifier_max_input_chars: int = 6000

    llm_classifier_daily_tokens: int = 2_000_000  # per tenant, in-process (denial-of-wallet bound)
    # Local statistical classifier (detection/models/injection_lr.json, trained on synthetic data).
    # Opt-in: at its dev-set thresholds about 8% of benign texts get a LOW signal (docs/evaluation.md).
    ml_classifier_enabled: bool = False

    # --- LLM providers (proxy) --------------------------------------------------------
    # A provider is available only when its key (or, for "local", its URL) is configured.
    # Base URLs are operator configuration: tenants and agents cannot choose where calls go.
    openai_api_key: SecretStr | None = None
    openai_base_url: str = "https://api.openai.com/v1"
    anthropic_api_key: SecretStr | None = None
    anthropic_base_url: str = "https://api.anthropic.com"
    gemini_api_key: SecretStr | None = None
    gemini_base_url: str = "https://generativelanguage.googleapis.com/v1beta"
    local_llm_base_url: str | None = None  # OpenAI-compatible server (vLLM, Ollama, llama.cpp)
    local_llm_api_key: SecretStr | None = None
    # Per attempt. Calls are not streamed, so this must cover a whole completion.
    llm_timeout_seconds: float = 120.0
    llm_max_request_bytes: int = 4 * 1024 * 1024  # body cap for POST /v1/llm/chat only
    llm_max_retries: int = Field(default=1, ge=0, le=5)
    # Deterministic offline provider "mock" (tests, demos). Default: on outside production.
    llm_mock_enabled: bool | None = None
    # Browser origins allowed to call /v1/mcp (DNS-rebinding protection). Agents running on
    # servers send no Origin header; any request that does must come from one of these.
    mcp_allowed_origins: list[str] = Field(default_factory=list)

    # --- Modules ----------------------------------------------------------------------
    deception_enabled: bool = True
    metrics_enabled: bool = True
    # Bearer token required on /metrics (counters aggregate across tenants: never expose them
    # to tenant users). Without a token, /metrics is only served outside production.
    metrics_token: SecretStr | None = None
    # OTLP/HTTP collector base URL (e.g. http://otel-collector:4318); tracing is off when unset.
    otel_endpoint: str | None = None
    otel_sample_ratio: float = Field(default=1.0, ge=0.0, le=1.0)
    # Incoming traceparent headers are ignored unless this is set: callers are untrusted agents,
    # and honouring their context would let them force sampling or splice spans into traces.
    otel_trust_incoming_context: bool = False
    log_format: Literal["text", "json"] = "text"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    access_log: bool = True  # route template, status, duration and request id per request
    # Private-network hosts webhooks may target (e.g. an internal SIEM collector). Operator
    # configuration only: tenant administrators cannot reach the private network otherwise.
    webhook_private_hosts: list[str] = Field(default_factory=list)
    # The same for whoever signs the tokens of agents and people (honeybee.security.issuers).
    issuer_private_hosts: list[str] = Field(default_factory=list)
    background_tasks_enabled: bool = True

    # --- TLS (honeybee.tls) -----------------------------------------------------------
    # PEM files. With both set the API serves HTTPS itself; leave them unset behind a
    # TLS-terminating proxy or ingress.
    tls_cert_file: Path | None = None
    tls_key_file: Path | None = None
    # Extra CA certificates (PEM) trusted for connector and webhook HTTPS alongside the public
    # roots: for protected resources whose certificates come from a private CA.
    outbound_ca_file: Path | None = None
    # CA certificates (PEM) for clients. With it, the server asks every client for a certificate; one that
    # shows none can connect all the same, and use what is not bound to a certificate (ADR-0022).
    tls_client_ca_file: Path | None = None
    # What the tokens of agents have to be meant for: "<this>/<tenant slug>". Give each deployment a name of
    # its own, so that a token for one is of no use at another.
    agent_token_audience: str = Field(default="honeybee", pattern=r"^[A-Za-z0-9._~:/-]{1,200}$")
    # False: no agent of any organization gets in with an API key alone, whatever the organization or the
    # agent allows (RR-30). It takes a workload token, or a key that is bound to a client certificate.
    static_keys_allowed: bool = True

    @field_validator(
        "cors_origins",
        "connector_private_hosts",
        "webhook_private_hosts",
        "issuer_private_hosts",
        "mcp_allowed_origins",
        mode="before",
    )
    @classmethod
    def _split_origins(cls, v: object) -> object:
        if isinstance(v, str):
            return [o.strip() for o in v.split(",") if o.strip()]
        return v

    @field_validator("log_level", mode="before")
    @classmethod
    def _upper_level(cls, v: object) -> object:
        return v.upper() if isinstance(v, str) else v

    @field_validator("console_url")
    @classmethod
    def _origin(cls, v: str | None) -> str | None:
        if not v:  # unset or empty (HONEYBEE_CONSOLE_URL= in a Compose file): no single sign-on
            return None
        parts = urlsplit(v)
        if parts.scheme not in ("http", "https") or v.rstrip("/") != f"{parts.scheme}://{parts.netloc}":
            raise ValueError("console_url is an address without a path, e.g. https://console.example.com")
        if not parts.hostname or parts.username is not None:
            raise ValueError("console_url needs a host name, and no user name")
        return v.rstrip("/")

    @field_validator("otel_endpoint")
    @classmethod
    def _otel_url(cls, v: str | None) -> str | None:
        if not v:  # unset or empty (e.g. HONEYBEE_OTEL_ENDPOINT= in a Compose file): tracing off
            return None
        if not v.startswith(("http://", "https://")):
            raise ValueError("otel_endpoint must be an http(s) URL")
        return v

    @model_validator(mode="after")
    def _tls_files(self) -> Settings:
        if (self.tls_cert_file is None) != (self.tls_key_file is None):
            raise ValueError("tls_cert_file and tls_key_file must be set together")
        if self.tls_client_ca_file is not None and self.tls_cert_file is None:
            raise ValueError(
                "tls_client_ca_file needs tls_cert_file: a client shows its certificate to whoever ends TLS"
            )
        for name in ("tls_cert_file", "tls_key_file", "outbound_ca_file", "tls_client_ca_file"):
            path = getattr(self, name)
            if path is not None and not path.is_file():
                raise ValueError(f"{name}: no such file: {path}")
        return self

    @model_validator(mode="after")
    def _stores(self) -> Settings:
        """A URL and the settings that contradict each other are found at the start, not at the first
        connection, and in no case resolved in favour of the weaker one."""
        for url in (self.database_url, self.database_owner_url):
            if url is not None:
                check_database_url(url.get_secret_value())
        if self.redis_url is not None:
            encrypted = check_redis_url(self.redis_url.get_secret_value())
            if self.redis_tls is None:
                self.redis_tls = "verify-full" if encrypted or self.env == "production" else "off"
            if encrypted != (self.redis_tls == "verify-full"):
                wanted = "rediss://" if self.redis_tls == "verify-full" else "redis://"
                raise ValueError(
                    f"redis_url has to start with {wanted} while redis_tls is {self.redis_tls} "
                    "(redis_tls=off says that nobody else is on the way to the server)"
                )
        return self

    @model_validator(mode="after")
    def _production_guard(self) -> Settings:
        if self.verbose_agent_errors is None:
            self.verbose_agent_errors = self.env != "production"
        if self.llm_mock_enabled is None:
            self.llm_mock_enabled = self.env != "production"
        weak_audit_key = _weak_audit_key(self.audit_hmac_key)
        if self.env != "production":
            return self
        problems: list[str] = []
        for name in ("api_key_pepper", "honeytoken_hmac_key"):
            if _weak(getattr(self, name).get_secret_value()):
                problems.append(_too_weak(name))
        if weak_audit_key:
            problems.append(_too_weak("audit_hmac_key"))
        if "dev-insecure" in base64.b64decode(self._active_key_b64()).decode("latin-1"):
            problems.append("encryption_keys uses the development key")
        if not self.cookie_secure:
            problems.append("cookie_secure must be true in production")
        if self.console_url is not None and not self.console_url.startswith("https://"):
            problems.append("console_url must use https in production")
        if "honeybee_app:honeybee_app@" in self.database_url.get_secret_value():
            problems.append("database_url uses the development password")
        for name in ("openai_base_url", "anthropic_base_url", "gemini_base_url"):
            if not getattr(self, name).startswith("https://"):
                problems.append(f"{name} must use https in production")
        if self.llm_mock_enabled:
            problems.append("llm_mock_enabled must be false in production (it returns canned completions)")
        if problems:
            raise ValueError("Refusing to start with insecure production config: " + "; ".join(problems))
        return self

    def _active_key_b64(self) -> str:
        entries = parse_key_ring(self.encryption_keys.get_secret_value())
        return base64.b64encode(entries[max(entries)]).decode()


def _weak(value: str) -> bool:
    return value.startswith(_DEV_MARKER) or len(value) < 32


def _weak_audit_key(key: SecretStr) -> bool:
    """Whether any version of it is weak. Refuses what cannot be read, in development as well: an audit trail
    that has been written with a wrong key cannot be repaired."""
    return any(_weak(version.decode()) for version in audit_key_ring(key).values())


def _too_weak(name: str) -> str:
    return f"{name} must be a unique secret of at least 32 characters"


def check_database_url(url: str) -> bool:
    """Whether the URL names a server, and not a socket file. Refuses what the driver would take from the
    URL otherwise: ``ssl=require`` encrypts for whoever answers."""
    parts = urlsplit(url)
    query = parse_qsl(parts.query)
    names = sorted(name for name, _ in query if name.startswith(("ssl", "direct_tls")))
    if names:
        raise ValueError(
            f"the database URL must not set {', '.join(names)}: "
            "HONEYBEE_DATABASE_TLS and HONEYBEE_DATABASE_CA_FILE do"
        )
    hosts = [value for name, value in query if name == "host"] or [parts.hostname or ""]
    return all(host and "/" not in host for host in hosts)


def check_redis_url(url: str) -> bool:
    """Whether the URL asks for an encrypted connection. How it is verified is not up to the URL."""
    parts = urlsplit(url)
    names = sorted(n for n, _ in parse_qsl(parts.query) if n.startswith("ssl"))
    if names:
        raise ValueError(
            f"redis_url must not set {', '.join(names)}: HONEYBEE_REDIS_TLS and HONEYBEE_REDIS_CA_FILE do"
        )
    return parts.scheme == "rediss"


def parse_key_ring(raw: str) -> dict[int, bytes]:
    """Parse ``"1:<b64>,2:<b64>"`` into {version: 32-byte key}."""
    ring: dict[int, bytes] = {}
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        version, _, key_b64 = part.partition(":")
        try:
            key = base64.b64decode(key_b64, validate=True)
        except ValueError:
            key = b""
        if not re.fullmatch(r"[0-9]{1,4}", version) or len(key) != 32:
            # Not which one: where the version was left out, what is taken for it is the key.
            raise ValueError("encryption_keys: each is given as <version>:<base64 of 32 bytes>")
        ring[int(version)] = key
    if not ring:
        raise ValueError("encryption_keys is empty")
    return ring


def audit_key_ring(key: SecretStr) -> dict[int, bytes]:
    """``<key>`` alone is version 1. With more than one, or once version 1 is gone, each is named:
    ``1:<key>,2:<key>``. As soon as one is, all have to be: a slip must not turn the whole into one key."""
    raw = key.get_secret_value()
    parts = [part.strip() for part in raw.split(",")]
    named = [re.fullmatch(r"([1-9]\d{0,3}):(.+)", part) for part in parts]
    if not any(named):
        return {1: raw.encode()}
    ring = {int(match[1]): match[2].encode() for match in named if match}
    if len(ring) != len(parts) or len(set(ring.values())) != len(ring):
        raise ValueError(
            "audit_hmac_key: with several versions, each is named once and is a key of its own, as in "
            "1:<key>,2:<key>"
        )
    return ring


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    load_file_secrets()
    return Settings()
