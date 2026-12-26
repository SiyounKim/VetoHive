"""TLS (H1): the API's HTTPS settings and the gateway's outbound certificate checks.

The connector tests run a real HTTPS server (uvicorn, as the demo services use it) on loopback
with a certificate from a private CA, and reach it the way the gateway reaches a protected
resource: by name, pinned to the checked address, with the name used for SNI and verification.
Because a pinned URL names the address, the gateway must never send a request on a connection
opened (and verified) for another name that resolves to the same address: the second name's
certificate would go unchecked. The first test caught exactly that, and checks it stays fixed.
"""

from __future__ import annotations

import base64
import logging
import secrets
import ssl
import uuid
from pathlib import Path

import pytest
from pydantic import ValidationError

from honeybee.config import Settings, StoreSettings
from honeybee.gateway.connectors import ConnectorError, ConnectorRegistry, ExecutionContext
from honeybee.security.receipts import RequestBinding
from honeybee.services import Services
from honeybee.tls import certificate_expiry, database_ssl, outbound_ssl_context, redis_ssl
from tests.tls_helpers import CA_NAME, https_server, make_pki


async def to_loopback(host: str) -> list[str]:
    return ["127.0.0.1"]


async def no_secrets(name: str, host: str) -> str:
    raise AssertionError("no secret needed")


async def test_connectors_verify_private_ca_certificates_by_name(tmp_path: Path) -> None:
    pki = make_pki(tmp_path, "demo-services")
    signed: list[RequestBinding] = []

    def sign(binding: RequestBinding, ttl_seconds: float) -> str:
        signed.append(binding)
        return f"receipt-{len(signed)}"

    ctx = ExecutionContext(uuid.uuid4(), uuid.uuid4(), uuid.uuid4(), "notes.write", None, sign_receipt=sign)
    args = {"note_id": "n 1", "mode": "a b", "text": "zebra é"}

    def registry(ssl_context: ssl.SSLContext | None) -> ConnectorRegistry:
        allow = frozenset({"demo-services", "other-service"})
        return ConnectorRegistry(private_host_allowlist=allow, resolver=to_loopback, ssl_context=ssl_context)

    async with https_server(pki) as port:
        config = {"type": "http", "method": "POST", "query": ["mode"],
                  "url": f"https://demo-services:{port}/notes/{{note_id}}"}  # fmt: skip
        trusted = registry(outbound_ssl_context(pki.ca_file))
        try:
            answer = await trusted.execute(config, args, ctx, no_secrets)
            assert answer.status == 200
            seen = answer.payload
            # Connected to the pinned address; the certificate was checked for the name.
            assert seen["host"] == f"demo-services:{port}"
            # The resource got exactly the request the receipt was signed for.
            assert (seen["method"], seen["target"]) == ("POST", "/notes/n%201?mode=a+b")
            origin = f"https://demo-services:{port}"  # the name, not the address it connected to
            assert signed == [RequestBinding("POST", seen["target"].encode(), seen["body"].encode(), origin)]
            assert seen["receipt"] == "receipt-1"

            # Every call gets a connection (and a certificate check) of its own.
            again = (await trusted.execute(config, args, ctx, no_secrets)).payload
            assert again["client_port"] != seen["client_port"]

            # A certificate for another name is refused, even at an allowed address that an open
            # connection for the right name already reaches.
            elsewhere = config | {"url": f"https://other-service:{port}/notes/{{note_id}}"}
            with pytest.raises(ConnectorError) as err:
                await trusted.execute(elsewhere, args, ctx, no_secrets)
            assert (err.value.code, err.value.sent) == ("upstream_unreachable", False)
        finally:
            await trusted.aclose()

        # Without the operator's CA file only the public roots count: the call fails closed.
        public_only = registry(None)
        try:
            with pytest.raises(ConnectorError) as err:
                await public_only.execute(config, args, ctx, no_secrets)
            assert err.value.code == "upstream_unreachable"
        finally:
            await public_only.aclose()


def test_the_outbound_context_adds_the_operators_ca_to_the_public_roots(tmp_path: Path) -> None:
    pki = make_pki(tmp_path, "demo-services")
    public = outbound_ssl_context()
    extended = outbound_ssl_context(pki.ca_file)
    issuers = [dict(field[0] for field in ca["subject"]).get("commonName") for ca in extended.get_ca_certs()]
    assert CA_NAME in issuers
    assert len(extended.get_ca_certs()) == len(public.get_ca_certs()) + 1
    for context in (public, extended):
        assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname


def test_tls_settings_fail_closed(tmp_path: Path) -> None:
    pki = make_pki(tmp_path, "api-gateway")
    with pytest.raises(ValidationError, match="set together"):
        Settings(tls_cert_file=pki.cert_file)
    with pytest.raises(ValidationError, match="no such file"):
        Settings(tls_cert_file=pki.cert_file, tls_key_file=tmp_path / "missing.key")
    with pytest.raises(ValidationError, match="no such file"):
        Settings(outbound_ca_file=tmp_path / "missing-ca.crt")
    settings = Settings(tls_cert_file=pki.cert_file, tls_key_file=pki.key_file, outbound_ca_file=pki.ca_file)
    assert (settings.tls_cert_file, settings.outbound_ca_file) == (pki.cert_file, pki.ca_file)


def test_production_verifies_its_stores_unless_it_is_told_otherwise(tmp_path: Path) -> None:
    ca_file = make_pki(tmp_path, "postgres").ca_file
    assert Settings(env="test").database_tls == "off"
    assert StoreSettings(env="production").database_tls == "verify-full"  # all that `migrate` is given
    settings = StoreSettings(env="production", database_ca_file=ca_file)
    context = database_ssl(settings, "postgresql+asyncpg://app:pw@db.example:5432/honeybee")
    assert context is not None and context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
    assert context.minimum_version == ssl.TLSVersion.TLSv1_2
    assert [dict(field[0] for field in ca["subject"])["commonName"] for ca in context.get_ca_certs()] == [
        CA_NAME
    ]
    # Without a file of its own: the public CAs, for a managed database that has a certificate from one.
    public = database_ssl(StoreSettings(env="production"), "postgresql+asyncpg://app:pw@db.example/honeybee")
    assert public is not None and len(public.get_ca_certs()) == len(outbound_ssl_context().get_ca_certs())
    with pytest.raises(ValidationError, match="database_ca_file: no such file"):
        StoreSettings(database_ca_file=tmp_path / "missing.crt")


@pytest.mark.parametrize(
    ("url", "named"),
    [
        ("postgresql+asyncpg://app:pw@db.example/honeybee?ssl=require", "ssl"),
        ("postgresql+asyncpg://app:pw@db.example/honeybee?sslmode=verify-full&sslrootcert=/x", "sslmode"),
        ("postgresql+asyncpg://app:pw@db.example/honeybee?direct_tls=true", "direct_tls"),
    ],
)
def test_the_database_url_does_not_say_how_the_server_is_verified(url: str, named: str) -> None:
    """``ssl=require`` is encryption with whoever answers, and it looks like enough."""
    for wrong in ({"database_url": url}, {"database_owner_url": url}):
        with pytest.raises(ValidationError, match=f"must not set {named}"):
            Settings(env="test", **wrong)
    with pytest.raises(ValueError, match="HONEYBEE_DATABASE_TLS"):
        database_ssl(StoreSettings(env="production"), url)


def test_the_valkey_url_and_the_setting_agree(caplog: pytest.LogCaptureFixture) -> None:
    def redis(**values: object) -> Settings:
        return Settings(**{"env": "test", **values})  # type: ignore[arg-type]

    assert redis(redis_url="redis://localhost/0").redis_tls == "off"
    # An encrypted connection is a verified one, in every environment.
    encrypted = redis(redis_url="rediss://localhost/0")
    assert encrypted.redis_tls == "verify-full"
    context = redis_ssl(encrypted, "rediss://localhost/0")
    assert context is not None and context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
    with pytest.raises(ValidationError, match="has to start with rediss://"):
        redis(redis_url="redis://localhost/0", redis_tls="verify-full")
    with pytest.raises(ValidationError, match="has to start with redis://"):
        redis(redis_url="rediss://localhost/0", redis_tls="off")
    with pytest.raises(ValidationError, match="must not set ssl_cert_reqs"):
        redis(redis_url="rediss://localhost/0?ssl_cert_reqs=none")


def test_a_production_process_without_tls_to_its_stores_was_told_so(caplog: pytest.LogCaptureFixture) -> None:
    keys = {"env": "production", "cookie_secure": True, "receipt_signing_key": None}
    keys |= {
        k: secrets.token_urlsafe(48) for k in ("api_key_pepper", "audit_hmac_key", "honeytoken_hmac_key")
    }
    keys |= {"encryption_keys": "1:" + base64.b64encode(secrets.token_bytes(32)).decode()}
    keys |= {"database_url": "postgresql+asyncpg://honeybee_app:unit-test-only@db.invalid:5432/honeybee"}
    with pytest.raises(ValidationError, match="has to start with rediss://"):
        Settings(**keys, redis_url="redis://:pw@valkey.invalid:6379/0")  # type: ignore[arg-type]
    settings = Settings(  # type: ignore[arg-type]
        **keys, redis_url="redis://:pw@valkey.invalid:6379/0", redis_tls="off", database_tls="off"
    )
    with caplog.at_level(logging.WARNING, logger="honeybee.tls"):
        assert database_ssl(settings, settings.database_url.get_secret_value()) is None
        assert settings.redis_url and redis_ssl(settings, settings.redis_url.get_secret_value()) is None
    assert [r.getMessage().split(":")[0] for r in caplog.records] == [
        "HONEYBEE_DATABASE_TLS=off", "HONEYBEE_REDIS_TLS=off",
    ]  # fmt: skip


async def test_the_served_certificates_expiry_is_exported_only_when_serving_https(tmp_path: Path) -> None:
    pki = make_pki(tmp_path, "api-gateway")
    assert certificate_expiry(pki.cert_file) == pki.not_after.timestamp()
    name = "honeybee_tls_certificate_expiry_timestamp_seconds"
    base = Settings(env="test", redis_url=None, api_surface="gateway")
    plain = Services.from_settings(base)
    https = Services.from_settings(Settings(**(base.model_dump() | {"tls_cert_file": pki.cert_file,
                                                                    "tls_key_file": pki.key_file})))  # fmt: skip
    try:
        # No series at all without TLS, so the expiry alert cannot fire for plain-HTTP processes.
        assert plain.metrics.registry.get_sample_value(name, {"surface": "gateway"}) is None
        assert (
            https.metrics.registry.get_sample_value(name, {"surface": "gateway"}) == pki.not_after.timestamp()
        )
    finally:
        await plain.aclose()
        await https.aclose()
