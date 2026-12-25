"""TLS (H1): the API's HTTPS settings and the gateway's outbound certificate checks.

The connector tests run a real HTTPS server (uvicorn, as the demo services use it) on loopback
with a certificate from a private CA, and reach it the way the gateway reaches a protected
resource: by name, pinned to the checked address, with the name used for SNI and verification.
Because a pinned URL names the address, the gateway must never send a request on a connection
opened (and verified) for another name that resolves to the same address: the second name's
certificate would go unchecked. The first test caught exactly that, and checks it stays fixed.
"""

from __future__ import annotations

import ssl
import uuid
from pathlib import Path

import pytest
from pydantic import ValidationError

from honeybee.config import Settings
from honeybee.gateway.connectors import ConnectorError, ConnectorRegistry, ExecutionContext
from honeybee.security.receipts import RequestBinding
from honeybee.services import Services
from honeybee.tls import certificate_expiry, outbound_ssl_context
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
