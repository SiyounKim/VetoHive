"""Client certificates: what a credential can be bound to, and which one the application is told about.

The connections are real ones: the server runs with the options of ``honeybee serve``.
"""

from __future__ import annotations

import json
import ssl
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.x509.oid import ExtendedKeyUsageOID

from honeybee.cli import _client_certificates
from honeybee.config import Settings
from honeybee.security.certificates import ClientCertificate, client_certificate, normal_binding
from tests.tls_helpers import ClientCa, client_context, https_server, make_pki

FINGERPRINT = "ab" * 32
SPIFFE = "spiffe://shop.example/agents/refunds"


# --- What a credential can say --------------------------------------------------------


@pytest.mark.parametrize(
    ("given", "stored"),
    [
        (f"sha256:{FINGERPRINT}", f"sha256:{FINGERPRINT}"),
        (f"  SHA256:{FINGERPRINT.upper()} ", f"sha256:{FINGERPRINT}"),
        # As openssl x509 -fingerprint -sha256 prints it.
        ("sha256 Fingerprint=" + ":".join(["AB"] * 32), f"sha256:{FINGERPRINT}"),
        (f"uri:{SPIFFE}", f"uri:{SPIFFE}"),
        ("dns:Refunds.Agents.Example", "dns:refunds.agents.example"),
    ],
)
def test_what_a_credential_can_be_bound_to(given: str, stored: str) -> None:
    assert normal_binding(given) == stored


@pytest.mark.parametrize(
    "given",
    ["", FINGERPRINT, "sha256:", "sha256:abcd", f"sha256:{FINGERPRINT}00", f"sha1:{'ab' * 20}", "uri:", "uri:a b",
     "uri:spiffe://shop.example/*", "dns:*.agents.example", "dns:", "dns:.example", "cn:refunds",
     "sha256:" + ":".join(["AB"] * 31), f"uri:{SPIFFE}\nuri:other", "uri:" + "x" * 501],
)  # fmt: skip
def test_nothing_else_is_taken_for_a_certificate(given: str) -> None:
    with pytest.raises(ValueError, match="a certificate is named by"):
        normal_binding(given)


def test_a_certificate_fits_by_its_fingerprint_or_a_name_that_it_carries() -> None:
    shown = ClientCertificate(
        FINGERPRINT, frozenset({f"uri:{SPIFFE}", "dns:refunds.example"}), not_after=1000.0
    )
    for binding in (f"sha256:{FINGERPRINT}", f"uri:{SPIFFE}", "dns:refunds.example"):
        assert shown.fits(binding, now=1000.0)
        assert not shown.fits(binding, now=1000.5), "it has expired since the connection was opened"
    for binding in ("sha256:" + "cd" * 32, "uri:spiffe://shop.example/agents", f"dns:{SPIFFE}", "dns:example",
                    "uri:refunds.example", "", FINGERPRINT):  # fmt: skip
        assert not shown.fits(binding, now=0.0)


# --- What the server passes on --------------------------------------------------------


async def says_who(scope: Any, receive: Any, send: Any) -> None:
    """Answers with the certificate that the application sees."""
    shown = client_certificate(scope)
    body = {"fingerprint": shown and shown.fingerprint, "names": sorted(shown.names) if shown else []}
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": json.dumps(body).encode()})


async def ask(port: int, context: ssl.SSLContext, times: int = 1, **headers: str) -> list[dict[str, Any]]:
    """So many requests on one connection."""
    limits = httpx.Limits(max_connections=1)
    async with httpx.AsyncClient(verify=context, limits=limits, headers=headers, timeout=5) as client:
        return [(await client.get(f"https://localhost:{port}/")).json() for _ in range(times)]


async def test_the_application_is_told_which_certificate_a_client_has(tmp_path: Path) -> None:
    pki, clients = make_pki(tmp_path, "localhost"), ClientCa(tmp_path)
    refunds = clients.issue("refunds", uris=[SPIFFE], dns=["Refunds.example"])
    other = clients.issue("other")
    async with https_server(pki, says_who, **_client_certificates(clients.ca_file)) as port:
        seen = await ask(port, client_context(pki.ca_file, refunds), times=3)
        assert (
            seen
            == [{"fingerprint": refunds.fingerprint, "names": ["dns:refunds.example", f"uri:{SPIFFE}"]}] * 3
        ), "every request of a connection has it"
        nameless = await ask(port, client_context(pki.ca_file, other))
        assert nameless == [{"fingerprint": other.fingerprint, "names": []}]
        nobody = {"fingerprint": None, "names": []}
        assert await ask(port, client_context(pki.ca_file)) == [nobody], "none is needed to connect"
        # What a proxy would write into a header is not believed: anybody can.
        claimed = {
            "X-Client-Cert": refunds.pem.replace("\n", "%0A"),
            "X-SSL-Client-SHA256": refunds.fingerprint,
        }
        assert await ask(port, client_context(pki.ca_file), **claimed) == [nobody]


async def test_a_certificate_that_does_not_verify_opens_no_connection(tmp_path: Path) -> None:
    pki, clients = make_pki(tmp_path, "localhost"), ClientCa(tmp_path)
    stranger = ClientCa(tmp_path / "stranger", name="test client CA")  # the same name, another key
    wrong = {
        "issued by somebody else": stranger.issue("refunds", uris=[SPIFFE]),
        "expired": clients.issue("expired", uris=[SPIFFE], days=-1),
        "meant for servers": clients.issue("server", uris=[SPIFFE], purpose=ExtendedKeyUsageOID.SERVER_AUTH),
    }
    async with https_server(pki, says_who, **_client_certificates(clients.ca_file)) as port:
        for reason, certificate in wrong.items():
            try:
                answered = await ask(port, client_context(pki.ca_file, certificate))
            except httpx.TransportError:
                continue
            pytest.fail(f"a certificate was accepted that was {reason}: {answered}")


async def test_without_a_ca_for_clients_nobody_has_a_certificate(tmp_path: Path) -> None:
    pki, clients = make_pki(tmp_path, "localhost"), ClientCa(tmp_path)
    assert _client_certificates(None) == {}
    async with https_server(pki, says_who) as port:
        shown = await ask(port, client_context(pki.ca_file, clients.issue("refunds")))
        assert shown == [{"fingerprint": None, "names": []}]


def test_a_scope_without_a_certificate_or_with_nonsense_has_none() -> None:
    for scope in ({}, {"extensions": {}}, {"extensions": {"tls": {}}},
                  {"extensions": {"tls": {"client_cert_chain": []}}},
                  {"extensions": {"tls": {"client_cert_chain": ["not a certificate"]}}}):  # fmt: skip
        assert client_certificate(scope) is None


def test_the_ca_for_clients_needs_the_servers_own_certificate(tmp_path: Path) -> None:
    """Behind a proxy that ends TLS, the gateway would never see a certificate. Say so at the start."""
    pki, clients = make_pki(tmp_path, "localhost"), ClientCa(tmp_path)
    with pytest.raises(ValueError, match="tls_client_ca_file needs tls_cert_file"):
        Settings(env="test", tls_client_ca_file=clients.ca_file)
    with pytest.raises(ValueError, match="tls_client_ca_file"):
        Settings(env="test", tls_cert_file=pki.cert_file, tls_key_file=pki.key_file,
                 tls_client_ca_file=tmp_path / "is not there")  # fmt: skip
    Settings(
        env="test", tls_cert_file=pki.cert_file, tls_key_file=pki.key_file, tls_client_ca_file=clients.ca_file
    )
