"""Test PKI, a loopback HTTPS server (H1), and TLS in front of the stores (C3).

``make_pki`` issues certificates shaped like deploy/gen-secrets.sh's: a private CA with a
subject key identifier, and an ECDSA P-256 server certificate with SANs, an authority key
identifier and serverAuth, which Python's strict X.509 verification requires. ``ClientCa`` issues those that
clients show (RR-30).

``tls_front`` is what a client meets instead of PostgreSQL or Valkey: it has the certificate that a test
gives it, passes everything on to the real server, and remembers what clients sent before they were sure.
"""

from __future__ import annotations

import asyncio
import contextlib
import datetime as dt
import json
import socket
import ssl
import struct
from collections.abc import AsyncIterator, Awaitable, Callable, MutableMapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from honeybee.tls import TLS12_CIPHERS

Scope = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[MutableMapping[str, Any]]]
Send = Callable[[MutableMapping[str, Any]], Awaitable[None]]

CA_NAME = "test deployment CA"


@dataclass(frozen=True)
class Pki:
    ca_file: Path
    cert_file: Path
    key_file: Path
    not_after: dt.datetime


def _name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _usage(*, cert_sign: bool) -> x509.KeyUsage:
    return x509.KeyUsage(
        digital_signature=not cert_sign, content_commitment=False, key_encipherment=False,
        data_encipherment=False, key_agreement=False, key_cert_sign=cert_sign, crl_sign=cert_sign,
        encipher_only=False, decipher_only=False,
    )  # fmt: skip


def _start(now: dt.datetime, days: int) -> dt.datetime:
    return now - (dt.timedelta(minutes=5) if days > 0 else dt.timedelta(days=30))


def _new_ca(name: str, days: int) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    now = dt.datetime.now(dt.UTC).replace(microsecond=0)
    key = ec.generate_private_key(ec.SECP256R1())
    certificate = (
        x509.CertificateBuilder()
        .subject_name(_name(name))
        .issuer_name(_name(name))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_start(now, days))
        .not_valid_after(now + dt.timedelta(days=max(days, 1) + 1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(_usage(cert_sign=True), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    return key, certificate


def _issue(
    ca_key: ec.EllipticCurvePrivateKey,
    ca: x509.Certificate,
    subject: str,
    names: Sequence[x509.GeneralName],
    days: int,
    purpose: x509.ObjectIdentifier,
    cert_file: Path,
    key_file: Path,
) -> x509.Certificate:
    """A certificate that is valid for so many days, or has expired so many days ago, as PEM files."""
    now = dt.datetime.now(dt.UTC).replace(microsecond=0)
    key = ec.generate_private_key(ec.SECP256R1())
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(subject))
        .issuer_name(ca.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_start(now, days))
        .not_valid_after(now + dt.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(_usage(cert_sign=False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([purpose]), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False
        )
    )
    if names:
        builder = builder.add_extension(x509.SubjectAlternativeName(names), critical=False)
    certificate = builder.sign(ca_key, hashes.SHA256())
    cert_file.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )
    return certificate


def make_pki(directory: Path, *hosts: str, days: int = 1) -> Pki:
    """A private CA and one server certificate for ``hosts`` (DNS names), as PEM files. The certificate is
    valid for so many days, or has expired so many days ago."""
    directory.mkdir(exist_ok=True)
    ca_key, ca = _new_ca(CA_NAME, days)
    cert_file, key_file = directory / "server.crt", directory / "server.key"
    names = [x509.DNSName(h) for h in hosts]
    leaf = _issue(ca_key, ca, hosts[0], names, days, ExtendedKeyUsageOID.SERVER_AUTH, cert_file, key_file)
    ca_file = directory / "ca.crt"
    ca_file.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    return Pki(ca_file, cert_file, key_file, leaf.not_valid_after_utc)


@dataclass(frozen=True)
class ClientCertificateFiles:
    cert_file: Path
    key_file: Path
    pem: str
    fingerprint: str
    not_after: dt.datetime


class ClientCa:
    """Whoever issues the certificates of agents: what HONEYBEE_TLS_CLIENT_CA_FILE names."""

    def __init__(self, directory: Path, name: str = "test client CA") -> None:
        directory.mkdir(exist_ok=True)
        self._directory = directory
        self._key, self._certificate = _new_ca(name, 30)
        self.ca_file = directory / "clients-ca.crt"
        self.ca_file.write_bytes(self._certificate.public_bytes(serialization.Encoding.PEM))

    def issue(
        self, name: str, *, uris: Sequence[str] = (), dns: Sequence[str] = (), days: int = 1,
        purpose: x509.ObjectIdentifier = ExtendedKeyUsageOID.CLIENT_AUTH,
    ) -> ClientCertificateFiles:  # fmt: skip
        names: list[x509.GeneralName] = [x509.UniformResourceIdentifier(u) for u in uris]
        names += [x509.DNSName(d) for d in dns]
        cert_file, key_file = self._directory / f"{name}.crt", self._directory / f"{name}.key"
        issued = _issue(self._key, self._certificate, name, names, days, purpose, cert_file, key_file)
        return ClientCertificateFiles(
            cert_file, key_file, cert_file.read_text(), issued.fingerprint(hashes.SHA256()).hex(),
            issued.not_valid_after_utc,
        )  # fmt: skip


def with_client_certificate(app: Any, certificate: ClientCertificateFiles | None) -> Any:
    """An app as clients meet it whose connections have this certificate, as the web server would say it."""

    async def told(scope: Scope, receive: Receive, send: Send) -> None:
        chain = [certificate.pem] if certificate else []
        await app({**scope, "extensions": {"tls": {"client_cert_chain": chain}}}, receive, send)

    return told


def client_context(server_ca: Path, shown: ClientCertificateFiles | None = None) -> ssl.SSLContext:
    """What a client connects with, and the certificate that it shows if it is asked for one."""
    context = ssl.create_default_context(cafile=str(server_ca))
    if shown is not None:
        context.load_cert_chain(shown.cert_file, shown.key_file)
    return context


async def echo(scope: Scope, receive: Receive, send: Send) -> None:
    """Answers with the request as it arrived: method, target, body, two headers, client port."""
    if scope["type"] != "http":
        return
    body = b""
    while True:
        message = await receive()
        body += message.get("body", b"")
        if not message.get("more_body"):
            break
    headers = {k.decode(): v.decode() for k, v in scope["headers"]}
    target = scope["raw_path"] + (b"?" + scope["query_string"] if scope["query_string"] else b"")
    seen = {"method": scope["method"], "target": target.decode(), "body": body.decode(),
            "host": headers.get("host"), "receipt": headers.get("x-honeybee-receipt"),
            "client_port": scope["client"][1]}  # fmt: skip
    await send(
        {"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]}
    )
    await send({"type": "http.response.body", "body": json.dumps(seen).encode()})


@contextlib.asynccontextmanager
async def https_server(pki: Pki, app: Any = echo, **options: Any) -> AsyncIterator[int]:
    """An app (the echo) over HTTPS on 127.0.0.1 (yields the port), with the API server's TLS settings."""
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    config = uvicorn.Config(
        app, log_level="warning", lifespan="off",
        ssl_certfile=pki.cert_file, ssl_keyfile=pki.key_file, ssl_ciphers=TLS12_CIPHERS, **options,
    )  # fmt: skip
    server = uvicorn.Server(config)
    task = asyncio.create_task(server.serve(sockets=[sock]))
    try:
        while not server.started:  # noqa: ASYNC110 - uvicorn offers no event to wait on
            await asyncio.sleep(0.01)
        yield int(sock.getsockname()[1])
    finally:
        server.should_exit = True
        await task


SSL_REQUEST = struct.pack("!ii", 8, 80877103)  # PostgreSQL: "may this connection be encrypted?"


@dataclass
class Front:
    port: int = 0
    in_the_clear: bytearray = field(default_factory=bytearray)  # what clients sent without TLS
    encrypted: bytearray = field(default_factory=bytearray)  # ... and what they sent after a handshake
    versions: set[str] = field(default_factory=set)  # of TLS, one entry per handshake that was completed


@contextlib.asynccontextmanager
async def tls_front(
    speaks: Literal["postgresql", "redis"], target: tuple[str, int], pki: Pki | None, *, answer: bytes = b"S"
) -> AsyncIterator[Front]:
    """In front of the server at ``target``. ``answer`` is what a PostgreSQL client hears when it asks for
    TLS: ``S`` for yes. Without ``pki`` there is no TLS, and nothing is passed on."""
    front = Front()
    context = None
    if pki is not None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(pki.cert_file, pki.key_file)

    async def copy(source: asyncio.StreamReader, to: asyncio.StreamWriter, seen: bytearray | None) -> None:
        with contextlib.suppress(OSError):
            while data := await source.read(65536):
                if seen is not None:
                    seen += data
                to.write(data)
                await to.drain()
        to.close()

    async def client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            if speaks == "postgresql":
                front.in_the_clear += await reader.readexactly(len(SSL_REQUEST))
                writer.write(answer)
                if context is not None and answer == b"S":
                    await writer.start_tls(context)  # raises if the client turns away
            if context is None or (speaks == "postgresql" and answer != b"S"):
                front.in_the_clear += await reader.read(65536)
                return
            front.versions.add(writer.get_extra_info("ssl_object").version())
            back, forth = await asyncio.open_connection(*target)
            await asyncio.gather(copy(reader, forth, front.encrypted), copy(back, writer, None))
        except (OSError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()

    server = await asyncio.start_server(client, "127.0.0.1", 0, ssl=context if speaks == "redis" else None)
    front.port = server.sockets[0].getsockname()[1]
    try:
        yield front
    finally:
        server.close()
