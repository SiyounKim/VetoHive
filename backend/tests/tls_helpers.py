"""Test PKI, a loopback HTTPS server (H1), and TLS in front of the stores (C3).

``make_pki`` issues certificates shaped like deploy/gen-secrets.sh's: a private CA with a
subject key identifier, and an ECDSA P-256 server certificate with SANs, an authority key
identifier and serverAuth, which Python's strict X.509 verification requires.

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
from collections.abc import AsyncIterator, Awaitable, Callable, MutableMapping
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


def make_pki(directory: Path, *hosts: str, days: int = 1) -> Pki:
    """A private CA and one server certificate for ``hosts`` (DNS names), as PEM files. The certificate is
    valid for so many days, or has expired so many days ago."""
    directory.mkdir(exist_ok=True)
    now = dt.datetime.now(dt.UTC).replace(microsecond=0)
    start = now - (dt.timedelta(minutes=5) if days > 0 else dt.timedelta(days=30))
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = (
        x509.CertificateBuilder()
        .subject_name(_name(CA_NAME))
        .issuer_name(_name(CA_NAME))
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(now + dt.timedelta(days=max(days, 1) + 1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(_usage(cert_sign=True), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    key = ec.generate_private_key(ec.SECP256R1())
    not_after = now + dt.timedelta(days=days)
    leaf = (
        x509.CertificateBuilder()
        .subject_name(_name(hosts[0]))
        .issuer_name(ca.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(_usage(cert_sign=False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(h) for h in hosts]), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )
    pki = Pki(directory / "ca.crt", directory / "server.crt", directory / "server.key", not_after)
    pki.ca_file.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    pki.cert_file.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    pki.key_file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )
    return pki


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
async def https_server(pki: Pki) -> AsyncIterator[int]:
    """The echo app over HTTPS on 127.0.0.1 (yields the port), with the API server's TLS settings."""
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    config = uvicorn.Config(
        echo, log_level="warning", lifespan="off",
        ssl_certfile=pki.cert_file, ssl_keyfile=pki.key_file, ssl_ciphers=TLS12_CIPHERS,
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
