"""TLS for the API server, for the gateway's outbound calls and for the connections to its stores.

Serving: with ``HONEYBEE_TLS_CERT_FILE`` and ``HONEYBEE_TLS_KEY_FILE`` (PEM) the API serves
HTTPS itself: TLS 1.3, or TLS 1.2 with forward-secret AEAD cipher suites only. Behind a
TLS-terminating proxy or ingress, leave both unset. The certificate's expiry is exported as
``honeybee_tls_certificate_expiry_timestamp_seconds`` so that an alert can fire before it lapses.

Outbound: connectors and webhooks verify server certificates against the public roots that
httpx uses by default (certifi) and, when ``HONEYBEE_OUTBOUND_CA_FILE`` names one, the
operator's own CA certificates as well: for protected resources whose certificates come from a
private CA. Verification and host name checks are never switched off.

Stores (ADR-0021): with ``HONEYBEE_DATABASE_TLS=verify-full`` and ``HONEYBEE_REDIS_TLS=verify-full``, the
default in production, a connection to PostgreSQL or Valkey is made only when it is encrypted and the
server shows a certificate for the name connected to, issued by the CA that the operator names (else by a
public one). The password goes out after that. There is no way to ask for encryption without verification:
it would look safe, and give everything to whoever answers first.
"""

from __future__ import annotations

import logging
import ssl
from collections.abc import Callable
from pathlib import Path

import httpx
from cryptography import x509

from honeybee.config import StoreSettings, check_database_url, check_redis_url

log = logging.getLogger("honeybee.tls")

# OpenSSL cipher string for TLS 1.2 (TLS 1.3 suites are configured separately and are all AEAD).
TLS12_CIPHERS = "ECDHE+AESGCM:ECDHE+CHACHA20"


def outbound_ssl_context(extra_ca_file: Path | None = None) -> ssl.SSLContext:
    """Public roots plus the operator's extra CA certificates, if configured."""
    context = httpx.create_ssl_context(trust_env=False)
    if extra_ca_file is not None:
        context.load_verify_locations(cafile=str(extra_ca_file))
    return context


Noticed = Callable[[float], None]  # is told when the certificate that a server has shown expires


def store_ssl_context(ca_file: Path | None, noticed: Noticed | None = None) -> ssl.SSLContext:
    """For a client that verifies the server: its certificate, its name, and that it is still valid. With
    ``ca_file``, no other certificates count, not even those of the public CAs."""
    context = ssl.create_default_context(cafile=str(ca_file)) if ca_file else outbound_ssl_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.set_ciphers(TLS12_CIPHERS)
    if noticed is not None:
        context.sslobject_class = _noticing(noticed)
    return context


def _noticing(noticed: Noticed) -> type[ssl.SSLObject]:
    class Noticing(ssl.SSLObject):
        def do_handshake(self) -> None:
            super().do_handshake()  # raises until the handshake is complete and verified
            certificate = self.getpeercert()
            if certificate:
                noticed(ssl.cert_time_to_seconds(str(certificate["notAfter"])))

    return Noticing


def database_ssl(settings: StoreSettings, url: str, noticed: Noticed | None = None) -> ssl.SSLContext | None:
    """What a connection to this database has to be made with. ``None``: TLS is off, and the driver
    encrypts if the server offers it, without knowing who that is."""
    named = check_database_url(url)
    if settings.database_tls != "verify-full":
        if settings.env == "production":
            log.warning("HONEYBEE_DATABASE_TLS=off: nobody verifies which database answers")
        return None
    if not named:  # a socket file: the driver would connect to it without TLS, whatever the context says
        raise ValueError("HONEYBEE_DATABASE_TLS=verify-full needs a database URL with the server's name")
    return store_ssl_context(settings.database_ca_file, noticed)


def redis_ssl(settings: StoreSettings, url: str, noticed: Noticed | None = None) -> ssl.SSLContext | None:
    """The same for Valkey. ``None``: the connection is not encrypted."""
    if not check_redis_url(url):
        if settings.env == "production":
            log.warning("HONEYBEE_REDIS_TLS=off: the connection to Valkey is not encrypted")
        return None
    return store_ssl_context(settings.redis_ca_file, noticed)


def certificate_expiry(cert_file: Path) -> float:
    """When the first certificate in a PEM file expires, as a Unix timestamp."""
    certificate = x509.load_pem_x509_certificate(cert_file.read_bytes())
    return certificate.not_valid_after_utc.timestamp()
