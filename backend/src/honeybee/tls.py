"""TLS for the API server and for the gateway's outbound calls.

Serving: with ``HONEYBEE_TLS_CERT_FILE`` and ``HONEYBEE_TLS_KEY_FILE`` (PEM) the API serves
HTTPS itself: TLS 1.3, or TLS 1.2 with forward-secret AEAD cipher suites only. Behind a
TLS-terminating proxy or ingress, leave both unset. The certificate's expiry is exported as
``honeybee_tls_certificate_expiry_timestamp_seconds`` so that an alert can fire before it lapses.

Outbound: connectors and webhooks verify server certificates against the public roots that
httpx uses by default (certifi) and, when ``HONEYBEE_OUTBOUND_CA_FILE`` names one, the
operator's own CA certificates as well: for protected resources whose certificates come from a
private CA. Verification and host name checks are never switched off.
"""

from __future__ import annotations

import ssl
from pathlib import Path

import httpx
from cryptography import x509

# OpenSSL cipher string for TLS 1.2 (TLS 1.3 suites are configured separately and are all AEAD).
TLS12_CIPHERS = "ECDHE+AESGCM:ECDHE+CHACHA20"


def outbound_ssl_context(extra_ca_file: Path | None = None) -> ssl.SSLContext:
    """Public roots plus the operator's extra CA certificates, if configured."""
    context = httpx.create_ssl_context(trust_env=False)
    if extra_ca_file is not None:
        context.load_verify_locations(cafile=str(extra_ca_file))
    return context


def certificate_expiry(cert_file: Path) -> float:
    """When the first certificate in a PEM file expires, as a Unix timestamp."""
    certificate = x509.load_pem_x509_certificate(cert_file.read_bytes())
    return certificate.not_valid_after_utc.timestamp()
