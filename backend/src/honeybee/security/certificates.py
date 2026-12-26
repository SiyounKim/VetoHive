"""The certificate that a client has shown on its connection, and what a credential says about it.

A credential can be bound to a certificate: ``sha256:<fingerprint>`` for exactly one, or ``uri:<name>`` or
``dns:<name>`` for whoever the client CA has given that name. A key that is bound is worth nothing without the
private key of the certificate, which never leaves the agent (ADR-0022).

The web server verifies the certificate during the handshake, against the CA in
``HONEYBEE_TLS_CLIENT_CA_FILE``, and hands it to the application in the form of the ASGI TLS extension
(``honeybee.serving``).
"""

from __future__ import annotations

import contextlib
import re
from collections.abc import Mapping
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes

_BINDING = re.compile(r"sha256:[0-9a-f]{64}|uri:[^\s*]{3,500}|dns:[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?")
_FINGERPRINT = re.compile(r"sha-?256(?: fingerprint)?[:=]\s*([0-9a-f]{2}(?::?[0-9a-f]{2}){31})", re.I)


@dataclass(frozen=True, slots=True)
class ClientCertificate:
    fingerprint: str  # SHA-256 of the certificate, in hexadecimal
    names: frozenset[str]  # its subject alternative names, as "uri:..." and "dns:..."
    not_after: float

    def fits(self, binding: str, now: float) -> bool:
        """Whether a credential with this binding may be used with it. The end of its validity counts on
        connections that were opened before, too."""
        return now <= self.not_after and binding in (f"sha256:{self.fingerprint}", *self.names)


def client_certificate(scope: Mapping[str, Any]) -> ClientCertificate | None:
    """The verified certificate of whoever sent this request. None: they have shown none, or one that we
    cannot read, which does not fit any credential then."""
    chain = scope.get("extensions", {}).get("tls", {}).get("client_cert_chain") or ()
    try:
        return _parsed(chain[0]) if chain else None
    except ValueError:
        return None


@lru_cache(maxsize=1024)
def _parsed(pem: str) -> ClientCertificate:
    certificate = x509.load_pem_x509_certificate(pem.encode())
    uris: list[str] = []
    hosts: list[str] = []
    with contextlib.suppress(x509.ExtensionNotFound):  # it has no names; its fingerprint is enough
        names = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        uris = names.get_values_for_type(x509.UniformResourceIdentifier)
        hosts = names.get_values_for_type(x509.DNSName)
    return ClientCertificate(
        fingerprint=certificate.fingerprint(hashes.SHA256()).hex(),
        names=frozenset([f"uri:{name}" for name in uris] + [f"dns:{name.lower()}" for name in hosts]),
        not_after=certificate.not_valid_after_utc.timestamp(),
    )


def normal_binding(text: str) -> str:
    """The binding as it is stored, or ValueError. Takes a fingerprint as openssl prints it, too."""
    text = text.strip()
    printed = _FINGERPRINT.fullmatch(text)
    if printed:
        text = "sha256:" + printed.group(1).replace(":", "").lower()
    elif text.lower().startswith("dns:"):
        text = text.lower()
    if not _BINDING.fullmatch(text):
        raise ValueError(
            "a certificate is named by sha256:<fingerprint>, uri:<name> or dns:<name>, without wildcards"
        )
    return text
