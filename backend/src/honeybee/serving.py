"""The HTTP server's side of mutual TLS: the application is told which certificate a client has shown.

uvicorn asks clients for a certificate and verifies it, but keeps it to itself. This protocol class passes it
on, in the form of the ASGI TLS extension (https://asgi.readthedocs.io/en/latest/specs/tls.html), so that the
application does not depend on uvicorn. ``honeybee serve`` uses it when HONEYBEE_TLS_CLIENT_CA_FILE is set.

Only a certificate that the handshake has verified gets here: a client that shows another one gets no
connection, and one that shows none gets one without the extension's chain.
"""

from __future__ import annotations

import asyncio
import ssl

from uvicorn.protocols.http.httptools_impl import HttpToolsProtocol


class WithClientCertificate(HttpToolsProtocol):
    _tls: dict[object, object] | None = None

    def connection_made(self, transport: asyncio.Transport) -> None:  # type: ignore[override]
        super().connection_made(transport)
        connection = transport.get_extra_info("ssl_object")
        if connection is None or connection.context.verify_mode == ssl.CERT_NONE:
            return
        shown = connection.getpeercert(binary_form=True)
        self._tls = {
            "server_cert": None,
            "client_cert_chain": [ssl.DER_cert_to_PEM_cert(shown)] if shown else [],
            "client_cert_name": None,
            "client_cert_error": None,
            "tls_version": None,
            "cipher_suite": None,
        }

    def on_message_begin(self) -> None:
        super().on_message_begin()
        if self._tls is not None:
            self.scope["extensions"] = {"tls": self._tls}
