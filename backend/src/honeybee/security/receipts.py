"""Ed25519-signed decision receipts (ADR-0002).

Two kinds share one format and one key:

* ``authorize_only`` tools: the gateway returns a receipt to the agent, which presents it to
  the resource itself. The receipt names *this exact operation* (operation hash); a resource
  that does not verify it makes authorize-only mode advisory, as the documentation states.
* Executed calls: the gateway attaches a receipt to the request it sends to the resource. That
  receipt is also bound to the request itself (:class:`RequestBinding`): method, request target
  and body, as digests. A resource that checks them accepts the request only exactly as the
  gateway sent it, so a captured receipt cannot carry other arguments (RR-23).
"""

from __future__ import annotations

import base64
import hashlib
import json
import time
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

RECEIPT_TTL_SECONDS = 120


@dataclass(frozen=True, slots=True)
class RequestBinding:
    """The HTTP request a receipt authorizes, exactly as it goes on the wire.

    ``target`` is the request target in origin form: the raw path and, when there is one,
    ``?`` and the raw query (``/v1/orders/A-1%2Fx?state=open``). ``body`` holds the exact body
    bytes, ``b""`` for none. The receipt carries the method and SHA-256 digests of the other
    two, so it stays small and puts no argument values into a header that may be logged.
    """

    method: str
    target: bytes
    body: bytes

    def claims(self) -> dict[str, str]:
        return {
            "mth": self.method.upper(),
            "pth": hashlib.sha256(self.target).hexdigest(),
            "bdy": hashlib.sha256(self.body).hexdigest(),
        }


@dataclass(frozen=True)
class ReceiptSigner:
    private_key: Ed25519PrivateKey
    key_id: str

    @classmethod
    def from_b64(cls, raw_b64: str | None) -> ReceiptSigner:
        if raw_b64:
            key = Ed25519PrivateKey.from_private_bytes(base64.b64decode(raw_b64))
        else:  # ephemeral key: receipts verifiable only while this process lives
            key = Ed25519PrivateKey.generate()
        pub = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        return cls(private_key=key, key_id=base64.urlsafe_b64encode(pub[:9]).decode())

    def public_jwk(self) -> dict[str, str]:
        pub = self.private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        return {
            "kty": "OKP",
            "crv": "Ed25519",
            "kid": self.key_id,
            "x": base64.urlsafe_b64encode(pub).decode().rstrip("="),
        }

    def sign(
        self,
        *,
        tenant_id: str,
        agent_id: str,
        tool: str,
        operation_hash: str,
        tool_call_id: str,
        request: RequestBinding | None = None,
    ) -> str:
        """``request`` binds the receipt to the HTTP request the gateway is about to send."""
        now = int(time.time())
        payload: dict[str, object] = {
            "tid": tenant_id,
            "agt": agent_id,
            "tool": tool,
            "op": operation_hash,
            "tc": tool_call_id,
            "iat": now,
            "exp": now + RECEIPT_TTL_SECONDS,
            "kid": self.key_id,
        }
        if request is not None:
            payload |= request.claims()
        body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        sig = self.private_key.sign(body)
        return base64.urlsafe_b64encode(body).decode() + "." + base64.urlsafe_b64encode(sig).decode()


def verify_receipt(
    receipt: str,
    public_key: Ed25519PublicKey,
    *,
    operation_hash: str,
    request: RequestBinding | None = None,
) -> dict[str, object]:
    """Reference check; with ``request``, the receipt must be bound to exactly that request."""
    body_b64, _, sig_b64 = receipt.partition(".")
    body = base64.urlsafe_b64decode(body_b64)
    try:
        public_key.verify(base64.urlsafe_b64decode(sig_b64), body)
    except InvalidSignature as exc:
        raise ValueError("invalid receipt signature") from exc
    payload: dict[str, object] = json.loads(body)
    if payload.get("op") != operation_hash:
        raise ValueError("receipt is for a different operation")
    exp = payload.get("exp")
    if not isinstance(exp, int) or exp < time.time():
        raise ValueError("receipt expired")
    if request is not None and any(payload.get(k) != v for k, v in request.claims().items()):
        raise ValueError("receipt is for a different request")
    return payload
