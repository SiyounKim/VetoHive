"""Ed25519-signed decision receipts for ``authorize_only`` tools (ADR-0002).

A resource server that executes a tool itself can verify that Honeybee authorized *this exact
operation* (operation hash) recently. Without verification at the resource, authorize-only
mode is advisory, which the documentation states explicitly.
"""

from __future__ import annotations

import base64
import json
import time
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

RECEIPT_TTL_SECONDS = 120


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
        self, *, tenant_id: str, agent_id: str, tool: str, operation_hash: str, tool_call_id: str
    ) -> str:
        now = int(time.time())
        payload = {
            "tid": tenant_id,
            "agt": agent_id,
            "tool": tool,
            "op": operation_hash,
            "tc": tool_call_id,
            "iat": now,
            "exp": now + RECEIPT_TTL_SECONDS,
            "kid": self.key_id,
        }
        body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        sig = self.private_key.sign(body)
        return base64.urlsafe_b64encode(body).decode() + "." + base64.urlsafe_b64encode(sig).decode()


def verify_receipt(receipt: str, public_key: Ed25519PublicKey, *, operation_hash: str) -> dict[str, object]:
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
    return payload
