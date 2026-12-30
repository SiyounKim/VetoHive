"""Ed25519-signed decision receipts (ADR-0002, ADR-0013).

A receipt states one decision of the gateway, so that a protected resource can check for itself,
before it acts, that this decision covers what it is about to do:

* who: tenant (``tid``), agent (``agt``), delegated user (``usr``);
* what: tool, resource (``res``), canonical arguments (``arg``), operation hash (``op``);
* on whose authority: policy version (``pol``) and policy digest (``poh``), approval (``apr``);
* on what facts: the digest of the trusted records that the decision rests on (``fct``), so that the
  resource can refuse the call when its records say something else by now
  (:mod:`honeybee.gateway.trusted`);
* which call: tool call id (``tc``) and the idempotency key sent along (``key``);
* until when: ``iat`` and ``exp``;
* which receipt: ``jti``, another one each time. A resource accepts a receipt once, and the gateway asks
  about the same record twice, before a decision and after it (ADR-0027). Without it, the receipts of two
  such questions within one second would be the same, and the second question would go unanswered.

Two kinds share this format and one key, told apart by ``mod``:

* ``execute``: the gateway attaches the receipt to the request it sends to the resource. It is
  also bound to that request (:class:`RequestBinding`): origin (``ori``), method (``mth``), and
  digests of the request target (``pth``) and of the body (``bdy``), so a captured receipt cannot
  carry other arguments (RR-23). ``lookup`` is the same for the gateway's own question about the
  outcome of an earlier call, and ``facts`` for its question about the records a decision needs:
  neither authorizes anything else.
* ``authorize_only``: the gateway hands the receipt to the agent, which presents it to the
  resource itself. There is no request to bind, so the resource must compare the arguments. A
  resource that does not verify the receipt makes this mode advisory.

Values that a log should not repeat (user, resource, arguments, target, body) are SHA-256 digests,
which also keeps the receipt's size fixed: it travels in a header. The arguments' digest is taken
over their RFC 8785 form (:func:`honeybee.canonical.jcs`), so a resource can recompute it in any
language. Every claim is always present, ``null`` where it does not apply: a resource never has to
guess whether something is missing.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from dataclasses import dataclass
from typing import Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

RECEIPT_VERSION = 2
RECEIPT_TTL_SECONDS = 120  # at most; a receipt for a request lives as long as the request may take
CLOCK_TOLERANCE_SECONDS = 30  # added to that, for a resource whose clock runs ahead

Mode = Literal["execute", "authorize_only", "lookup", "facts"]


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def digest_or_none(value: str | None) -> str | None:
    return None if value is None else _sha256(value.encode())


@dataclass(frozen=True, slots=True)
class Authorization:
    """What the policy engine decided, as a receipt states it."""

    tenant_id: str
    agent_id: str
    user_subject: str | None
    tool: str
    operation_hash: str
    tool_call_id: str
    resource: str | None
    arguments_sha256: str  # honeybee.canonical.arguments_sha256
    policy_version: int | None = None  # None: nothing has been decided (the question for the facts)
    policy_hash: str | None = None
    approval_id: str | None = None
    facts_sha256: str | None = None  # honeybee.policy.facts.TrustedFacts

    def claims(self) -> dict[str, object]:
        return {
            "tid": self.tenant_id,
            "agt": self.agent_id,
            "usr": digest_or_none(self.user_subject),
            "tool": self.tool,
            "op": self.operation_hash,
            "tc": self.tool_call_id,
            "res": digest_or_none(self.resource),
            "arg": self.arguments_sha256,
            "pol": self.policy_version,
            "poh": self.policy_hash,
            "apr": self.approval_id,
            "fct": self.facts_sha256,
        }


@dataclass(frozen=True, slots=True)
class RequestBinding:
    """The HTTP request a receipt authorizes, exactly as it goes on the wire.

    ``target`` is the request target in origin form: the raw path and, when there is one,
    ``?`` and the raw query (``/v1/orders/A-1%2Fx?state=open``). ``body`` holds the exact body
    bytes, ``b""`` for none. ``origin`` is the scheme, host and port the connector names, whatever
    address the connection goes to. ``user`` is the delegated user the request names in
    ``X-Honeybee-User``, None when it names none, and ``idempotency_key`` the key it carries.
    """

    method: str
    target: bytes
    body: bytes
    origin: str = ""
    user: str | None = None
    idempotency_key: str | None = None

    def claims(self) -> dict[str, object]:
        return {
            "mth": self.method.upper(),
            "pth": _sha256(self.target),
            "bdy": _sha256(self.body),
            "ori": self.origin,
            "usr": digest_or_none(self.user),  # what the resource is told about the user
            "key": self.idempotency_key,
        }


_UNBOUND: dict[str, object] = {"mth": None, "pth": None, "bdy": None, "ori": None, "key": None}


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
        authorization: Authorization,
        request: RequestBinding | None = None,
        *,
        question: Literal["lookup", "facts"] | None = None,
        ttl_seconds: float = RECEIPT_TTL_SECONDS,
    ) -> str:
        """The receipt for ``authorization``: for the request the gateway is about to send, or,
        without one, for the agent to present itself (``authorize_only``). ``question``: the request
        only asks something, and the receipt authorizes nothing but that."""
        now = int(time.time())
        mode: Mode = "authorize_only" if request is None else question or "execute"
        payload: dict[str, object] = {
            "v": RECEIPT_VERSION,
            "mod": mode,
            "kid": self.key_id,
            "jti": secrets.token_urlsafe(12),
            "iat": now,
            "exp": now + int(min(max(ttl_seconds, 1), RECEIPT_TTL_SECONDS)),
            **authorization.claims(),
            **(_UNBOUND if request is None else request.claims()),
        }
        return self.sign_claims(payload)

    def sign_claims(self, payload: dict[str, object]) -> str:
        body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        sig = self.private_key.sign(body)
        return base64.urlsafe_b64encode(body).decode() + "." + base64.urlsafe_b64encode(sig).decode()


def verify_receipt(
    receipt: str,
    public_key: Ed25519PublicKey,
    *,
    authorization: Authorization,
    request: RequestBinding | None = None,
) -> dict[str, object]:
    """Reference check of every claim: the receipt must state exactly ``authorization`` and, with
    ``request``, be bound to exactly that request. (What a resource checks is in
    ``honeybee_demo/receipts.py``, which uses nothing of Honeybee.)"""
    body_b64, _, sig_b64 = receipt.partition(".")
    body = base64.urlsafe_b64decode(body_b64)
    try:
        public_key.verify(base64.urlsafe_b64decode(sig_b64), body)
    except InvalidSignature as exc:
        raise ValueError("invalid receipt signature") from exc
    payload: dict[str, object] = json.loads(body)
    if payload.get("v") != RECEIPT_VERSION:
        raise ValueError("unknown receipt version")
    exp = payload.get("exp")
    if not isinstance(exp, int) or exp < time.time():
        raise ValueError("receipt expired")
    expected = authorization.claims() | (_UNBOUND if request is None else request.claims())
    different = sorted(k for k, v in expected.items() if k not in payload or payload[k] != v)
    if different:
        raise ValueError(f"receipt is for something else: {', '.join(different)}")
    return payload
