"""A company's financial authority: an example to build one by, and the one of the demo and the tests.
Every record in it is synthetic.

What finance decides about refunds is on record here and nowhere else. The support desk has no way in, no
agent has a tool that leads here, and the gateway's token can read and nothing more. When the gateway asks
about a payment, the answer is signed with a key that only this system has, for this gateway and this
question (``docs/financial-authority.md``, :mod:`honeybee.records.authority`).

What a real one has to add to its own books is :meth:`Signer.statement` and the few lines of
:meth:`AuthorityLike.handle`. It needs none of Honeybee's code: any JSON Web Token library will do.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping
from typing import Any

import jwt
from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePrivateKey, EllipticCurvePublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from jwt.algorithms import ECAlgorithm, OKPAlgorithm

from honeybee_demo.replies import Fault, Reply, bearer

# Ed25519 or P-256 (ES256). RSA would do as well.
SigningKey = Ed25519PrivateKey | EllipticCurvePrivateKey
VerifyingKey = Ed25519PublicKey | EllipticCurvePublicKey

FINANCE_HOST = "finance.example"
ISSUER, AUDIENCE = f"https://{FINANCE_HOST}", "honeybee-demo"
READ_AUTHORIZATIONS = "synthetic-finance-read"
STATEMENT_PATH = "/v1/refund-authorizations/"
STATEMENT_TYPE = "honeybee-authorization+jwt"
WEEK = 7 * 86_400


def public_jwk(key: VerifyingKey, key_id: str) -> dict[str, str]:
    """A public key as a JSON Web Key, with the name by which statements name it."""
    if isinstance(key, Ed25519PublicKey):
        return {**OKPAlgorithm.to_jwk(key, as_dict=True), "use": "sig", "kid": key_id}
    return {**ECAlgorithm.to_jwk(key, as_dict=True), "use": "sig", "kid": key_id}


class Signer:
    """The key, and how the authority names itself."""

    def __init__(
        self, issuer: str = ISSUER, key_id: str = "synthetic-1", key: SigningKey | bytes | None = None
    ) -> None:
        """``key``: bytes are the 32 of an Ed25519 key. None: one that is new each time."""
        self.issuer, self.key_id = issuer, key_id
        self.key: SigningKey = (
            Ed25519PrivateKey.generate()
            if key is None
            else Ed25519PrivateKey.from_private_bytes(key)
            if isinstance(key, bytes)
            else key
        )
        self.algorithm = "EdDSA" if isinstance(self.key, Ed25519PrivateKey) else "ES256"

    def public(self) -> dict[str, str]:
        """What the company gives to the gateway, once and by hand: the public half, as a JSON Web Key."""
        return public_jwk(self.key.public_key(), self.key_id)

    def statement(
        self,
        payment: str,
        authorization: Mapping[str, Any] | None,
        *,
        nonce: str,
        now: float,
        audience: str = AUDIENCE,
        **more: Any,
    ) -> str:
        claims = {
            "ver": 1,
            "iss": self.issuer,
            "aud": audience,
            "iat": int(now),
            "nonce": nonce,
            "payment": payment,
            "authorization": authorization,
        }
        headers = {"typ": STATEMENT_TYPE, "kid": self.key_id}
        return jwt.encode(claims | more, self.key, algorithm=self.algorithm, headers=headers)


class AuthorityLike:
    """Refund authorizations, one per payment: what finance has decided last."""

    def __init__(self, clock: Callable[[], float], signer: Signer | None = None) -> None:
        self.clock = clock
        self.signer = signer or Signer()
        self.audience = AUDIENCE
        self.authorizations: dict[str, dict[str, Any]] = {}
        self.fault = Fault()
        self._made = 0

    # ------------------------------------------------------------------------ what finance does
    def authorize(
        self,
        payment: str,
        customer: str,
        amount: int,
        *,
        by: str,
        currency: str = "usd",
        at: float | None = None,
        valid_from: float | None = None,
        valid_until: float | None = None,
        uses: int | None = None,
        status: str = "approved",
        **more: Any,
    ) -> str:
        when = int(at or self.clock())
        begins = int(valid_from or when)
        self._made += 1
        self.authorizations[payment] = {
            "id": f"RA-{1000 + self._made}",
            "operation": "refund",
            "status": status,
            "customer": customer,
            "amount": amount,
            "currency": currency,
            "approved_by": by,
            "approved_at": when,
            "valid_from": begins,
            "valid_until": int(valid_until or begins + WEEK),
            "constraints": {} if uses is None else {"uses": uses},
        } | more
        return str(self.authorizations[payment]["id"])

    def decide(self, payment: str, status: str) -> None:
        """Finance changes its mind: ``revoked``, ``rejected``, ``pending``, or ``approved`` after all."""
        self.authorizations[payment] = self.authorizations[payment] | {"status": status}

    def forget(self, payment: str) -> None:
        self.authorizations.pop(payment, None)

    # ----------------------------------------------------------------------------- the interface
    def handle(
        self,
        method: str,
        path: str,
        params: Iterable[tuple[str, str]],
        headers: Mapping[str, str],
        body: bytes,
    ) -> Reply:
        if bearer(headers) != READ_AUTHORIZATIONS:
            return Reply(401, {"error": "unauthorized"})
        payment = path.removeprefix(STATEMENT_PATH)
        if method != "GET" or payment == path or not re.fullmatch(r"[^/]{1,300}", payment):
            return Reply(404, {"error": "not_found"})
        nonce = headers.get("honeybee-nonce", "")
        if not re.fullmatch(r"[A-Za-z0-9_-]{16,200}", nonce):
            return Reply(400, {"error": "nonce_required"})
        said = self.signer.statement(
            payment,
            self.authorizations.get(payment),
            nonce=nonce,
            now=self.clock(),
            audience=self.audience,
        )
        return Reply(200, {"statement": said}, {"Cache-Control": "no-store"})
