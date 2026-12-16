"""Verifying Honeybee decision receipts inside a protected service (defence in depth).

The gateway attaches an Ed25519-signed receipt (``X-Honeybee-Receipt``) to every call it
executes. A service that checks it accepts a call only when Honeybee authorized *this tool*
for *this tool call* moments ago, only once, and only *as the gateway sent it*. A leaked
service credential alone is then not enough to call the service, a captured request cannot
be replayed, and a captured receipt cannot carry other arguments.

What this verifier enforces:

* signature, freshness and single use (by tool call id);
* the tool, the tool call and the agent, which the gateway also sends as headers, and the
  tenant when the service pins one (the gateway signs receipts for every tenant with one key,
  so a service that belongs to one tenant should pin that tenant's id);
* the request itself: ``mth`` (the method), ``pth`` and ``bdy`` (SHA-256 of the request target
  and of the body bytes, exactly as they arrived). A receipt without them is refused, which
  also keeps receipts that the gateway hands to agents for ``authorize_only`` tools away from
  services that only the gateway may call.

Receipts also name the operation hash, which a service cannot recompute (it covers the tool
definition and the canonical arguments); the request digests are what binds the arguments.
They compare bytes, so anything between the gateway and the service that re-encodes the
request (a proxy that normalises paths or rewrites bodies) makes every call fail, never pass.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import time
from collections import OrderedDict
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

MAX_RECEIPT_BYTES = 2048
CLOCK_SKEW_SECONDS = 30
KEY_REFRESH_INTERVAL_SECONDS = 10.0


class ReceiptError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


@dataclass(frozen=True, slots=True)
class VerifiedReceipt:
    tenant_id: str
    agent_id: str
    tool: str
    tool_call_id: str
    operation_hash: str
    expires_at: int


def _b64decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def public_key_from_jwk(jwk: Mapping[str, Any]) -> Ed25519PublicKey:
    if jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519" or not isinstance(jwk.get("x"), str):
        raise ValueError("not an Ed25519 public JWK")
    return Ed25519PublicKey.from_public_bytes(_b64decode(jwk["x"]))


def request_target(scope: Mapping[str, Any]) -> bytes:
    """The request target as it arrived, from an ASGI scope: raw path, then ``?query`` if any.

    ``raw_path`` is optional in ASGI; without it the decoded path is used, which differs from
    what the gateway signed whenever the path was percent-encoded, so such calls fail closed.
    """
    raw = scope.get("raw_path")
    path = raw if isinstance(raw, bytes) else str(scope.get("path", "")).encode()
    query = scope.get("query_string") or b""
    return path + b"?" + query if query else path


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class ReceiptVerifier:
    """Checks signature, freshness, tool, tool call, agent and the request; remembers receipts.

    Keys come from a static mapping (key id → public key) or from the gateway's
    ``/v1/gateway/receipt-keys`` endpoint, fetched again (at most every 10 seconds) when a
    receipt names an unknown key.
    """

    def __init__(
        self,
        keys: Mapping[str, Ed25519PublicKey] | None = None,
        *,
        keys_url: str | None = None,
        http: httpx.AsyncClient | None = None,
        clock: Callable[[], float] = time.time,
        max_remembered: int = 100_000,
        tenant_id: str | None = None,
    ):
        if keys is None and keys_url is None:
            raise ValueError("ReceiptVerifier needs keys or a keys_url")
        self._tenant_id = tenant_id
        self._keys: dict[str, Ed25519PublicKey] = dict(keys or {})
        self._keys_url = keys_url
        self._http = http
        self._clock = clock
        self._last_fetch = float("-inf")
        self._seen: OrderedDict[str, int] = OrderedDict()  # tool call id -> expiry
        self._max_remembered = max_remembered

    async def _key(self, kid: str) -> Ed25519PublicKey:
        key = self._keys.get(kid)
        if key is None and self._keys_url is not None:
            now = self._clock()
            if now - self._last_fetch >= KEY_REFRESH_INTERVAL_SECONDS:  # bounded refetching
                self._last_fetch = now
                await self._fetch_keys()
                key = self._keys.get(kid)
        if key is None:
            raise ReceiptError("receipt_unknown_key")
        return key

    async def _fetch_keys(self) -> None:
        assert self._keys_url is not None
        client = self._http or httpx.AsyncClient(follow_redirects=False, trust_env=False)
        try:
            response = await client.get(self._keys_url, timeout=5.0)
            response.raise_for_status()
            for jwk in response.json().get("keys", []):
                try:
                    self._keys[str(jwk["kid"])] = public_key_from_jwk(jwk)
                except (KeyError, TypeError, ValueError):
                    continue
        except (httpx.HTTPError, ValueError, AttributeError):
            return  # keep the keys already known; unknown key ids stay unknown
        finally:
            if self._http is None:
                await client.aclose()

    async def verify(
        self,
        receipt: str,
        *,
        tool: str,
        tool_call_id: str,
        agent_id: str,
        method: str,
        target: bytes,
        body: bytes,
    ) -> VerifiedReceipt:
        """Accept ``receipt`` for one incoming request, or raise :class:`ReceiptError`.

        ``tool_call_id`` and ``agent_id`` come from the gateway's headers; both must match.
        ``method``, ``target`` (see :func:`request_target`) and ``body`` describe the request
        exactly as it arrived; the receipt must have been signed for exactly that request.
        """
        if not receipt or len(receipt) > MAX_RECEIPT_BYTES:
            raise ReceiptError("receipt_invalid")
        claims_b64, _, sig_b64 = receipt.partition(".")
        try:
            signed = _b64decode(claims_b64)  # the receipt's own bytes; ``body`` is the request's
            signature = _b64decode(sig_b64)
            claims = json.loads(signed)
        except (binascii.Error, ValueError):
            raise ReceiptError("receipt_invalid") from None
        if not isinstance(claims, dict) or not isinstance(claims.get("kid"), str):
            raise ReceiptError("receipt_invalid")
        key = await self._key(claims["kid"])
        try:
            key.verify(signature, signed)
        except InvalidSignature:
            raise ReceiptError("receipt_bad_signature") from None

        now = self._clock()
        exp, iat = claims.get("exp"), claims.get("iat")
        if (
            not isinstance(exp, int)
            or not isinstance(iat, int)
            or isinstance(exp, bool)
            or isinstance(iat, bool)
        ):
            raise ReceiptError("receipt_invalid")
        if exp < now:
            raise ReceiptError("receipt_expired")
        if iat > now + CLOCK_SKEW_SECONDS:
            raise ReceiptError("receipt_not_yet_valid")
        if self._tenant_id is not None and claims.get("tid") != self._tenant_id:
            raise ReceiptError("receipt_wrong_tenant")
        if claims.get("tool") != tool:
            raise ReceiptError("receipt_wrong_tool")
        tc = claims.get("tc")
        if not isinstance(tc, str) or tc != tool_call_id:
            raise ReceiptError("receipt_wrong_call")
        if claims.get("agt") != agent_id:
            raise ReceiptError("receipt_wrong_agent")
        if not all(isinstance(claims.get(k), str) for k in ("mth", "pth", "bdy")):
            raise ReceiptError("receipt_unbound")  # not issued for a request the gateway sent
        if claims["mth"] != method.upper():
            raise ReceiptError("receipt_wrong_method")
        if claims["pth"] != _digest(target):
            raise ReceiptError("receipt_wrong_target")
        if claims["bdy"] != _digest(body):
            raise ReceiptError("receipt_wrong_body")
        self._remember(tc, exp, now)
        return VerifiedReceipt(
            tenant_id=str(claims.get("tid")),
            agent_id=str(claims.get("agt")),
            tool=tool,
            tool_call_id=tc,
            operation_hash=str(claims.get("op")),
            expires_at=exp,
        )

    def _remember(self, tool_call_id: str, exp: int, now: float) -> None:
        while self._seen and next(iter(self._seen.values())) < now:  # roughly time-ordered
            self._seen.popitem(last=False)
        if tool_call_id in self._seen:
            raise ReceiptError("receipt_replayed")
        if len(self._seen) >= self._max_remembered:
            raise ReceiptError("receipt_capacity")  # fail closed rather than forget
        self._seen[tool_call_id] = exp
