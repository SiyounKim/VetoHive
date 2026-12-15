"""Verifying Honeybee decision receipts inside a protected service (defence in depth).

The gateway attaches an Ed25519-signed receipt (``X-Honeybee-Receipt``) to every call it
executes. A service that checks it accepts a call only when Honeybee authorized *this tool*
for *this tool call* moments ago, and only once. A leaked service credential alone is then
not enough to call the service, and a captured request cannot be replayed.

Receipts are bound to the operation hash, which a service that executes calls cannot
recompute (it covers the tool definition and the canonical arguments); binding to the tool,
the tool call, the agent and (optionally) the tenant is what this verifier enforces. The
gateway signs receipts for every tenant with one key, so a service that belongs to one tenant
should pin that tenant's id.
"""

from __future__ import annotations

import base64
import binascii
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


class ReceiptVerifier:
    """Checks signature, freshness, tool, tool call and agent; remembers receipts it accepted.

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

    async def verify(self, receipt: str, *, tool: str, tool_call_id: str, agent_id: str) -> VerifiedReceipt:
        """``tool_call_id`` and ``agent_id`` come from the gateway's headers; both must match."""
        if not receipt or len(receipt) > MAX_RECEIPT_BYTES:
            raise ReceiptError("receipt_invalid")
        body_b64, _, sig_b64 = receipt.partition(".")
        try:
            body = _b64decode(body_b64)
            signature = _b64decode(sig_b64)
            claims = json.loads(body)
        except (binascii.Error, ValueError):
            raise ReceiptError("receipt_invalid") from None
        if not isinstance(claims, dict) or not isinstance(claims.get("kid"), str):
            raise ReceiptError("receipt_invalid")
        key = await self._key(claims["kid"])
        try:
            key.verify(signature, body)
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
