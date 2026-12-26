"""Verifying Honeybee decision receipts inside a protected service (defence in depth).

The gateway attaches an Ed25519-signed receipt (``X-Honeybee-Receipt``) to every call it
executes. This module is a reference for the other side: it imports nothing of Honeybee, needs
only the gateway's public key, and answers one question before the service acts: *did Honeybee
authorize exactly what I am about to do, for this caller, just now, and for the first time?*

It takes two steps, because only the endpoint knows what it is about to do:

1. :meth:`ReceiptVerifier.verify` checks the receipt against the request as it arrived:

   * signature, format version, lifetime, single use, and that it was issued for a request the
     gateway sends (``mod``), not for an agent to present, nor for a mere question;
   * the tool, and every fact the gateway also puts in a header: tool call, agent, delegated user,
     idempotency key;
   * the request: method, request target and body, byte for byte;
   * the tenant and the origin (scheme, host, port), when the service pins its own: the gateway
     signs for every tenant and every resource with one key, so a service should pin both.

2. :meth:`PendingReceipt.confirm` checks the values the endpoint has parsed and will act on: the
   arguments and the resource, and that a person approved the operation where the service insists
   on that. Only then does the endpoint get the :class:`VerifiedReceipt` with the caller's
   identity. This does not repeat step 1: should the service and the gateway ever read the same
   bytes differently (a duplicate field, a number out of range), the values differ and the call
   is refused.

One check is left to the transaction that has the effect, because only there it is still true
afterwards: that the service's records say what they said when Honeybee asked them
(:meth:`VerifiedReceipt.rests_on`).

A leaked service credential alone is then not enough to call the service, a captured request
cannot be replayed, and a captured receipt fits no other request. Anything between the gateway
and the service that re-encodes requests makes every call fail, never pass.

"For the first time" is as good as the memory of used receipts (:mod:`honeybee_demo.used_receipts`): a
service that runs more than once, or that restarts, needs one that all of it shares and that lasts.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import json
import logging
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from honeybee_demo.used_receipts import InProcess, MemoryFullError, MemoryUnavailableError, UsedReceipts

log = logging.getLogger("honeybee_demo.receipts")

RECEIPT_VERSION = 2
MAX_RECEIPT_BYTES = 4096
CLOCK_SKEW_SECONDS = 30
KEY_REFRESH_INTERVAL_SECONDS = 10.0
CLAIMS = frozenset(
    {
        "v", "mod", "kid", "iat", "exp",  # the receipt itself
        "tid", "agt", "usr", "tool", "op", "tc", "res", "arg",  # what was authorized
        "pol", "poh", "apr", "fct",  # and on what grounds
        "mth", "pth", "bdy", "ori", "key",  # the request it was signed for
    }
)  # fmt: skip


class ReceiptError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _b64decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def public_key_from_jwk(jwk: Mapping[str, Any]) -> Ed25519PublicKey:
    if jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519" or not isinstance(jwk.get("x"), str):
        raise ValueError("not an Ed25519 public JWK")
    return Ed25519PublicKey.from_public_bytes(_b64decode(jwk["x"]))


def canonical(value: Any) -> str:
    """The value as RFC 8785 (JSON Canonicalization Scheme) writes it: what ``arg`` is a digest of.
    Numbers that a service could round (beyond 2^53) or that need an exponent are refused: no argument
    of these services needs one."""
    if value is None or isinstance(value, bool | str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, int | float):
        if not abs(value) <= 2**53 or "e" in (text := repr(value)):  # NaN fails the comparison, too
            raise ReceiptError("receipt_wrong_arguments")
        return str(int(value)) if value == int(value) else text  # 120 and 120.0 are the same number
    if isinstance(value, list | tuple):
        return "[" + ",".join(canonical(v) for v in value) + "]"
    if isinstance(value, dict):
        names = sorted(value, key=lambda name: name.encode("utf-16-be"))
        members = (f"{json.dumps(name, ensure_ascii=False)}:{canonical(value[name])}" for name in names)
        return "{" + ",".join(members) + "}"
    raise ReceiptError("receipt_wrong_arguments")


def record_digest(record: Mapping[str, Any] | None) -> str:
    """What ``fct`` is for a record that the service returned to the gateway's question, None for a
    record that does not exist."""
    return _digest(canonical(None if record is None else dict(record)).encode())


@dataclass(frozen=True, slots=True)
class IncomingRequest:
    """The request exactly as it arrived."""

    method: str
    target: bytes  # raw path and query
    body: bytes
    tool_call_id: str | None = None
    agent_id: str | None = None
    user: str | None = None  # percent-encoded, as in the header
    idempotency_key: str | None = None

    @classmethod
    def from_asgi(cls, scope: Mapping[str, Any], body: bytes) -> IncomingRequest:
        """``raw_path`` is optional in ASGI; without it the decoded path is used, which differs from
        what the gateway signed whenever the path was percent-encoded, so such calls fail closed.
        A header that appears twice counts as missing: which one would the service act on?"""
        raw = scope.get("raw_path")
        path = raw if isinstance(raw, bytes) else str(scope.get("path", "")).encode()
        query = scope.get("query_string") or b""

        def header(name: str) -> str | None:
            values = [v for k, v in scope.get("headers") or [] if k.lower() == name.encode()]
            return values[0].decode("latin-1") if len(values) == 1 else None

        return cls(
            method=str(scope.get("method", "")),
            target=path + b"?" + query if query else path,
            body=body,
            tool_call_id=header("x-honeybee-tool-call"),
            agent_id=header("x-honeybee-agent"),
            user=header("x-honeybee-user"),
            idempotency_key=header("idempotency-key"),
        )


@dataclass(frozen=True, slots=True)
class VerifiedReceipt:
    """What Honeybee authorized, once it has been compared with everything the service will do."""

    tenant_id: str
    agent_id: str
    user: str | None
    tool: str
    tool_call_id: str
    idempotency_key: str | None
    operation_hash: str
    arguments_sha256: str
    policy_version: int | None
    approval_id: str | None
    facts_sha256: str | None
    expires_at: int

    def rests_on(self, record: Mapping[str, Any] | None) -> bool:
        """Whether Honeybee decided on ``record`` as the service has it now. Ask in the transaction that
        has the effect: a decision about an earlier state of the record does not cover this one. A
        decision that did not ask for a record at all rests on none."""
        return self.facts_sha256 is not None and self.facts_sha256 == record_digest(record)


@dataclass(frozen=True, slots=True)
class PendingReceipt:
    """A receipt that fits the request. It names nobody until :meth:`confirm` has been called."""

    _claims: Mapping[str, Any] = field(repr=False)
    _user: str | None = field(repr=False)

    def confirm(
        self, *, arguments: Mapping[str, Any], resource: str | None, approved: bool = False
    ) -> VerifiedReceipt:
        """Accept the receipt for these values, or raise :class:`ReceiptError`. ``arguments`` are the
        tool's arguments as the endpoint parsed them, ``resource`` the name of what they concern, and
        ``approved`` says that this operation must have been approved by a person."""
        claims = self._claims
        if claims["arg"] != _digest(canonical(dict(arguments)).encode()):
            raise ReceiptError("receipt_wrong_arguments")
        if claims["res"] != (None if resource is None else _digest(resource.encode())):
            raise ReceiptError("receipt_wrong_resource")
        if approved and not isinstance(claims["apr"], str):
            raise ReceiptError("receipt_without_approval")
        return VerifiedReceipt(
            tenant_id=str(claims["tid"]),
            agent_id=str(claims["agt"]),
            user=self._user,
            tool=str(claims["tool"]),
            tool_call_id=str(claims["tc"]),
            idempotency_key=claims["key"],
            operation_hash=str(claims["op"]),
            arguments_sha256=str(claims["arg"]),
            policy_version=claims["pol"],
            approval_id=claims["apr"],
            facts_sha256=claims["fct"],
            expires_at=claims["exp"],
        )

    def tenant_asking(self) -> str:
        """For a question (modes ``lookup`` and ``facts``): whose records it is about. A question says
        nothing about anybody's authority, so there is nothing to confirm."""
        if self._claims["mod"] not in ("lookup", "facts"):
            raise ReceiptError("receipt_wrong_mode")
        return str(self._claims["tid"])


class ReceiptVerifier:
    """Step 1 above.

    Keys come from a static mapping (key id → public key) or from the gateway's
    ``/v1/gateway/receipt-keys`` endpoint, fetched again (at most every 10 seconds) when a
    receipt names an unknown key.

    ``used`` remembers the receipts that were accepted. Without it, this process does, which is
    enough only for a service that runs once and whose operations do no harm when a request that
    somebody has captured is sent again right after a restart.
    """

    def __init__(
        self,
        keys: Mapping[str, Ed25519PublicKey] | None = None,
        *,
        keys_url: str | None = None,
        http: httpx.AsyncClient | None = None,
        clock: Callable[[], float] = time.time,
        used: UsedReceipts | None = None,
        tenant_id: str | None = None,
        origin: str | None = None,
    ):
        if keys is None and keys_url is None:
            raise ValueError("ReceiptVerifier needs keys or a keys_url")
        self._tenant_id = tenant_id
        self._origin = origin.rstrip("/") if origin else None
        self._keys: dict[str, Ed25519PublicKey] = dict(keys or {})
        self._keys_url = keys_url
        self._http = http
        self._clock = clock
        self._last_fetch = float("-inf")
        self._fetching = asyncio.Lock()
        self._used = used if used is not None else InProcess(clock=clock)

    async def _key(self, kid: str) -> Ed25519PublicKey:
        if kid not in self._keys and self._keys_url is not None:
            async with self._fetching:  # who comes meanwhile waits for the same answer
                now = self._clock()
                due = now - self._last_fetch >= KEY_REFRESH_INTERVAL_SECONDS  # bounded refetching
                if kid not in self._keys and due:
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
        self, receipt: str, request: IncomingRequest, *, tool: str, mode: str = "execute"
    ) -> PendingReceipt:
        """Accept ``receipt`` for one incoming request to ``tool``, or raise :class:`ReceiptError`."""
        claims = await self._authenticate(receipt)
        if claims["v"] != RECEIPT_VERSION:
            raise ReceiptError("receipt_version")
        if not claims.keys() >= CLAIMS:  # every claim is always there, null when it does not apply
            raise ReceiptError("receipt_invalid")
        now = self._clock()
        exp, iat = claims["exp"], claims["iat"]
        if type(exp) is not int or type(iat) is not int:
            raise ReceiptError("receipt_invalid")
        if exp < now:
            raise ReceiptError("receipt_expired")
        if iat > now + CLOCK_SKEW_SECONDS:
            raise ReceiptError("receipt_not_yet_valid")
        user = self._check_facts(claims, request, tool, mode)
        await self._use_up(receipt, exp)
        return PendingReceipt(claims, user)

    async def _authenticate(self, receipt: str) -> dict[str, Any]:
        if not receipt or len(receipt) > MAX_RECEIPT_BYTES:
            raise ReceiptError("receipt_invalid")
        claims_b64, _, sig_b64 = receipt.partition(".")
        try:
            signed = _b64decode(claims_b64)
            signature = _b64decode(sig_b64)
            claims = json.loads(signed)
        except (binascii.Error, ValueError):
            raise ReceiptError("receipt_invalid") from None
        if not isinstance(claims, dict) or not isinstance(claims.get("kid"), str) or "v" not in claims:
            raise ReceiptError("receipt_invalid")
        key = await self._key(claims["kid"])
        try:
            key.verify(signature, signed)
        except InvalidSignature:
            raise ReceiptError("receipt_bad_signature") from None
        return claims

    def _check_facts(
        self, claims: Mapping[str, Any], request: IncomingRequest, tool: str, mode: str
    ) -> str | None:
        """Compare what the receipt states with the request. Returns the delegated user."""
        if claims["mod"] != mode:
            raise ReceiptError("receipt_wrong_mode")
        if self._tenant_id is not None and claims["tid"] != self._tenant_id:
            raise ReceiptError("receipt_wrong_tenant")
        if self._origin is not None and claims["ori"] != self._origin:
            raise ReceiptError("receipt_wrong_origin")
        try:
            user = None if request.user is None else unquote(request.user, errors="strict")
        except UnicodeDecodeError:
            raise ReceiptError("receipt_wrong_user") from None
        for claim, actual, code in (
            ("tool", tool, "receipt_wrong_tool"),
            ("tc", request.tool_call_id or "", "receipt_wrong_call"),  # missing = mismatch
            ("agt", request.agent_id or "", "receipt_wrong_agent"),
            ("usr", None if user is None else _digest(user.encode()), "receipt_wrong_user"),
            ("key", request.idempotency_key, "receipt_wrong_key"),
            ("mth", request.method.upper(), "receipt_wrong_method"),
            ("pth", _digest(request.target), "receipt_wrong_target"),
            ("bdy", _digest(request.body), "receipt_wrong_body"),
        ):
            if claims[claim] != actual:
                raise ReceiptError(code)
        return user

    async def _use_up(self, receipt: str, exp: int) -> None:
        """The last check, so that no other one uses a receipt up that a genuine request still needs."""
        try:
            # The signed part identifies the receipt: a signature could be encoded in other ways.
            first = await self._used.first_use(_digest(_b64decode(receipt.partition(".")[0])), exp)
        except MemoryFullError:
            raise ReceiptError("receipt_capacity") from None
        except MemoryUnavailableError as exc:
            log.error("the memory of used receipts cannot be used (%s): refusing every call", exc)
            raise ReceiptError("receipt_memory_unavailable") from exc
        if not first:
            raise ReceiptError("receipt_replayed")
