"""Receipt verification at a protected service (defence in depth behind the gateway).

Receipts are minted with the product's own ``ReceiptSigner`` (so the format is the real one),
or by hand where a test needs chosen times or malformed claims.
"""

from __future__ import annotations

import base64
import json
import time
import uuid
from typing import Any

import httpx
import pytest

from honeybee.security.receipts import ReceiptSigner, RequestBinding
from honeybee_demo.receipts import (
    ReceiptError,
    ReceiptVerifier,
    VerifiedReceipt,
    public_key_from_jwk,
    request_target,
)

TENANT = str(uuid.uuid4())
AGENT = str(uuid.uuid4())
KEYS_URL = "http://gateway.test/v1/gateway/receipt-keys"
GET = RequestBinding("GET", b"/crm/customers/c-1001", b"")


def verifier_for(*signers: ReceiptSigner, **kw: Any) -> ReceiptVerifier:
    keys = {s.key_id: public_key_from_jwk(s.public_jwk()) for s in signers}
    return ReceiptVerifier(keys=keys, **kw)


def mint(signer: ReceiptSigner, claims: dict[str, Any]) -> str:
    """A receipt with exactly these claims (the signer's wire format)."""
    body = json.dumps(claims, sort_keys=True, separators=(",", ":")).encode()
    sig = signer.private_key.sign(body)
    return base64.urlsafe_b64encode(body).decode() + "." + base64.urlsafe_b64encode(sig).decode()


def claims(signer: ReceiptSigner, tc: str, *, iat: int, ttl: int = 120, **over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "tid": TENANT, "agt": AGENT, "tool": "crm.get_customer", "op": "op-hash", "tc": tc,
        "iat": iat, "exp": iat + ttl, "kid": signer.key_id, **GET.claims(),
    }  # fmt: skip
    return base | over


def real(
    signer: ReceiptSigner,
    tool: str = "crm.get_customer",
    tc: str | None = None,
    request: RequestBinding | None = GET,
) -> tuple[str, str]:
    tc = tc or str(uuid.uuid4())
    receipt = signer.sign(
        tenant_id=TENANT, agent_id=AGENT, tool=tool, operation_hash="h", tool_call_id=tc, request=request
    )
    return receipt, tc


async def check(
    v: ReceiptVerifier,
    receipt: str,
    *,
    tool: str = "crm.get_customer",
    tc: str = "",
    agent: str = AGENT,
    request: RequestBinding = GET,
) -> VerifiedReceipt:
    """Verify ``receipt`` for ``request`` arriving with these gateway headers."""
    return await v.verify(
        receipt,
        tool=tool,
        tool_call_id=tc,
        agent_id=agent,
        method=request.method,
        target=request.target,
        body=request.body,
    )


async def code_of(v: ReceiptVerifier, receipt: str, **kw: Any) -> str:
    with pytest.raises(ReceiptError) as err:
        await check(v, receipt, **kw)
    return err.value.code


async def test_a_genuine_receipt_is_accepted_once() -> None:
    signer = ReceiptSigner.from_b64(None)
    v = verifier_for(signer)
    receipt, tc = real(signer)
    ok = await check(v, receipt, tc=tc)
    assert (ok.tenant_id, ok.agent_id, ok.tool_call_id, ok.tool) == (TENANT, AGENT, tc, "crm.get_customer")
    assert await code_of(v, receipt, tc=tc) == "receipt_replayed"


async def test_receipts_are_bound_to_tool_call_agent_and_tenant() -> None:
    signer = ReceiptSigner.from_b64(None)
    v = verifier_for(signer)
    receipt, tc = real(signer)
    assert await code_of(v, receipt, tool="docs.read", tc=tc) == "receipt_wrong_tool"
    assert await code_of(v, receipt, tc=str(uuid.uuid4())) == "receipt_wrong_call"
    assert await code_of(v, receipt, tc="") == "receipt_wrong_call"  # header missing
    assert await code_of(v, receipt, tc=tc, agent=str(uuid.uuid4())) == "receipt_wrong_agent"
    assert await code_of(v, receipt, tc=tc, agent="") == "receipt_wrong_agent"
    pinned = verifier_for(signer, tenant_id=str(uuid.uuid4()))
    assert await code_of(pinned, receipt, tc=tc) == "receipt_wrong_tenant"
    # Failed checks do not use the receipt up.
    assert (await check(v, receipt, tc=tc)).tool_call_id == tc


async def test_receipts_are_bound_to_the_exact_request() -> None:
    signer = ReceiptSigner.from_b64(None)
    v = verifier_for(signer)
    sent = RequestBinding("POST", b"/payments/refunds", b'{"payment_id":"p-2001","amount":10.0}')
    receipt, tc = real(signer, "payments.refund", request=sent)

    async def code(method: str = sent.method, target: bytes = sent.target, body: bytes = sent.body) -> str:
        request = RequestBinding(method, target, body)
        return await code_of(v, receipt, tool="payments.refund", tc=tc, request=request)

    assert await code(body=b'{"payment_id":"p-2002","amount":900.0}') == "receipt_wrong_body"
    assert (
        await code(body=b'{"amount":10.0,"payment_id":"p-2001"}') == "receipt_wrong_body"
    )  # bytes, not meaning
    assert await code(body=b"") == "receipt_wrong_body"
    assert await code(method="PUT") == "receipt_wrong_method"
    assert await code(target=b"/payments/refunds?amount=900") == "receipt_wrong_target"
    assert await code(target=b"/payments/refund%73") == "receipt_wrong_target"  # same path, other encoding
    assert await code(target=b"/payments/accounts/a-3001/delete") == "receipt_wrong_target"
    # Refused attempts do not use the receipt up; the request as signed is accepted, once.
    accepted = await check(v, receipt, tool="payments.refund", tc=tc, request=sent)
    assert accepted.tool_call_id == tc
    assert await code() == "receipt_replayed"


async def test_receipts_without_a_request_binding_are_refused() -> None:
    signer = ReceiptSigner.from_b64(None)
    v = verifier_for(signer)
    # What the gateway returns to an agent for an authorize-only tool: no request claims.
    unbound, tc = real(signer, request=None)
    assert await code_of(v, unbound, tc=tc) == "receipt_unbound"
    now = int(time.time())
    for claim in ("mth", "pth", "bdy"):
        partial = claims(signer, f"p-{claim}", iat=now)
        del partial[claim]
        assert await code_of(v, mint(signer, partial), tc=f"p-{claim}") == "receipt_unbound", claim
    not_text = mint(signer, claims(signer, "p-int", iat=now, mth=1))
    assert await code_of(v, not_text, tc="p-int") == "receipt_unbound"


def test_the_request_target_is_rebuilt_from_the_asgi_scope() -> None:
    scope: dict[str, Any] = {
        "path": "/v1/orders/A-1/x",
        "raw_path": b"/v1/orders/A-1%2Fx",
        "query_string": b"",
    }
    assert request_target(scope) == b"/v1/orders/A-1%2Fx"
    assert request_target(scope | {"query_string": b"state=open&n=1"}) == b"/v1/orders/A-1%2Fx?state=open&n=1"
    # Without raw_path (optional in ASGI) the decoded path stands in: an encoded path then
    # no longer matches what the gateway signed, so the call is refused rather than accepted.
    assert request_target({"path": "/v1/orders/A-1/x", "query_string": b""}) == b"/v1/orders/A-1/x"


async def test_forged_garbled_and_foreign_receipts_are_rejected() -> None:
    signer, stranger = ReceiptSigner.from_b64(None), ReceiptSigner.from_b64(None)
    v = verifier_for(signer)
    foreign, tc = real(stranger)
    assert await code_of(v, foreign, tc=tc) == "receipt_unknown_key"

    genuine, tc = real(signer)
    body_b64, _, sig = genuine.partition(".")
    altered = json.loads(base64.urlsafe_b64decode(body_b64)) | {"tool": "payments.refund"}
    forged = base64.urlsafe_b64encode(json.dumps(altered, sort_keys=True).encode()).decode() + "." + sig
    assert await code_of(v, forged, tool="payments.refund", tc=tc) == "receipt_bad_signature"

    for garbage in ("", "not-a-receipt", "a.b", "%%%.%%%", "A" * 3000):
        assert await code_of(v, garbage, tc=tc) == "receipt_invalid", garbage
    assert await code_of(v, mint(signer, ["not", "an", "object"]), tc=tc) == "receipt_invalid"  # type: ignore[arg-type]


async def test_time_claims_are_strict() -> None:
    signer = ReceiptSigner.from_b64(None)
    now = int(time.time())
    v = verifier_for(signer, clock=lambda: float(now))

    def receipt(tc: str, **over: Any) -> str:
        return mint(signer, claims(signer, tc, iat=over.pop("iat", now)) | over)

    assert await code_of(v, receipt("t1", iat=now - 300, exp=now - 1), tc="t1") == "receipt_expired"
    assert await code_of(v, receipt("t2", iat=now + 31), tc="t2") == "receipt_not_yet_valid"
    assert await code_of(v, receipt("t3", exp=float(now + 60)), tc="t3") == "receipt_invalid"
    assert await code_of(v, receipt("t4", exp=True), tc="t4") == "receipt_invalid"
    no_iat = claims(signer, "t5", iat=now)
    del no_iat["iat"]
    assert await code_of(v, mint(signer, no_iat), tc="t5") == "receipt_invalid"
    numeric_tc = mint(signer, claims(signer, "t6", iat=now) | {"tc": 7})
    assert await code_of(v, numeric_tc, tc="7") == "receipt_wrong_call"
    assert await check(v, receipt("t7", iat=now + 29), tc="t7")


async def test_replay_memory_is_bounded_and_fails_closed() -> None:
    signer = ReceiptSigner.from_b64(None)
    clock = [float(int(time.time()))]
    v = verifier_for(signer, clock=lambda: clock[0], max_remembered=2)
    t0 = int(clock[0])
    for tc in ("a", "b"):
        await check(v, mint(signer, claims(signer, tc, iat=t0)), tc=tc)
    # Full: a third receipt is refused rather than an old one forgotten (which would allow replay).
    assert await code_of(v, mint(signer, claims(signer, "c", iat=t0)), tc="c") == "receipt_capacity"
    clock[0] += 121  # "a" and "b" have expired: they can be forgotten safely
    later = int(clock[0])
    await check(v, mint(signer, claims(signer, "c", iat=later)), tc="c")


async def test_keys_come_from_the_gateway_with_bounded_refetching() -> None:
    first, rotated = ReceiptSigner.from_b64(None), ReceiptSigner.from_b64(None)
    published = [first]
    fetches: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        fetches.append(str(request.url))
        return httpx.Response(200, json={"keys": [s.public_jwk() for s in published] + [{"kty": "RSA"}]})

    clock = [time.time()]
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        v = ReceiptVerifier(keys_url=KEYS_URL, http=http, clock=lambda: clock[0])
        r1, tc1 = real(first)
        await check(v, r1, tc=tc1)
        r2, tc2 = real(first)
        await check(v, r2, tc=tc2)
        assert fetches == [KEYS_URL]  # known key: no further requests

        r3, tc3 = real(rotated)
        clock[0] += 1
        assert await code_of(v, r3, tc=tc3) == "receipt_unknown_key"
        assert len(fetches) == 1  # unknown key ids cannot make the service hammer the gateway
        published.append(rotated)
        clock[0] += 10
        await check(v, r3, tc=tc3)
        assert len(fetches) == 2


async def test_an_unreachable_gateway_keeps_known_keys_and_refuses_unknown_ones() -> None:
    known, unknown = ReceiptSigner.from_b64(None), ReceiptSigner.from_b64(None)

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("gateway down", request=request)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        keys = {known.key_id: public_key_from_jwk(known.public_jwk())}
        v = ReceiptVerifier(keys, keys_url=KEYS_URL, http=http)
        r, tc = real(unknown)
        assert await code_of(v, r, tc=tc) == "receipt_unknown_key"
        r, tc = real(known)
        await check(v, r, tc=tc)


def test_a_verifier_needs_keys_and_jwks_must_be_ed25519() -> None:
    with pytest.raises(ValueError, match="needs keys"):
        ReceiptVerifier()
    with pytest.raises(ValueError, match="Ed25519"):
        public_key_from_jwk({"kty": "RSA", "n": "x", "e": "AQAB"})
