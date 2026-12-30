"""Receipt verification at a protected service (defence in depth behind the gateway, RR-23).

Receipts are minted with the product's own ``ReceiptSigner`` (so the format is the real one),
or by hand where a test needs chosen times or malformed claims. The verifier under test shares
no code with it.
"""

from __future__ import annotations

import asyncio
import base64
import json
import time
import uuid
from dataclasses import replace
from typing import Any

import httpx
import pytest
from hypothesis import given
from hypothesis import strategies as st

from honeybee.canonical import arguments_sha256, canonicalize, jcs
from honeybee.security.receipts import Authorization, ReceiptSigner, RequestBinding
from honeybee_demo.receipts import (
    CLAIMS,
    IncomingRequest,
    ReceiptError,
    ReceiptVerifier,
    VerifiedReceipt,
    canonical,
    public_key_from_jwk,
    record_digest,
)
from honeybee_demo.used_receipts import InProcess

TENANT = str(uuid.uuid4())
AGENT = str(uuid.uuid4())
APPROVAL = str(uuid.uuid4())
KEYS_URL = "http://gateway.test/v1/gateway/receipt-keys"
ORIGIN = "https://payments.internal:9000"
ARGS = {"payment_id": "p-2002", "amount": 10}
RESOURCE = "payment:p-2002"
RECORD = {"payment_id": "p-2002", "status": "approved", "amount": 800.0}
SIGNER = ReceiptSigner.from_b64(None)

SENT = RequestBinding(
    method="POST",
    target=b"/payments/refunds",
    body=b'{"payment_id":"p-2002","amount":10}',
    origin=ORIGIN,
    user="fm-1",
    idempotency_key="k-1",
)


def decision(tc: str | None = None, **over: Any) -> Authorization:
    base = Authorization(
        tenant_id=TENANT,
        agent_id=AGENT,
        user_subject="fm-1",
        tool="payments.refund",
        operation_hash="0" * 64,
        tool_call_id=tc or str(uuid.uuid4()),
        resource=RESOURCE,
        arguments_sha256=arguments_sha256(ARGS),
        policy_version=3,
        policy_hash="f" * 64,
        approval_id=APPROVAL,
        facts_sha256=arguments_sha256(RECORD),
    )
    return replace(base, **over)


def arriving(auth: Authorization, sent: RequestBinding = SENT, **over: Any) -> IncomingRequest:
    """The request as it reaches the service, with the headers the gateway sets."""
    base = IncomingRequest(
        method=sent.method,
        target=sent.target,
        body=sent.body,
        tool_call_id=auth.tool_call_id,
        agent_id=auth.agent_id,
        user=sent.user,
        idempotency_key=sent.idempotency_key,
    )
    return replace(base, **over)


def verifier_for(*signers: ReceiptSigner, **kw: Any) -> ReceiptVerifier:
    keys = {s.key_id: public_key_from_jwk(s.public_jwk()) for s in signers or (SIGNER,)}
    return ReceiptVerifier(keys=keys, **kw)


def claims_of(receipt: str) -> dict[str, Any]:
    claims: dict[str, Any] = json.loads(base64.urlsafe_b64decode(receipt.partition(".")[0]))
    return claims


async def accept(
    v: ReceiptVerifier, receipt: str, request: IncomingRequest, tool: str = "payments.refund", **kw: Any
) -> VerifiedReceipt:
    pending = await v.verify(receipt, request, tool=tool, **kw)
    return pending.confirm(arguments=ARGS, resource=RESOURCE)


async def code_of(v: ReceiptVerifier, receipt: str, request: IncomingRequest, **kw: Any) -> str:
    with pytest.raises(ReceiptError) as err:
        await accept(v, receipt, request, **kw)
    return err.value.code


async def test_a_genuine_receipt_is_accepted_once() -> None:
    v = verifier_for(tenant_id=TENANT, origin=ORIGIN)
    auth = decision()
    receipt = SIGNER.sign(auth, SENT)
    ok = await accept(v, receipt, arriving(auth))
    assert (ok.tenant_id, ok.agent_id, ok.user, ok.tool, ok.tool_call_id) == (
        TENANT, AGENT, "fm-1", "payments.refund", auth.tool_call_id,
    )  # fmt: skip
    assert (ok.idempotency_key, ok.policy_version, ok.approval_id) == ("k-1", 3, APPROVAL)
    assert ok.arguments_sha256 == arguments_sha256(ARGS)
    assert await code_of(v, receipt, arriving(auth)) == "receipt_replayed"


@pytest.mark.parametrize(
    ("change", "code"),
    [
        ({"method": "PUT"}, "receipt_wrong_method"),
        ({"target": b"/payments/refunds?amount=900"}, "receipt_wrong_target"),
        ({"target": b"/payments/refund%73"}, "receipt_wrong_target"),  # the same path, another encoding
        ({"target": b"/payments/accounts/a-3001/delete"}, "receipt_wrong_target"),
        ({"body": b'{"payment_id":"p-2002","amount":900}'}, "receipt_wrong_body"),
        ({"body": b'{"amount":10,"payment_id":"p-2002"}'}, "receipt_wrong_body"),  # bytes, not meaning
        ({"body": b""}, "receipt_wrong_body"),
        ({"tool_call_id": str(uuid.uuid4())}, "receipt_wrong_call"),
        ({"tool_call_id": None}, "receipt_wrong_call"),
        ({"agent_id": str(uuid.uuid4())}, "receipt_wrong_agent"),
        ({"agent_id": None}, "receipt_wrong_agent"),
        ({"user": "ceo"}, "receipt_wrong_user"),
        ({"user": None}, "receipt_wrong_user"),
        ({"user": "%ff"}, "receipt_wrong_user"),
        ({"idempotency_key": "k-2"}, "receipt_wrong_key"),
        ({"idempotency_key": None}, "receipt_wrong_key"),
    ],
)
async def test_a_receipt_fits_only_the_request_it_was_signed_for(change: dict[str, Any], code: str) -> None:
    v = verifier_for()
    auth = decision()
    receipt = SIGNER.sign(auth, SENT)
    assert await code_of(v, receipt, arriving(auth, **change)) == code
    # A refused attempt does not use the receipt up: the request as signed is accepted, once.
    assert (await accept(v, receipt, arriving(auth))).tool_call_id == auth.tool_call_id
    assert await code_of(v, receipt, arriving(auth, **change)) == code
    assert await code_of(v, receipt, arriving(auth)) == "receipt_replayed"


async def test_a_receipt_fits_only_its_tool_tenant_and_service() -> None:
    auth = decision()
    receipt = SIGNER.sign(auth, SENT)
    request = arriving(auth)
    assert await code_of(verifier_for(), receipt, request, tool="docs.read") == "receipt_wrong_tool"
    other_tenants = verifier_for(tenant_id=str(uuid.uuid4()))
    assert await code_of(other_tenants, receipt, request) == "receipt_wrong_tenant"
    for origin in ("https://payments.internal", "http://payments.internal:9000", "https://crm.internal:9000"):
        assert await code_of(verifier_for(origin=origin), receipt, request) == "receipt_wrong_origin", origin


async def test_the_service_compares_the_values_it_is_about_to_act_on() -> None:
    """Should the gateway and the service ever read the same bytes differently, the service refuses."""
    v = verifier_for()

    async def code(auth: Authorization, **kw: Any) -> str | None:
        pending = await v.verify(SIGNER.sign(auth, SENT), arriving(auth), tool="payments.refund")
        try:
            pending.confirm(**({"arguments": ARGS, "resource": RESOURCE} | kw))
        except ReceiptError as exc:
            return exc.code
        return None

    assert await code(decision()) is None
    assert await code(decision(), arguments=ARGS | {"amount": 10.0}) is None  # the same number
    assert await code(decision(), arguments=ARGS | {"amount": 900}) == "receipt_wrong_arguments"
    assert await code(decision(), arguments=ARGS | {"amount": "10"}) == "receipt_wrong_arguments"
    assert await code(decision(), arguments=ARGS | {"note": None}) == "receipt_wrong_arguments"
    assert await code(decision(), arguments={"amount": 10}) == "receipt_wrong_arguments"
    assert await code(decision(), arguments=ARGS | {"amount": 1e300}) == "receipt_wrong_arguments"
    assert await code(decision(), resource="payment:p-2001") == "receipt_wrong_resource"
    assert await code(decision(), resource=None) == "receipt_wrong_resource"
    assert await code(decision(resource=None)) == "receipt_wrong_resource"
    # The service's own rule: this operation only with a person's approval.
    assert await code(decision(), approved=True) is None
    assert await code(decision(approval_id=None), approved=True) == "receipt_without_approval"


async def test_an_unconfirmed_receipt_names_nobody() -> None:
    """An endpoint that forgot to compare its values has no identity to act for."""
    auth = decision()
    pending = await verifier_for().verify(SIGNER.sign(auth, SENT), arriving(auth), tool="payments.refund")
    assert not {n for n in dir(pending) if not n.startswith("_")} - {"confirm", "tenant_asking"}
    assert AGENT not in repr(pending) and "fm-1" not in repr(pending)
    with pytest.raises(ReceiptError, match="receipt_wrong_mode"):  # that is for questions only
        pending.tenant_asking()


async def test_the_service_can_tell_whether_its_record_has_changed_since_the_decision() -> None:
    v = verifier_for()

    async def rests_on(record: dict[str, Any] | None, auth: Authorization) -> bool:
        pending = await v.verify(SIGNER.sign(auth, SENT), arriving(auth), tool="payments.refund")
        return pending.confirm(arguments=ARGS, resource=RESOURCE).rests_on(record)

    assert await rests_on(RECORD, decision())
    assert await rests_on(RECORD | {"amount": 800}, decision())  # the same number
    for later in (RECORD | {"status": "completed"}, RECORD | {"note": "x"}, {"status": "approved"}, None):
        assert not await rests_on(later, decision()), later
    # Honeybee found no record, and there still is none.
    none = arguments_sha256(None)
    assert await rests_on(None, decision(facts_sha256=none))
    assert not await rests_on(RECORD, decision(facts_sha256=none))
    # It did not ask: such a decision rests on no record, whatever the record says.
    assert not await rests_on(None, decision(facts_sha256=None))
    assert record_digest(RECORD) == arguments_sha256(RECORD)


async def test_a_receipt_only_serves_the_purpose_it_was_issued_for() -> None:
    v = verifier_for()
    auth = decision()
    request = arriving(auth)
    # What the gateway returns to an agent for an authorize-only tool: bound to no request.
    assert await code_of(v, SIGNER.sign(auth), request) == "receipt_wrong_mode"
    # The gateway's question about a call's outcome authorizes nothing, and the other way round.
    # Neither does its question for the records that a decision needs.
    for mode, other in (("lookup", "facts"), ("facts", "lookup")):
        question = SIGNER.sign(auth, SENT, question=mode)  # type: ignore[arg-type]
        assert await code_of(v, question, request) == "receipt_wrong_mode"
        assert await code_of(v, question, request, mode=other) == "receipt_wrong_mode"
        assert await code_of(v, SIGNER.sign(auth, SENT), request, mode=mode) == "receipt_wrong_mode"
        pending = await v.verify(question, request, tool="payments.refund", mode=mode)
        assert pending.tenant_asking() == TENANT


async def test_every_claim_must_be_there_and_in_the_known_version() -> None:
    v = verifier_for()
    auth = decision()
    genuine = claims_of(SIGNER.sign(auth, SENT))
    # A receipt has a number, too. Nobody has to insist on it: it is there so that no two are alike.
    assert genuine.keys() == CLAIMS | {"jti"}
    for claim in sorted(CLAIMS - {"kid", "v"}):
        partial = {k: c for k, c in genuine.items() if k != claim}
        assert await code_of(v, SIGNER.sign_claims(partial), arriving(auth)) == "receipt_invalid", claim
    # The former format said less about the request. A signer that still issues it is not trusted.
    first = {
        k: genuine[k] for k in ("tid", "agt", "tool", "op", "tc", "iat", "exp", "kid", "mth", "pth", "bdy")
    }
    assert await code_of(v, SIGNER.sign_claims(first), arriving(auth)) == "receipt_invalid"
    for version in (1, 3, "2", None):
        other = SIGNER.sign_claims(genuine | {"v": version})
        assert await code_of(v, other, arriving(auth)) == "receipt_version", version
    # A claim this verifier does not know does no harm: the known ones still have to fit.
    assert await accept(v, SIGNER.sign_claims(genuine | {"new": "claim"}), arriving(auth))


@pytest.mark.parametrize("claim", sorted(CLAIMS))
async def test_no_claim_can_be_altered(claim: str) -> None:
    auth = decision()
    body, _, signature = SIGNER.sign(auth, SENT).partition(".")
    claims = json.loads(base64.urlsafe_b64decode(body))
    claims[claim] = claims[claim] + 1 if isinstance(claims[claim], int) else "x"
    altered = base64.urlsafe_b64encode(json.dumps(claims, sort_keys=True).encode()).decode()
    expected = "receipt_unknown_key" if claim == "kid" else "receipt_bad_signature"
    assert await code_of(verifier_for(), f"{altered}.{signature}", arriving(auth)) == expected


async def test_foreign_and_garbled_receipts_are_rejected() -> None:
    v = verifier_for()
    auth = decision()
    stranger = ReceiptSigner.from_b64(None)
    assert await code_of(v, stranger.sign(auth, SENT), arriving(auth)) == "receipt_unknown_key"
    for garbage in ("", "not-a-receipt", "a.b", "%%%.%%%", "A" * 5000):
        assert await code_of(v, garbage, arriving(auth)) == "receipt_invalid", garbage
    not_an_object = SIGNER.sign_claims(["not", "an", "object"])  # type: ignore[arg-type]
    assert await code_of(v, not_an_object, arriving(auth)) == "receipt_invalid"


def test_the_longest_receipt_fits_the_size_limit() -> None:
    from honeybee_demo.receipts import MAX_RECEIPT_BYTES

    wide = decision(tool="t" * 128, operation_hash="0" * 64)
    sent = replace(SENT, origin="https://" + "o" * 253 + ":65535", idempotency_key="k" * 255)
    assert len(SIGNER.sign(wide, sent)) < MAX_RECEIPT_BYTES


async def test_time_claims_are_strict() -> None:
    now = int(time.time())
    v = verifier_for(clock=lambda: float(now))
    auth = decision()

    def receipt(**over: Any) -> str:
        return SIGNER.sign_claims(claims_of(SIGNER.sign(auth, SENT)) | {"iat": now, "exp": now + 60} | over)

    async def code(**over: Any) -> str:
        return await code_of(v, receipt(**over), arriving(auth))

    assert await code(iat=now - 300, exp=now - 1) == "receipt_expired"
    assert await code(iat=now + 31, exp=now + 60) == "receipt_not_yet_valid"
    assert await code(exp=float(now + 60)) == "receipt_invalid"
    assert await code(exp=True) == "receipt_invalid"
    assert await code(iat=None) == "receipt_invalid"
    assert await accept(v, receipt(iat=now + 29), arriving(auth))


async def test_replay_memory_is_bounded_and_fails_closed() -> None:
    clock = [float(int(time.time()))]
    v = verifier_for(clock=lambda: clock[0], used=InProcess(clock=lambda: clock[0], max_remembered=2))

    async def use() -> str:
        auth = decision()
        t = int(clock[0])
        claims = claims_of(SIGNER.sign(auth, SENT)) | {"iat": t, "exp": t + 120}
        try:
            await accept(v, SIGNER.sign_claims(claims), arriving(auth))
        except ReceiptError as exc:
            return exc.code
        return "accepted"

    assert [await use(), await use()] == ["accepted", "accepted"]
    # Full: a third receipt is refused rather than an old one forgotten (which would allow replay).
    assert await use() == "receipt_capacity"
    clock[0] += 121  # the first two have expired: they can be forgotten safely
    assert await use() == "accepted"


async def test_another_encoding_of_a_used_receipt_is_still_the_same_receipt() -> None:
    v = verifier_for()
    auth = decision()
    receipt = SIGNER.sign(auth, SENT)
    await accept(v, receipt, arriving(auth))
    body, _, signature = receipt.partition(".")
    for variant in (f"{body.rstrip('=')}.{signature}", f"{body}.{signature.rstrip('=')}"):
        assert await code_of(v, variant, arriving(auth)) == "receipt_replayed"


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
        for _ in range(2):
            auth = decision()
            await accept(v, first.sign(auth, SENT), arriving(auth))
        assert fetches == [KEYS_URL]  # known key: no further requests

        auth = decision()
        clock[0] += 1
        assert await code_of(v, rotated.sign(auth, SENT), arriving(auth)) == "receipt_unknown_key"
        assert len(fetches) == 1  # unknown key ids cannot make the service hammer the gateway
        published.append(rotated)
        clock[0] += 10
        await accept(v, rotated.sign(auth, SENT), arriving(auth))
        assert len(fetches) == 2


async def test_calls_that_arrive_together_wait_for_the_same_keys() -> None:
    """At the first call after a start, and after the gateway's key has changed, the keys are on their way
    while other genuine calls arrive."""
    fetches: list[str] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        fetches.append(str(request.url))
        await asyncio.sleep(0.05)
        return httpx.Response(200, json={"keys": [SIGNER.public_jwk()]})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        v = ReceiptVerifier(keys_url=KEYS_URL, http=http)
        calls = [decision() for _ in range(5)]
        accepted = await asyncio.gather(*(accept(v, SIGNER.sign(c, SENT), arriving(c)) for c in calls))
        assert [a.tool_call_id for a in accepted] == [c.tool_call_id for c in calls]
        # The same for a key that nobody has: one question to the gateway, however many calls name it.
        fetches.clear()
        stranger = ReceiptSigner.from_b64(None)
        codes = [code_of(v, stranger.sign(c, SENT), arriving(c)) for c in calls]
        assert await asyncio.gather(*codes) == ["receipt_unknown_key"] * 5
        assert len(fetches) <= 1


async def test_an_unreachable_gateway_keeps_known_keys_and_refuses_unknown_ones() -> None:
    unknown = ReceiptSigner.from_b64(None)

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("gateway down", request=request)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        keys = {SIGNER.key_id: public_key_from_jwk(SIGNER.public_jwk())}
        v = ReceiptVerifier(keys, keys_url=KEYS_URL, http=http)
        auth = decision()
        assert await code_of(v, unknown.sign(auth, SENT), arriving(auth)) == "receipt_unknown_key"
        await accept(v, SIGNER.sign(auth, SENT), arriving(auth))


def test_a_verifier_needs_keys_and_jwks_must_be_ed25519() -> None:
    with pytest.raises(ValueError, match="needs keys"):
        ReceiptVerifier()
    with pytest.raises(ValueError, match="Ed25519"):
        public_key_from_jwk({"kty": "RSA", "n": "x", "e": "AQAB"})


# ---------------------------------------------------------------------------------- the request


def test_the_request_is_rebuilt_from_the_asgi_scope() -> None:
    scope: dict[str, Any] = {
        "method": "GET",
        "path": "/v1/orders/A-1/x",
        "raw_path": b"/v1/orders/A-1%2Fx",
        "query_string": b"",
        "headers": [
            (b"x-honeybee-tool-call", b"tc-1"), (b"X-Honeybee-Agent", b"a-1"),
            (b"x-honeybee-user", b"J%C3%BCrgen"), (b"idempotency-key", b"k-1"),
        ],
    }  # fmt: skip
    request = IncomingRequest.from_asgi(scope, b"{}")
    assert request == IncomingRequest(
        "GET", b"/v1/orders/A-1%2Fx", b"{}", tool_call_id="tc-1", agent_id="a-1", user="J%C3%BCrgen",
        idempotency_key="k-1",
    )  # fmt: skip
    with_query = IncomingRequest.from_asgi(scope | {"query_string": b"state=open&n=1"}, b"")
    assert with_query.target == b"/v1/orders/A-1%2Fx?state=open&n=1"
    # Without raw_path (optional in ASGI) the decoded path stands in: an encoded path then
    # no longer matches what the gateway signed, so the call is refused rather than accepted.
    del scope["raw_path"]
    assert IncomingRequest.from_asgi(scope, b"").target == b"/v1/orders/A-1/x"


@pytest.mark.parametrize(
    "name", ["x-honeybee-tool-call", "x-honeybee-agent", "x-honeybee-user", "idempotency-key"]
)
async def test_a_header_sent_twice_is_not_trusted(name: str) -> None:
    """Which of the two would the service act on? A proxy may answer that differently."""
    auth = decision()
    headers = {
        "x-honeybee-tool-call": auth.tool_call_id, "x-honeybee-agent": AGENT, "x-honeybee-user": "fm-1",
        "idempotency-key": "k-1",
    }  # fmt: skip
    raw = [(k.encode(), v.encode()) for k, v in headers.items()]
    scope: dict[str, Any] = {"method": "POST", "raw_path": SENT.target, "query_string": b"", "headers": raw}
    receipt = SIGNER.sign(auth, SENT)
    twice = scope | {"headers": [*raw, (name.encode(), b"something-else")]}
    code = await code_of(verifier_for(), receipt, IncomingRequest.from_asgi(twice, SENT.body))
    assert code in ("receipt_wrong_call", "receipt_wrong_agent", "receipt_wrong_user", "receipt_wrong_key")
    assert await accept(verifier_for(), receipt, IncomingRequest.from_asgi(scope, SENT.body))


async def test_a_user_outside_ascii_arrives_intact() -> None:
    v = verifier_for()
    auth = decision(user_subject="Jürgen 100%")
    receipt = SIGNER.sign(auth, replace(SENT, user="Jürgen 100%"))
    ok = await accept(v, receipt, arriving(auth, user="J%C3%BCrgen%20100%25"))
    assert ok.user == "Jürgen 100%"
    # No user in the request, none in the receipt.
    auth = decision(user_subject=None)
    ok = await accept(v, SIGNER.sign(auth, replace(SENT, user=None)), arriving(auth, user=None))
    assert ok.user is None


# ---------------------------------------------------------------------------------- canonical form

NUMBERS = st.one_of(
    st.integers(-(2**53) + 1, 2**53 - 1),
    st.decimals(-10_000_000, 10_000_000, places=2, allow_nan=False).map(float),
)
VALUES = st.recursive(
    st.one_of(st.none(), st.booleans(), NUMBERS, st.text(max_size=20)),
    lambda inner: st.one_of(
        st.lists(inner, max_size=4), st.dictionaries(st.text(max_size=8), inner, max_size=4)
    ),
    max_leaves=12,
)


@given(VALUES)
def test_the_service_and_the_gateway_agree_on_the_canonical_form(value: Any) -> None:
    """Two implementations, written apart, of the form whose digest a receipt carries."""
    assert canonical(value) == jcs(value)


@given(st.floats(allow_nan=False, allow_infinity=False))
def test_a_number_is_canonical_or_refused(value: float) -> None:
    if abs(value) > 2**53 or "e" in repr(value):
        with pytest.raises(ReceiptError, match="receipt_wrong_arguments"):
            canonical(value)
    else:
        assert canonical(value) == jcs(canonicalize(value))
