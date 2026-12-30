"""That a company lets money go, in the signed word of whoever may say so there (ADR-0026).

The *financial authority* is the system in which a company's finance decides about refunds: an ERP, an
approval service. It is no part of the support desk, and nobody there, no agent and no gateway holds its
key. The gateway asks it about a payment::

    GET https://finance.example.com/v1/refund-authorizations/pi_123
    Honeybee-Nonce: 3q2-7wAB...

and it answers ``{"statement": "<JWS>"}``, a JSON Web Token of type ``honeybee-authorization+jwt`` with::

    {"iss": "https://finance.example.com", "aud": "honeybee-shop", "iat": 1798550000,
     "nonce": "3q2-7wAB...", "ver": 1, "payment": "pi_123",
     "authorization": {"id": "RA-1029", "operation": "refund", "status": "approved",
                       "customer": "cus_9", "amount": 4950, "currency": "usd",
                       "approved_by": "controller-7", "approved_at": 1798540000,
                       "valid_from": 1798540000, "valid_until": 1799144800,
                       "constraints": {"uses": 1}}}

``authorization`` is null when nothing is authorized for this payment. Amounts are in the smallest unit of
the currency, times in seconds since 1970.

**What makes a statement count** is checked here, and no setting relaxes any of it:

* It is signed with a key that the tool's definition names (:attr:`FinancialAuthority.keys`). The key
  decides which algorithms are possible, not the statement.
* It is a statement of this type, of this issuer, for this audience: another token that the same key has
  signed, or a statement for another company's gateway, is none.
* It repeats the nonce of the very question. So it was made after the question: no copy, however young, no
  earlier statement and no statement for somebody else's question can pass for it, whoever sits between.
* It is about the payment that was asked for.
* It says nothing that this gateway does not know. An unknown member could be a condition, and a condition
  must not be ignored because it is new.

**A statement grants nothing.** It says what finance has decided, and the policy compares each part of that
with the call and the payment: whose money, how much, in which currency, for when, how often.

An answer that fails a check is no word of the authority, and a person decides (``unverified``). So does one
that says HTTP 404 without a signature: "nothing is authorized" is a statement like any other.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from collections.abc import Mapping
from typing import Any, ClassVar, Literal
from urllib.parse import quote

import jwt
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from honeybee.records.base import (
    CLOCK_OFF_SECONDS,
    FIELDS,
    FOUND,
    MAX_AMOUNT,
    MAX_TEXT,
    MAX_TIME,
    About,
    Adapter,
    Asked,
    Kind,
    Record,
    RecordRequest,
    Shown,
    Source,
    UnusableRecordError,
    UnverifiedRecordError,
    known,
    name_of_customer,
)
from honeybee.records.generic import PLACE, record_url
from honeybee.security import issuers

VERSION = 1
STATEMENT_TYPE = "honeybee-authorization+jwt"
MAX_STATEMENT_BYTES = 8 * 1024  # it is kept with the call as evidence
MAX_KEYS = 5
SECRET_PARTS = frozenset({"d", "p", "q", "dp", "dq", "qi", "k", "oth"})


class FinancialAuthority(Source):
    provider: Literal["authority"]
    url: str = Field(
        title="Address of the statement about a payment",
        description="With {id} once, in its path or query, for the payment's id.",
    )
    auth: dict[str, Any] = Field(
        default_factory=lambda: {"type": "none"},
        title="Sign-in",
        description='{"type": "bearer", "secret": "finance-read"}, or "header" with the name of one. It must '
        "be able to read statements and nothing else.",
    )
    issuer: str = Field(
        min_length=1,
        max_length=300,
        title="Issuer",
        description="How the authority names itself in its statements (iss), exactly.",
    )
    audience: str = Field(
        min_length=1,
        max_length=300,
        title="Audience",
        description="How its statements have to name this gateway (aud), exactly. Use another name for a "
        "test environment.",
    )
    keys: list[dict[str, Any]] = Field(
        min_length=1,
        max_length=MAX_KEYS,
        title="Public keys",
        description="As JSON Web Keys, each with its kid: Ed25519, P-256 or RSA. Only what these have signed "
        "counts. To change a key, name the old and the new one for a while.",
    )

    @field_validator("url")
    @classmethod
    def _v_url(cls, v: str) -> str:
        return record_url(v)

    @field_validator("keys")
    @classmethod
    def _v_keys(cls, v: list[dict[str, Any]]) -> list[dict[str, Any]]:
        named: set[str] = set()
        for jwk in v:
            if SECRET_PARTS & set(jwk) or jwk.get("kty") == "oct":
                raise ValueError(
                    "takes public keys only, and one of these has its secret part. Whoever has seen it can "
                    "authorize refunds: replace that key"
                )
            key_id = jwk.get("kid")
            if not isinstance(key_id, str) or not 0 < len(key_id) <= 100 or key_id in named:
                raise ValueError("each needs a kid of its own, by which a statement names it")
            if issuers.signing_key(jwk) is None:
                raise ValueError(
                    "Ed25519, P-256, P-384, P-521, or RSA with 2048 bits or more, for signatures (use: sig)"
                )
            named.add(key_id)
        return v

    def secrets(self) -> frozenset[str]:
        name = self.auth.get("secret")
        return frozenset({name} if isinstance(name, str) else ())

    def host_url(self) -> str:
        return self.url.replace(PLACE, "x")


class _Part(BaseModel):
    """A part of a statement. Every member is known here, and of the type that it has to be."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class Constraints(_Part):
    uses: int | None = Field(default=None, ge=1, le=1_000)  # how many refunds it is good for


class StatedAuthorization(_Part):
    id: str = Field(min_length=1, max_length=MAX_TEXT)
    operation: str = Field(min_length=1, max_length=100)
    status: Literal["approved", "pending", "rejected", "revoked"]
    customer: str = Field(min_length=1, max_length=MAX_TEXT)
    amount: int = Field(ge=0, le=MAX_AMOUNT)
    currency: str = Field(pattern=r"^[A-Za-z]{3}$")
    approved_by: str | None = Field(default=None, min_length=1, max_length=MAX_TEXT)
    approved_at: int | None = Field(default=None, gt=0, lt=MAX_TIME)
    valid_from: int | None = Field(default=None, gt=0, lt=MAX_TIME)
    valid_until: int | None = Field(default=None, gt=0, lt=MAX_TIME)
    # Only from an authority that keeps track itself of what has been refunded.
    open_amount: int | None = Field(default=None, ge=0, le=MAX_AMOUNT)
    constraints: Constraints = Constraints()

    @model_validator(mode="after")
    def _whole(self) -> StatedAuthorization:
        if self.status == "approved":
            given = (self.approved_by, self.approved_at, self.valid_from, self.valid_until)
            if any(value is None for value in given):
                raise ValueError("an approval says by whom, when, from when and until when")
        if (self.valid_until or MAX_TIME) <= (self.valid_from or 0):
            raise ValueError("it ends before it begins")
        return self


class Statement(_Part):
    """What the authority says about a payment, without the names and the time around it."""

    payment: str = Field(min_length=1, max_length=MAX_TEXT)
    authorization: StatedAuthorization | None


ENVELOPE = frozenset({"iss", "aud", "iat", "nonce", "ver"})
ALLOWED = ENVELOPE | {"jti"}  # a number for the authority's own records


class FinancialAuthorities(Adapter[FinancialAuthority]):
    provider: ClassVar[str] = "authority"
    kinds: ClassVar[frozenset[Kind]] = frozenset({Kind.AUTHORIZATION})
    settings = FinancialAuthority
    about: ClassVar[About] = About(
        title="Your financial authority",
        checked_against="docs/financial-authority.md, version 1 of the statement",
        docs="",
        read_permission="A credential that can read these statements and nothing else",
        refuse_permission="Any permission to authorize, and the key that signs: only the authority has it",
    )

    def id_pattern(self, source: FinancialAuthority) -> str:
        return r"[A-Za-z0-9][A-Za-z0-9._@+:-]{0,254}"

    def request(self, source: FinancialAuthority, record_id: str) -> RecordRequest:
        return RecordRequest(
            url=source.url.replace(PLACE, quote(record_id, safe="")),
            headers={"Accept": "application/json"},
            auth=source.auth,
        )

    def says_absent(self, payload: Any) -> bool:
        return False  # anybody on the way can say that. The authority signs it

    def shown_by(self, source: FinancialAuthority) -> Shown:
        return Shown.NONCE

    def opened(
        self, source: FinancialAuthority, payload: Mapping[str, Any], asked: Asked
    ) -> tuple[Mapping[str, Any], Mapping[str, Any]]:
        token = payload.get("statement")
        if not isinstance(token, str):
            raise UnverifiedRecordError("the answer holds no signed statement")
        if len(token) > MAX_STATEMENT_BYTES:
            raise UnverifiedRecordError(f"the statement is longer than {MAX_STATEMENT_BYTES} bytes")
        key_id, claims = _genuine(source, token)
        if not hmac.compare_digest(str(claims.get("nonce")).encode(), asked.nonce.encode()):
            raise UnverifiedRecordError("it answers another question (nonce)")
        if type(claims.get("ver")) is not int or claims["ver"] != VERSION:
            raise UnusableRecordError("unsupported", f"a statement of another version than {VERSION}")
        # The nonce says that the statement is new. Its time only shows that both clocks agree, so that the
        # times in it mean the same here.
        issued = claims.get("iat")
        if type(issued) is not int or abs(issued - asked.at) > CLOCK_OFF_SECONDS:
            raise UnusableRecordError("clocks_differ", "its time and ours are too far apart")
        said = {name: value for name, value in claims.items() if name not in ALLOWED}
        digest = hashlib.sha256(token.encode()).hexdigest()
        return said, {"key": key_id, "sha256": digest, "statement": token}

    def read(
        self, source: FinancialAuthority, record_id: str, payload: Mapping[str, Any], kind: Kind
    ) -> Record:
        try:
            said = Statement.model_validate(dict(payload))
        except ValidationError as exc:
            first = exc.errors()[0]
            path = ".".join(str(part) for part in first["loc"])[:200]
            if first["type"] == "extra_forbidden":
                raise UnusableRecordError(
                    "unsupported", f"it states something that this gateway does not know: {path}"
                ) from exc
            raise UnusableRecordError("unreadable", f"{path}: {first['msg']}"[:300]) from exc
        if said.payment != record_id:
            raise UnverifiedRecordError("it is about another payment")
        authorization = said.authorization
        if authorization is None:
            return Record.absent()
        return Record(
            {
                FOUND: True,
                **known(
                    {
                        "id": authorization.id,
                        "operation": "refund" if authorization.operation == "refund" else "other",
                        "status": authorization.status,
                        "payment": said.payment,
                        "customer": name_of_customer(authorization.customer),
                        "approved_amount": authorization.amount,
                        "currency": authorization.currency.lower(),
                        "approved_by": authorization.approved_by,
                        "approved_at": authorization.approved_at,
                        "valid_from": authorization.valid_from,
                        "valid_until": authorization.valid_until,
                        "uses": authorization.constraints.uses,
                        "open_amount": authorization.open_amount,
                    }
                ),
            }
        )

    def states(self, source: FinancialAuthority, kind: Kind) -> frozenset[str]:
        return frozenset(FIELDS[kind])


def thumbprint(jwk: Mapping[str, Any]) -> str:
    """A public key's name by its content (RFC 7638), for people who compare two."""
    needed = {"OKP": ("crv", "kty", "x"), "EC": ("crv", "kty", "x", "y"), "RSA": ("e", "kty", "n")}
    members = {name: jwk.get(name) for name in needed.get(str(jwk.get("kty")), ("kty",))}
    digest = hashlib.sha256(json.dumps(members, separators=(",", ":"), sort_keys=True).encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def _genuine(source: FinancialAuthority, token: str) -> tuple[str, dict[str, Any]]:
    """The key's name and the claims of a statement that one of the source's keys has signed, of its issuer
    and for its audience."""
    keys = {str(jwk["kid"]): issuers.signing_key(jwk) for jwk in source.keys}
    try:
        stated = issuers.read(token)
    except issuers.TokenError as exc:
        raise UnverifiedRecordError("it is no signed statement") from exc
    if stated.type != STATEMENT_TYPE:
        raise UnverifiedRecordError("it is a token of another type")
    key = keys.get(stated.key_id or "")
    if key is None:
        raise UnverifiedRecordError("no key of the authority has signed it")
    if stated.algorithm not in key.algorithms:
        raise UnverifiedRecordError("its key does not sign with this algorithm")
    try:
        claims: dict[str, Any] = jwt.decode(
            token,
            key.key,
            algorithms=[stated.algorithm],
            issuer=source.issuer,
            audience=source.audience,
            # The nonce ties it to the question, whose time its own is compared with (opened()). A statement
            # that says itself when it ends says something that nobody here has agreed to: read() refuses it.
            options={
                "require": sorted(ENVELOPE),
                "verify_iat": False,
                "verify_exp": False,
                "verify_nbf": False,
            },
        )
    except jwt.InvalidSignatureError as exc:
        raise UnverifiedRecordError("the signature is not genuine") from exc
    except jwt.InvalidIssuerError as exc:
        raise UnverifiedRecordError("it names another issuer") from exc
    except jwt.InvalidAudienceError as exc:
        raise UnverifiedRecordError("it is for another gateway") from exc
    except jwt.InvalidTokenError as exc:
        raise UnverifiedRecordError("it lacks what a statement has to have") from exc
    return str(stated.key_id), claims
