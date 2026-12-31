"""What a record of a payment, a support ticket, a customer or an authorization says, whichever system
keeps it.

An :class:`Adapter` knows one provider's API. It says which request reads a record
(:class:`RecordRequest`) and turns the answer into a :class:`Record`: the fields of :data:`FIELDS`, which
mean the same for every provider. The rules of a policy see those as ``facts.<kind>.<field>``, so a
policy does not change when a company moves to another provider.

Adapters are pure: they get an answer and return a record. The gateway sends the requests
(:mod:`honeybee.gateway.lookups`), with its own limits, credentials and egress rules.

A field that the provider does not state, or that cannot be read as its type, is left out: a condition
that needs it is then not met. An answer that is not about the record asked for, or that contradicts
itself, is no record at all (:class:`UnusableRecordError`), and nothing runs on it.

**When it was said** (ADR-0027). A record that was right a minute ago says nothing about now. So an answer
has to show that it was made for the question that it answers (:class:`Shown`), and an adapter says how those
of its system do. A date alone shows it to nobody: whatever stands in between can put today's on an old copy.

**Who may say what** (ADR-0026). A payment provider knows what was paid, a support desk who asks for what,
a CRM who a customer is. None of them can say that the company lets the money go: that is an
*authorization*, and only an adapter that can prove who says it reads one (:mod:`honeybee.records.authority`).
"""

from __future__ import annotations

import enum
import re
from abc import ABC, abstractmethod
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal, InvalidOperation
from typing import Annotated, Any, ClassVar

from pydantic import AfterValidator, BaseModel, ConfigDict, Field


class Kind(enum.StrEnum):
    PAYMENT = "payment"
    TICKET = "ticket"
    CUSTOMER = "customer"
    AUTHORIZATION = "authorization"  # that the company lets the money go, in the word of who may say so


class FieldType(enum.StrEnum):
    FLAG = "flag"
    TEXT = "text"
    AMOUNT = "amount"  # an integer in the currency's smallest unit
    CURRENCY = "currency"  # three letters, lower case
    TIME = "time"  # seconds since 1970
    COUNT = "count"  # a whole number


FOUND = "found"
# A field with a list of values takes these only.
FIELDS: dict[Kind, dict[str, FieldType | tuple[str, ...]]] = {
    Kind.PAYMENT: {
        FOUND: FieldType.FLAG,
        "id": FieldType.TEXT,
        "status": ("paid", "authorized", "pending", "failed"),  # authorized: reserved, not collected
        "captured_amount": FieldType.AMOUNT,
        "refunded_amount": FieldType.AMOUNT,  # with the refunds under way
        "remaining_amount": FieldType.AMOUNT,  # what can still be refunded
        "currency": FieldType.CURRENCY,
        "customer": FieldType.TEXT,  # who paid, by the name that ticket.customer uses
        "disputed": FieldType.FLAG,
        "created_at": FieldType.TIME,
        "live": FieldType.FLAG,
    },
    Kind.TICKET: {
        FOUND: FieldType.FLAG,
        "id": FieldType.TEXT,
        "status": ("open", "closed"),
        "customer": FieldType.TEXT,  # who asks
        "created_at": FieldType.TIME,
        "request": ("refund", "other"),  # what the customer wants
        "payment": FieldType.TEXT,  # for which payment
        "approval": ("approved", "rejected"),  # what the company decided
        "approved_amount": FieldType.AMOUNT,
        "currency": FieldType.CURRENCY,  # of the approved amount
        "approved_by": FieldType.TEXT,
        "approved_at": FieldType.TIME,
        "valid_from": FieldType.TIME,
        "valid_until": FieldType.TIME,
        "open_amount": FieldType.AMOUNT,  # what of it has not been refunded (honeybee.records.combine)
    },
    Kind.CUSTOMER: {
        FOUND: FieldType.FLAG,
        "id": FieldType.TEXT,  # by the name that payment.customer uses
        "status": ("active", "blocked", "closed"),
        "email": FieldType.TEXT,
        "created_at": FieldType.TIME,
        "refunds_allowed": FieldType.FLAG,
    },
    Kind.AUTHORIZATION: {
        FOUND: FieldType.FLAG,
        "id": FieldType.TEXT,
        "operation": ("refund", "other"),  # what it allows
        "status": ("approved", "pending", "rejected", "revoked"),
        "payment": FieldType.TEXT,  # of which payment
        "customer": FieldType.TEXT,  # to whom, by the name that payment.customer uses
        "approved_amount": FieldType.AMOUNT,
        "currency": FieldType.CURRENCY,
        "approved_by": FieldType.TEXT,
        "approved_at": FieldType.TIME,
        "valid_from": FieldType.TIME,
        "valid_until": FieldType.TIME,
        "uses": FieldType.COUNT,  # how many refunds it is good for; not stated: any number
        "open_amount": FieldType.AMOUNT,  # what of it can still be refunded (honeybee.records.combine)
    },
}

MAX_TEXT = 300
MAX_AMOUNT = 10**15
MAX_TIME = 10**11  # in the year 5138: anything above is milliseconds, or a mistake


class UnusableRecordError(Exception):
    """An answer from which it is not clear what the record says. ``code`` and ``detail`` are for
    operators: they hold no values from the answer."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


class UnverifiedRecordError(UnusableRecordError):
    """An answer that does not prove who made it, for whom, or for which question. ``detail`` names the
    check that failed. Unlike a system that is down, this can be somebody's doing."""

    def __init__(self, detail: str) -> None:
        super().__init__("unverified", detail)


@dataclass(frozen=True, slots=True)
class RecordRequest:
    """The GET that reads a record. The path and the query name it; nothing else about the call, the
    agent or the user is sent."""

    url: str
    params: tuple[tuple[str, str], ...] = ()
    headers: Mapping[str, str] = field(default_factory=dict)
    auth: Mapping[str, Any] = field(default_factory=lambda: {"type": "none"})
    numbered_by: str | None = None  # the header in which the provider gives each answer a number of its own


class Shown(enum.StrEnum):
    """By what an answer shows that it was made for the question that it answers, and is no copy of an older
    one. An answer that shows it by nothing but its date counts, and a person decides."""

    NONCE = "nonce"  # it repeats a random value of the question (:data:`NONCE_HEADER`)
    # Its provider gives each answer a number, and this one is not that of the answer before. So what is
    # asked twice within one call cannot be the same copy twice.
    NUMBER = "number"
    NAME = "name"  # nobody was asked: there can be no record of this name


# A random value goes along with a question whose answer has to repeat it: such an answer was made after the
# question, and for it. Nothing else shows that.
NONCE_HEADER = "Honeybee-Nonce"
# Its date has nothing left to show then, so the clock of such a system may be off by this much. What says
# more than that is taken at its word: a service can put the value of a question on a record it has kept.
CLOCK_OFF_SECONDS = 60


@dataclass(frozen=True, slots=True)
class Asked:
    """One question, as the answer to it is checked."""

    nonce: str
    at: int  # when it was asked, in seconds since 1970


@dataclass(frozen=True, slots=True)
class Refund:
    """A refund of a payment that has taken effect or still may."""

    amount: int
    created_at: int


@dataclass(frozen=True, slots=True)
class Record:
    values: Mapping[str, Any]
    as_of: int | None = None  # as of when, if the record says so itself
    refunds: tuple[Refund, ...] | None = None  # of a payment; None: not all of them are known
    notes: tuple[str, ...] = ()  # why something is left out, for operators; no values
    proof: Mapping[str, Any] | None = None  # by which somebody else can check who said it, and when
    # The one name of what the record is about, when its system has several for it. Two operations on one
    # payment are told by it, whichever name each of them came with.
    one_name: str | None = None

    @staticmethod
    def absent() -> Record:
        return Record({FOUND: False})


@dataclass(frozen=True, slots=True)
class About:
    """What a person has to know who connects a provider."""

    title: str
    checked_against: str  # which published description the adapter was written from
    docs: str
    read_permission: str  # all that the credential needs
    refuse_permission: str  # what it must not have
    hosts: tuple[str, ...] = ()  # the provider's own; none: the company names its own system
    act_permission: str | None = None  # of the other credential, that a tool makes a change with there


ARGUMENT_NAME = r"^[a-z_][a-z0-9_]{0,63}$"
CREDENTIAL_NAME = r"^[a-z0-9][a-z0-9_.-]{0,62}$"


def _argument(v: str) -> str:
    if not re.fullmatch(ARGUMENT_NAME, v):
        raise ValueError("must be the name of an argument of the tool")
    return v


def _secret(v: str) -> str:
    if not re.fullmatch(CREDENTIAL_NAME, v):
        raise ValueError("must be the name of a connector secret, never the secret itself")
    return v


def _label(v: str) -> str:
    if not v.strip() or v != v.strip():
        raise ValueError("must be the name as the provider shows it")
    return v


# The schema says the pattern too, so that a form can stop a key that was pasted instead of its name.
ArgumentName = Annotated[str, AfterValidator(_argument), Field(json_schema_extra={"pattern": ARGUMENT_NAME})]
SecretName = Annotated[str, AfterValidator(_secret), Field(json_schema_extra={"pattern": CREDENTIAL_NAME})]
Label = Annotated[str, Field(min_length=1, max_length=200), AfterValidator(_label)]
Labels = Annotated[list[Label], Field(min_length=1, max_length=20)]


class Source(BaseModel):
    """Where a tool finds one kind of record. It is part of the tool's definition: a change makes
    a new version of the tool, and approvals for the old one no longer fit.

    The titles and descriptions of the settings are what the console's form and the API's catalogue show."""

    model_config = ConfigDict(extra="forbid", str_max_length=2048)

    provider: str
    id: ArgumentName = Field(
        title="Argument that names the record",
        description="An argument of the tool, such as payment_id. It is all that the agent supplies.",
    )
    timeout_seconds: float = Field(
        default=3.0,
        gt=0,
        le=10,
        title="Time limit, in seconds",
        description="Without an answer by then the record counts as missing. Without that of the payment "
        "nothing is done, and without any other a person decides.",
    )

    def secrets(self) -> frozenset[str]:
        """The names of the connector secrets it reads with."""
        name = getattr(self, "secret", None)
        return frozenset({name} if isinstance(name, str) else ())

    def host_url(self) -> str:
        """A URL on the host that it asks."""
        return str(getattr(self, "base_url", ""))


# What another company's error can say besides no. The codes are the ones that the call gets.
HELD_BACK = "upstream_held_back"  # somebody there has to approve it first, and then it is performed
UNDER_WAY = "upstream_duplicate_delivery"  # the same request has arrived before, and is being worked on


class Adapter[S: Source](ABC):
    provider: ClassVar[str]
    kinds: ClassVar[frozenset[Kind]]
    about: ClassVar[About]
    settings: type[S]

    @abstractmethod
    def id_pattern(self, source: S) -> str:
        """What the names of its records look like, as a regular expression for the whole name."""

    def recognizes(self, source: S, record_id: str) -> bool:
        """Whether a record can have this name. Nothing is asked about any other: there is none."""
        return re.fullmatch(self.id_pattern(source), record_id) is not None

    @abstractmethod
    def request(self, source: S, record_id: str) -> RecordRequest: ...

    def shown_by(self, source: S) -> Shown | None:
        """By what an answer from this source shows that it was made for the question. None: by its date only,
        so nothing runs on it without a person."""
        return None

    def opened(
        self, source: S, payload: Mapping[str, Any], asked: Asked
    ) -> tuple[Mapping[str, Any], Mapping[str, Any] | None]:
        """What the answer to this question says, once it has shown whatever it has to: who made it, and
        that it was made for this question. Then what proves it to somebody else, if anything does. Raises
        :class:`UnverifiedRecordError`."""
        return payload, None

    @abstractmethod
    def read(self, source: S, record_id: str, payload: Mapping[str, Any], kind: Kind) -> Record:
        """The record in a successful answer, as :meth:`opened` has returned it. Raises
        :class:`UnusableRecordError`."""

    def before(self, source: S, payload: Mapping[str, Any], at: int) -> Mapping[str, Any]:
        """The answer as it would have been right before ``at``, as far as it has its own history (see
        :func:`honeybee.records.record_before`). Without one, it is returned as it is."""
        return payload

    def states(self, source: S, kind: Kind) -> frozenset[str]:
        """The fields that a record from this source can have. Any other is never known, whatever the
        record says: a question that needs one is always left to a person."""
        return frozenset(FIELDS[kind])

    def lists_refunds(self, source: S) -> bool:
        """Whether a payment's answer has every refund of it, with its time."""
        return False

    def says_absent(self, payload: Any) -> bool:
        """Whether an answer with HTTP 404 is the provider's word that there is no such record. A proxy, or
        a wrong address, answers with 404 as well: that says nothing about the record."""
        return True

    def secret_problem(self, source: S, secret: str) -> str | None:
        """What is wrong with the credential, as far as its form tells: one that can do more than read
        is refused each time it would be used, so that no rotation brings one in."""
        return None

    def acting_problem(self, secret: str) -> str | None:
        """The same for a credential that a tool changes something with at this provider."""
        return None

    def leaves_open(self, payload: Any) -> str | None:
        """Why an answer without success does not mean that the operation is off: HELD_BACK or UNDER_WAY.
        None: it is a refusal."""
        return None

    def unusual_unit(self, currency: str) -> int | None:
        """How the provider writes 5 of this currency, if it counts it in another unit than ISO 4217 does."""
        return None


def settled_amounts(
    status: Any, captured: Any, refunded: Any, remaining: Any, refunds: tuple[Refund, ...] | None
) -> dict[str, int]:
    """The amounts of a payment that agree with each other: where the provider's sum and the single refunds
    differ, more has been refunded and less remains. Nothing remains of a payment not collected."""
    if captured is None or refunded is None:
        return {}
    if refunded > captured:
        raise UnusableRecordError("inconsistent", "more has been refunded than was paid")
    if refunds is not None:
        refunded = min(captured, max(refunded, sum(r.amount for r in refunds)))
    left = captured - refunded if status == "paid" else 0
    if remaining is not None:
        left = min(left, remaining)
    return {"captured_amount": captured, "refunded_amount": refunded, "remaining_amount": left}


def accounted_for(refunded: int | None, refunds: tuple[Refund, ...] | None) -> tuple[Refund, ...] | None:
    """The refunds of a payment, None when the provider's own sum is larger than theirs: then the list lags
    behind or leaves some out, and what is left of an authorization cannot be told from it."""
    if refunds is None or (refunded is not None and sum(r.amount for r in refunds) < refunded):
        return None
    return refunds


# ---------------------------------------------------------------------- reading single values
def value_at(payload: Any, path: str) -> Any:
    """What is at a path such as ``customer.state``, None when there is nothing."""
    for key in path.split("."):
        if not isinstance(payload, Mapping):
            return None
        payload = payload.get(key)
    return payload


def text(value: Any) -> str | None:
    if isinstance(value, int) and not isinstance(value, bool):
        value = str(value)
    if not isinstance(value, str):
        return None
    value = value.strip()
    return value if 0 < len(value) <= MAX_TEXT else None


def name_of_customer(value: Any) -> str | None:
    """Who a record belongs to. Addresses are compared without regard to capitals."""
    found = text(value)
    return found.lower() if found is not None and "@" in found else found


def flag(value: Any) -> bool | None:
    return value if isinstance(value, bool) else None


def currency(value: Any) -> str | None:
    found = text(value)
    return found.lower() if found is not None and re.fullmatch(r"[A-Za-z]{3}", found) else None


def amount(value: Any, decimals: int = 0) -> int | None:
    """An amount in the smallest unit of its currency. ``decimals``: how many the source writes: with 2,
    ``49.5`` and ``"49.50"`` are 4950. An amount with more of them is not rounded, it is none."""
    if isinstance(value, bool) or not isinstance(value, int | float | str):
        return None
    try:
        scaled = Decimal(str(value).strip()).scaleb(decimals)
    except InvalidOperation:
        return None
    if not scaled.is_finite() or scaled != scaled.to_integral_value() or not 0 <= scaled <= MAX_AMOUNT:
        return None
    return int(scaled)


def moment(value: Any) -> int | None:
    """Seconds since 1970, from such a number or from ISO 8601 with a time zone."""
    if isinstance(value, bool):
        return None
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.strip())
        except ValueError:
            return None
        if parsed.tzinfo is None:
            return None
        value = parsed.timestamp()
    if not isinstance(value, int | float) or not 0 < value < MAX_TIME:
        return None
    return int(value)


def one_of(value: Any, meanings: Mapping[str, list[str]]) -> str | None:
    """What a source's own value means, by the lists that a person has filled in."""
    found = text(value)
    return next((meaning for meaning, values in meanings.items() if found in values), None)


def known(values: Mapping[str, Any]) -> dict[str, Any]:
    return {name: value for name, value in values.items() if value is not None}
