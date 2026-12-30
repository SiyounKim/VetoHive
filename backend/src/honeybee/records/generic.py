"""Records of any system that answers with JSON: a CRM, an ERP, a company's own payment or refund service.

A person says where each field is in the answer, and what the system's own values mean::

    {"provider": "json", "id": "customer_id",
     "url": "https://crm.internal/v1/customers/{id}",
     "auth": {"type": "bearer", "secret": "crm-read"},
     "fields": {"id": "customer.number", "status": "customer.state"},
     "values": {"status": {"active": ["ok", "vip"], "blocked": ["fraud"]}},
     "echo": "nonce"}

The answer has to name the record that was asked for (``fields.id``). HTTP 404 means that there is none.

``echo`` is where the answer repeats the value of the question's header ``Honeybee-Nonce``. The service
promises with it that it has read the record for this question. Nothing else tells its answer from one that
a cache in front of it has kept, so without it a person decides (ADR-0027).

What such a system says is taken as said, so it cannot be a company's financial authority: that one signs
what it says (:mod:`honeybee.records.authority`).
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any, ClassVar, Literal
from urllib.parse import quote, urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from honeybee.records.base import (
    FIELDS,
    FOUND,
    About,
    Adapter,
    Asked,
    FieldType,
    Kind,
    Label,
    Record,
    RecordRequest,
    Refund,
    Shown,
    Source,
    UnusableRecordError,
    accounted_for,
    amount,
    currency,
    flag,
    known,
    moment,
    name_of_customer,
    one_of,
    settled_amounts,
    text,
    value_at,
)

PLACE = "{id}"
_PATH = re.compile(r"[A-Za-z0-9_-]{1,64}(\.[A-Za-z0-9_-]{1,64}){0,7}")


def _path(v: str) -> str:
    if not _PATH.fullmatch(v):
        raise ValueError(f"'{v[:80]}' is no path such as customer.state")
    return v


def record_url(v: str) -> str:
    """The address of a record of the company's own, with a place for its name."""
    parts = urlsplit(v.replace(PLACE, "x"))
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("must be an absolute http(s) URL")
    if parts.username or parts.password or parts.fragment:
        raise ValueError("must be a plain URL; credentials go into auth")
    beyond_host = re.split(r"[/?]", v.split("://", 1)[1], maxsplit=1)
    if v.count(PLACE) != 1 or "{" in v.replace(PLACE, "") or PLACE in beyond_host[0]:
        raise ValueError("takes {id} once, in its path or query")
    return v


class RefundList(BaseModel):
    """The refunds in a payment's answer. Without them, nobody can tell what is left of an approval."""

    model_config = ConfigDict(extra="forbid")

    path: str = Field(title="Where the list is")
    amount: str = Field(default="amount", title="Amount of a refund")
    created_at: str = Field(default="created_at", title="Time of a refund")
    status: str = Field(default="status", title="Status of a refund")
    void: list[Label] = Field(default_factory=list, max_length=20, title="Statuses of refunds without effect")

    _v_paths = field_validator("path", "amount", "created_at", "status")(_path)


class JsonRecord(Source):
    provider: Literal["json"]
    url: str = Field(
        title="Address of a record",
        description="With {id} once, in its path or query, for the record's name.",
    )
    auth: dict[str, Any] = Field(
        default_factory=lambda: {"type": "none"},
        title="Sign-in",
        description='{"type": "bearer", "secret": "crm-read"}, or "header" with the name of one.',
    )
    fields: dict[str, str] = Field(
        min_length=1,
        title="Where each field is in the answer",
        description='Such as {"id": "customer.number"}. The id is required.',
    )
    values: dict[str, dict[str, list[Label]]] = Field(
        default_factory=dict,
        title="What the system's values mean",
        description='Such as {"status": {"active": ["ok", "vip"], "blocked": ["fraud"]}}.',
    )
    decimals: int = Field(
        default=0, ge=0, le=3, title="Decimals of amounts", description="2 for 49.50, 0 for 4950."
    )
    echo: str | None = Field(
        default=None,
        title="Field that repeats the value of the question",
        description="The question has a header Honeybee-Nonce. Your service reads the record and puts that "
        "value into this field of its answer, which shows that the answer is no stored copy. Without it, a "
        "person decides on every call.",
    )
    as_of: str | None = Field(
        default=None,
        title="Field that says as of when the record is",
        description="For copies of another system. A record from before the question counts as missing.",
    )
    refunds: RefundList | None = Field(
        default=None,
        title="The refunds in a payment's answer",
        description="Without them nobody can tell what is left of an approval.",
    )

    @field_validator("url")
    @classmethod
    def _v_url(cls, v: str) -> str:
        return record_url(v)

    @field_validator("fields")
    @classmethod
    def _v_fields(cls, v: dict[str, str]) -> dict[str, str]:
        for path in v.values():
            _path(path)
        return v

    @field_validator("as_of", "echo")
    @classmethod
    def _v_place(cls, v: str | None) -> str | None:
        return None if v is None else _path(v)

    @model_validator(mode="after")
    def _names_the_record(self) -> JsonRecord:
        if "id" not in self.fields:
            raise ValueError("fields.id is required: the answer has to say which record it is about")
        return self

    def secrets(self) -> frozenset[str]:
        name = self.auth.get("secret")
        return frozenset({name} if isinstance(name, str) else ())

    def host_url(self) -> str:
        return self.url.replace(PLACE, "x")

    def check(self, kind: Kind) -> None:
        """What depends on the kind of record. Raises :class:`ValueError`."""
        wanted = FIELDS[kind]
        for name in self.fields:
            if name not in wanted or name == FOUND:
                raise ValueError(
                    f"fields.{name[:64]}: a {kind} has {', '.join(f for f in wanted if f != FOUND)}"
                )
            if isinstance(wanted[name], tuple) and name not in self.values:
                raise ValueError(f"values.{name} has to say which of the system's values mean what")
        for name, meanings in self.values.items():
            choices = wanted.get(name)
            if name not in self.fields or not isinstance(choices, tuple) or not set(meanings) <= set(choices):
                allowed = ", ".join(choices) if isinstance(choices, tuple) else "no list of values"
                raise ValueError(f"values.{name[:64]}: {allowed}")
        if self.refunds is not None and kind is not Kind.PAYMENT:
            raise ValueError("refunds belongs to a payment")


class JsonRecords(Adapter[JsonRecord]):
    provider: ClassVar[str] = "json"
    kinds: ClassVar[frozenset[Kind]] = frozenset(Kind) - {Kind.AUTHORIZATION}
    settings = JsonRecord
    about: ClassVar[About] = About(
        title="Another system with a JSON API",
        checked_against="The answers of your own system: use the check with an example record",
        docs="",
        read_permission="A credential that can read these records and nothing else",
        refuse_permission="Any permission to change something",
    )

    def id_pattern(self, source: JsonRecord) -> str:
        return r"[A-Za-z0-9][A-Za-z0-9._@+:-]{0,127}"

    def states(self, source: JsonRecord, kind: Kind) -> frozenset[str]:
        named = set(source.fields)
        if kind is Kind.PAYMENT:  # these three agree with each other, or none of them is known
            amounts = {"captured_amount", "refunded_amount", "remaining_amount"}
            whole = {"captured_amount", "refunded_amount"} <= named
            named = named | amounts if whole else named - amounts
        return frozenset({FOUND, *named})

    def lists_refunds(self, source: JsonRecord) -> bool:
        return source.refunds is not None

    def request(self, source: JsonRecord, record_id: str) -> RecordRequest:
        return RecordRequest(url=source.url.replace(PLACE, quote(record_id, safe="")), auth=source.auth)

    def shown_by(self, source: JsonRecord) -> Shown | None:
        return Shown.NONCE if source.echo is not None else None

    def opened(
        self, source: JsonRecord, payload: Mapping[str, Any], asked: Asked
    ) -> tuple[Mapping[str, Any], None]:
        if source.echo is not None and value_at(payload, source.echo) != asked.nonce:
            raise UnusableRecordError("stale", "the answer does not repeat the value of this question")
        return payload, None

    def read(self, source: JsonRecord, record_id: str, payload: Mapping[str, Any], kind: Kind) -> Record:
        values: dict[str, Any] = {}
        for name, path in source.fields.items():
            raw, wanted = value_at(payload, path), FIELDS[kind][name]
            if isinstance(wanted, tuple):
                values[name] = one_of(raw, source.values.get(name, {}))
            elif name == "customer" or (kind is Kind.CUSTOMER and name in ("id", "email")):
                values[name] = name_of_customer(raw)
            else:
                values[name] = _read(wanted, raw, source.decimals)
        same = name_of_customer if kind is Kind.CUSTOMER else text
        if same(value_at(payload, source.fields["id"])) != same(record_id):
            raise UnusableRecordError(
                "wrong_record", "the answer does not name the record that was asked for"
            )
        as_of = None
        if source.as_of is not None:
            as_of = moment(value_at(payload, source.as_of))
            if as_of is None:
                raise UnusableRecordError("undated", "the answer does not say as of when it is")
        refunds = _refunds(source, payload) if source.refunds is not None else None
        if kind is Kind.PAYMENT:
            captured, refunded = values.pop("captured_amount", None), values.pop("refunded_amount", None)
            remaining = values.pop("remaining_amount", None)
            values |= settled_amounts(values.get("status"), captured, refunded, remaining, refunds)
            refunds = accounted_for(refunded, refunds)
        unlisted = source.refunds is not None and refunds is None
        notes = ("The answer does not list all refunds of the payment",) if unlisted else ()
        return Record({FOUND: True, **known(values)}, as_of=as_of, refunds=refunds, notes=notes)


def _read(wanted: FieldType, value: Any, decimals: int) -> Any:
    if wanted is FieldType.AMOUNT:
        return amount(value, decimals)
    if wanted is FieldType.TIME:
        return moment(value)
    if wanted is FieldType.CURRENCY:
        return currency(value)
    return flag(value) if wanted is FieldType.FLAG else text(value)


def _refunds(source: JsonRecord, payload: Mapping[str, Any]) -> tuple[Refund, ...] | None:
    assert source.refunds is not None
    items = value_at(payload, source.refunds.path)
    if not isinstance(items, list):
        return None
    refunds = []
    for item in items:
        if text(value_at(item, source.refunds.status)) in source.refunds.void:
            continue
        value = amount(value_at(item, source.refunds.amount), source.decimals)
        at = moment(value_at(item, source.refunds.created_at))
        if value is None or at is None:
            return None
        refunds.append(Refund(value, at))
    return tuple(refunds)
