"""What a line of a company's export can say, and how it is read (ADR-0028)."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import date, datetime, time
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from honeybee.integrations.refunds import AMOUNT
from honeybee.records import Kind
from honeybee.records.base import MAX_AMOUNT, amount, currency, moment

# ----------------------------------------------------------------------------- what a line can say
Reads = Literal["time", "amount", "currency", "yes_no", "word", "name", "minutes"]


@dataclass(frozen=True, slots=True)
class Column:
    """Something that an export can say about a refund. All others are refused."""

    name: str
    reads: Reads
    about: str
    words: tuple[str, ...] = ()
    required: bool = False
    names: str | None = None  # whose names these are. Those of the same kind are compared with each other


YES_NO = ("yes", "no")
_PAID, _WHO = "payment", "customer"
COLUMNS: tuple[Column, ...] = (
    Column("at", "time", "When the refund was decided on", required=True),
    Column("amount", "amount", "How much was refunded, or asked for", required=True),
    Column("outcome", "word", "What became of it", ("made", "refused", "open"), required=True),
    Column("by_a_person", "yes_no", "Whether a person decided on it", YES_NO),
    Column("minutes", "minutes", "How long that took them"),
    Column("payment.id", "name", "Which payment. Lines with the same one are refunds of it", names=_PAID),
    Column("payment.captured_amount", "amount", "How much was collected"),
    Column("payment.status", "word",
           "What became of the payment. Not needed where the amount collected is stated",
           ("paid", "authorized", "pending", "failed")),
    Column("payment.refunded_amount", "amount",
           "How much of it had gone back before this refund. Leave it out if you only have today's total: "
           "the refunds in the file are counted"),
    Column("payment.currency", "currency", "The currency of the payment and of the refund"),
    Column("payment.created_at", "time", "When it was paid"),
    Column("payment.disputed", "yes_no", "Whether the customer had disputed it with their bank by then",
           YES_NO),
    Column("payment.customer", "name", "Who paid", names=_WHO),
    Column("ticket.found", "yes_no", "Whether a request of the customer is on record", YES_NO),
    Column("ticket.status", "word", "Whether that request was open at the time", ("open", "closed")),
    Column("ticket.request", "word", "What they asked for", ("refund", "other")),
    Column("ticket.customer", "name", "Who asked, by the name that payment.customer uses", names=_WHO),
    Column("ticket.payment", "name", "About which payment, if the request says so", names=_PAID),
    Column("authorization.found", "yes_no", "Whether anybody at the company authorized it", YES_NO),
    Column("authorization.status", "word", "What they decided",
           ("approved", "pending", "rejected", "revoked")),
    Column("authorization.approved_amount", "amount", "Up to how much"),
    Column("authorization.approved_at", "time", "When they decided"),
    Column("authorization.valid_from", "time", "From when it was good. Not stated: from the decision on"),
    Column("authorization.valid_until", "time", "Until when. Not stated: as long as your settings say"),
    Column("authorization.currency", "currency", "In which currency, if not in that of the payment"),
    Column("authorization.customer", "name", "For which customer, if they said so", names=_WHO),
    Column("authorization.payment", "name", "For which payment, if they said so", names=_PAID),
    Column("customer.found", "yes_no", "Whether your customer records have them", YES_NO),
    Column("customer.status", "word", "How those had them at the time", ("active", "blocked", "closed")),
    Column("customer.refunds_allowed", "yes_no", "Whether they may have refunds at all", YES_NO),
)  # fmt: skip
BY_NAME = {column.name: column for column in COLUMNS}
_YES = {"yes": True, "no": False}
# What spreadsheets and databases write for these. A company's own words come on top (Writing.words).
_USUAL = {"yes": ("true", "1", "y"), "no": ("false", "0", "n")}
_ENDS_WITH_THE_DAY = ("at", "authorization.valid_until")  # what a day without a time means for these
_DATE = re.compile(
    r"(\d{1,2})[./-](\d{1,2})[./-](\d{4})(?:[ T,]+(\d{1,2}):(\d{2})(?::(\d{2}))?(?: ?([AaPp])\.?[Mm]\.?)?)?"
)
# How spreadsheets of several countries write what stands between thousands.
_THOUSANDS = str.maketrans({"\N{NO-BREAK SPACE}": " ", "\N{NARROW NO-BREAK SPACE}": " ",
                            "\N{RIGHT SINGLE QUOTATION MARK}": "'"})  # fmt: skip
_GROUPS = {
    ".": re.compile(r"(\d{1,3}(?:[,' ]\d{3})+|\d+)(?:\.(\d+))?"),
    ",": re.compile(r"(\d{1,3}(?:[.' ]\d{3})+|\d+)(?:,(\d+))?"),
}


# ------------------------------------------------------------------------------ what a person states
class _Given(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Limits(_Given):
    """What the company decides about its refunds. The same as in the set-up of the real thing."""

    currency: str = Field(
        pattern=r"^[a-z]{3}$",
        title="Currency",
        description="Such as usd. A person looks at refunds in any other.",
    )
    person_above: int = Field(
        ge=0,
        le=MAX_AMOUNT,
        title="A person looks at refunds above",
        description="In the smallest unit of the currency: 10000 for 100.00. What has gone back on the same "
        "payment before counts as well.",
    )
    people_needed: int = Field(default=1, ge=1, le=3, title="How many people have to approve those")
    refund_days: int = Field(
        default=90,
        ge=1,
        le=3650,
        title="Refund period, in days",
        description="A person looks at refunds of older payments.",
    )
    unasked: Literal["require_approval", "deny"] = Field(
        default="require_approval",
        title="When no record says that the customer asked",
        description="require_approval: a person decides. deny: the refund is refused.",
    )
    approval_days: int = Field(
        default=30,
        ge=1,
        le=3650,
        title="How long an approval is good for, in days",
        description="Where your export does not say it itself.",
    )


class Writing(_Given):
    """How the export writes its values."""

    decimals: int = Field(
        default=2, ge=0, le=3, title="Decimals of amounts", description="2 for 49.50, 0 for 4950."
    )
    decimal_mark: Literal[".", ","] = Field(default=".", title="Decimal mark")
    dates: Literal["year_first", "day_first", "month_first"] = Field(
        default="year_first",
        title="Dates",
        description="year_first: 2026-01-31. day_first: 31.01.2026. month_first: 01/31/2026.",
    )
    utc_offset: str = Field(
        default="+00:00",
        pattern=r"^[+-](0\d|1[0-4]):[0-5]\d$",
        title="Time zone of times without one",
        description="As the difference to UTC, such as +01:00.",
    )
    words: dict[str, dict[str, list[str]]] = Field(
        default_factory=dict,
        title="What your words mean",
        description='Such as {"outcome": {"made": ["succeeded"], "refused": ["declined"]}}.',
    )
    for_all: dict[str, str] = Field(
        default_factory=dict,
        title="What holds for every line that does not say otherwise",
        description='Such as {"outcome": "made", "payment.currency": "usd"}. The report says so.',
    )

    @field_validator("words")
    @classmethod
    def _v_words(cls, v: dict[str, dict[str, list[str]]]) -> dict[str, dict[str, list[str]]]:
        for name, meanings in v.items():
            choices = BY_NAME[name].words if name in BY_NAME else ()
            if not choices or not set(meanings) <= set(choices):
                raise ValueError(f"{name[:64]}: {', '.join(choices) or 'no column that takes words'}")
            said = [word.strip().lower() for words in meanings.values() for word in words]
            if len(said) > 100 or len(said) != len(set(said)):
                raise ValueError(f"{name[:64]}: at most 100 words, and each means one thing")
        return v

    @model_validator(mode="after")
    def _v_for_all(self) -> Writing:
        for name, value in self.for_all.items():
            column = BY_NAME.get(name)
            if column is None or column.names is not None or name in ("at", "amount"):
                raise ValueError(f"for_all.{name[:64]} is nothing that can hold for every line")
            try:
                _value(column, value, self)
            except UnreadError as exc:
                raise ValueError(f"for_all.{name[:64]}: {exc.why}") from exc
        return self


class Reviews(_Given):
    """What a person's look costs. Without it, the report counts looks and names no time and no money."""

    minutes: float | None = Field(
        default=None, gt=0, le=600, title="Minutes that a person needs for one refund"
    )
    cost_per_hour: float | None = Field(
        default=None, gt=0, le=10_000, title="What an hour of theirs costs, in the currency above"
    )


class Study(_Given):
    """Everything but the lines."""

    name: str = Field(min_length=1, max_length=200)
    limits: Limits
    writing: Writing = Field(default_factory=Writing)
    reviews: Reviews = Field(default_factory=Reviews)


# --------------------------------------------------------------------------------- reading a line
class UnreadError(Exception):
    """A value that cannot be read. ``why`` does not repeat it: it may be anybody's data."""

    def __init__(self, column: str, why: str) -> None:
        super().__init__(f"{column}: {why}")
        self.column, self.why = column, why


@dataclass(frozen=True, slots=True)
class Line:
    number: int
    at: int
    amount: int
    outcome: str
    day_only: bool = False  # nobody can say what came first on that day
    by_a_person: bool | None = None
    minutes: float | None = None
    # What it says about each record, by the names that the rules use.
    says: Mapping[Kind, Mapping[str, Any]] = field(default_factory=dict)

    @property
    def currency(self) -> str | None:
        found: str | None = self.says.get(Kind.PAYMENT, {}).get("currency")
        return found


def _value(column: Column, given: Any, how: Writing) -> Any:
    """A value of the export as the rules take it, None where there is none."""
    if given is None or (isinstance(given, str) and not given.strip()):
        return None
    found: Any = None
    match column.reads:
        case "yes_no" | "word":
            found, why = _word(column, given, how), "none of the words that are known here"
        case "amount":
            found, why = _amount(column, given, how), "no amount as your export is said to write them"
        case "time":
            found, why = _time(column, given, how)[0], "no time as your export is said to write them"
        case "currency":
            found, why = currency(given), "no currency such as usd"
        case "minutes":
            found, why = _minutes(given, how), "no number of minutes"
        case "name":
            found, why = _name(column, given), "no name"
    if found is None:
        raise UnreadError(column.name, why)
    return found


def _name(column: Column, given: Any) -> str | None:
    """As the records are compared: addresses without regard to capitals."""
    if isinstance(given, bool) or not isinstance(given, int | str):
        return None
    found = str(given).strip()
    return found.lower() if column.names == _WHO and "@" in found else found


def _word(column: Column, given: Any, how: Writing) -> str | bool | None:
    said = str(given).strip().lower()  # True is "true"
    own = how.words.get(column.name, {})
    for meaning in column.words:
        if said in (word.strip().lower() for word in own.get(meaning, ())):
            break
    else:  # the words themselves, unless the company gives them another meaning
        usual = (m for m in column.words if said == m or said in _USUAL.get(m, ()))
        found = next(usual, None)
        if found is None:
            return None
        meaning = found
    return _YES[meaning] if column.reads == "yes_no" else meaning


def _plain(given: Any, how: Writing) -> str | None:
    """A number with a point and without thousands marks."""
    if isinstance(given, bool) or not isinstance(given, int | float | str):
        return None
    if not isinstance(given, str):
        return str(given)
    found = _GROUPS[how.decimal_mark].fullmatch(given.strip().translate(_THOUSANDS))
    if found is None:
        return None
    whole = re.sub(r"\D", "", found[1])
    return f"{whole}.{found[2]}" if found[2] else whole


def _amount(column: Column, given: Any, how: Writing) -> int | None:
    if column.name == AMOUNT:  # many books have a refund as a negative amount
        given = given.strip().removeprefix("-") if isinstance(given, str) else given
        given = abs(given) if isinstance(given, int | float) and not isinstance(given, bool) else given
    plain = _plain(given, how)
    found = amount(plain, how.decimals) if plain is not None else None
    return None if column.name == AMOUNT and not found else found


def _minutes(given: Any, how: Writing) -> float | None:
    plain = _plain(given, how)
    return float(plain) if plain is not None and float(plain) <= 100_000 else None


def _time(column: Column, given: Any, how: Writing) -> tuple[int | None, bool]:
    """In seconds since 1970, and whether only the day is known. An approval of a day is good from its first
    minute, a refund of a day may have been its last: nothing counts as too early that may not have been."""
    if not isinstance(given, str):
        return moment(given), False
    given = given.strip()
    if re.fullmatch(r"\d{9,10}(\.\d+)?", given):
        return moment(float(given)), False
    try:
        day = date.fromisoformat(given) if how.dates == "year_first" else None
    except ValueError:
        day = None
    parsed: datetime | None = None
    try:
        if how.dates == "year_first":
            parsed = datetime.fromisoformat(given)
        elif written := _DATE.fullmatch(given):
            first, second, year, hour, minute, seconds, half = written.groups()
            at_day, month = (first, second) if how.dates == "day_first" else (second, first)
            day = date(int(year), int(month), int(at_day)) if hour is None else None
            twelve = int(hour or 0)
            if half:
                twelve = twelve % 12 + (12 if half in "pP" else 0) if 1 <= twelve <= 12 else 99
            parsed = datetime(int(year), int(month), int(at_day), twelve, int(minute or 0), int(seconds or 0))
    except ValueError:
        return None, False
    if parsed is None:
        return None, False
    if day is not None and column.name in _ENDS_WITH_THE_DAY:
        parsed = datetime.combine(day, time(23, 59, 59))
    written_out = parsed.isoformat() + (how.utc_offset if parsed.tzinfo is None else "")
    return moment(written_out), day is not None


def read(number: int, cells: Mapping[str, Any], how: Writing) -> Line:
    """A line of the export. Raises :class:`UnreadError`."""
    unknown = sorted(set(cells) - set(BY_NAME))
    if unknown:
        raise UnreadError(str(unknown[0])[:64], "no column that is known here")
    said: dict[str, Any] = {}
    day_only = isinstance(cells.get("at"), str) and _time(BY_NAME["at"], cells["at"], how)[1]
    for column in COLUMNS:
        value = _value(column, cells.get(column.name), how)
        if value is None:
            value = _value(column, how.for_all.get(column.name), how)
        if value is None and column.required:
            raise UnreadError(column.name, "it is not stated")
        if value is not None:
            said[column.name] = value
    says: dict[Kind, dict[str, Any]] = {}
    for name, value in said.items():
        kind, _, what = name.partition(".")
        if what:
            says.setdefault(Kind(kind), {})[what] = value
    return Line(number, said["at"], said["amount"], said["outcome"], day_only, said.get("by_a_person"),
                said.get("minutes"), says)  # fmt: skip
