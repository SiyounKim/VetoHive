"""Support tickets kept by Intercom, or by a service with the same API.

Written from Intercom's published OpenAPI description (github.com/intercom/intercom-openapi, commit
5b91090 of 2026-12-23, version 2.19) and tested against the examples in it, never against Intercom
itself. It reads ``GET /tickets/{ticket_id}`` and pins the version with the ``Intercom-Version`` header.

A ticket has no fixed place for a refund, so a person says which of its attributes holds what
(:class:`IntercomTicket`). Only those attributes are read, and only the values listed there have a
meaning. **No text that somebody wrote is interpreted**: a comment "approved!" approves nothing.

*The request* is the customer's or the staff's: an agent must not be able to file the request that it then
acts on. So what the ticket asks for, and for which payment, does not count, unless ``bots_may_file``, when

* its history shows that a bot or an app has set it last,
* the answer does not hold the whole history (Intercom returns 500 entries at most): then nobody can tell
  who has set it, and a program could push its own change out of sight,
* the ticket has had it from the start. A ticket does not say who created it. If no program can create one,
  the company says so (``only_people_create``). Otherwise a person has to set it, or to decide.

The same goes for a ticket that was closed and is open again. The customer may have settled for something
else, so people have to have opened it.

*The approval* is a note, and authorizes nothing (ADR-0026). It is read because a refund that the company has
turned down on the ticket is refused. "Approved" is taken for what it says only when the ticket's history
shows it: the last change of the approval attribute gave it its present value, a teammate on the list
``approvers`` made it, and neither a bot nor an app. Whoever is not on the list and changes the payment, the
amount or the date after that voids it. So does a history that is not complete.

Limits that a company has to know (docs/integrations.md):

* A program with a token that may write tickets can name a teammate as the author of a change
  (``admin_id``), and the history does not always show that a program made it. So it can file a request in a
  colleague's name, and nothing on a ticket can authorize a refund.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from typing import Any, ClassVar, Literal
from urllib.parse import quote

from pydantic import BaseModel, ConfigDict, Field, model_validator

from honeybee.records.base import (
    FIELDS,
    FOUND,
    About,
    Adapter,
    Kind,
    Label,
    Labels,
    Record,
    RecordRequest,
    SecretName,
    Shown,
    Source,
    UnusableRecordError,
    amount,
    known,
    moment,
    name_of_customer,
    one_of,
    text,
)

API_VERSION = "2.19"
HOSTS = ("api.intercom.io", "api.eu.intercom.io", "api.au.intercom.io")
DAY = 86_400
# What a ticket says only when the company keeps its approvals there.
APPROVED = frozenset(
    {"approval", "approved_amount", "currency", "approved_by", "approved_at", "valid_from", "valid_until"}
)


class RequestAttribute(BaseModel):
    """The attribute that says what the customer wants, and its values that mean a refund."""

    model_config = ConfigDict(extra="forbid")

    attribute: Label = Field(title="Attribute", description="Its name on the ticket, exactly.")
    refund: Labels = Field(title="Values that mean a refund", description="Any other value is another wish.")


class ApprovalAttributes(BaseModel):
    """Where the company notes on the ticket that it approves a refund."""

    model_config = ConfigDict(extra="forbid")

    attribute: Label = Field(title="Attribute with the decision")
    approved: Labels = Field(title="Values that mean approved")
    rejected: list[Label] = Field(default_factory=list, max_length=20, title="Values that mean rejected")
    approvers: list[str] = Field(
        min_length=1,
        max_length=100,
        title="Teammates whose approval counts",
        description="Their ids in Intercom, such as 991268011. Nobody else's change of the attribute counts.",
    )
    amount: Label = Field(title="Attribute with the approved amount")
    currency: str = Field(
        pattern=r"^[a-z]{3}$", title="Currency of the approved amount", description="Such as usd."
    )
    decimals: int = Field(
        ge=0,
        le=3,
        title="Decimals of the approved amount",
        description="As it is written there: 2 for 49.50.",
    )
    not_before: Label | None = Field(
        default=None,
        title="Attribute with the first day of the refund",
        description="A date, for refunds that have to wait. Empty on the ticket: at once.",
    )
    valid_days: int = Field(
        default=7,
        ge=1,
        le=90,
        title="How many days an approval holds",
        description="After that, a person looks.",
    )

    @model_validator(mode="after")
    def _clear(self) -> ApprovalAttributes:
        if not all(re.fullmatch(r"[0-9]{1,20}", a) for a in self.approvers):
            raise ValueError("approvers are the ids of teammates, such as 991268011")
        if set(self.approved) & set(self.rejected):
            raise ValueError("a value cannot mean both approved and rejected")
        return self


class IntercomTicket(Source):
    provider: Literal["intercom"]
    secret: SecretName = Field(
        title="Name of the credential",
        description="The connector secret with an access token that can only read tickets.",
    )
    base_url: str = Field(
        default=f"https://{HOSTS[0]}",
        title="Address",
        description="Intercom's address for your region, or that of a service with the same API which the "
        "gateway's operator has allowed.",
    )
    customer: Literal["external_id", "email"] = Field(
        default="external_id",
        title="Field that says who asks",
        description="It has to hold the same name for a customer as the payment does.",
    )
    request: RequestAttribute = Field(title="What the customer wants")
    payment: Label = Field(title="Attribute with the payment's id")
    only_people_create: bool = Field(
        default=False,
        title="Only people can create tickets here",
        description="Intercom does not say who has created a ticket. While this is off, what one says from "
        "the start does not count until a person has set it. Switch it on if no agent, bot or app can create "
        "one.",
    )
    bots_may_file: bool = Field(
        default=False,
        title="Requests by bots and apps count",
        description="Leave this off when an agent can write tickets: it could file the request it acts on, "
        "or open a ticket again that the customer has settled.",
    )
    approval: ApprovalAttributes | None = Field(
        default=None,
        title="What your company notes on the ticket about it",
        description="A note that the refund was turned down refuses it. One that it was approved authorizes "
        "nothing: whoever can write tickets could write it. That takes your financial authority.",
    )


def leaves_open_who_creates(given: Mapping[str, Any]) -> bool:
    """Whether a source, as it is stored, was set up when nobody was asked who can create tickets. Older
    versions took what a ticket says from the start for the customer's word."""
    about_intercom = given.get("provider") == IntercomTickets.provider
    return about_intercom and "only_people_create" not in given and not given.get("bots_may_file")


@dataclass(frozen=True, slots=True)
class _Change:
    """An entry of the ticket's history that gave an attribute a value."""

    attribute: str
    value: Any
    values: frozenset[str]  # its label and its id: which of them the ticket shows is not documented
    at: int
    author_type: str | None
    author_id: str | None
    by_app: bool

    @property
    def by_machine(self) -> bool:
        return self.by_app or self.author_type == "bot"


class IntercomTickets(Adapter[IntercomTicket]):
    provider: ClassVar[str] = "intercom"
    kinds: ClassVar[frozenset[Kind]] = frozenset({Kind.TICKET})
    settings = IntercomTicket
    about: ClassVar[About] = About(
        title="Intercom",
        checked_against=f"OpenAPI description 5b91090 (2026-12-23), version {API_VERSION}",
        docs="https://developers.intercom.com/docs/references/rest-api/api.intercom.io/tickets/getticket",
        read_permission="An access token of an app with Read tickets",
        refuse_permission="Write tickets: whoever has it can file a request in a teammate's name",
        hosts=HOSTS,
    )

    def id_pattern(self, source: IntercomTicket) -> str:
        return "[0-9]{1,30}"

    def request(self, source: IntercomTicket, record_id: str) -> RecordRequest:
        return RecordRequest(
            url=f"{source.base_url}/tickets/{quote(record_id, safe='')}",
            headers={"Intercom-Version": API_VERSION, "Accept": "application/json"},
            auth={"type": "bearer", "secret": source.secret},
            numbered_by="X-Request-Id",  # as Intercom's own client libraries read it
        )

    def shown_by(self, source: IntercomTicket) -> Shown:
        return Shown.NUMBER

    def before(self, source: IntercomTicket, payload: Mapping[str, Any], at: int) -> Mapping[str, Any]:
        listed, attributes = payload.get("ticket_parts"), payload.get("ticket_attributes")
        parts = listed.get("ticket_parts") if isinstance(listed, Mapping) else None
        if (
            not isinstance(listed, Mapping)
            or not isinstance(parts, list)
            or not isinstance(attributes, Mapping)
        ):
            return payload

        def time_of(part: Any) -> int:  # an entry without a time stays, and the history is not readable
            return (moment(part.get("created_at")) if isinstance(part, Mapping) else None) or 0

        later = sorted((p for p in parts if time_of(p) >= at), key=time_of)
        earlier = [p for p in parts if time_of(p) < at]
        # What an attribute said before the first change on record, nobody can tell.
        said: dict[str, Any] = dict.fromkeys(change.attribute for change in _changes(later))
        said |= {c.attribute: c.value for c in _changes(sorted(earlier, key=time_of)) if c.attribute in said}
        moved = next((p["previous_ticket_state"] for p in later if p.get("previous_ticket_state")), None)
        total = listed.get("total_count")
        return {
            **payload,
            "ticket_attributes": {**attributes, **said},
            "ticket_state": payload.get("ticket_state") if moved is None else {"category": moved},
            "ticket_parts": {
                "ticket_parts": earlier,
                "total_count": total - len(later) if type(total) is int else total,
            },
        }

    def states(self, source: IntercomTicket, kind: Kind) -> frozenset[str]:
        # What is left of an approval follows from the payment (honeybee.records.stated).
        return frozenset(FIELDS[kind]) - {"open_amount"} - (APPROVED if source.approval is None else set())

    def says_absent(self, payload: Any) -> bool:
        return isinstance(payload, Mapping) and payload.get("type") == "error.list"

    def read(self, source: IntercomTicket, record_id: str, payload: Mapping[str, Any], kind: Kind) -> Record:
        if payload.get("type") != "ticket":
            raise UnusableRecordError("unexpected_object", "this is no ticket")
        if text(payload.get("id")) != record_id:
            raise UnusableRecordError("wrong_record", "the answer is about another ticket")
        attributes, state = payload.get("ticket_attributes"), payload.get("ticket_state")
        if not isinstance(attributes, Mapping):
            raise UnusableRecordError("unexpected_object", "the ticket has no attributes")
        category = state.get("category") if isinstance(state, Mapping) else None
        if category not in ("submitted", "in_progress", "waiting_on_customer", "resolved"):
            raise UnusableRecordError("inconsistent", "the ticket has an unknown state")
        history, complete = _history(payload)
        notes: list[str] = []
        status: str | None = "closed" if category == "resolved" else "open"
        if status == "open" and not source.bots_may_file and (against := _opened_again(_parts(payload))):
            notes.append(against)
            status = None

        def set_by_people(name: str) -> Any:
            said = attributes.get(name)
            if source.bots_may_file or said in (None, ""):
                return said
            last = _last(history, name)
            if any(c.by_machine for c in last):
                notes.append(f"'{name}' was set by a bot or an app, so it does not count")
                return None
            if not complete:
                notes.append(f"The ticket's history is not complete, so '{name}' does not count: who set it?")
                return None
            if not last and not source.only_people_create:
                notes.append(f"'{name}' was there from the start, and a ticket does not say who created it")
                return None
            return said

        wish = set_by_people(source.request.attribute)
        request = None
        if text(wish) is not None:
            request = one_of(wish, {"refund": source.request.refund}) or "other"
        values = {
            FOUND: True,
            "id": record_id,
            "status": status,
            "customer": self._customer(source, payload),
            "created_at": moment(payload.get("created_at")),
            "request": request,
            "payment": text(set_by_people(source.payment)),
        }
        if source.approval is not None:
            values |= self._approval(source, source.approval, attributes, history, complete, notes)
        return Record(known(values), notes=tuple(notes))

    @staticmethod
    def _customer(source: IntercomTicket, payload: Mapping[str, Any]) -> str | None:
        """The contact of the ticket. With several, nobody can say who of them asks."""
        listed = payload.get("contacts")
        contacts = listed.get("contacts") if isinstance(listed, Mapping) else None
        if not isinstance(contacts, list) or len(contacts) != 1 or not isinstance(contacts[0], Mapping):
            return None
        return name_of_customer(contacts[0].get(source.customer))

    @staticmethod
    def _approval(
        source: IntercomTicket,
        wanted: ApprovalAttributes,
        attributes: Mapping[str, Any],
        history: list[_Change],
        complete: bool,
        notes: list[str],
    ) -> dict[str, Any]:
        """The company's decision, as far as the ticket's history proves it."""
        meanings = {"approved": wanted.approved, "rejected": wanted.rejected}
        decision = one_of(attributes.get(wanted.attribute), meanings)
        if decision != "approved":
            return {} if decision is None else {"approval": decision}
        if not complete:
            notes.append("The ticket's history is not complete, so it does not prove the approval")
            return {}
        latest = _last(history, wanted.attribute)
        at = latest[0].at if latest else 0

        def by_approver(change: _Change) -> bool:
            return (
                change.author_type == "admin"
                and change.author_id in wanted.approvers
                and not change.by_machine
            )

        if not latest or not all(by_approver(c) and c.values & set(wanted.approved) for c in latest):
            notes.append("The history does not show that a listed approver has set the approval")
            return {}
        terms = {name for name in (source.payment, wanted.amount, wanted.not_before) if name is not None}
        later = [c for c in history if c.attribute in terms and c.at >= at]
        if not all(by_approver(c) for c in later):
            notes.append("Somebody else has changed the payment, the amount or the date since the approval")
            return {}
        at = max([at, *(c.at for c in later)])  # an approver who corrects the amount approves that one
        start: int | None = at
        if wanted.not_before is not None and attributes.get(wanted.not_before) not in (None, ""):
            start = moment(attributes.get(wanted.not_before))
            start = None if start is None else max(start, at)
        return {
            "approval": "approved",
            "approved_amount": amount(attributes.get(wanted.amount), wanted.decimals),
            "currency": wanted.currency,
            "approved_by": latest[0].author_id,
            "approved_at": at,
            "valid_from": start,
            "valid_until": None if start is None else start + wanted.valid_days * DAY,
        }


def _last(history: list[_Change], attribute: str) -> list[_Change]:
    """The last change of an attribute. Of several in the same second, nobody can say which one it was."""
    changes = [c for c in history if c.attribute == attribute]
    at = max((c.at for c in changes), default=0)
    return [c for c in changes if c.at == at]


def _parts(payload: Mapping[str, Any]) -> list[Any] | None:
    listed = payload.get("ticket_parts")
    parts = listed.get("ticket_parts") if isinstance(listed, Mapping) else None
    return parts if isinstance(parts, list) else None


def _opened_again(parts: list[Any] | None) -> str | None:
    """What speaks against it that a ticket is open, if it has been closed before."""
    moves = [
        (at, text(part.get("previous_ticket_state")), text(part["ticket_state"]), _by_machine(part))
        for part in parts or ()
        if isinstance(part, Mapping) and part.get("ticket_state") is not None
        and (at := moment(part.get("created_at"))) is not None
    ]  # fmt: skip
    closed = max((at for at, _, after, _ in moves if after == "resolved"), default=None)
    if closed is None:
        return None
    # Of several in the same second, nobody can say which one was the last.
    opened = [machine for at, before, after, machine in moves
              if at >= closed and after != "resolved" and before in ("resolved", None)]  # fmt: skip
    if not opened:
        return "The ticket was closed, and its history does not show who has opened it again"
    return "The ticket was closed, and a bot or an app has opened it again" if any(opened) else None


def _by_machine(part: Mapping[str, Any]) -> bool:
    author = part.get("author")
    return _by_app(part) or (isinstance(author, Mapping) and author.get("type") == "bot")


def _by_app(part: Mapping[str, Any]) -> bool:
    return part.get("app_package_code") is not None or part.get("redacted") is True


def _history(payload: Mapping[str, Any]) -> tuple[list[_Change], bool]:
    """The changes of attributes on record, and whether the answer holds the whole history."""
    listed, parts = payload.get("ticket_parts"), _parts(payload)
    total = listed.get("total_count") if isinstance(listed, Mapping) else None
    if parts is None:
        return [], False
    changes = list(_changes(parts))
    readable = all(isinstance(p, Mapping) and moment(p.get("created_at")) is not None for p in parts)
    return changes, readable and type(total) is int and total <= len(parts)


def _changes(parts: list[Any]) -> Iterator[_Change]:
    for part in parts:
        data = part.get("updated_attribute_data") if isinstance(part, Mapping) else None
        at = moment(part.get("created_at")) if isinstance(part, Mapping) else None
        if not isinstance(data, Mapping) or at is None:
            continue
        attribute, value, author = data.get("attribute"), data.get("value"), part.get("author")
        name = attribute.get("label") if isinstance(attribute, Mapping) else None
        if not isinstance(name, str):
            continue
        author = author if isinstance(author, Mapping) else {}
        given = (value.get("label"), value.get("id")) if isinstance(value, Mapping) else ()
        yield _Change(
            attribute=name,
            value=next((v for v in given if v is not None), None),
            values=frozenset(v for v in map(text, given) if v is not None),
            at=at,
            author_type=text(author.get("type")),
            author_id=text(author.get("id")),
            by_app=_by_app(part),
        )
