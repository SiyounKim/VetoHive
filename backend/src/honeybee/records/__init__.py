"""Trusted records of other systems, in a form that does not depend on the provider (ADR-0019, ADR-0026).

A tool names its sources (``facts.records`` of the tool), one per kind of record::

    {"records": {
        "payment": {"provider": "stripe", "id": "payment_id", "secret": "stripe-read",
                    "objects": "payment_intent", "mode": "test", "customer": "metadata.customer_id"},
        "ticket":  {"provider": "intercom", "id": "ticket_id", "secret": "intercom-read",
                    "request": {"attribute": "Request type", "refund": ["Refund"]},
                    "payment": "Payment ID"},
        "authorization": {"provider": "authority", "id": "payment_id",
                    "url": "https://finance.example.com/v1/refund-authorizations/{id}",
                    "auth": {"type": "bearer", "secret": "finance-read"},
                    "issuer": "https://finance.example.com", "audience": "honeybee-shop",
                    "keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "2026-12", "x": "..."}]}}}

``id`` is the argument of the call that names the record: all that the agent supplies. The rules see
``facts.payment.*``, ``facts.ticket.*``, ``facts.customer.*`` and ``facts.authorization.*``.

**Who may authorize.** A support desk is open to staff, to apps and to programs with a token, and whoever
can write there can write an approval, in anybody's name. So nothing on a ticket authorizes a refund
(ADR-0026): that takes the signed statement of the company's financial authority, a system of its own with
a credential of its own (:func:`parse_sources` refuses one that shares either with the support desk).

**What two records say together** is worked out here and not left to the rules: an authorization covers
the payment that it names, in its currency, and only once. :func:`combine` states what is left of it as
``facts.authorization.open_amount``: the approved amount less every refund of that payment since the
approval, whoever made it. When that cannot be known, the field is missing, and a person decides.

A new provider is a new :class:`Adapter` in :data:`ADAPTERS`. Policies, the engine, the gateway and the
console need no change.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from pydantic import ValidationError

from honeybee.records.authority import FinancialAuthorities
from honeybee.records.base import (
    CLOCK_OFF_SECONDS,
    FIELDS,
    FOUND,
    HELD_BACK,
    NONCE_HEADER,
    UNDER_WAY,
    About,
    Adapter,
    Asked,
    FieldType,
    Kind,
    Record,
    RecordRequest,
    Refund,
    Shown,
    Source,
    UnusableRecordError,
    UnverifiedRecordError,
    value_at,
)
from honeybee.records.generic import JsonRecord, JsonRecords
from honeybee.records.intercom import APPROVED, IntercomTickets
from honeybee.records.stripe import StripePayments

__all__ = [
    "ADAPTERS",
    "CLOCK_OFF_SECONDS",
    "FIELDS",
    "FOUND",
    "HELD_BACK",
    "NONCE_HEADER",
    "PERSON_INSTEAD",
    "RETIRED",
    "UNDER_WAY",
    "About",
    "Adapter",
    "Asked",
    "ConfiguredSource",
    "FieldType",
    "Kind",
    "Record",
    "RecordRequest",
    "Refund",
    "Shown",
    "Source",
    "SourceConfigError",
    "UnusableRecordError",
    "UnverifiedRecordError",
    "acting_problem",
    "address_of",
    "combine",
    "is_provider_host",
    "left_open",
    "parse_sources",
    "record_before",
    "stated",
    "unproven",
    "value_at",
]

ADAPTERS: dict[str, Adapter[Any]] = {
    adapter.provider: adapter
    for adapter in (StripePayments(), IntercomTickets(), JsonRecords(), FinancialAuthorities())
}
# The clocks of two providers may differ by this much. A refund this long before an approval counts as
# one made after it: rather ask a person than refund twice.
CLOCKS_DIFFER_SECONDS = 300


# Records whose question a person can answer instead: they can look for themselves, and take it on themselves.
# What is left of a payment is no question for anybody's judgement. Without an answer about that, nothing
# takes place, whoever wants it.
PERSON_INSTEAD = frozenset(Kind) - {Kind.PAYMENT}
# Settings that a stored tool of an older version may still have, and that count for nothing: how old an
# answer might be. None is old enough to be told apart from now, so every answer is made anew (ADR-0027).
RETIRED = frozenset({"max_age_seconds"})


class SourceConfigError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class ConfiguredSource:
    kind: Kind
    adapter: Adapter[Any]
    source: Any

    @property
    def host(self) -> str:
        return urlsplit(self.source.host_url()).hostname or ""

    @property
    def address(self) -> str:
        return address_of(self.source.host_url())


def address_of(url: str) -> str:
    """Host and port of an address, which one system has to itself. Empty when it names none."""
    parts = urlsplit(url)
    try:
        port = parts.port or (80 if parts.scheme == "http" else 443)
    except ValueError:
        port = 0
    return f"{parts.hostname.lower()}:{port}" if parts.hostname else ""


def is_provider_host(host: str | None) -> bool:
    """Whether a host is one that an adapter knows: another company's, which gets nothing of ours."""
    return host is not None and any(host.lower() in a.about.hosts for a in ADAPTERS.values())


def acting_problem(host: str | None, secret: str) -> str | None:
    """What is wrong with a credential for changing something at this host. Only providers that an adapter
    knows have an opinion."""
    problems = (a.acting_problem(secret) for a in ADAPTERS.values() if (host or "").lower() in a.about.hosts)
    return next((problem for problem in problems if problem is not None), None)


def left_open(payload: Any) -> str | None:
    """Why an operation can still take place after another company has answered it without success: one of
    the codes above. None: the answer is a refusal."""
    return next((code for a in ADAPTERS.values() if (code := a.leaves_open(payload)) is not None), None)


def parse_sources(config: Any, own_hosts: frozenset[str] | None) -> dict[Kind, ConfiguredSource]:
    """The sources that a tool's definition names. ``own_hosts``: the hosts that the operator of the
    gateway has allowed besides the providers' own, for a service with the same API. An administrator of a
    tenant cannot name one, or a server of their choice could state that a payment exists. None: that is
    not looked at, by somebody who asks nobody."""
    if not isinstance(config, Mapping) or not config:
        raise SourceConfigError("records names a source for one of: " + ", ".join(Kind))
    sources: dict[Kind, ConfiguredSource] = {}
    for name, given in config.items():
        where = f"records.{str(name)[:32]}"
        if name not in list(Kind):
            raise SourceConfigError(f"{where}: the kinds of records are {', '.join(Kind)}")
        kind = Kind(name)
        adapter = ADAPTERS.get(str(given.get("provider"))) if isinstance(given, Mapping) else None
        if adapter is None or kind not in adapter.kinds:
            choices = ", ".join(a.provider for a in ADAPTERS.values() if kind in a.kinds)
            raise SourceConfigError(f"{where}.provider must be one of: {choices}")
        try:
            source = adapter.settings.model_validate({k: v for k, v in given.items() if k not in RETIRED})
            if isinstance(source, JsonRecord):
                source.check(kind)
        except ValidationError as exc:
            first = exc.errors()[0]
            path = ".".join(str(part) for part in (where, *first["loc"]))
            raise SourceConfigError(f"{path}: {first['msg']}"[:500]) from exc
        except ValueError as exc:
            raise SourceConfigError(f"{where}.{exc}"[:500]) from exc
        _check_host(where, adapter, source.host_url(), own_hosts)
        sources[kind] = ConfiguredSource(kind, adapter, source)
    if Kind.AUTHORIZATION in sources:
        _check_independence(sources)
    return sources


def _check_independence(sources: Mapping[Kind, ConfiguredSource]) -> None:
    """The financial authority is no part of the systems whose word it is there to check: it has an address
    apart from the support desk's and a credential apart from all of them. Its key is what it proves itself
    with; these keep one stolen credential, or one broken-into system, from being both."""
    ours, where = sources[Kind.AUTHORIZATION], "records.authorization"
    payment, ticket = sources.get(Kind.PAYMENT), sources.get(Kind.TICKET)
    if payment is None or payment.source.id != ours.source.id:
        raise SourceConfigError(
            f"{where}.id: it is asked about the payment, by the argument that records.payment.id names"
        )
    if ticket is not None and ticket.address == ours.address:
        raise SourceConfigError(
            f"{where}.url: {ours.host} is where the tickets are. Whoever can write a ticket must not be able "
            "to authorize a refund, so the financial authority is a system of its own"
        )
    for kind, other in sources.items():
        if kind is not Kind.AUTHORIZATION and ours.source.secrets() & other.source.secrets():
            raise SourceConfigError(
                f"{where}.auth.secret: records.{kind} reads with it as well. The authority needs a "
                "credential of its own"
            )


def _check_host(where: str, adapter: Adapter[Any], url: str, own_hosts: frozenset[str] | None) -> None:
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    if not adapter.about.hosts:  # the company's own system
        if is_provider_host(host):
            raise SourceConfigError(f"{where}.url: {host} has an adapter of its own, use that")
        return
    if own_hosts is None:
        return
    plain = parts.scheme in ("http", "https") and not (parts.username or parts.query or parts.fragment)
    if host in adapter.about.hosts:
        if url != f"https://{host}":
            raise SourceConfigError(f"{where}.base_url must be https://{host}")
    elif not plain or url.endswith("/") or host not in {h.lower() for h in own_hosts}:
        official = " or ".join(f"https://{h}" for h in adapter.about.hosts)
        raise SourceConfigError(
            f"{where}.base_url must be {official}. Another host needs the consent of the gateway's operator "
            "(HONEYBEE_CONNECTOR_PRIVATE_HOSTS)"
        )


def unproven(sources: Mapping[Kind, ConfiguredSource]) -> frozenset[Kind]:
    """The kinds whose answers have nothing but their date to show that they are of now, so that a person
    decides about every operation that rests on them (ADR-0027)."""
    return frozenset(kind for kind, c in sources.items() if c.adapter.shown_by(c.source) is None)


def stated(sources: Mapping[Kind, ConfiguredSource]) -> dict[Kind, frozenset[str]]:
    """The fields that the rules can ever see with these sources, what follows from two records included
    (:func:`combine`). A question that needs any other is always left to a person, or refused."""
    fields = {kind: found.adapter.states(found.source, kind) for kind, found in sources.items()}
    payment = sources.get(Kind.PAYMENT)
    for kind, says in ((Kind.TICKET, "approval"), (Kind.AUTHORIZATION, "status")):
        ours = fields.get(kind)
        if ours is None:
            continue
        tied = (
            payment is not None
            and {says, "payment", "currency"} <= ours
            and {"id", "currency"} <= fields[Kind.PAYMENT]
        )
        countable = (
            payment is not None
            and {"approved_amount", "approved_at"} <= ours
            and payment.adapter.lists_refunds(payment.source)
        )
        known = tied and ("open_amount" in ours or countable)
        fields[kind] = ours | {"open_amount"} if known else ours - {"open_amount"}
    return fields


def record_before(
    configured: ConfiguredSource, record_id: str, payload: Mapping[str, Any] | None, at: int
) -> Record:
    """What the record said right before ``at``, from an answer of a later time (None: there is no such
    record). Refunds, approvals and changes made since are taken back. What cannot be known any more is
    left out, and what is taken as it is now is said in the notes. Raises :class:`UnusableRecordError`."""
    adapter, source, kind = configured.adapter, configured.source, configured.kind
    if payload is None or not adapter.recognizes(source, record_id):
        return Record.absent()
    record = adapter.read(source, record_id, adapter.before(source, payload, at), kind)
    values, notes, refunds = dict(record.values), list(record.notes), record.refunds
    if values.get("created_at") is not None and values["created_at"] >= at:
        return Record({FOUND: False}, notes=("It did not exist yet",))
    if record.as_of is not None and record.as_of < at:
        return record  # it is from before
    if kind is Kind.PAYMENT and values.get("refunded_amount"):
        if refunds is None:
            notes.append("Its refunds are not listed, so their sum is taken as it is now")
        else:
            since = sum(r.amount for r in refunds if r.created_at >= at)
            refunds = tuple(r for r in refunds if r.created_at < at)
            values["refunded_amount"] = max(0, values["refunded_amount"] - since)
            if values.get("status") == "paid":
                left = values["captured_amount"] - values["refunded_amount"]
                values["remaining_amount"] = min(left, values["remaining_amount"] + since)
    if values.get("disputed"):
        del values["disputed"]
        notes.append("It is disputed now. Whether it was then, it does not say")
    if kind is Kind.AUTHORIZATION:
        if (values.get("approved_at") or 0) >= at:
            return Record({FOUND: False}, notes=("It was given later",))
        if values.get("status") in ("rejected", "revoked"):
            notes.append(f"It is {values.pop('status')} now. Whether it was then, it does not say")
    elif (values.get("approved_at") or 0) >= at:
        values = {name: value for name, value in values.items() if name not in APPROVED}
        notes.append("Its approval is from later")
    return Record(values, as_of=record.as_of, refunds=refunds, notes=tuple(notes))


def combine(records: Mapping[Kind, Record]) -> dict[str, dict[str, Any]]:
    """The records of one call as the rules see them, with what follows from two of them together."""
    facts = {kind.value: dict(record.values) for kind, record in records.items()}
    payment = records.get(Kind.PAYMENT)
    for kind, says in ((Kind.TICKET, "approval"), (Kind.AUTHORIZATION, "status")):
        approval = facts.get(kind.value)
        if approval is not None:
            stated = approval.pop("open_amount", None)
            left = _left(approval, stated, payment) if approval.get(says) == "approved" else None
            if left is not None:
                approval["open_amount"] = left
    return facts


def _left(approval: Mapping[str, Any], stated: int | None, payment: Record | None) -> int | None:
    """What of an approved amount can still be refunded, None when nobody can tell. ``stated``: what a
    system that keeps track itself says is left. The payment's own refunds count all the same."""
    if payment is None:
        return None
    for ours, theirs in (("payment", "id"), ("currency", "currency")):
        if approval.get(ours) is None or approval[ours] != payment.values.get(theirs):
            return None
    approved, at = approval.get("approved_amount"), approval.get("approved_at")
    if approved is None or at is None or payment.refunds is None:
        return stated
    since = [r.amount for r in payment.refunds if r.created_at >= at - CLOCKS_DIFFER_SECONDS]
    left: int = max(0, approved - sum(since))
    if approval.get("uses") is not None and len(since) >= approval["uses"]:
        left = 0
    return left if stated is None else min(left, stated)
