"""Sources as a tool names them, records of other systems, and what two records say together."""

from __future__ import annotations

from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

from honeybee.gateway.connectors import ConnectorConfigError
from honeybee.gateway.trusted import validate_facts
from honeybee.records import (
    ADAPTERS,
    FIELDS,
    Kind,
    Record,
    Refund,
    SourceConfigError,
    UnusableRecordError,
    combine,
    is_provider_host,
    parse_sources,
    unproven,
)
from honeybee.records.base import amount, moment
from tests.unit.records.samples import APPROVED_AT, PAID_AT
from tests.unit.records.test_intercom import ASKED

NO_HOSTS: frozenset[str] = frozenset()
STRIPE = {
    "provider": "stripe",
    "id": "payment_id",
    "secret": "stripe-read",
    "objects": "charge",
    "mode": "test",
}
CRM = {
    "provider": "json",
    "id": "customer_id",
    "url": "https://crm.example/v1/customers/{id}",
    "auth": {"type": "bearer", "secret": "crm-read"},
    "fields": {"id": "customer.number", "status": "customer.state", "refunds_allowed": "customer.refunds"},
    "values": {"status": {"active": ["ok", "vip"], "blocked": ["fraud"]}},
}
ERP = {
    "provider": "json",
    "id": "payment_id",
    "url": "https://erp.example/payments?number={id}",
    "fields": {
        "id": "no", "status": "state", "captured_amount": "total", "refunded_amount": "back",
        "currency": "cur", "customer": "payer", "disputed": "claim", "created_at": "at",
    },
    "values": {"status": {"paid": ["settled"], "pending": ["open"]}},
    "decimals": 2,
    "as_of": "exported",
    "refunds": {"path": "refunds", "created_at": "at", "void": ["void"]},
}  # fmt: skip


def one(kind: str, config: dict[str, Any], own_hosts: frozenset[str] = NO_HOSTS) -> Any:
    return parse_sources({kind: config}, own_hosts)[Kind(kind)]


def read(kind: str, config: dict[str, Any], record_id: str, payload: Any) -> Record:
    configured = one(kind, config)
    record: Record = configured.adapter.read(configured.source, record_id, payload, configured.kind)
    return record


# ------------------------------------------------------------------------------ configuration
def test_three_sources_of_one_tool() -> None:
    found = parse_sources({"payment": STRIPE, "ticket": ASKED, "customer": CRM}, NO_HOSTS)
    assert {k: v.adapter.provider for k, v in found.items()} == {
        "payment": "stripe", "ticket": "intercom", "customer": "json",
    }  # fmt: skip
    assert {k: v.host for k, v in found.items()} == {
        "payment": "api.stripe.com", "ticket": "api.intercom.io", "customer": "crm.example",
    }  # fmt: skip
    assert [sorted(v.source.secrets()) for v in found.values()] == [
        ["stripe-read"], ["intercom-read"], ["crm-read"],
    ]  # fmt: skip


@pytest.mark.parametrize(
    ("config", "said"),
    [
        ({}, "records names"),
        ([], "records names"),
        ({"invoice": STRIPE}, "records.invoice: the kinds"),
        ({"ticket": STRIPE}, "records.ticket.provider must be one of: intercom, json"),
        ({"payment": {"provider": "adyen"}}, "records.payment.provider must be one of: stripe, json"),
        ({"payment": "stripe"}, "records.payment.provider"),
        ({"payment": STRIPE | {"api_key": "x"}}, "records.payment.api_key"),
        ({"payment": STRIPE | {"secret": "rk_test_x"}}, None),  # looks like a name; the vault has none such
        ({"payment": STRIPE | {"secret": "RK-1"}}, "never the secret itself"),
        ({"payment": STRIPE | {"id": "$.payment"}}, "records.payment.id"),
        ({"payment": STRIPE | {"customer": "description"}}, "records.payment.customer"),
        ({"payment": STRIPE | {"timeout_seconds": 11}}, "records.payment.timeout_seconds"),
        ({"customer": CRM | {"fields": {"status": "s"}}}, "fields.id is required"),
        ({"customer": CRM | {"fields": {"id": "a", "vip": "b"}}}, "a customer has id, status"),
        ({"customer": CRM | {"values": {}}}, "values.status has to say"),
        ({"customer": CRM | {"values": {"status": {"gold": ["x"]}}}}, "values.status: active, blocked"),
        ({"customer": CRM | {"values": CRM["values"] | {"id": {"x": ["y"]}}}}, "no list of values"),
        ({"customer": CRM | {"refunds": ERP["refunds"]}}, "refunds belongs to a payment"),
        ({"customer": CRM | {"url": "https://crm.example/customers"}}, "takes {id} once"),
        ({"customer": CRM | {"url": "https://{id}.example/"}}, "takes {id} once"),
        ({"customer": CRM | {"url": "https://a:b@crm.example/{id}"}}, "credentials go into auth"),
        ({"customer": CRM | {"url": "ftp://crm.example/{id}"}}, "absolute http(s) URL"),
        ({"payment": ERP | {"url": "https://api.stripe.com/v1/charges/{id}"}}, "has an adapter of its own"),
        ({"customer": CRM | {"fields": {"id": "a b"}}}, "is no path"),
    ],
)
def test_a_source_that_cannot_work_is_refused(config: Any, said: str | None) -> None:
    if said is None:
        assert parse_sources(config, NO_HOSTS)
        return
    with pytest.raises(SourceConfigError) as caught:
        parse_sources(config, NO_HOSTS)
    assert said in str(caught.value)


def test_a_tool_of_an_older_version_is_read_without_the_setting_that_is_none_any_more() -> None:
    """How old an answer may be. A new definition with it is refused (honeybee.gateway.trusted), but what is
    stored must not stop working because of a setting that only made it less strict."""
    assert one("payment", STRIPE | {"max_age_seconds": 300}).source == one("payment", STRIPE).source
    schema = {"properties": {"payment_id": {"type": "string"}}, "required": ["payment_id"]}
    with pytest.raises(ConnectorConfigError, match="max_age_seconds is no setting any more"):
        validate_facts({"records": {"payment": STRIPE | {"max_age_seconds": 300}}}, schema)


def test_what_can_show_that_it_is_of_now() -> None:
    """A provider numbers its answers, the authority repeats the question's value, and any other system can
    do so as well. With nothing but a date, a person decides on what rests on it."""
    sources = {"payment": STRIPE, "ticket": ASKED, "customer": CRM}
    assert unproven(parse_sources(sources, NO_HOSTS)) == {Kind.CUSTOMER}
    assert unproven(parse_sources(sources | {"customer": CRM | {"echo": "nonce"}}, NO_HOSTS)) == set()


@pytest.mark.parametrize(
    ("url", "allowed"),
    [
        ("https://api.stripe.com", True),
        ("http://api.stripe.com", False),
        ("https://api.stripe.com/", False),
        ("https://api.stripe.com:444", False),
        ("https://api.stripe.com.evil.example", False),
        ("https://evil.example", False),
        ("https://user@api.stripe.com", False),
        ("http://mock.internal:8000/stripe", True),
        ("https://MOCK.internal", True),
        ("http://mock.internal/stripe/", False),
        ("http://mock.internal/?x=1", False),
        ("ftp://mock.internal", False),
    ],
)
def test_only_the_operator_can_allow_another_host(url: str, allowed: bool) -> None:
    """A tenant's administrator who could name one could have a server of theirs say that a payment exists."""
    config = STRIPE | {"base_url": url}
    if allowed:
        assert one("payment", config, frozenset({"mock.internal"})).source.base_url == url
    else:
        with pytest.raises(SourceConfigError, match="base_url must be https://api"):
            one("payment", config, frozenset({"mock.internal"}))
    if "mock" in url or "MOCK" in url:
        with pytest.raises(SourceConfigError, match="consent of the gateway's operator"):
            one("payment", config)


def test_hosts_of_other_companies_are_known() -> None:
    assert is_provider_host("api.stripe.com")
    assert is_provider_host("API.eu.intercom.io")
    assert not is_provider_host("crm.example")
    assert not is_provider_host(None)


def test_every_adapter_says_what_a_person_has_to_know() -> None:
    for name, adapter in ADAPTERS.items():
        about = adapter.about
        assert adapter.provider == name
        assert adapter.kinds <= set(FIELDS)
        assert all((about.title, about.checked_against, about.read_permission, about.refuse_permission))
        assert adapter.settings.model_fields["id"].is_required()


# ------------------------------------------------------------------- records of other systems
def test_a_customer_of_a_crm() -> None:
    answer = {"customer": {"number": 4711, "state": "vip", "refunds": True, "notes": "x"}}
    record = read("customer", CRM, "4711", answer)
    assert dict(record.values) == {"found": True, "id": "4711", "status": "active", "refunds_allowed": True}
    unknown = read("customer", CRM, "4711", {"customer": {"number": 4711, "state": "gold", "refunds": "yes"}})
    assert dict(unknown.values) == {"found": True, "id": "4711"}, "what has no known meaning is left out"
    with pytest.raises(UnusableRecordError, match="wrong_record"):
        read("customer", CRM, "4712", answer)
    with pytest.raises(UnusableRecordError, match="wrong_record"):
        read("customer", CRM, "4712", {})
    by_address = CRM | {"fields": {"id": "email"}, "values": {}}
    assert read("customer", by_address, "Ada@example.com", {"email": "ada@Example.com"}).values["id"] == (
        "ada@example.com"
    )
    adapter, source = one("customer", CRM).adapter, one("customer", CRM).source
    assert adapter.request(source, "a/b?c").url == "https://crm.example/v1/customers/a%2Fb%3Fc"
    assert adapter.recognizes(source, "ada@example.com")
    assert not any(adapter.recognizes(source, name) for name in ("", "..", "a/b", "a b", "x" * 129))


ENTRY = {
    "no": "p-1", "state": "settled", "total": "100.00", "back": 0, "cur": "EUR", "payer": "c-1",
    "claim": False, "at": "2026-12-11T00:00:00+01:00", "exported": APPROVED_AT,
    "refunds": [{"amount": 25.5, "at": PAID_AT, "status": "done"}, {"amount": 1, "at": PAID_AT, "status": "void"}],
}  # fmt: skip


def test_a_payment_of_an_erp() -> None:
    record = read("payment", ERP, "p-1", ENTRY)
    assert dict(record.values) == {
        "found": True,
        "id": "p-1",
        "status": "paid",
        "captured_amount": 10_000,
        "refunded_amount": 2_550,
        "remaining_amount": 7_450,
        "currency": "eur",
        "customer": "c-1",
        "disputed": False,
        "created_at": 1_796_943_600,
    }
    assert (record.refunds, record.as_of) == ((Refund(2_550, PAID_AT),), APPROVED_AT)
    # Not a list, an entry without a time, nothing listed although 25.50 has gone back, only a part of it.
    for listed in (None, [{"amount": 1}], [], [{"amount": 25.49, "at": PAID_AT, "status": "done"}]):
        short = read("payment", ERP, "p-1", ENTRY | {"back": "25.50", "refunds": listed})
        assert (short.refunds, short.values["remaining_amount"]) == (None, 7_450)
        assert short.notes == ("The answer does not list all refunds of the payment",)
    without_sum = ERP | {"fields": {k: v for k, v in ERP["fields"].items() if k != "refunded_amount"}}  # type: ignore[attr-defined]
    assert read("payment", without_sum, "p-1", ENTRY).refunds == record.refunds, "the list is all there is"
    assert read("payment", ERP, "p-1", ENTRY | {"state": "open"}).values["remaining_amount"] == 0
    with pytest.raises(UnusableRecordError, match="undated"):
        read("payment", ERP, "p-1", ENTRY | {"exported": None})
    with pytest.raises(UnusableRecordError, match="inconsistent"):
        read("payment", ERP, "p-1", ENTRY | {"back": "100.01"})
    own_limit = ERP | {"fields": ERP["fields"] | {"remaining_amount": "left"}}  # type: ignore[operator]
    assert read("payment", own_limit, "p-1", ENTRY | {"left": 10}).values["remaining_amount"] == 1_000
    assert read("payment", own_limit, "p-1", ENTRY | {"left": 99}).values["remaining_amount"] == 7_450
    without = {k: v for k, v in ENTRY.items() if k != "total"}
    assert "remaining_amount" not in read("payment", ERP, "p-1", without).values


@given(st.integers(0, 10**12), st.integers(0, 3))
def test_an_amount_is_exact_or_missing(value: int, decimals: int) -> None:
    written = f"{value // 10**decimals}.{value % 10**decimals:0{decimals}d}" if decimals else str(value)
    assert amount(written, decimals) == value
    assert amount(f"{written}{'' if decimals else '.'}5", decimals) is None, "it is not rounded"


@pytest.mark.parametrize("value", [None, True, "", "abc", "NaN", "Infinity", -1, "1e40", [1], 10**16])
def test_what_is_no_amount(value: Any) -> None:
    assert amount(value) is None


def test_a_time_needs_a_zone_and_a_plausible_size() -> None:
    assert moment(PAID_AT) == moment(float(PAID_AT)) == PAID_AT
    assert moment("2026-12-11T14:40:00Z") == PAID_AT
    for wrong in (PAID_AT * 1000, 0, -1, True, None, "2026-12-11", "soon", float("inf"), float("nan")):
        assert moment(wrong) is None, wrong


# ----------------------------------------------------------------------- two records together
PAYMENT = {"found": True, "id": "p-1", "currency": "usd", "status": "paid"}
APPROVAL = {"found": True, "payment": "p-1", "approval": "approved", "approved_amount": 100,
            "currency": "usd", "approved_at": APPROVED_AT}  # fmt: skip


def left(ticket: dict[str, Any], *refunds: Refund, **payment: Any) -> Any:
    records = {
        Kind.PAYMENT: Record(PAYMENT | payment, refunds=refunds),
        Kind.TICKET: Record(APPROVAL | ticket),
    }
    return combine(records)["ticket"].get("open_amount")


def test_an_authorization_is_used_up_by_the_refunds_made_since() -> None:
    before, after = APPROVED_AT - 301, APPROVED_AT + 10
    assert left({}) == 100
    assert left({}, Refund(30, after)) == 70
    assert left({}, Refund(30, after), Refund(70, after)) == 0
    assert left({}, Refund(500, after)) == 0
    assert left({}, Refund(30, before)) == 100, "an earlier refund had another reason"
    assert left({}, Refund(30, APPROVED_AT - 300)) == 70, "the clocks of the two systems may differ"


def test_an_authorization_for_something_else_leaves_nothing() -> None:
    for ticket in ({"payment": "p-2"}, {"payment": None}, {"currency": "eur"}, {"approval": "rejected"},
                   {"approval": None}, {"approved_at": None}, {"approved_amount": None}):  # fmt: skip
        assert left(ticket) is None, ticket
        assert left(ticket | {"open_amount": 100}) is None or ticket.keys() & {
            "approved_at",
            "approved_amount",
        }
    assert left({}, currency="eur") is None
    assert left({"open_amount": 40}) == 40, "a system that keeps account of it itself"
    unknown = {Kind.PAYMENT: Record(PAYMENT), Kind.TICKET: Record(APPROVAL)}
    assert "open_amount" not in combine(unknown)["ticket"], "not all refunds are known"
    alone = combine({Kind.TICKET: Record(APPROVAL | {"open_amount": 100})})
    assert "open_amount" not in alone["ticket"], "without the payment nobody knows"


def test_combining_changes_no_record() -> None:
    ticket = Record(APPROVAL | {"open_amount": 5})
    combine({Kind.PAYMENT: Record(PAYMENT, refunds=()), Kind.TICKET: ticket})
    assert ticket.values["open_amount"] == 5
    assert combine({Kind.PAYMENT: Record(PAYMENT)}) == {"payment": PAYMENT}
