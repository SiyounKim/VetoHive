"""Which records settle a call, and what their answer says (ADR-0015, SR-43)."""

from __future__ import annotations

from typing import Any

import pytest

from honeybee.canonical import CanonicalizationError
from honeybee.gateway.connectors import Answer, ConnectorConfigError
from honeybee.gateway.trusted import arguments_of, read_answer, validate_facts

SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "payment_id": {"type": "string"},
        "amount": {"type": "number"},
        "note": {"type": "string"},
        "tags": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["payment_id", "amount", "tags"],
}
CONFIG: dict[str, Any] = {
    "url": "https://payments.internal/v1/refund-requests/{payment_id}",
    "auth": {"type": "bearer", "secret": "payments-read"},
    "fields": {"status": "request.status", "amount": "request.amount", "kinds": "kinds"},
}


def valid(**change: Any) -> bool:
    try:
        validate_facts({k: v for k, v in (CONFIG | change).items() if v is not None}, SCHEMA)
    except ConnectorConfigError:
        return False
    return True


def test_a_record_is_named_by_required_plain_arguments_in_the_path_or_query() -> None:
    validate_facts({}, SCHEMA)  # no records is a valid choice
    assert valid() and valid(url="https://p.internal/requests?id={payment_id}&max={amount}")
    assert arguments_of(CONFIG) == {"payment_id"}
    for url in (
        None,
        "https://p.internal/{note}",  # optional: leaving it out would name another record
        "https://p.internal/{tags}",
        "https://p.internal/{unknown}",
        "https://{payment_id}.internal/x",  # the agent would choose the host
        "https://p.internal:{amount}/x",
        "https://p.internal/{Payment}",
        "https://user:secret@p.internal/x",
        "https://p.internal/x#{payment_id}",
        "ftp://p.internal/x",
        "/requests/{payment_id}",
        "https://p.internal/" + "x" * 2048,
        7,
    ):
        assert not valid(url=url), url


def test_the_rest_of_the_configuration_is_checked() -> None:
    assert (
        valid(auth=None) and valid(fields=None) and valid(timeout_seconds=10) and valid(timeout_seconds=0.5)
    )
    for change in (
        {"headers": {"x": "y"}},
        {"auth": {"type": "bearer", "token": "abc"}},  # a credential in the clear
        {"auth": "abc"},
        {"fields": {"found": "status"}},  # the gateway's own word
        {"fields": {"Status": "status"}},
        {"fields": {"status": "request..status"}},
        {"fields": {"status": 7}},
        {"fields": [["status", "status"]]},
        {"fields": {f"f{i}": "x" for i in range(21)}},
        {"timeout_seconds": 0},
        {"timeout_seconds": 11},
        {"timeout_seconds": True},
        {"timeout_seconds": "3"},
    ):
        assert not valid(**change), change


def answer(payload: Any, status: int | None = 200, is_json: bool = True) -> Answer:
    return Answer(payload, status, is_json=is_json)


def test_a_record_gives_its_named_fields_and_the_digest_of_all_of_it() -> None:
    record = {"request": {"status": "approved", "amount": 40.0, "by": "fay"}, "kinds": ["a", "b"]}
    facts = read_answer(CONFIG, answer(record))
    assert facts is not None
    assert facts.values == {"found": True, "status": "approved", "amount": 40.0, "kinds": ["a", "b"]}
    # Whatever changes in the record changes the digest, named or not; the order of its fields does not.
    other = read_answer(CONFIG, answer(record | {"request": record["request"] | {"by": "eve"}}))
    same = read_answer(CONFIG, answer(dict(reversed(list(record.items())))))
    assert other is not None and same is not None
    assert other.values == facts.values and other.sha256 != facts.sha256 == same.sha256


def test_no_record_is_an_answer_too() -> None:
    facts = read_answer(CONFIG, answer({"error": "not found"}, 404))
    assert facts is not None and facts.values == {"found": False}
    also = read_answer(CONFIG, answer(None, 404, is_json=False))
    assert also == facts


@pytest.mark.parametrize(
    "unusable",
    [
        answer("<html>Sign in</html>", is_json=False),
        answer({"text": "<html>Sign in</html>"}, is_json=False),
        answer(["approved"]),
        answer(None),
        answer({"request": {"status": "approved"}}, 302),
        answer({"request": {"status": "approved"}}, 401),
        answer({"request": {"status": "approved"}}, 409),
        Answer(None, 200, unreadable="too large"),
    ],
)
def test_what_is_no_record_does_not_pass_for_one(unusable: Answer) -> None:
    assert read_answer(CONFIG, unusable) is None


def test_a_field_that_is_no_plain_value_is_left_out() -> None:
    for value in ({"a": 1}, [{"a": 1}], ["x"] * 101, "x" * 1001, None, [["x"]]):
        facts = read_answer(CONFIG, answer({"kinds": value, "request": "approved"}))
        assert facts is not None and facts.values == {"found": True}


def test_a_record_without_a_canonical_form_cannot_be_used() -> None:
    """Its digest could not be compared by the resource. The gateway takes the error for no answer."""
    for number in (float("nan"), float("inf")):
        with pytest.raises(CanonicalizationError):
            read_answer(CONFIG, answer({"request": {"amount": number}}))
