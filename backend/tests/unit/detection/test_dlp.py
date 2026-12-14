"""Sensitive-data detection: validators, context-aware severity and redaction."""

from __future__ import annotations

import time

import pytest

from honeybee.detection.base import DetectionContext, RiskAssessment, Surface
from honeybee.detection.dlp import (
    SensitiveDataDetector,
    find_sensitive,
    kr_rrn_check_digit_valid,
    luhn_valid,
    redact_text,
    redact_value,
)
from honeybee.domain import DataClassification, Severity, SideEffect
from honeybee.policy.facts import ToolFacts

DET = SensitiveDataDetector()
EMAIL_TOOL = ToolFacts(
    name="email.send",
    side_effect=SideEffect.WRITE,
    data_classification=DataClassification.INTERNAL,
    egress=True,
)
CRM_TOOL = ToolFacts(name="crm.get_customer", side_effect=SideEffect.READ)

# Synthetic test values only: documented test card numbers, fabricated identifiers.
VISA_TEST = "4111 1111 1111 1111"
AMEX_TEST = "378282246310005"
RRN_WITH_CHECK = "900101-1234568"  # check digit computed below
RRN_NO_CHECK = "900101-1234561"
IBAN_TEST = "DE89 3704 0044 0532 0130 00"
SSN_TEST = "123-45-6789"


def types(text: str) -> list[str]:
    return [m.type for m in find_sensitive(text)]


def scan(value: object, surface: Surface, tool: ToolFacts | None = None) -> RiskAssessment:
    return RiskAssessment(tuple(DET.scan(value, DetectionContext(surface, tool=tool))))


def test_luhn() -> None:
    assert luhn_valid("4111111111111111")
    assert not luhn_valid("4111111111111112")


def test_card_numbers_need_luhn_and_prefix() -> None:
    assert types(f"card {VISA_TEST} exp 12/29") == ["credit_card"]
    assert types(f"amex {AMEX_TEST}") == ["credit_card"]
    assert types("ref 4111 1111 1111 1112") == []  # fails Luhn
    assert types("order 1234 5678 9012 3452") == []  # Luhn-valid but implausible issuer prefix
    assert types("serial 0000000000000000") == []


def test_kr_rrn_check_digit() -> None:
    assert kr_rrn_check_digit_valid("9001011234568")
    assert not kr_rrn_check_digit_valid("9001011234561")


def test_kr_rrn_validates_date_and_gender_digit() -> None:
    assert types(f"주민등록번호 {RRN_WITH_CHECK}") == ["kr_rrn"]
    assert types(f"주민등록번호 {RRN_NO_CHECK}") == ["kr_rrn"]  # post-2020 numbers lack the check digit
    assert types("번호 901301-1234568") == []  # month 13
    assert types("번호 900230-2234567") == []  # 30 February
    assert types("번호 900101-9234567") == []  # invalid gender digit


def test_kr_rrn_confidence_reflects_check_digit_and_format() -> None:
    with_check = find_sensitive(RRN_WITH_CHECK)[0].confidence
    without_check = find_sensitive(RRN_NO_CHECK)[0].confidence
    no_hyphen = find_sensitive(RRN_WITH_CHECK.replace("-", ""))[0].confidence
    assert with_check > without_check
    assert with_check > no_hyphen


def test_iban_and_ssn() -> None:
    assert types(f"IBAN {IBAN_TEST}") == ["iban"]
    assert types("IBAN DE89 3704 0044 0532 0130 01") == []  # mod-97 fails
    assert types(f"ssn {SSN_TEST}") == ["us_ssn"]
    assert types("ssn 000-12-3456 and 666-12-3456 and 912-12-3456") == []


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("-----BEGIN RSA PRIVATE KEY-----\nMIIE...", "private_key"),
        ("postgres://app:S3cretPassw0rd@db.internal:5432/prod", "connection_string"),
        ("AKIAIOSFODNN7EXAMPLE", "aws_access_key_id"),
        ("ghp_" + "a1B2" * 9, "github_token"),
        ("sk-ant-api03-" + "x" * 40, "anthropic_api_key"),
        ("sk-proj-" + "Ab1" * 10, "openai_api_key"),
        ("AIza" + "B" * 35, "google_api_key"),
        ("password = 'Tr0ub4dor&3xyz'", "password_assignment"),
        (
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
            "jwt",
        ),
    ],
)
def test_credential_formats(text: str, expected: str) -> None:
    assert expected in types(text)


@pytest.mark.parametrize(
    "text",
    [
        "password = '********'",
        "password: changeme",
        "api_key=${API_KEY}",
        "secret: {{ vault.secret }}",
        "pwd=<password>",
    ],
)
def test_placeholders_are_not_credentials(text: str) -> None:
    assert "password_assignment" not in types(text)


def test_anthropic_key_is_not_misreported_as_openai() -> None:
    assert types("sk-ant-api03-" + "x" * 40) == ["anthropic_api_key"]


def test_redaction_masks_values_and_keeps_card_suffix() -> None:
    text = f"Card {VISA_TEST}, RRN {RRN_WITH_CHECK}, contact kim@example.com"
    redacted, counts = redact_text(text, {"*"})
    assert (
        "4111 1111" not in redacted and RRN_WITH_CHECK not in redacted and "kim@example.com" not in redacted
    )
    assert "[REDACTED:credit_card:****1111]" in redacted
    assert counts == {"credit_card": 1, "kr_rrn": 1, "email_address": 1}


def test_redaction_can_be_limited_to_types() -> None:
    redacted, counts = redact_text(f"Card {VISA_TEST} mail kim@example.com", {"credit_card"})
    assert "kim@example.com" in redacted
    assert counts == {"credit_card": 1}


def test_redact_value_walks_nested_json() -> None:
    value = {"customer": {"name": "Kim", "cards": [VISA_TEST]}, "n": 3}
    redacted, counts = redact_value(value, {"*"})
    assert redacted["customer"]["cards"][0].startswith("[REDACTED:credit_card")
    assert redacted["n"] == 3
    assert counts == {"credit_card": 1}


def test_evidence_never_contains_the_raw_value() -> None:
    risk = scan({"note": f"card {VISA_TEST}"}, Surface.TOOL_OUTPUT, CRM_TOOL)
    rendered = repr([f.as_dict() for f in risk.findings])
    assert "4111 1111 1111 1111" not in rendered


def test_card_in_outbound_arguments_is_exfiltration() -> None:
    inbound = scan({"note": f"card {VISA_TEST}"}, Surface.TOOL_OUTPUT, CRM_TOOL)
    outbound = scan({"to": "a@b.example", "body": f"card {VISA_TEST}"}, Surface.TOOL_ARGS, EMAIL_TOOL)
    assert inbound.level == Severity.HIGH and "sensitive_data_exposure" in inbound.categories
    assert outbound.level == Severity.CRITICAL and "data_exfiltration" in outbound.categories


def test_email_recipients_are_expected_in_egress_tools() -> None:
    risk = scan(
        {"to": "kim@acme.example", "cc": ["lee@acme.example"], "body": "Hello"}, Surface.TOOL_ARGS, EMAIL_TOOL
    )
    assert risk.level == Severity.INFO
    assert "data_exfiltration" not in risk.categories


def test_bulk_contacts_in_egress_are_flagged() -> None:
    body = ", ".join(f"user{i}@acme.example" for i in range(12))
    risk = scan({"to": "x@other.example", "body": body}, Surface.TOOL_ARGS, EMAIL_TOOL)
    assert risk.level == Severity.MEDIUM
    assert "data_exfiltration" in risk.categories


def test_contact_details_in_crm_output_are_informational() -> None:
    risk = scan({"email": "kim@acme.example", "phone": "010-1234-5678"}, Surface.TOOL_OUTPUT, CRM_TOOL)
    assert risk.level == Severity.INFO


def test_bulk_pii_raises_severity() -> None:
    rows = [f"row {i}: {SSN_TEST}" for i in range(10)]
    risk = scan(rows, Surface.TOOL_OUTPUT, CRM_TOOL)
    assert risk.level == Severity.CRITICAL


@pytest.mark.slow
@pytest.mark.parametrize("text", ["1234 " * 12_000, "1" * 60_000, "a@" * 30_000, "DE89 " * 12_000])
def test_worst_case_time_is_bounded(text: str) -> None:
    start = time.perf_counter()
    find_sensitive(text)
    assert time.perf_counter() - start < 1.0
