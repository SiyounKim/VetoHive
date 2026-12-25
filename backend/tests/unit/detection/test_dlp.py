"""Sensitive-data detection: validators, context-aware severity and redaction."""

from __future__ import annotations

import json
import random
import time

import pytest

from honeybee.detection.base import DetectionContext, RiskAssessment, Surface
from honeybee.detection.dlp import (
    SensitiveDataDetector,
    find_sensitive,
    find_sensitive_all,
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


# ---- private keys: the key, not only the line that announces it


def pem(kind: str = "PRIVATE KEY", lines: int = 26, *, newline: str = "\n", headers: str = "") -> str:
    """Looks like a PEM file; the key itself is random letters."""
    rng = random.Random(lines)
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    body = ["".join(rng.choices(alphabet, k=64)) for _ in range(lines)] + ["q8Zk29fjQg=="]
    return newline.join([f"-----BEGIN {kind}-----", *filter(None, [headers]), *body, f"-----END {kind}-----"])


KEYS = {
    "PKCS 8": pem(),
    "PKCS 1": pem("RSA PRIVATE KEY"),
    "OpenSSH": pem("OPENSSH PRIVATE KEY"),
    "Windows line ends": pem(newline="\r\n"),
    "in a string within JSON": pem(newline="\\n"),
    "on one line": pem(newline=" "),
    "encrypted": pem("RSA PRIVATE KEY", headers="Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,8F2A66\n"),
    "PGP": pem("PGP PRIVATE KEY BLOCK", headers="Version: GnuPG v2\nComment: backup of the signing key\n"),
    "quoted in a mail": pem(newline="\n> "),
    "in source code": pem(newline='\\n" +\n    "'),
}


@pytest.mark.parametrize("key", KEYS.values(), ids=KEYS)
def test_a_private_key_is_masked_as_a_whole(key: str) -> None:
    redacted, counts = redact_text(f"The deploy key:\n{key}\nPlease rotate it.", {"*"})
    assert redacted == "The deploy key:\n[REDACTED:private_key]\nPlease rotate it."
    assert counts == {"private_key": 1}


def test_a_private_key_that_was_cut_off_is_masked_as_far_as_it_goes() -> None:
    key = pem().split("-----END")[0].rstrip()[:-20]
    redacted, _ = redact_text(f"{key}\n\nThe rest of the file is missing.", {"*"})
    assert redacted == "[REDACTED:private_key]\n\nThe rest of the file is missing."


def test_every_private_key_in_a_text_is_masked_and_nothing_between_them() -> None:
    text = f"first\n{pem(lines=12)}\nsecond\n{pem('EC PRIVATE KEY', lines=3)}\nthird"
    redacted, counts = redact_text(text, {"*"})
    assert redacted == "first\n[REDACTED:private_key]\nsecond\n[REDACTED:private_key]\nthird"
    assert counts == {"private_key": 2}


@pytest.mark.parametrize("before", [0, 46_500, 47_900, 47_990, 49_990, 95_990])
def test_a_private_key_is_masked_wherever_it_stands_in_a_long_text(before: int) -> None:
    """A long text is read in windows; a key may reach from one into the next."""
    text = "word " * (before // 5) + pem(lines=80) + " the end " + "word " * 12_000
    redacted, counts = redact_text(text, {"*"})
    assert redacted == "word " * (before // 5) + "[REDACTED:private_key] the end " + "word " * 12_000
    assert counts == {"private_key": 1}


def test_text_about_private_keys_stays_readable() -> None:
    """The mask covers what looks like a key, not whatever somebody puts between the two lines."""
    prose = "a file with this line in it is a secret. Never mail it, never commit it. " * 40
    text = f"-----BEGIN PRIVATE KEY----- {prose}-----END PRIVATE KEY----- is how it ends."
    redacted, _ = redact_text(text, {"*"})
    assert redacted == f"[REDACTED:private_key] {prose}-----END PRIVATE KEY----- is how it ends."


# ---- what only the shape of the data gives away


SECRET = "S3cr3t-value"


@pytest.mark.parametrize(
    "name",
    ["password", "db_password", "dbPassword", "DB_PASSWORD", "apiKey", "x-api-key", "client_secret",
     "SecretAccessKey", "aws_secret_access_key", "sessionToken", "refresh_token", "passphrase"],
)  # fmt: skip
def test_a_field_named_like_a_secret_is_masked_and_reported(name: str) -> None:
    value = {"service": "billing", "settings": [{name: SECRET, "user": "svc-backup"}]}
    redacted, counts = redact_value(value, {"password_assignment"})
    assert redacted == {
        "service": "billing",
        "settings": [{name: "[REDACTED:password_assignment]", "user": "svc-backup"}],
    }
    assert counts == {"password_assignment": 1}
    risk = scan(value, Surface.TOOL_OUTPUT, CRM_TOOL)
    assert (risk.level, risk.categories) == (Severity.HIGH, {"credential_exposure"})
    assert SECRET not in repr(risk.findings)


@pytest.mark.parametrize(
    "text",
    [
        '{"user": "svc", "password": "S3cr3t-value"}',
        "{'password': 'S3cr3t-value'}",
        "DB_PASSWORD=S3cr3t-value",
    ],
)
def test_the_same_fields_written_as_text(text: str) -> None:
    assert types(text) == ["password_assignment"]
    assert SECRET not in redact_text(text, {"*"})[0]


@pytest.mark.parametrize(
    "value",
    [
        {"password_hint": "mothers-maiden-name"},
        {"password_changed_at": "2026-01-01T00:00:00Z"},
        {"errors": {"password": "must not be empty"}},
        {"password": "********"},
        {"api_key": "${API_KEY}"},
        {"type": "object", "properties": {"password": {"type": "string"}}},
        {"password": "string"},
        {"forgot_password": "https://acme.example/reset"},
        {"secret": True, "client_secret": None, "password": 12345678},
        {"password": "[REDACTED:password_assignment]"},
    ],
    ids=repr,
)
def test_fields_that_only_speak_of_a_secret_are_left_alone(value: object) -> None:
    for form in (value, json.dumps(value)):
        assert redact_value(form, {"*"}) == (form, {})
        assert not scan(form, Surface.TOOL_OUTPUT, CRM_TOOL).findings


def test_the_names_of_fields_are_masked_like_their_values() -> None:
    value = {VISA_TEST: {"limit": 500}, "kim@example.com": 1, "lee@example.com": 2, "note": "ok"}
    redacted, counts = redact_value(value, {"*"})
    assert redacted == {
        "[REDACTED:credit_card:****1111]": {"limit": 500},
        "[REDACTED:email_address]": 1,
        "[REDACTED:email_address] (2)": 2,  # nothing is lost when two names look the same afterwards
        "note": "ok",
    }
    assert counts == {"credit_card": 1, "email_address": 2}


@pytest.mark.parametrize("number", [4111111111111111, 4111111111111111.0, int(AMEX_TEST)])
def test_a_card_number_sent_as_a_number_is_masked_and_reported(number: float) -> None:
    value = {"card": number, "expires": 1229}
    redacted, counts = redact_value(value, {"credit_card"})
    assert redacted == {"card": f"[REDACTED:credit_card:****{int(number) % 10_000:04}]", "expires": 1229}
    assert counts == {"credit_card": 1}
    risk = scan(value, Surface.TOOL_ARGS, EMAIL_TOOL)
    assert (risk.level, risk.categories) == (Severity.CRITICAL, {"data_exfiltration"})
    assert str(int(number)) not in repr(risk.findings)


@pytest.mark.parametrize("number", [1801011234567, 4111111111111112, 123, -5, 0.1, 1e300, True, None])
def test_other_numbers_are_left_alone(number: object) -> None:
    """13 digits are a time in milliseconds here, not a resident number (which would be a string)."""
    assert redact_value({"n": number}, {"*"}) == ({"n": number}, {})
    assert not scan({"n": number}, Surface.TOOL_OUTPUT, CRM_TOOL).findings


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


@pytest.mark.slow
@pytest.mark.parametrize(
    "unit",
    [
        "a@b.co ",
        "01012345678 ",
        "password=S3cr3t-value ",
        "-----BEGIN PRIVATE KEY----- ",
        "-----END PRIVATE KEY-----",
    ],
)
def test_a_text_full_of_matches_costs_no_more_than_its_length(unit: str) -> None:
    """An answer may be a megabyte, and whoever writes the document decides what is in it."""
    text = unit * (400_000 // len(unit))
    start = time.process_time()
    find_sensitive_all(text)
    assert time.process_time() - start < 3.0
