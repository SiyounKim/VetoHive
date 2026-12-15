"""Sensitive-data (DLP) detection and redaction.

Patterns are paired with validators so that random digit runs are not reported as card or
resident-registration numbers:

* Payment cards: Luhn checksum + plausible issuer prefix
* Korean resident registration numbers (주민등록번호): valid birth date and gender digit.
  The legacy check digit is used only to raise confidence, because numbers issued since
  October 2020 no longer carry it.
* IBAN: ISO 13616 mod-97
* US SSN: area/group/serial validity rules
* Credentials: provider-specific key formats, PEM private keys, connection strings with
  embedded passwords, ``password=...`` assignments (placeholders excluded)

Severity depends on where the data is seen. Data in the arguments of an *egress* tool is about
to leave the organisation (exfiltration); contact data in a CRM *output* is expected.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import date
from typing import Any

from honeybee.detection.base import DetectionContext, Finding, Surface, bump
from honeybee.detection.normalize import MAX_SCAN_CHARS, WINDOW_OVERLAP, flatten_text
from honeybee.domain import Severity


def luhn_valid(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _card_length_plausible(digits: str) -> bool:
    """Issuer prefix must agree with the number's length (IIN ranges of the major schemes)."""
    n, p2, p3, p4 = len(digits), digits[:2], digits[:3], digits[:4]
    if digits[0] == "4":  # Visa
        return n in (13, 16, 19)
    if p2 in ("34", "37"):  # American Express
        return n == 15
    if "51" <= p2 <= "55" or "2221" <= p4 <= "2720":  # Mastercard
        return n == 16
    if p4 == "6011" or p2 in ("62", "65") or "644" <= p3 <= "649" or p2 == "35":  # Discover, UnionPay, JCB
        return 16 <= n <= 19
    if p2 in ("30", "36", "38"):  # Diners Club
        return 14 <= n <= 16
    if digits[0] == "9":  # Korean domestic schemes
        return n == 16
    if p2 in ("50", "56", "57", "58") or digits[0] == "6":  # Maestro
        return 12 <= n <= 19
    return False


def _card_valid(raw: str) -> bool:
    digits = re.sub(r"[ -]", "", raw)
    if not (13 <= len(digits) <= 19) or not digits.isdigit() or len(set(digits)) < 2:
        return False
    return _card_length_plausible(digits) and luhn_valid(digits)


def kr_rrn_check_digit_valid(digits: str) -> bool:
    weights = (2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5)
    s = sum(int(d) * w for d, w in zip(digits[:12], weights, strict=True))
    return (11 - s % 11) % 10 == int(digits[12])


def _kr_rrn_valid(raw: str) -> bool:
    digits = raw.replace("-", "")
    if len(digits) != 13 or not digits.isdigit():
        return False
    yy, mm, dd, g = int(digits[0:2]), int(digits[2:4]), int(digits[4:6]), digits[6]
    if g not in "12345678":
        return False
    century = {"1": 1900, "2": 1900, "5": 1900, "6": 1900, "3": 2000, "4": 2000, "7": 2000, "8": 2000}[g]
    try:
        date(century + yy, mm, dd)
    except ValueError:
        return False
    return True


def _iban_valid(raw: str) -> bool:
    s = raw.replace(" ", "").upper()
    if not (15 <= len(s) <= 34):
        return False
    rearranged = s[4:] + s[:4]
    numeric = "".join(str(int(c, 36)) for c in rearranged)
    return int(numeric) % 97 == 1


def _ssn_valid(raw: str) -> bool:
    area, group, serial = raw.split("-")
    return area not in ("000", "666") and not area.startswith("9") and group != "00" and serial != "0000"


_PLACEHOLDERS = {
    "********", "******", "<redacted>", "[redacted]", "redacted", "changeme", "password", "xxxxxx",
    "<password>", "your_password", "your-api-key", "example", "placeholder", "none", "null", "secret",
}  # fmt: skip


def _secret_value_valid(raw: str) -> bool:
    v = raw.strip("'\"").lower()
    return v not in _PLACEHOLDERS and len(set(v)) > 3 and not v.startswith(("${", "{{", "<", "%("))


@dataclass(frozen=True, slots=True)
class DataType:
    name: str
    severity: Severity
    kind: str  # "credential" | "pii"
    pattern: re.Pattern[str]
    validator: Callable[[str], bool] | None = None
    group: int = 0


def _re(p: str, flags: int = 0) -> re.Pattern[str]:
    return re.compile(p, flags)


DATA_TYPES: tuple[DataType, ...] = (
    DataType("private_key", Severity.CRITICAL, "credential",
             _re(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----")),
    DataType("connection_string", Severity.CRITICAL, "credential",
             _re(r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqps?|mssql)://[^\s:/@]{1,64}:[^\s@/]{3,128}@[^\s/]{1,253}")),
    DataType("aws_secret_access_key", Severity.CRITICAL, "credential",
             _re(r"(?i)aws.{0,20}(?:secret|private).{0,20}[:=]\s*['\"]?([A-Za-z0-9/+=]{40})\b"), group=1),
    DataType("aws_access_key_id", Severity.HIGH, "credential", _re(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b")),
    DataType("github_token", Severity.HIGH, "credential",
             _re(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b")),
    DataType("slack_token", Severity.HIGH, "credential", _re(r"\bxox[abprs]-[A-Za-z0-9-]{10,72}\b")),
    DataType("anthropic_api_key", Severity.HIGH, "credential", _re(r"\bsk-ant-[A-Za-z0-9_-]{20,200}")),
    DataType("openai_api_key", Severity.HIGH, "credential",
             _re(r"\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,200}")),
    DataType("google_api_key", Severity.HIGH, "credential", _re(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    DataType("stripe_secret_key", Severity.HIGH, "credential", _re(r"\b(?:sk|rk)_live_[0-9a-zA-Z]{24,99}\b")),
    DataType("jwt", Severity.MEDIUM, "credential",
             _re(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    DataType("password_assignment", Severity.HIGH, "credential",
             _re(r"(?i)\b(?:password|passwd|pwd|passphrase|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)\b\s*[:=]\s*['\"]?([^\s'\",;]{6,128})"),
             _secret_value_valid, group=1),
    # RRN before cards: a 13-digit run with a valid birth date and gender digit is far more likely
    # an RRN than a (rare) 13-digit card number.
    DataType("kr_rrn", Severity.HIGH, "pii", _re(r"(?<!\d)\d{6}-?[1-8]\d{6}(?!\d)"), _kr_rrn_valid),
    # Contiguous digits, or the printed groupings 4-4-4-4(-3) and 4-6-4/5, with one consistent separator.
    DataType("credit_card", Severity.HIGH, "pii",
             _re(r"(?<![\d-])(?:\d{13,19}|\d{4}([ -])\d{4}\1\d{4}\1\d{4}(?:\1\d{1,3})?|\d{4}([ -])\d{6}\2\d{4,5})(?![\d-])"),
             _card_valid),
    DataType("us_ssn", Severity.HIGH, "pii", _re(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)"), _ssn_valid),
    DataType("iban", Severity.HIGH, "pii",
             _re(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b"), _iban_valid),
    DataType("email_address", Severity.LOW, "pii",
             _re(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}\b")),
    DataType("kr_phone", Severity.LOW, "pii", _re(r"(?<!\d)01[016789]-?\d{3,4}-?\d{4}(?!\d)")),
    DataType("phone_number", Severity.LOW, "pii", _re(r"(?<!\w)\+\d{1,3}[ -]?\d{1,4}[ -]?\d{3,4}[ -]?\d{3,4}(?!\d)")),
)  # fmt: skip

TYPE_NAMES = frozenset(t.name for t in DATA_TYPES)
CONTACT_TYPES = frozenset({"email_address", "kr_phone", "phone_number"})
BULK_CONTACTS = 5  # contact items beyond which outbound arguments look like a list being exported
BULK_PII = 10


@dataclass(frozen=True, slots=True)
class SensitiveMatch:
    type: str
    start: int
    end: int
    confidence: float


def find_sensitive(text: str) -> list[SensitiveMatch]:
    """Validated matches in the detection window (the first ``MAX_SCAN_CHARS`` characters)."""
    return _find(text[:MAX_SCAN_CHARS])


# Redaction is not bounded by the detection window: a long value must not carry a secret past it.
MAX_REDACT_CHARS = 8_000_000


def find_sensitive_all(text: str) -> list[SensitiveMatch]:
    """Validated matches anywhere in ``text`` (up to ``MAX_REDACT_CHARS``), in order."""
    if len(text) <= MAX_SCAN_CHARS:
        return _find(text)
    text = text[:MAX_REDACT_CHARS]
    out: list[SensitiveMatch] = []
    pos = 0
    while True:
        window = text[pos : pos + MAX_SCAN_CHARS]
        last = pos + MAX_SCAN_CHARS >= len(text)
        # Matches starting in the overlap are left to the next window, which sees them whole.
        cutoff = len(window) if last else MAX_SCAN_CHARS - WINDOW_OVERLAP
        for m in _find(window):
            if m.start >= cutoff:
                continue
            start = pos + m.start
            if out and start < out[-1].end:
                continue
            out.append(SensitiveMatch(m.type, start, pos + m.end, m.confidence))
        if last:
            return out
        pos += cutoff


def _find(text: str) -> list[SensitiveMatch]:
    """All validated matches, non-overlapping, earlier/more specific types first."""
    found: list[SensitiveMatch] = []
    taken: list[tuple[int, int]] = []
    for dt in DATA_TYPES:
        for m in dt.pattern.finditer(text):
            start, end = m.span(dt.group)
            if any(start < e and s < end for s, e in taken):
                continue
            value = m.group(dt.group)
            if dt.validator is not None and not dt.validator(value):
                continue
            confidence = 0.9
            if dt.name == "kr_rrn":
                digits = value.replace("-", "")
                confidence = 0.95 if kr_rrn_check_digit_valid(digits) else 0.75
                if "-" not in value:
                    confidence -= 0.1
            elif dt.name in CONTACT_TYPES:
                confidence = 0.8
            found.append(SensitiveMatch(dt.name, start, end, confidence))
            taken.append((start, end))
    found.sort(key=lambda m: m.start)
    return found


def _mask(text: str, match: SensitiveMatch) -> str:
    value = text[match.start : match.end]
    if match.type == "credit_card":
        digits = re.sub(r"\D", "", value)
        return f"[REDACTED:credit_card:****{digits[-4:]}]"
    return f"[REDACTED:{match.type}]"


def redact_text(text: str, types: frozenset[str] | set[str]) -> tuple[str, dict[str, int]]:
    """Redact matches whose type is in ``types`` ("*" = every type)."""
    everything = "*" in types
    counts: dict[str, int] = {}
    out: list[str] = []
    cursor = 0
    for m in find_sensitive_all(text):
        if not everything and m.type not in types:
            continue
        out.append(text[cursor : m.start])
        out.append(_mask(text, m))
        cursor = m.end
        counts[m.type] = counts.get(m.type, 0) + 1
    out.append(text[cursor:])
    return "".join(out), counts


DATA_TYPE_NAMES: frozenset[str] = frozenset(t.name for t in DATA_TYPES)


def redact_value(value: Any, types: frozenset[str] | set[str]) -> tuple[Any, dict[str, int]]:
    """Redact strings inside a JSON-like value; returns (new_value, counts)."""
    totals: dict[str, int] = {}

    def walk(v: Any) -> Any:
        if isinstance(v, str):
            new, counts = redact_text(v, types)
            for k, n in counts.items():
                totals[k] = totals.get(k, 0) + n
            return new
        if isinstance(v, list):
            return [walk(x) for x in v]
        if isinstance(v, dict):
            return {k: walk(x) for k, x in v.items()}
        return v

    return walk(value), totals


class SensitiveDataDetector:
    name = "dlp"

    def scan(self, value: Any, ctx: DetectionContext) -> Sequence[Finding]:
        text = flatten_text(value)
        matches = find_sensitive(text)
        if not matches:
            return []
        by_type: dict[str, list[SensitiveMatch]] = {}
        for m in matches:
            by_type.setdefault(m.type, []).append(m)
        egress = ctx.surface == Surface.TOOL_ARGS and ctx.tool is not None and ctx.tool.egress
        findings: list[Finding] = []
        type_index = {t.name: t for t in DATA_TYPES}
        for type_name, items in by_type.items():
            dt = type_index[type_name]
            severity = dt.severity
            category = "credential_exposure" if dt.kind == "credential" else "sensitive_data_exposure"
            if type_name in CONTACT_TYPES and (egress or ctx.surface == Surface.TOOL_OUTPUT):
                # Recipients of an email tool and contact details in a CRM response are expected;
                # only volume makes them interesting.
                severity = Severity.INFO
                if len(items) > BULK_CONTACTS:
                    severity = Severity.MEDIUM if egress else Severity.LOW
                    category = "data_exfiltration" if egress else category
            elif egress:
                severity = bump(severity)
                category = "data_exfiltration"
            if len(items) >= BULK_PII and dt.kind == "pii" and type_name not in CONTACT_TYPES:
                severity = bump(severity)  # bulk exposure
            findings.append(
                Finding(
                    detector=self.name,
                    category=category,
                    severity=severity,
                    title=f"{type_name.replace('_', ' ')} detected"
                    + (" in outbound arguments" if egress else ""),
                    confidence=max(m.confidence for m in items),
                    evidence={
                        "data_type": type_name,
                        "count": len(items),
                        "examples": [_mask(text, m) for m in items[:3]],
                        "surface": ctx.surface.value,
                    },
                )
            )
        return findings
