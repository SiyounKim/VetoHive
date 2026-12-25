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

In a JSON value the names of fields are read like their values. A field that is named like a
secret (``db_password``) is one whatever it holds, and a payment card may be a number. Resident
numbers are only looked for in strings: a number of 13 digits is a time in milliseconds.

Severity depends on where the data is seen. Data in the arguments of an *egress* tool is about
to leave the organisation (exfiltration); contact data in a CRM *output* is expected.
"""

from __future__ import annotations

import re
from bisect import bisect_left
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, replace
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
    return (
        v not in _PLACEHOLDERS
        and len(set(v)) > 3
        and not v.startswith(("${", "{{", "<", "%(", "[redacted:"))  # the last: masked already
    )


# How names of fields and variables end that hold a secret: db_password, dbPassword, X-API-Key.
_FIELD_NAMES = (
    r"(?:password|passwd|pwd|passphrase|secret|secret[_-]?key|secret[_-]?access[_-]?key|private[_-]?key"
    r"|api[_-]?key|(?:access|auth|refresh|session)[_-]?token)"
)
_FIELD_NAME = re.compile(_FIELD_NAMES + "$", re.IGNORECASE)


def _named_secret_valid(raw: str) -> bool:
    """A schema says "string" and a list of pages has an address where the secret would be."""
    return _secret_value_valid(raw) and raw.lower() != "string" and "://" not in raw and raw[0] != "/"


@dataclass(frozen=True, slots=True)
class DataType:
    name: str
    severity: Severity
    kind: str  # "credential" | "pii"
    pattern: re.Pattern[str]
    validator: Callable[[str], bool] | None = None
    group: int = 0
    needs: str = ""  # every match has this in it; to look for it first is much cheaper (no letters: any case)


def _re(p: str, flags: int = 0) -> re.Pattern[str]:
    return re.compile(p, flags)


DATA_TYPES: tuple[DataType, ...] = (
    DataType("private_key", Severity.CRITICAL, "credential",
             _re(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----"), needs="-----"),
    DataType("connection_string", Severity.CRITICAL, "credential",
             _re(r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqps?|mssql)://[^\s:/@]{1,64}:[^\s@/]{3,128}@[^\s/]{1,253}"), needs="://"),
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
             _re(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), needs="."),
    DataType("password_assignment", Severity.HIGH, "credential",
             _re(r"(?i)\b(?:password|passwd|pwd|passphrase|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)\b\s*[:=]\s*['\"]?([^\s'\",;]{6,128})"),
             _secret_value_valid, group=1),
    # The same in JSON that travels as a text ("db_password": "..."), and DB_PASSWORD=...
    DataType("password_assignment", Severity.HIGH, "credential",
             _re(rf"(?i){_FIELD_NAMES}\\?['\"]\s*:\s*\\?['\"]([^\s'\"\\,;]{{6,128}})\\?['\"]"),
             _named_secret_valid, group=1, needs=":"),
    DataType("password_assignment", Severity.HIGH, "credential",
             _re(rf"(?i)_{_FIELD_NAMES}\s*[:=]\s*['\"]?([^\s'\",;]{{6,128}})"),
             _named_secret_valid, group=1, needs="_"),
    # RRN before cards: a 13-digit run with a valid birth date and gender digit is far more likely
    # an RRN than a (rare) 13-digit card number.
    DataType("kr_rrn", Severity.HIGH, "pii", _re(r"(?<!\d)\d{6}-?[1-8]\d{6}(?!\d)"), _kr_rrn_valid),
    # Contiguous digits, or the printed groupings 4-4-4-4(-3) and 4-6-4/5, with one consistent separator.
    DataType("credit_card", Severity.HIGH, "pii",
             _re(r"(?<![\d-])(?:\d{13,19}|\d{4}([ -])\d{4}\1\d{4}\1\d{4}(?:\1\d{1,3})?|\d{4}([ -])\d{6}\2\d{4,5})(?![\d-])"),
             _card_valid),
    DataType("us_ssn", Severity.HIGH, "pii", _re(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)"), _ssn_valid, needs="-"),
    DataType("iban", Severity.HIGH, "pii",
             _re(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b"), _iban_valid),
    DataType("email_address", Severity.LOW, "pii",
             _re(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}\b"), needs="@"),
    DataType("kr_phone", Severity.LOW, "pii", _re(r"(?<!\d)01[016789]-?\d{3,4}-?\d{4}(?!\d)")),
    DataType("phone_number", Severity.LOW, "pii",
             _re(r"(?<!\w)\+\d{1,3}[ -]?\d{1,4}[ -]?\d{3,4}[ -]?\d{3,4}(?!\d)"), needs="+"),
)  # fmt: skip

TYPE_NAMES = frozenset(t.name for t in DATA_TYPES)
CREDENTIAL_TYPES = frozenset(t.name for t in DATA_TYPES if t.kind == "credential")
CONTACT_TYPES = frozenset({"email_address", "kr_phone", "phone_number"})
# What is masked where addresses and numbers have to stay readable: for the person who decides about
# a message, and in the evidence of where data was going.
SECRET_TYPES = TYPE_NAMES - CONTACT_TYPES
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
    text = text[:MAX_SCAN_CHARS]
    return _whole_keys(text, _find(text))


def find_secrets_in_any_case(text: str) -> list[SensitiveMatch]:
    """Everything but contact data, also in a text whose capitals are gone (the detectors' views)."""
    return _whole_keys(text, _find(text, _IN_ANY_CASE))


# Redaction is not bounded by the detection window: a long value must not carry a secret past it.
MAX_REDACT_CHARS = 8_000_000
_SHORTEST = len("a@b.co")


def find_sensitive_all(text: str) -> list[SensitiveMatch]:
    """Validated matches anywhere in ``text`` (up to ``MAX_REDACT_CHARS``), in order."""
    if len(text) < _SHORTEST:
        return []
    if len(text) <= MAX_SCAN_CHARS:
        return find_sensitive(text)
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
            return _whole_keys(text, out)
        pos += cutoff


_IN_ANY_CASE = tuple(
    replace(t, pattern=re.compile(t.pattern.pattern, t.pattern.flags | re.IGNORECASE))
    for t in DATA_TYPES
    if t.name in SECRET_TYPES
)


def _find(text: str, types: Sequence[DataType] = DATA_TYPES) -> list[SensitiveMatch]:
    """All validated matches, non-overlapping, earlier/more specific types first."""
    found: list[SensitiveMatch] = []
    starts: list[int] = []  # where the matches so far begin and end, in order
    ends: list[int] = []
    for dt in types:
        if dt.needs not in text:
            continue
        for m in dt.pattern.finditer(text):
            start, end = m.span(dt.group)
            # They do not overlap each other, so of those that begin before this one ends, the last
            # is the one that reaches furthest.
            at = bisect_left(starts, end)
            if at and ends[at - 1] > start:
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
            starts.insert(at, start)
            ends.insert(at, end)
    found.sort(key=lambda m: m.start)
    return found


_KEY_FOOTER = re.compile(r"-----END (?:[A-Z]+ )?PRIVATE KEY(?: BLOCK)?-----", re.IGNORECASE)
_KEY_PIECE = re.compile(r"[A-Za-z0-9+/=]{16,}")
_KEY_LINES = re.compile(r"(?:(?:\s|\\[nrt])*[A-Za-z0-9+/=]{16,})+")


def _whole_keys(text: str, matches: list[SensitiveMatch]) -> list[SensitiveMatch]:
    """The pattern finds the line that announces a private key; the secret is what follows it."""
    if not any(m.type == "private_key" for m in matches):
        return matches
    out: list[SensitiveMatch] = []
    announced = [m.start for m in matches if m.type == "private_key"]
    for m in matches:
        if out and m.start < out[-1].end:
            continue  # part of the key before it
        if m.type == "private_key":
            following = bisect_left(announced, m.end)
            stop = announced[following] if following < len(announced) else len(text)
            m = replace(m, end=_key_end(text, m.end, stop))
        out.append(m)
    return out


def _key_end(text: str, start: int, stop: int) -> int:
    """Where the key ends whose first line ends at ``start``. The next one begins at ``stop``.

    With its last line, if most of the text up to there looks like a key: line numbers, quotation
    marks and headers are masked along with it. Otherwise with the last piece that looks like one.
    """
    footer = _KEY_FOOTER.search(text, start, stop)
    if footer is not None:
        pieces = _KEY_PIECE.findall(text, start, footer.start())
        if 2 * sum(map(len, pieces)) >= footer.start() - start:
            return footer.end()
    lines = _KEY_LINES.match(text, start, stop)
    return start if lines is None else lines.end()


def _mask(text: str, match: SensitiveMatch) -> str:
    if match.type == "credit_card":
        return _mask_card(text[match.start : match.end])
    return f"[REDACTED:{match.type}]"


def _mask_card(number: str) -> str:
    return f"[REDACTED:credit_card:****{re.sub(r'\D', '', number)[-4:]}]"


def _card_as_number(value: Any) -> str | None:
    """The digits of a payment card that was sent as a number."""
    if isinstance(value, bool) or not isinstance(value, int | float) or not 10**12 <= value < 10**19:
        return None
    digits = str(int(value))
    return digits if value == int(value) and _card_valid(digits) else None


def _names_a_secret(name: str) -> bool:
    """``{"db_password": "..."}``: the name says what the value is, as ``password=...`` does in a text."""
    return _FIELD_NAME.search(name) is not None


def _is_unnamed_secret(value: Any) -> bool:
    """Whether what a field of such a name holds is a secret that no other type recognises."""
    if (
        not isinstance(value, str)
        or len(value) < 6
        or re.search(r"\s", value)
        or not _named_secret_valid(value)
    ):
        return False
    known = find_sensitive(value)
    return not (known and known[0].type in CREDENTIAL_TYPES and known[0].end - known[0].start == len(value))


def _only_in_structure(value: Any) -> Iterator[tuple[str, str]]:
    """(data type, mask) of what the flattened text of a JSON value does not show."""
    if isinstance(value, dict):
        for name, v in value.items():
            if isinstance(v, str):
                if _names_a_secret(name) and _is_unnamed_secret(v):
                    yield "password_assignment", "[REDACTED:password_assignment]"
            else:
                yield from _only_in_structure(v)
    elif isinstance(value, list):
        for v in value:
            yield from _only_in_structure(v)
    elif (card := _card_as_number(value)) is not None:
        yield "credit_card", _mask_card(card)


def redact_text(
    text: str, types: frozenset[str] | set[str], *, any_case: bool = False
) -> tuple[str, dict[str, int]]:
    """Redact matches whose type is in ``types`` ("*" = every type).

    ``any_case``: also where capitals were lost; contact data is not looked for then.
    """
    everything = "*" in types
    counts: dict[str, int] = {}
    out: list[str] = []
    cursor = 0
    for m in find_secrets_in_any_case(text) if any_case else find_sensitive_all(text):
        if not everything and m.type not in types:
            continue
        out.append(text[cursor : m.start])
        out.append(_mask(text, m))
        cursor = m.end
        counts[m.type] = counts.get(m.type, 0) + 1
    out.append(text[cursor:])
    return "".join(out), counts


DATA_TYPE_NAMES: frozenset[str] = frozenset(t.name for t in DATA_TYPES)


def redact_value(
    value: Any, types: frozenset[str] | set[str], *, any_case: bool = False
) -> tuple[Any, dict[str, int]]:
    """Redact a JSON-like value, the names of its fields included; returns (new_value, counts)."""
    everything = "*" in types
    totals: dict[str, int] = {}
    names: dict[str, tuple[str, dict[str, int], bool]] = {}  # the rows of a table repeat them

    def count(counts: dict[str, int]) -> None:
        for k, n in counts.items():
            totals[k] = totals.get(k, 0) + n

    def fields(v: dict[str, Any]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        same: dict[str, int] = {}
        for name, x in v.items():
            if name not in names:
                wanted = everything or "password_assignment" in types
                names[name] = (*redact_text(name, types, any_case=any_case), wanted and _names_a_secret(name))
            new, counts, secret = names[name]
            count(counts)
            masked = new
            while new in out:  # two names that look the same afterwards: neither value may be lost
                same[masked] = same.get(masked, 1) + 1
                new = f"{masked} ({same[masked]})"
            if secret and _is_unnamed_secret(x):
                count({"password_assignment": 1})
                out[new] = "[REDACTED:password_assignment]"
            else:
                out[new] = walk(x)
        return out

    def walk(v: Any) -> Any:
        if isinstance(v, str):
            new, counts = redact_text(v, types, any_case=any_case)
            count(counts)
            return new
        if isinstance(v, list):
            return [walk(x) for x in v]
        if isinstance(v, dict):
            return fields(v)
        if (everything or "credit_card" in types) and (card := _card_as_number(v)) is not None:
            count({"credit_card": 1})
            return _mask_card(card)
        return v

    return walk(value), totals


class SensitiveDataDetector:
    name = "dlp"

    def scan(self, value: Any, ctx: DetectionContext) -> Sequence[Finding]:
        text = flatten_text(value)
        by_type: dict[str, list[tuple[float, str]]] = {}  # confidence, and what it looks like masked
        for m in find_sensitive(text):
            by_type.setdefault(m.type, []).append((m.confidence, _mask(text, m)))
        for type_name, masked in _only_in_structure(value):
            by_type.setdefault(type_name, []).append((0.9, masked))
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
                    confidence=max(confidence for confidence, _ in items),
                    evidence={
                        "data_type": type_name,
                        "count": len(items),
                        "examples": [masked for _, masked in items[:3]],
                        "surface": ctx.surface.value,
                    },
                )
            )
        return findings
