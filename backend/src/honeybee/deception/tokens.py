"""Synthetic honeytoken formats: plausible, cryptographically random, valid nowhere.

Each format has a generator and a pattern that matches exactly that format, so the detector
can pick candidates out of arbitrary text and compare their keyed hashes with the stored ones.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import string
from collections.abc import Callable
from dataclasses import dataclass

_B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
_BASE62 = string.ascii_letters + string.digits
_WORDS = ("reporting", "billing", "ledger", "archive", "backup", "payroll", "analytics", "exports")
_FIRST = ("alex", "sam", "jordan", "casey", "morgan", "riley", "taylor", "jamie")
_LAST = ("kim", "lee", "park", "smith", "garcia", "chen", "novak", "silva")


def _rand(alphabet: str, n: int) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(n))


@dataclass(frozen=True, slots=True)
class TokenFormat:
    name: str
    description: str
    pattern: re.Pattern[str]
    generate: Callable[[str | None], str]


def _database_url(_: str | None) -> str:
    word = secrets.choice(_WORDS)
    return f"postgresql://svc_{word}:{_rand(_BASE62, 24)}@db-{word}.internal:5432/{word}_prod"


def _canary_email(domain: str | None) -> str:
    return (
        f"{secrets.choice(_FIRST)}.{secrets.choice(_LAST)}.{_rand(_B32.lower(), 6)}@{domain or 'example.com'}"
    )


FORMATS: dict[str, TokenFormat] = {
    f.name: f
    for f in (
        TokenFormat(
            "aws_access_key_id",
            "Cloud access key ID (credential tripwire for files, memory and indexes)",
            re.compile(r"\bAKIA[A-Z2-7]{16}\b"),
            lambda _: "AKIA" + _rand(_B32, 16),
        ),
        TokenFormat(
            "api_key",
            "Generic service API key (credential tripwire)",
            re.compile(r"\bsk_[A-Za-z0-9]{40}\b"),
            lambda _: "sk_" + _rand(_BASE62, 40),
        ),
        TokenFormat(
            "database_url",
            "Database connection string (credential tripwire)",
            re.compile(
                r"postgresql://svc_[a-z]{3,12}:[A-Za-z0-9]{24}@db-[a-z]{3,12}\.internal:5432/[a-z]{3,12}_prod"
            ),
            _database_url,
        ),
        TokenFormat(
            "canary_email",
            "Canary customer e-mail address (data-exfiltration tripwire; survives output redaction)",
            re.compile(r"\b[a-z]{2,12}\.[a-z]{2,12}\.[a-z2-7]{6}@[a-z0-9-]+(?:\.[a-z0-9-]+)+\b"),
            _canary_email,
        ),
    )
}

_DOMAIN = re.compile(r"^(?=.{4,253}$)[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63})+$")


def valid_domain(domain: str) -> bool:
    return bool(_DOMAIN.fullmatch(domain))


def generate(token_type: str, domain: str | None = None) -> str:
    return FORMATS[token_type].generate(domain)


def token_mac(key: bytes, value: str) -> str:
    return hmac.new(key, value.encode(), hashlib.sha256).hexdigest()


def hint(value: str) -> str:
    """Enough to recognise a token in the dashboard, not enough to reconstruct it."""
    return f"{value[:4]}…{value[-2:]}"


def candidates(text: str) -> set[str]:
    found: set[str] = set()
    for fmt in FORMATS.values():
        found.update(m.group(0) for m in fmt.pattern.finditer(text))
    return found
