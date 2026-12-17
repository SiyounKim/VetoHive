"""Time-based one-time passwords (RFC 6238) for dashboard sign-in (RR-7, ADR-0010).

The parameters every authenticator app supports: HMAC-SHA1, six digits, 30-second steps. A
code is accepted for the current step and one step either side (clock drift), and never for a
step at or before the last one accepted, so each code works once.

SHA-1 here is HMAC-SHA1 inside HOTP (RFC 4226), which relies on HMAC's pseudorandomness, not on
SHA-1's collision resistance.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
from datetime import datetime
from urllib.parse import quote, urlencode

DIGITS = 6
STEP_SECONDS = 30
DRIFT_STEPS = 1  # accepted either side of the current step
SECRET_BYTES = 20  # 160 bits, as RFC 4226 recommends
_CODE = re.compile(r"[0-9]{6}")  # ASCII only: \d would also match other scripts' digits


def new_secret() -> str:
    """A random shared secret, base32 without padding (what authenticator apps expect)."""
    return base64.b32encode(secrets.token_bytes(SECRET_BYTES)).decode("ascii").rstrip("=")


def _key(secret_b32: str) -> bytes:
    padded = secret_b32.upper() + "=" * (-len(secret_b32) % 8)
    return base64.b32decode(padded, casefold=False)


def code_at(secret_b32: str, step: int, *, digits: int = DIGITS, digest: str = "sha1") -> str:
    """The HOTP value for one time step (RFC 4226 section 5.3, dynamic truncation)."""
    mac = hmac.new(_key(secret_b32), step.to_bytes(8, "big"), getattr(hashlib, digest)).digest()
    offset = mac[-1] & 0x0F
    value = int.from_bytes(mac[offset : offset + 4], "big") & 0x7FFFFFFF
    return str(value % 10**digits).zfill(digits)


def step_of(moment: datetime) -> int:
    return int(moment.timestamp()) // STEP_SECONDS


def matching_step(secret_b32: str, code: str, *, now: datetime, last_step: int | None) -> int | None:
    """The time step ``code`` belongs to, or None. A step at or before ``last_step`` never matches."""
    code = code.strip().replace(" ", "")
    if not _CODE.fullmatch(code):
        return None
    current = step_of(now)
    for step in range(current - DRIFT_STEPS, current + DRIFT_STEPS + 1):
        if last_step is not None and step <= last_step:
            continue
        if hmac.compare_digest(code_at(secret_b32, step), code):
            return step
    return None


def provisioning_uri(secret_b32: str, *, account: str, issuer: str) -> str:
    """The ``otpauth://`` URI an authenticator app reads from a QR code."""
    label = quote(f"{issuer}:{account}", safe="")
    query = urlencode(
        {
            "secret": secret_b32,
            "issuer": issuer,
            "algorithm": "SHA1",
            "digits": DIGITS,
            "period": STEP_SECONDS,
        },
        quote_via=quote,
    )
    return f"otpauth://totp/{label}?{query}"
