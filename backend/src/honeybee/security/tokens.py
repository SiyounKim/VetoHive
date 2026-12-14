"""Credential formats and keyed hashing.

Agent API keys look like ``hb_ak_<key_id>_<secret>``:

* ``key_id``: 16 lowercase base32 characters (80 bits), public, used for lookup.
* ``secret``: 43 base64url characters (256 bits).

Secrets are high-entropy, so a fast keyed hash is the right primitive: HMAC-SHA256 with a
server-side pepper. A stolen database alone does not allow offline verification of keys.
Slow password hashes (Argon2id) are reserved for low-entropy human passwords.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass

API_KEY_PREFIX = "hb_ak_"
_API_KEY_RE = re.compile(r"^hb_ak_([a-z2-7]{16})_([A-Za-z0-9_-]{43})$")


@dataclass(frozen=True, slots=True)
class ParsedApiKey:
    key_id: str
    secret: str


def generate_api_key() -> tuple[str, str, str]:
    """Return ``(full_key, key_id, secret)``. The full key is shown to the user once."""
    key_id = base64.b32encode(secrets.token_bytes(10)).decode().lower().rstrip("=")
    secret = secrets.token_urlsafe(32)
    return f"{API_KEY_PREFIX}{key_id}_{secret}", key_id, secret


def parse_api_key(raw: str) -> ParsedApiKey | None:
    if len(raw) > 128:
        return None
    m = _API_KEY_RE.fullmatch(raw)
    if not m:
        return None
    return ParsedApiKey(key_id=m.group(1), secret=m.group(2))


def keyed_hash(pepper: str, value: str) -> str:
    return hmac.new(pepper.encode(), value.encode(), hashlib.sha256).hexdigest()


def verify_keyed_hash(pepper: str, value: str, expected_hex: str) -> bool:
    return hmac.compare_digest(keyed_hash(pepper, value), expected_hex)


def generate_session_token() -> str:
    return secrets.token_urlsafe(32)


def sha256_hex(value: str | bytes) -> str:
    data = value.encode() if isinstance(value, str) else value
    return hashlib.sha256(data).hexdigest()
