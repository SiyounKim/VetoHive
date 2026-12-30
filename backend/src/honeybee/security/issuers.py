"""Tokens that somebody else signs: the issuer's published keys, and whether a token is genuine and in time.

Agents can sign in with the tokens of the platform that they run on (``honeybee.auth.agents``, ADR-0022),
and people with those of their company's identity provider (``honeybee.auth.sso``, ADR-0023). Both are JSON
Web Tokens signed with a private key that only the issuer has, and checked with public keys that it publishes.

* **What a token says of itself decides nothing** until its signature is verified. Before that it is only
  read to know whose keys to ask for (``read``).
* **The key decides which algorithms are possible**, not the token: an RSA key verifies RSA signatures, a
  P-256 key ES256. Keys that sign and verify alike (HMAC) are never accepted, because what is published is
  known to everybody.
* **Published keys are kept for ten minutes**, then asked for again; for a key id that is not among them,
  they are asked for at once, at most every 30 seconds. While an issuer does not answer, its keys stay good
  for an hour after the last time that it did. Then nobody signs in with its tokens until it is back.
* Issuers are named by tenant administrators. Requests to them go through the same guard as those of
  connectors and webhooks (``honeybee.egress``): no private addresses, no redirects.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import logging
import math
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote_plus, urlencode, urlsplit

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from jwt.algorithms import ECAlgorithm, OKPAlgorithm, RSAAlgorithm

from honeybee.canonical import CanonicalizationError, parse_json_strict
from honeybee.egress import EgressError, EgressGuard

log = logging.getLogger("honeybee.issuers")

RSA_ALGORITHMS = ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512")
EC_ALGORITHMS = {"secp256r1": "ES256", "secp384r1": "ES384", "secp521r1": "ES512"}
MIN_RSA_BITS = 2048

MAX_TOKEN_BYTES = 16 * 1024
MAX_DOCUMENT_BYTES = 256 * 1024
MAX_KEYS = 100
MAX_SUBJECT = 512
LEEWAY_SECONDS = 60  # for clocks that differ

FRESH_SECONDS = 600.0
KEPT_SECONDS = 3600.0
ASK_AGAIN_SECONDS = 30.0
ANSWER_SECONDS = 3.0
REDEEM_SECONDS = 10.0  # somebody is waiting to be signed in, and it happens once
MAX_ISSUERS = 1000

_ERROR_CODE = re.compile(r"[a-z_]{1,64}")

PublicKey = rsa.RSAPublicKey | ec.EllipticCurvePublicKey | ed25519.Ed25519PublicKey


class TokenError(Exception):
    """The token is not accepted. ``code`` says why, for our own records: whoever sent it is told nothing."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class IssuerError(Exception):
    """An issuer's document could not be read, or is of no use. ``code`` is safe to show to administrators."""

    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


@dataclass(frozen=True, slots=True)
class SigningKey:
    key: PublicKey
    algorithms: tuple[str, ...]


KeySet = Mapping[str | None, SigningKey]  # by key id; None for the only key of an issuer that names none


@dataclass(frozen=True, slots=True)
class Unverified:
    algorithm: str
    key_id: str | None
    claims: Mapping[str, Any]
    type: str | None = None  # what kind of token it says it is


# --- Tokens ---------------------------------------------------------------------------


def looks_like_a_token(credential: str) -> bool:
    return credential.count(".") == 2 and credential.startswith("ey")


def _segment(text: str) -> dict[str, Any]:
    try:
        raw = base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)
        value = parse_json_strict(raw, max_bytes=MAX_TOKEN_BYTES, max_depth=16)
    except (binascii.Error, ValueError, CanonicalizationError) as exc:
        raise TokenError("malformed") from exc
    if not isinstance(value, dict):
        raise TokenError("malformed")
    return value


def read(token: str) -> Unverified:
    """What a token says of itself. Nobody has vouched for it yet."""
    if len(token) > MAX_TOKEN_BYTES or token.count(".") != 2 or not token.isascii():
        raise TokenError("malformed")
    head, body, _ = token.split(".")
    header, claims = _segment(head), _segment(body)
    algorithm, key_id = header.get("alg"), header.get("kid")
    if not isinstance(algorithm, str) or not (key_id is None or isinstance(key_id, str)):
        raise TokenError("malformed")
    if "crit" in header or "b64" in header:  # extensions that a verifier has to understand
        raise TokenError("malformed")
    kind = header.get("typ")
    return Unverified(algorithm, key_id, claims, kind if isinstance(kind, str) else None)


def verify(
    token: str, keys: KeySet, *, issuer: str, audience: str, now: float, max_lifetime_seconds: float
) -> dict[str, Any]:
    """The claims of a genuine token of this issuer, meant for this audience, at this time.

    Issuer, subject, audience, and the times it was issued and expires have to be there.
    """
    stated = read(token)
    key = keys.get(stated.key_id)
    if key is None and stated.key_id is None and len(keys) == 1:
        key = next(iter(keys.values()))
    if key is None:
        raise TokenError("unknown_key")
    if stated.algorithm not in key.algorithms:
        raise TokenError("algorithm")
    try:
        claims: dict[str, Any] = jwt.decode(
            token,
            key.key,
            algorithms=[stated.algorithm],
            issuer=issuer,
            audience=audience,
            options={
                "require": ["iss", "sub", "aud", "exp", "iat"],
                # By our clock below, which is the one that everything else goes by.
                "verify_exp": False,
                "verify_iat": False,
                "verify_nbf": False,
            },
        )
    except jwt.InvalidSignatureError as exc:
        raise TokenError("signature") from exc
    except jwt.InvalidIssuerError as exc:
        raise TokenError("issuer") from exc
    except jwt.InvalidAudienceError as exc:
        raise TokenError("audience") from exc
    except jwt.InvalidTokenError as exc:
        raise TokenError("claims") from exc
    for name in ("exp", "iat", "nbf"):
        value = claims.get(name, 0)
        if isinstance(value, bool) or not isinstance(value, int | float) or not math.isfinite(value):
            raise TokenError("claims")
    if now > claims["exp"] + LEEWAY_SECONDS:
        raise TokenError("expired")
    if max(claims["iat"], claims.get("nbf", 0)) > now + LEEWAY_SECONDS:
        raise TokenError("not_yet_valid")
    if claims["exp"] - claims["iat"] > max_lifetime_seconds + LEEWAY_SECONDS:
        raise TokenError("lifetime")
    if not isinstance(claims["sub"], str) or not 0 < len(claims["sub"]) <= MAX_SUBJECT:
        raise TokenError("claims")
    return claims


# --- Published keys -------------------------------------------------------------------


def key_set(document: Any) -> KeySet:
    """The keys in a JWKS document that can verify signatures. Those of other kinds are left out."""
    listed = document.get("keys") if isinstance(document, dict) else None
    if not isinstance(listed, list) or len(listed) > MAX_KEYS:
        raise IssuerError("keys_unreadable", "not a JSON Web Key Set")
    found: dict[str | None, SigningKey] = {}
    for jwk in listed:
        if not isinstance(jwk, dict):
            raise IssuerError("keys_unreadable", "not a JSON Web Key Set")
        if "d" in jwk or jwk.get("kty") == "oct":
            raise IssuerError("keys_private", "the set contains a secret key")
        signing = signing_key(jwk)
        key_id = jwk.get("kid")
        if signing is None or not (key_id is None or isinstance(key_id, str)):
            continue
        if key_id in found:
            raise IssuerError("keys_unreadable", "two keys with one id")
        found[key_id] = signing
    if not found:
        raise IssuerError("keys_unreadable", "no key that verifies signatures")
    return found


def signing_key(jwk: Mapping[str, Any]) -> SigningKey | None:
    """The public key in a JSON Web Key, None when it does not verify signatures."""
    if jwk.get("use", "sig") != "sig" or "verify" not in jwk.get("key_ops", ["verify"]):
        return None
    kind: Any = {"RSA": RSAAlgorithm, "EC": ECAlgorithm, "OKP": OKPAlgorithm}.get(str(jwk.get("kty")))
    if kind is None:
        return None
    try:
        key = kind.from_jwk(dict(jwk))
    except (jwt.InvalidKeyError, ValueError, TypeError, KeyError):
        return None
    algorithms: tuple[str, ...]
    if isinstance(key, rsa.RSAPublicKey):
        algorithms = RSA_ALGORITHMS if key.key_size >= MIN_RSA_BITS else ()
    elif isinstance(key, ec.EllipticCurvePublicKey):
        algorithms = tuple(filter(None, [EC_ALGORITHMS.get(key.curve.name)]))
    elif isinstance(key, ed25519.Ed25519PublicKey):
        algorithms = ("EdDSA",)
    else:
        return None
    if "alg" in jwk:  # the issuer uses the key for one algorithm only
        algorithms = tuple(a for a in algorithms if a == jwk["alg"])
    return SigningKey(key, algorithms) if algorithms else None


# --- Asking an issuer -----------------------------------------------------------------


def check_url(url: str) -> str:
    """An address that an issuer's documents may be read from."""
    try:
        parts = urlsplit(url)
        usable = parts.scheme == "https" and parts.hostname and parts.port != 0
        usable = usable and parts.username is None and not parts.fragment
    except ValueError:  # brackets or a port that make no sense
        usable = False
    if not usable:
        raise IssuerError("address_not_allowed", "an https:// address without credentials is needed")
    return url


def _egress(exc: EgressError) -> IssuerError:
    refused = exc.code == "destination_not_allowed"
    return IssuerError("address_not_allowed" if refused else "issuer_unreachable", exc.detail or exc.code)


def _json(raw: bytes) -> Any:
    try:
        return parse_json_strict(raw, max_bytes=MAX_DOCUMENT_BYTES, max_depth=16)
    except (ValueError, CanonicalizationError) as exc:
        raise IssuerError("issuer_unreadable", "its answer is not JSON") from exc


def _oauth_error(raw: bytes) -> str | None:
    try:
        said = _json(raw)
    except IssuerError:
        return None
    error = said.get("error") if isinstance(said, dict) else None
    return error if isinstance(error, str) and _ERROR_CODE.fullmatch(error) else None


@dataclass
class _Kept:
    keys: KeySet | None = None
    read_at: float = -math.inf
    asked_at: float = -math.inf


class Issuers:
    """Reads what issuers publish, and keeps their keys for a while (see the module docstring)."""

    def __init__(
        self, client: httpx.AsyncClient, guard: EgressGuard, *, clock: Callable[[], float] = time.monotonic
    ):
        self._client = client
        self._guard = guard
        self._clock = clock
        self._kept: dict[str, _Kept] = {}
        self._asking: dict[str, asyncio.Lock] = {}

    async def keys(self, url: str, key_id: str | None) -> KeySet:
        """The keys published at ``url``. They may still lack ``key_id``; then no key has that id."""
        kept = self._kept.setdefault(url, _Kept())
        if not self._due(kept, key_id):
            return self._usable(kept)
        lock = self._asking.setdefault(url, asyncio.Lock())
        if lock.locked() and self._good(kept) and kept.keys and key_id in kept.keys:
            return kept.keys  # somebody is asking already, and this key was fine a moment ago
        async with lock:
            if self._due(kept, key_id):
                kept.asked_at = self._clock()
                try:
                    kept.keys = key_set(await self.document(url))
                    kept.read_at = self._clock()
                except IssuerError as exc:
                    log.warning("the keys of an issuer could not be read (%s)", exc.code)
        self._make_room(url)
        return self._usable(kept)

    def _due(self, kept: _Kept, key_id: str | None) -> bool:
        now = self._clock()
        if now - kept.asked_at < ASK_AGAIN_SECONDS:
            return False
        unknown = kept.keys is None or (key_id is not None and key_id not in kept.keys)
        return unknown or now - kept.read_at > FRESH_SECONDS

    def _good(self, kept: _Kept) -> bool:
        return kept.keys is not None and self._clock() - kept.read_at <= KEPT_SECONDS

    def _usable(self, kept: _Kept) -> KeySet:
        if kept.keys is None or not self._good(kept):
            raise IssuerError("keys_unavailable")
        return kept.keys

    def _make_room(self, but_not: str) -> None:
        while len(self._kept) > MAX_ISSUERS:
            oldest = min((u for u in self._kept if u != but_not), key=lambda u: self._kept[u].asked_at)
            self._kept.pop(oldest)
            self._asking.pop(oldest, None)

    async def document(self, url: str) -> Any:
        """The JSON document at ``url``."""
        status, raw = await self._ask("GET", url, seconds=ANSWER_SECONDS)
        if status != 200:
            raise IssuerError("issuer_refused", f"it answers {status}")
        return _json(raw)

    async def redeem(
        self, url: str, form: Mapping[str, str], client: tuple[str, str] | None = None
    ) -> dict[str, Any]:
        """What a token endpoint gives for a code (RFC 6749). ``client`` goes into the header: id and secret.

        ``issuer_refused`` means that it is there and does not take the code or the client. Its ``detail`` is
        then one of the codes of RFC 6749, section 5.2, and never a text of the provider's.
        """
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
        if client is not None:
            pair = ":".join(quote_plus(part) for part in client)  # section 2.3.1
            headers["Authorization"] = "Basic " + base64.b64encode(pair.encode()).decode()
        status, raw = await self._ask(
            "POST", url, seconds=REDEEM_SECONDS, headers=headers, content=urlencode(form).encode()
        )
        if status >= 500 or status == 429:
            raise IssuerError("issuer_unreachable", f"it answers {status}")
        if status != 200:
            raise IssuerError("issuer_refused", _oauth_error(raw) or f"it answers {status}")
        said = _json(raw)
        if not isinstance(said, dict):
            raise IssuerError("issuer_unreadable", "its answer is not an object")
        return said

    async def check(self, url: str) -> None:
        """Refuses an address that nothing would be sent to."""
        try:
            async with asyncio.timeout(ANSWER_SECONDS):
                await self._guard.pin(check_url(url))
        except EgressError as exc:
            raise _egress(exc) from exc
        except TimeoutError as exc:
            raise IssuerError("issuer_unreachable", "TimeoutError") from exc

    async def _ask(
        self,
        method: str,
        url: str,
        *,
        seconds: float,
        headers: Mapping[str, str] | None = None,
        content: bytes | None = None,
    ) -> tuple[int, bytes]:
        check_url(url)
        raw = b""
        try:
            async with asyncio.timeout(seconds):  # name resolution and everything else
                target = await self._guard.pin(url)
                async with self._client.stream(
                    method, target.url, content=content, extensions=target.extensions, timeout=seconds,
                    headers={"Accept": "application/json", **(headers or {}), **target.headers()},
                ) as response:  # fmt: skip
                    async for chunk in response.aiter_bytes():
                        raw += chunk
                        if len(raw) > MAX_DOCUMENT_BYTES:
                            raise IssuerError("issuer_unreadable", "its answer is too long")
                    return response.status_code, raw
        except EgressError as exc:
            raise _egress(exc) from exc
        except (httpx.HTTPError, httpx.InvalidURL, TimeoutError, OSError) as exc:
            raise IssuerError("issuer_unreachable", type(exc).__name__) from exc

    async def describe(self, issuer: str) -> dict[str, Any]:
        """What an issuer says of itself (OpenID Connect Discovery), among it where its keys are."""
        said = await self.document(issuer.rstrip("/") + "/.well-known/openid-configuration")
        if not isinstance(said, dict) or not isinstance(said.get("jwks_uri"), str):
            raise IssuerError("issuer_unreadable", "it does not say where its keys are")
        if said.get("issuer") != issuer:  # somebody else's description would bring somebody else's keys
            raise IssuerError("issuer_differs", "it describes itself under another name")
        check_url(said["jwks_uri"])
        return said

    async def aclose(self) -> None:
        await self._client.aclose()
