"""A stand-in for whoever signs the tokens of agents and people: a Kubernetes cluster, a cloud, a company's
identity provider. It has keys of its own, publishes them, and can be changed, slowed down or switched off.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from collections.abc import Awaitable, Callable
from functools import lru_cache
from typing import Any
from urllib.parse import parse_qs, unquote_plus, urlsplit

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from jwt.algorithms import ECAlgorithm, OKPAlgorithm, RSAAlgorithm

from honeybee.egress import EgressGuard
from honeybee.security.issuers import Issuers

PrivateKey = rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey | ed25519.Ed25519PrivateKey
CURVES: dict[str, ec.EllipticCurve] = {
    "ES256": ec.SECP256R1(),
    "ES384": ec.SECP384R1(),
    "ES512": ec.SECP521R1(),
}


@lru_cache(maxsize=64)
def private_key(name: str, algorithm: str = "ES256", bits: int = 2048) -> PrivateKey:
    """A key of its own for every name: making an RSA key takes a while."""
    if algorithm in CURVES:
        return ec.generate_private_key(CURVES[algorithm])
    if algorithm == "EdDSA":
        return ed25519.Ed25519PrivateKey.generate()
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def public_jwk(key: PrivateKey, **more: Any) -> dict[str, Any]:
    kind: Any = (
        RSAAlgorithm if isinstance(key, rsa.RSAPrivateKey)
        else ECAlgorithm if isinstance(key, ec.EllipticCurvePrivateKey)
        else OKPAlgorithm
    )  # fmt: skip
    return {k: v for k, v in kind.to_jwk(key.public_key(), as_dict=True).items() if k != "key_ops"} | more


def encoded(value: Any) -> str:
    raw = value if isinstance(value, bytes) else json.dumps(value).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def by_hand(header: Any, claims: Any, signature: bytes = b"") -> str:
    """A token as no library would write it."""
    return ".".join((encoded(header), encoded(claims), encoded(signature)))


def signed_with_a_secret(header: dict[str, Any], claims: dict[str, Any], secret: bytes) -> str:
    unsigned = f"{encoded(header)}.{encoded(claims)}"
    return f"{unsigned}.{encoded(hmac.new(secret, unsigned.encode(), hashlib.sha256).digest())}"


class StandInIssuer:
    def __init__(self, url: str = "https://platform.example", *, algorithm: str = "ES256") -> None:
        self.url = url
        self.algorithm = algorithm
        self.key_id = "key-1"
        self.published = {self.key_id: self.key(self.key_id)}
        self.requests: list[str] = []
        self.says: dict[str, Any] = {"issuer": url, "jwks_uri": f"{url}/keys"}
        # What it answers instead: a status, or an exception that the connection ends with.
        self.trouble: int | Exception | None = None
        self.before_it_answers: Callable[[], Awaitable[None]] | None = None

    def key(self, key_id: str) -> PrivateKey:
        return private_key(f"{self.url} {key_id}", self.algorithm)

    def change_key(self, key_id: str) -> None:
        """From now on it signs with another key, and publishes only that."""
        self.key_id = key_id
        self.published = {key_id: self.key(key_id)}

    def jwks(self) -> dict[str, Any]:
        return {"keys": [public_jwk(key, kid=kid, use="sig") for kid, key in self.published.items()]}

    def token(self, now: float, *, key: PrivateKey | None = None, minutes: float = 10, **claims: Any) -> str:
        """Signed with its key, or with another one that only claims to be. A claim that is None is left out."""
        said = {"iss": self.url, "iat": int(now), "exp": int(now + minutes * 60), **claims}
        return jwt.encode(
            {name: value for name, value in said.items() if value is not None},
            key or self.key(self.key_id),
            algorithm=self.algorithm,
            headers={"kid": self.key_id},
        )

    async def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request.url.path)
        if self.before_it_answers is not None:
            await self.before_it_answers()
        if isinstance(self.trouble, Exception):
            raise self.trouble
        if self.trouble is not None:
            return httpx.Response(self.trouble)
        if request.url.path == "/.well-known/openid-configuration":
            return httpx.Response(200, json=self.says)
        if request.url.path == "/keys":
            return httpx.Response(200, json=self.jwks())
        return await self.answer(request) or httpx.Response(404)

    async def answer(self, request: httpx.Request) -> httpx.Response | None:
        """For those that offer more than their keys."""
        return None

    def reader(self, clock: Callable[[], float] | None = None) -> Issuers:
        """What the gateway asks it with. Its name leads to a public address; nothing is ever sent there."""

        async def resolve(host: str) -> list[str]:
            return ["10.1.2.3"] if host.endswith(".internal") else ["93.184.216.34"]

        client = httpx.AsyncClient(transport=httpx.MockTransport(self.handler))
        more: dict[str, Any] = {} if clock is None else {"clock": clock}
        return Issuers(client, EgressGuard(resolver=resolve), **more)


class StandInProvider(StandInIssuer):
    """A company's identity provider: people sign in there, and it hands out a code that is good once."""

    def __init__(
        self, clock: Callable[[], float], url: str = "https://login.acme.example", *,
        client_id: str = "honeybee console", client_secret: str = "s3cret/+:&=%",  # noqa: S107
    ) -> None:  # fmt: skip
        super().__init__(url, algorithm="RS256")
        self.clock = clock
        self.client_id, self.client_secret = client_id, client_secret
        self.says |= {
            "authorization_endpoint": f"{url}/authorize",
            "token_endpoint": f"{url}/token",
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["private_key_jwt", "client_secret_basic"],
        }
        self.codes: dict[str, dict[str, Any]] = {}  # and what was asked for with each
        self.codes_given = 0
        # What the next ID tokens say apart from the truth (None: nothing), or what comes instead of them.
        self.lies: dict[str, Any] = {}
        self.instead: httpx.Response | None = None
        self.signing_key: PrivateKey | None = None

    def sign_in(self, url: str, **person: Any) -> dict[str, str]:
        """Somebody follows the link to the provider and signs in. What their browser brings back."""
        parts = urlsplit(url)
        assert f"{parts.scheme}://{parts.netloc}{parts.path}" == self.says["authorization_endpoint"]
        asked = {name: value for name, [value] in parse_qs(parts.query, strict_parsing=True).items()}
        assert (asked["response_type"], asked["client_id"]) == ("code", self.client_id)
        assert asked["code_challenge_method"] == "S256"
        self.codes_given += 1
        code = f"code-{self.codes_given}"
        self.codes[code] = {**asked, "person": person}
        return {"code": code, "state": asked["state"]}

    async def answer(self, request: httpx.Request) -> httpx.Response | None:
        if request.url.path != "/token" or request.method != "POST":
            return None
        form = {name: value for name, [value] in parse_qs(request.content.decode()).items()}
        if not self._knows(request, form):
            return httpx.Response(401, json={"error": "invalid_client", "error_description": "<b>no</b>"})
        asked = self.codes.pop(form.get("code", ""), None)
        proof = hashlib.sha256(form.get("code_verifier", "").encode()).digest()
        if asked is None or form.get("redirect_uri") != asked["redirect_uri"] or (
            encoded(proof) != asked["code_challenge"]
        ):  # fmt: skip
            return httpx.Response(400, json={"error": "invalid_grant"})
        if self.instead is not None:
            return self.instead
        claims = {"aud": self.client_id, "nonce": asked["nonce"], **asked["person"], **self.lies}
        token = self.token(self.clock(), key=self.signing_key, **claims)
        return httpx.Response(200, json={"access_token": "unused", "token_type": "Bearer", "id_token": token})

    def _knows(self, request: httpx.Request, form: dict[str, str]) -> bool:
        scheme, _, pair = request.headers.get("authorization", "").partition(" ")
        if scheme == "Basic":
            client_id, _, secret = base64.b64decode(pair).decode().partition(":")
            shown = (unquote_plus(client_id), unquote_plus(secret))
        else:
            shown = (form.get("client_id", ""), form.get("client_secret", ""))
        return shown == (self.client_id, self.client_secret)
