"""What Acme's agents run on, as far as the demo needs it: something that gives each workload a token of its
own. A Kubernetes cluster does this for service accounts, clouds do it for their machines and functions, and
SPIRE does it for workloads anywhere.

The scenario plays this platform, too: the seed makes its key, tells Honeybee the public half, and leaves the
private half in the credentials file. A real platform keeps that key to itself.
"""

from __future__ import annotations

from typing import Any

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    load_pem_private_key,
)
from jwt.algorithms import OKPAlgorithm

ISSUER = "https://cluster.acme-retail.example"
KEY_ID = "cluster-1"
SUBJECT = "system:serviceaccount:support:support-bot"
# The name in the client certificate that support-bot's bound key goes with (deploy/gen-secrets.sh).
CERTIFICATE_NAME = "uri:spiffe://acme-retail.example/agents/support-bot"


def new_key() -> str:
    return (
        Ed25519PrivateKey.generate().private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode()
    )


def _private(key: str) -> Ed25519PrivateKey:
    loaded = load_pem_private_key(key.encode(), password=None)
    assert isinstance(loaded, Ed25519PrivateKey)
    return loaded


def public_keys(key: str) -> dict[str, Any]:
    """What the platform publishes (a JSON Web Key Set)."""
    jwk = OKPAlgorithm.to_jwk(_private(key).public_key(), as_dict=True)
    return {"keys": [{**{k: v for k, v in jwk.items() if k != "key_ops"}, "kid": KEY_ID, "use": "sig"}]}


def token(key: str, audience: str, now: float, *, subject: str = SUBJECT, minutes: int = 10) -> str:
    claims = {"iss": ISSUER, "sub": subject, "aud": audience, "iat": int(now), "exp": int(now) + minutes * 60}
    return jwt.encode(claims, _private(key), algorithm="EdDSA", headers={"kid": KEY_ID})
