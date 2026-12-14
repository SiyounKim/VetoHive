"""User-context ("delegation") tokens: who an agent is acting on behalf of.

The customer's *trusted backend* (never the agent and never the LLM) signs a short-lived
HS256 JWT with a per-tenant secret. The agent forwards it in ``X-Honeybee-User-Context``.
Claims:

* ``sub``: end-user subject (required)
* ``roles``: end-user roles, mapped to permissions by the tenant policy (required)
* ``agt``: the agent id this token is issued for. A token for agent A is rejected for agent B
* ``aud``: must be ``"honeybee"``
* ``iat``/``exp``: lifetime at most ``MAX_LIFETIME_SECONDS``
* ``attrs``: optional attribute map for ABAC (department, region, ...)

The agent cannot mint tokens for arbitrary users, which closes the confused-deputy path
(design review W5).
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from typing import Any

import jwt

AUDIENCE = "honeybee"
MAX_LIFETIME_SECONDS = 15 * 60
LEEWAY_SECONDS = 30
MAX_TOKEN_BYTES = 4096


class DelegationError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class DelegatedUser:
    subject: str
    roles: frozenset[str]
    attributes: dict[str, Any] = field(default_factory=dict)
    token_id: str | None = None


def issue_user_context_token(
    secret: str,
    *,
    subject: str,
    roles: list[str],
    agent_id: uuid.UUID,
    ttl_seconds: int = 300,
    attributes: dict[str, Any] | None = None,
    now: float | None = None,
) -> str:
    """Reference issuer (used by SDKs, tests and the demo customer backend)."""
    issued = int(now if now is not None else time.time())
    claims: dict[str, Any] = {
        "sub": subject,
        "roles": roles,
        "agt": str(agent_id),
        "aud": AUDIENCE,
        "iat": issued,
        "exp": issued + min(ttl_seconds, MAX_LIFETIME_SECONDS),
        "jti": uuid.uuid4().hex,
    }
    if attributes:
        claims["attrs"] = attributes
    return jwt.encode(claims, secret, algorithm="HS256")


def verify_user_context_token(
    token: str, *, secret: str, agent_id: uuid.UUID, now: float | None = None
) -> DelegatedUser:
    if len(token) > MAX_TOKEN_BYTES:
        raise DelegationError("token_too_large")
    try:
        claims = jwt.decode(
            token,
            secret,
            algorithms=["HS256"],  # explicit allowlist: no "none", no algorithm confusion
            audience=AUDIENCE,
            leeway=LEEWAY_SECONDS,
            options={"require": ["sub", "exp", "iat", "aud", "agt"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise DelegationError("token_expired") from exc
    except jwt.InvalidTokenError as exc:
        raise DelegationError("token_invalid") from exc

    current = now if now is not None else time.time()
    if claims["exp"] - claims["iat"] > MAX_LIFETIME_SECONDS:
        raise DelegationError("token_lifetime_too_long")
    if claims["iat"] > current + LEEWAY_SECONDS:
        raise DelegationError("token_issued_in_future")
    if claims["agt"] != str(agent_id):
        raise DelegationError("token_agent_mismatch")
    roles = claims.get("roles", [])
    if not isinstance(roles, list) or not all(isinstance(r, str) and len(r) <= 64 for r in roles):
        raise DelegationError("token_roles_invalid")
    subject = claims["sub"]
    if not isinstance(subject, str) or not 0 < len(subject) <= 256:
        raise DelegationError("token_subject_invalid")
    attrs = claims.get("attrs") or {}
    if not isinstance(attrs, dict):
        raise DelegationError("token_attrs_invalid")
    return DelegatedUser(
        subject=subject, roles=frozenset(roles), attributes=attrs, token_id=claims.get("jti")
    )
