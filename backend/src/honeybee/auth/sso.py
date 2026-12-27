"""People sign in at their company's identity provider (OpenID Connect; ADR-0023, RR-7).

The provider's sign-in takes the place of the password and of nothing else. Who may use the console, and what
they may do there, is decided here.

* **The way**: authorization code with PKCE (RFC 7636), a client secret, ``state`` and ``nonce``. What belongs
  to one sign-in travels in an encrypted cookie of the browser that began it. So a callback that somebody
  else began is of no use, and nobody fills the database by beginning sign-ins. Every tenant has a callback
  address of its own: an answer that is meant for one cannot be handed in at another.
* **Who somebody is**: the issuer and the subject of the ID token, which a provider gives to nobody else. An
  e-mail address is not. Addresses change, are given to other people, and some providers pass on what a user
  has typed in. An address connects an account once, and only if the provider says that it has verified the
  address and the tenant has named its domain. Anybody else connects their account themselves, signed in.
* **Roles** can come from a claim of the token (groups, app roles). They are then set at every sign-in, and
  somebody whose groups bring none does not get in, neither here nor with a password. One exception: nobody's
  groups take the role from the last administrator. That sign-in is refused, and the role stays, or a
  mistake in the mapping would leave nobody who could correct it.
* **The second factor**: the provider's counts if the token says so (``amr``) or the administrator does. If
  not, the user's own is asked for. Where the tenant requires one and there is none, the sign-in ends.
* **No other way in**: a tenant can refuse passwords. Only somebody who has come through the provider can
  switch that on, and the operator can always switch it off (``honeybee allow-passwords``).

What a provider answers is verified by :mod:`honeybee.security.issuers`, which the agents' tokens go through
as well.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import re
import uuid
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Any
from urllib.parse import urlencode, urlsplit, urlunsplit

from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from honeybee.auth.credentials import (
    CredentialError,
    own_user,
    require_password,
    revoke_sessions,
    weakened_event,
)
from honeybee.auth.rbac import ALL_ROLES
from honeybee.auth.users import (
    BY_PASSWORD,
    BY_SSO,
    FACTOR_OF_PROVIDER,
    LoginResult,
    UserPrincipal,
    an_admin_is_left,
    current_provider,
    issue_challenge,
    record_failure,
    start_session,
)
from honeybee.db.models import SsoProvider, Tenant, User, UserSession
from honeybee.domain import Severity
from honeybee.events import EventContext, make_event, store
from honeybee.security.crypto import DecryptionError
from honeybee.security.issuers import (
    LEEWAY_SECONDS,
    IssuerError,
    TokenError,
    check_url,
    key_set,
    read,
    verify,
)
from honeybee.security.passwords import verify_password
from honeybee.security.tokens import generate_session_token
from honeybee.services import Services

TRANSACTION_SECONDS = 600
SCOPES = ("openid", "email", "profile")
ACCOUNT_PAGE = "/settings/account"
LOGIN_PAGE = "/login"

# It signs tokens for everybody, not for one company: "Google knows this person" says nothing. The claim says
# whose Workspace the account belongs to.
SHARED_ISSUERS = {"https://accounts.google.com": "hd"}

_ADDRESS = re.compile(r"[^@\s\x00-\x1f\x7f]{1,64}@[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?\.[a-z]{2,63}")
_ERROR_CODE = re.compile(r"[a-z_]{1,64}")
_COOKIE = str.maketrans("+/=", "-_.")  # base64 without what would have to be quoted in a cookie
_SEALED = str.maketrans("-_.", "+/=")
_SEAL = "sso_transaction"


class SsoError(Exception):
    """The sign-in ends here.

    ``code`` is for the person (the console has a text for each); ``reason`` says more, for our own records.
    """

    page = LOGIN_PAGE

    def __init__(self, code: str, reason: str = "") -> None:
        super().__init__(f"{code}: {reason}" if reason else code)
        self.code = code
        self.reason = reason or code


# --- A provider's set-up --------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Endpoints:
    """What a provider says of itself (OpenID Connect Discovery)."""

    authorization: str
    token: str
    jwks: str
    client_authentication: str


async def look_up(services: Services, issuer: str) -> Endpoints:
    """Asks the provider where everything is, and whether we can work with it. Raises ``IssuerError``."""
    said = await services.issuers.describe(check_url(issuer))
    authorization, token = said.get("authorization_endpoint"), said.get("token_endpoint")
    if not isinstance(authorization, str) or not isinstance(token, str):
        raise IssuerError("issuer_unreadable", "it does not say where people sign in")
    check_url(authorization)  # the browser goes there, not we: it may be on the company's own network
    await services.issuers.check(token)
    # Many providers do PKCE without saying so. One that lists its methods without S256 does not.
    methods = said.get("code_challenge_methods_supported")
    if isinstance(methods, list) and "S256" not in methods:
        raise IssuerError("pkce_not_supported", "it does not support PKCE with S256")
    ways = said.get("token_endpoint_auth_methods_supported")
    ways = ways if isinstance(ways, list) else ["client_secret_basic"]
    way = next((w for w in ("client_secret_basic", "client_secret_post") if w in ways), None)
    if way is None:
        raise IssuerError("client_secret_not_supported", "it does not accept a client secret")
    key_set(await services.issuers.document(said["jwks_uri"]))
    return Endpoints(authorization, token, said["jwks_uri"], way)


async def try_client(services: Services, found: Endpoints, client_id: str, secret: str, back: str) -> None:
    """Hands in a code that does not exist. A provider that knows the client says that the code is wrong; one
    that says that the client is wrong would say so to everybody who signs in. Raises ``IssuerError`` then."""
    code = generate_session_token()
    try:
        await _redeem(
            services, found.token, found.client_authentication, client_id, secret,
            code=code, verifier=generate_session_token(), back=back,
        )  # fmt: skip
    except IssuerError as exc:
        if exc.code == "issuer_refused" and exc.detail not in ("invalid_client", "unauthorized_client"):
            return
        if exc.code == "issuer_refused":
            raise IssuerError("client_refused", "it does not take this client id and secret") from exc
        raise


async def _redeem(
    services: Services, endpoint: str, way: str, client_id: str, secret: str, *, code: str, verifier: str,
    back: str,
) -> dict[str, Any]:  # fmt: skip
    form = {"grant_type": "authorization_code", "code": code, "redirect_uri": back, "code_verifier": verifier}
    if way == "client_secret_basic":
        return await services.issuers.redeem(endpoint, form, (client_id, secret))
    return await services.issuers.redeem(endpoint, {**form, "client_id": client_id, "client_secret": secret})


def secret_context(tenant_id: uuid.UUID) -> str:
    return f"sso:{tenant_id}:client_secret"


def redirect_uri(services: Services, slug: str) -> str | None:
    """Where the provider sends people back to. Never taken from a request."""
    origin = services.settings.console_url
    return f"{origin}/v1/auth/sso/{slug}/callback" if origin else None


async def end_sessions(tx: AsyncSession, method: str, *, now: datetime) -> int:
    """Ends all sessions of the tenant that began in one way, and the sign-ins that wait for a code."""
    await tx.execute(
        update(User)
        .where(User.mfa_challenge_method == method)
        .values(mfa_challenge_hash=None, mfa_challenge_expires_at=None, mfa_challenge_method=None)
    )
    ended = await tx.execute(
        update(UserSession)
        .where(UserSession.method == method, UserSession.revoked_at.is_(None))
        .values(revoked_at=now)
        .returning(UserSession.id)
    )
    return len(ended.all())


async def set_passwords_allowed(
    tx: AsyncSession, provider: SsoProvider, allowed: bool, *, by: str, subject: str | None, now: datetime
) -> int:
    """Whether people can also sign in with a password. If not, sessions that began with one end now. Returns
    how many did. The caller writes the audit entry."""
    before = provider.passwords_allowed
    provider.passwords_allowed = allowed
    provider.updated_at, provider.updated_by = now, by
    await tx.flush()  # a sign-in in progress has read the row, and we wait for it here
    if not allowed:
        return await end_sessions(tx, BY_PASSWORD, now=now)
    if not before:
        await weakened_event(
            tx, tenant_id=provider.tenant_id, now=now, subject=subject,
            title="Passwords are accepted again",
            description="People can sign in without the organization's identity provider.",
        )  # fmt: skip
    return 0


# --- What belongs to one sign-in ------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Transaction:
    tenant: str
    issuer: str
    state: str
    nonce: str
    verifier: str
    started: float
    next: str
    # Somebody who is signed in connects their account: who, and in which session.
    user: str | None = None
    session: str | None = None

    def seal(self, services: Services) -> str:
        plain = json.dumps(asdict(self), separators=(",", ":"))
        return services.keyring.encrypt(plain, context=_SEAL).translate(_COOKIE)

    @staticmethod
    def unseal(services: Services, cookie: str) -> Transaction:
        if not cookie or len(cookie) > 4096:
            raise SsoError("expired", "no_transaction")
        try:
            t = Transaction(**json.loads(services.keyring.decrypt(cookie.translate(_SEALED), context=_SEAL)))
        except (DecryptionError, ValueError, TypeError) as exc:
            raise SsoError("expired", "no_transaction") from exc
        if not 0 <= services.clock.now().timestamp() - t.started <= TRANSACTION_SECONDS:
            raise SsoError("expired", "too_late")
        return t


def code_challenge(verifier: str) -> str:
    """RFC 7636, method S256."""
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()


def safe_path(path: str) -> str:
    """A page of the console to go on to, or its start page. Never another site."""
    usable = re.fullmatch(r"/(?![/\\])[A-Za-z0-9_\-./?=&%~+,:]{0,500}", path)
    return path if usable and not path.startswith(("/v1/", LOGIN_PAGE)) else "/"


@dataclass(frozen=True, slots=True)
class Begun:
    url: str
    cookie: str


async def _tenant_id(services: Services, slug: str) -> uuid.UUID | None:
    async with services.db.system_tx() as tx:
        found: uuid.UUID | None = (
            await tx.execute(select(func.hb_auth.resolve_tenant(slug[:63])))
        ).scalar_one_or_none()
    return found


async def begin(
    services: Services, *, tenant_slug: str, next_path: str, link: UserPrincipal | None = None
) -> Begun:
    """Where to send the browser, and what it has to bring back."""
    back = redirect_uri(services, tenant_slug)
    tenant_id = await _tenant_id(services, tenant_slug)
    provider = None
    if tenant_id is not None and back is not None:
        async with services.db.tenant_tx(tenant_id) as tx:
            provider = await current_provider(tx)
    if provider is None or not provider.enabled:
        raise SsoError("unavailable", "not_set_up")
    t = Transaction(
        tenant=str(tenant_id),
        issuer=provider.issuer,
        state=generate_session_token(),
        nonce=generate_session_token(),
        verifier=generate_session_token(),
        started=services.clock.now().timestamp(),
        next=safe_path(next_path),
        user=str(link.user_id) if link else None,
        session=str(link.session_id) if link else None,
    )
    asked = {
        "response_type": "code",
        "client_id": provider.client_id,
        "redirect_uri": back,
        "scope": " ".join(dict.fromkeys([*SCOPES, *provider.scopes])),
        "state": t.state,
        "nonce": t.nonce,
        "code_challenge": code_challenge(t.verifier),
        "code_challenge_method": "S256",
    }
    parts = urlsplit(provider.authorization_endpoint)
    query = "&".join(filter(None, [parts.query, urlencode(asked)]))
    return Begun(urlunsplit((*parts[:3], query, "")), t.seal(services))


async def begin_connecting(
    services: Services, principal: UserPrincipal, *, password: str, ip: str | None
) -> Begun:
    """A signed-in user connects their account with the one that they have at the provider. It takes their
    password: whoever finds a session open must not add a way in of their own."""
    now = services.clock.now()
    async with services.db.tenant_tx(principal.tenant_id) as tx:
        user = await own_user(tx, principal)
        require_password(user)
        slug = (await tx.execute(select(Tenant.slug).where(Tenant.id == principal.tenant_id))).scalar_one()
        locked = user.locked_until is not None and user.locked_until > now
        verified = not locked and verify_password(user.password_hash, password)
        if not verified:
            await record_failure(services, tx, user, now=now, ip=ip, locked=locked, action="auth.sso.connect")
    if not verified:  # the failure was committed above
        raise CredentialError(
            403, "reauthentication_failed", "Wrong password, or the account is temporarily locked"
        )
    return await begin(services, tenant_slug=slug, next_path=ACCOUNT_PAGE, link=principal)


# --- The answer -----------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Finished:
    next: str
    login: LoginResult | None = None
    challenge: str | None = None  # the user's own second factor is still missing
    connected: bool = False


async def finish(
    services: Services,
    *,
    tenant_slug: str,
    cookie: str,
    answer: Mapping[str, str],
    ip: str | None,
    user_agent: str | None,
) -> Finished:
    """The provider has sent the browser back. Raises ``SsoError``, and has recorded why if the tenant should
    know."""
    try:
        t = Transaction.unseal(services, cookie)
        tenant_id = await _tenant_id(services, tenant_slug)
        if tenant_id is None or str(tenant_id) != t.tenant:
            raise SsoError("expired", "another_tenant")
        if not hmac.compare_digest(t.state.encode(), answer.get("state", "").encode()):
            raise SsoError("expired", "state")
        async with services.db.tenant_tx(tenant_id) as tx:
            provider = await current_provider(tx)
        back = redirect_uri(services, tenant_slug)
        if provider is None or not provider.enabled or provider.issuer != t.issuer or back is None:
            raise SsoError("expired", "provider_changed")
    except SsoError:  # nothing says that anybody has been at the provider
        services.metrics.auth_failures.labels("user_sso").inc()
        raise
    who: dict[str, Any] = {}
    try:
        who = await _verified_claims(services, provider, t, answer, back=back)
        return await _let_in(services, provider, t, who, ip=ip, user_agent=user_agent)
    except SsoError as exc:
        if t.user is not None:
            exc.page = ACCOUNT_PAGE
        await _record_refusal(services, provider, exc, who, ip=ip)
        raise


async def _verified_claims(
    services: Services, provider: SsoProvider, t: Transaction, answer: Mapping[str, str], *, back: str
) -> dict[str, Any]:
    """Exchanges the code for an ID token and returns what it says, once everything about it is right."""
    if "error" in answer:
        error = answer["error"]
        raise SsoError("refused", error if _ERROR_CODE.fullmatch(error) else "unreadable")
    if answer.get("iss", provider.issuer) != provider.issuer:  # RFC 9207
        raise SsoError("rejected", "issuer")
    code = answer.get("code", "")
    if not 0 < len(code) <= 4096:
        raise SsoError("rejected", "no_code")
    secret = services.keyring.decrypt(provider.client_secret_enc, context=secret_context(provider.tenant_id))
    try:
        given = await _redeem(
            services, provider.token_endpoint, provider.client_authentication, provider.client_id, secret,
            code=code, verifier=t.verifier, back=back,
        )  # fmt: skip
        token = given.get("id_token")
        if not isinstance(token, str):
            raise SsoError("rejected", "no_id_token")
        keys = await services.issuers.keys(provider.jwks_url, read(token).key_id)
        claims = verify(
            token, keys, issuer=provider.issuer, audience=provider.client_id,
            now=services.clock.now().timestamp(), max_lifetime_seconds=math.inf,
        )  # fmt: skip
        check_id_token(claims, client_id=provider.client_id, nonce=t.nonce, started=t.started)
    except IssuerError as exc:
        if exc.code == "issuer_refused":  # it is there, and does not take the code or our secret
            raise SsoError("rejected", exc.detail) from exc
        raise SsoError("unavailable", exc.code) from exc
    except TokenError as exc:
        raise SsoError("rejected", exc.code) from exc
    for name, value in provider.required_claims.items():
        if claims.get(name) != value:
            raise SsoError("no_account", "required_claim")
    return claims


def check_id_token(claims: Mapping[str, Any], *, client_id: str, nonce: str, started: float) -> None:
    """What an ID token has to say besides what every token of an issuer has to (OpenID Connect Core,
    section 3.1.3.7): that it was made for this sign-in and for nobody else."""
    said = claims.get("nonce")
    if not isinstance(said, str) or not hmac.compare_digest(said.encode(), nonce.encode()):
        raise TokenError("nonce")
    several = isinstance(claims["aud"], list) and len(claims["aud"]) > 1
    if claims.get("azp", None if several else client_id) != client_id:
        raise TokenError("authorized_party")
    if claims["iat"] < started - LEEWAY_SECONDS:
        raise TokenError("stale")


# --- Who it is here -------------------------------------------------------------------


def roles_from(provider: SsoProvider, claims: Mapping[str, Any]) -> list[str] | None:
    """The roles that the provider's claim brings. None if roles are given here and not there."""
    if provider.role_claim is None:
        return None
    said = claims.get(provider.role_claim)
    values = [said] if isinstance(said, str) else said if isinstance(said, list) else []
    brought = {role for v in values if isinstance(v, str) for role in provider.roles.get(v, ())}
    return sorted(brought & ALL_ROLES)


def address(claims: Mapping[str, Any]) -> str | None:
    """What to call the account. Only the first of these can ever be a verified address."""
    for name in ("email", "preferred_username"):
        value = claims.get(name)
        if isinstance(value, str) and len(value) <= 320 and _ADDRESS.fullmatch(value.strip().lower()):
            return value.strip().lower()
    return None


def verified_address(provider: SsoProvider, claims: Mapping[str, Any]) -> bool:
    """Whether the provider vouches for ``email``, in a domain that the tenant has named."""
    email = claims.get("email")
    if claims.get("email_verified") is not True or not isinstance(email, str):
        return False
    return email.strip().lower().rpartition("@")[2] in provider.email_domains


def second_factor(provider: SsoProvider, claims: Mapping[str, Any]) -> bool:
    methods = claims.get("amr")  # RFC 8176
    return provider.asks_second_factor or (isinstance(methods, list) and "mfa" in methods)


async def _let_in(
    services: Services,
    provider: SsoProvider,
    t: Transaction,
    claims: dict[str, Any],
    *,
    ip: str | None,
    user_agent: str | None,
) -> Finished:
    now = services.clock.now()
    refusal: SsoError | None = None
    try:
        async with services.db.tenant_tx(provider.tenant_id) as tx:
            tenant = await tx.get(Tenant, provider.tenant_id)
            assert tenant is not None
            linked = await _linked_user(tx, provider, claims["sub"])
            if t.user is not None:
                await _connect(services, tx, provider, t, claims, linked, now=now)
                return Finished(t.next, connected=True)
            roles = roles_from(provider, claims)
            user = linked or await _first_time(services, tx, provider, claims, roles, now=now)
            if user.status != "active":
                raise SsoError("disabled")
            if roles is not None and roles != sorted(user.roles):
                await _set_roles(services, tx, user, roles, now=now)
            asked = second_factor(provider, claims)
            if roles is not None and not roles:
                refusal = SsoError("no_role")  # what was taken away stays away
            elif not asked and user.totp_enabled_at is not None:
                challenge = await issue_challenge(services, tx, user, method=BY_SSO, now=now, ip=ip)
                return Finished(t.next, challenge=challenge.challenge)
            elif not asked and tenant.mfa_required:
                refusal = SsoError("second_factor")
            else:
                result = await start_session(
                    services, tx, user, provider=provider, mfa_required=tenant.mfa_required, method=BY_SSO,
                    factor=FACTOR_OF_PROVIDER if asked else None, now=now, ip=ip, user_agent=user_agent,
                )  # fmt: skip
                return Finished(t.next, login=result)
    except IntegrityError as exc:  # the same person, twice at the same moment
        raise SsoError("expired", "at_the_same_time") from exc
    assert refusal is not None
    raise refusal


async def _linked_user(tx: AsyncSession, provider: SsoProvider, subject: str) -> User | None:
    return (
        await tx.execute(
            select(User)
            .where(User.sso_issuer == provider.issuer, User.sso_subject == subject)
            .with_for_update()
        )
    ).scalar_one_or_none()


async def _first_time(
    services: Services,
    tx: AsyncSession,
    provider: SsoProvider,
    claims: Mapping[str, Any],
    roles: list[str] | None,
    *,
    now: datetime,
) -> User:
    """Nobody here has this identity yet: somebody whose account it is, somebody new, or nobody of ours."""
    email = address(claims)
    same = None
    if email is not None:
        same = (
            await tx.execute(select(User).where(User.email == email).with_for_update())
        ).scalar_one_or_none()
    if same is not None:
        if same.sso_issuer == provider.issuer:
            # The account belongs to another subject. The address has been given to somebody else.
            raise SsoError("account_exists", "address_of_another_account")
        if email != str(claims.get("email", "")).strip().lower() or not verified_address(provider, claims):
            raise SsoError("account_exists", "address_not_verified")
        await _link(services, tx, provider, same, str(claims["sub"]), how="verified_address", now=now)
        return same
    if not provider.create_users or not roles:
        raise SsoError("no_role" if provider.create_users else "no_account")
    if email is None:
        raise SsoError("no_account", "no_address")
    name = claims.get("name")
    user = User(
        id=uuid.uuid4(),
        tenant_id=provider.tenant_id,
        email=email,
        display_name=(name if isinstance(name, str) and name.strip() else email).strip()[:200],
        password_hash=None,
        password_change_required=False,
        roles=roles,
        status="active",
        failed_login_count=0,
        sso_issuer=provider.issuer,
        sso_subject=claims["sub"],
    )
    tx.add(user)
    await tx.flush()
    await _audit(services, tx, "user.create", user,
                 {"email": email, "roles": roles, "issuer": provider.issuer}, now=now)  # fmt: skip
    return user


async def _connect(
    services: Services,
    tx: AsyncSession,
    provider: SsoProvider,
    t: Transaction,
    claims: Mapping[str, Any],
    linked: User | None,
    *,
    now: datetime,
) -> None:
    session = await tx.get(UserSession, uuid.UUID(str(t.session)))
    user = await tx.get(User, uuid.UUID(str(t.user)), with_for_update=True)
    if session is None or user is None or session.user_id != user.id:
        raise SsoError("expired", "session_ended")
    if session.revoked_at is not None or session.expires_at <= now or user.status != "active":
        raise SsoError("expired", "session_ended")
    if linked is not None and linked.id != user.id:
        raise SsoError("account_exists", "connected_to_another_account")
    await _link(services, tx, provider, user, str(claims["sub"]), how="by_the_user", now=now)


async def _link(
    services: Services, tx: AsyncSession, provider: SsoProvider, user: User, subject: str, *, how: str,
    now: datetime,
) -> None:  # fmt: skip
    before = user.sso_subject
    user.sso_issuer, user.sso_subject = provider.issuer, subject
    details = {"issuer": provider.issuer, "how": how, "instead_of_another": before is not None}
    await _audit(services, tx, "user.sso.connect", user, details, now=now)


async def _set_roles(
    services: Services, tx: AsyncSession, user: User, roles: list[str], *, now: datetime
) -> None:
    before = sorted(user.roles)
    user.roles = roles
    ended = 0 if roles else await revoke_sessions(tx, user.id, now=now)
    details = {"roles": [before, roles], "by": "identity provider", "sessions_revoked": ended}
    await _audit(services, tx, "user.update", user, details, now=now)
    if not await an_admin_is_left(tx):
        raise SsoError("last_admin")  # and nothing of this has happened


async def _audit(
    services: Services, tx: AsyncSession, action: str, user: User, details: dict[str, Any], *, now: datetime
) -> None:
    await services.audit.append(
        tx,
        tenant_id=user.tenant_id,
        actor_type="system",
        actor_id="system:sso",
        action=action,
        target_type="user",
        target_id=str(user.id),
        occurred_at=now,
        details=details,
    )


# --- Records --------------------------------------------------------------------------

_TOLD = {  # what the tenant's events call it, and how serious it is
    "rejected": (Severity.MEDIUM, "The identity provider's answer could not be verified"),
    "account_exists": (Severity.MEDIUM, "A sign-in with the address of another account"),
    "last_admin": (Severity.MEDIUM, "The identity provider does not give the last administrator that role"),
    "disabled": (Severity.LOW, "A disabled user signed in at the identity provider"),
    "no_account": (Severity.LOW, "Somebody without an account signed in at the identity provider"),
    "no_role": (Severity.LOW, "Somebody without a role signed in at the identity provider"),
    "second_factor": (Severity.LOW, "A sign-in without the second factor that the organization requires"),
}


async def _record_refusal(
    services: Services, provider: SsoProvider, error: SsoError, claims: Mapping[str, Any], *, ip: str | None
) -> None:
    kind = "user_issuer_unavailable" if error.code == "unavailable" else "user_sso"
    services.metrics.auth_failures.labels(kind).inc()
    if error.code not in _TOLD:
        return
    severity, title = _TOLD[error.code]
    who = address(claims) if claims else None
    ctx = EventContext(tenant_id=provider.tenant_id, occurred_at=services.clock.now(), user_subject=who)
    event = make_event(
        ctx, event_type="authentication", category="authentication_failure", severity=severity, title=title,
        evidence={"issuer": provider.issuer, "reason": error.reason, "subject": claims.get("sub"), "ip": ip},
        action_taken="rejected",
    )  # fmt: skip
    async with services.db.tenant_tx(provider.tenant_id) as tx:
        await store(tx, [event])
