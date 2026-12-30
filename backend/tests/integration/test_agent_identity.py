"""Agents that sign in with the tokens of their platform, and credentials that are bound to a certificate
(RR-30, ADR-0022; T01, T121)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy import select

from honeybee.app import create_app
from honeybee.clock import FixedClock
from honeybee.db.models import ToolCall
from honeybee.metrics import Metrics
from honeybee.services import Services
from tests.integration.conftest import (
    ADMIN_PASSWORD,
    AgentInfo,
    Session,
    TenantInfo,
    call,
    create_agent,
    login,
    role_session,
    standard_setup,
)
from tests.integration.processes import gateway_process
from tests.issuer_helpers import StandInIssuer, by_hand, private_key, signed_with_a_secret
from tests.tls_helpers import (
    ClientCa,
    ClientCertificateFiles,
    client_context,
    make_pki,
    with_client_certificate,
)

pytestmark = pytest.mark.db

SUBJECT = "system:serviceaccount:shop:support-agent"
SPIFFE = "spiffe://shop.example/agents/support"
TOOLS = "/v1/gateway/tools"


@pytest.fixture
def platform(services: Services) -> StandInIssuer:
    """What the agents run on: it gives every workload a token of its own."""
    issuer = StandInIssuer()
    services.issuers = issuer.reader(lambda: services.clock.now().timestamp())
    return issuer


async def trust(admin: Session, platform: StandInIssuer, **more: Any) -> dict[str, Any]:
    body = {"name": "cluster", "issuer": platform.url, **more}
    return dict(await admin.ok("post", "/v1/admin/identity-issuers", body))


async def register(admin: Session, agent: AgentInfo, issuer: dict[str, Any], **more: Any) -> dict[str, Any]:
    body = {"issuer_id": issuer["id"], "subject": SUBJECT, "name": "support pods", **more}
    return dict(await admin.ok("post", f"/v1/admin/agents/{agent.id}/workloads", body))


def bearer(credential: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {credential}"}


async def refused(client: httpx.AsyncClient, credential: str) -> bool:
    r = await client.get(TOOLS, headers=bearer(credential))
    assert r.status_code in (200, 401), r.text
    assert r.status_code == 200 or r.json()["error"]["code"] == "unauthorized"  # and nobody is told why
    return r.status_code == 401


async def failures(admin: Session) -> list[dict[str, Any]]:
    return list((await admin.ok("get", "/v1/admin/events?category=authentication_failure"))["events"])


def counted(metrics: Metrics, kind: str) -> float:
    return metrics.auth_failures.labels(kind)._value.get()


# --- Signing in with the platform's token ---------------------------------------------


async def test_an_agent_signs_in_with_its_platforms_token_and_stores_nothing(
    client: httpx.AsyncClient, admin: Session, services: Services, tenant: TenantInfo, clock: FixedClock,
    platform: StandInIssuer,
) -> None:  # fmt: skip
    await standard_setup(admin)
    agent = await create_agent(admin, ["support"])
    known = await admin.ok("get", "/v1/admin/identity-issuers")
    assert known == {"audience": f"honeybee/{tenant.slug}", "issuers": []}
    issuer = await trust(admin, platform)
    assert (issuer["jwks_url"], issuer["enabled"]) == ("https://platform.example/keys", True)
    workload = await register(admin, agent, issuer)
    assert workload["workload_id"].startswith("wl_")
    assert workload["scopes"] == ["gateway:call", "gateway:read"]  # as for a key

    token = platform.token(clock.now().timestamp(), sub=SUBJECT, aud=known["audience"])
    with_token = AgentInfo(agent.id, agent.slug, token)
    done = await call(client, with_token, "crm.get_customer", {"customer_id": "c-1"})
    assert done.json()["status"] == "executed", done.text
    denied = await call(client, with_token, "payments.refund", {"payment_id": "p-1", "amount": 5})
    assert denied.json()["decision"] == "deny"  # who the agent is does not say what it may do

    async with services.db.tenant_tx(tenant.id) as tx:
        rows = (await tx.execute(select(ToolCall))).scalars().all()
    assert {(str(r.agent_id), r.api_key_id) for r in rows} == {(agent.id, workload["workload_id"])}
    detail = await admin.ok("get", f"/v1/admin/agents/{agent.id}")
    assert detail["workloads"][0] | {"last_used_at": None} == workload
    assert detail["workloads"][0]["last_used_at"] == clock.now().isoformat()
    [listed] = (await admin.ok("get", "/v1/admin/identity-issuers"))["issuers"]
    assert (listed["workloads"], listed["name"]) == (1, "cluster")
    assert len(platform.requests) == 3  # its description, its keys, and its keys again for the first token


async def test_a_token_is_worth_nothing_at_another_company(
    client: httpx.AsyncClient, admin: Session, stranger: Session, tenant: TenantInfo, clock: FixedClock,
    platform: StandInIssuer,
) -> None:  # fmt: skip
    """Two companies on one cluster, and a subject that both have registered."""
    now = clock.now().timestamp()
    ours, theirs = await create_agent(admin, ["support"]), await create_agent(stranger, ["support"])
    our_issuer, their_issuer = await trust(admin, platform), await trust(stranger, platform)
    await register(admin, ours, our_issuer)
    audience = (await stranger.ok("get", "/v1/admin/identity-issuers"))["audience"]
    assert await refused(client, platform.token(now, sub=SUBJECT, aud=audience))  # not registered there
    await register(stranger, theirs, their_issuer)
    assert not await refused(client, platform.token(now, sub=SUBJECT, aud=audience))
    assert not await refused(client, platform.token(now, sub=SUBJECT, aud=f"honeybee/{tenant.slug}"))

    # A token that is meant for something else, or for both at once.
    for aud in ("https://kubernetes.default.svc", "honeybee", "honeybee/", f"honeybee/{tenant.slug}/",
                f"honeybee/{tenant.slug.upper()}", "honeybee/no-such-company", f"other/{tenant.slug}",
                [audience, f"honeybee/{tenant.slug}"], [], None, 7):  # fmt: skip
        assert await refused(client, platform.token(now, sub=SUBJECT, aud=aud)), aud

    # Neither company can use, see or change what the other has.
    r = await stranger.post(
        f"/v1/admin/agents/{theirs.id}/workloads", {"issuer_id": our_issuer["id"], "subject": "s"}
    )
    assert r.status_code == 404
    r = await stranger.post(
        f"/v1/admin/agents/{ours.id}/workloads", {"issuer_id": their_issuer["id"], "subject": "s"}
    )
    assert r.status_code == 404
    r = await stranger.patch(f"/v1/admin/identity-issuers/{our_issuer['id']}", {"enabled": False})
    assert r.status_code == 404
    assert len((await stranger.ok("get", "/v1/admin/identity-issuers"))["issuers"]) == 1


async def test_a_forged_token_opens_nothing_and_leaves_a_trace(
    client: httpx.AsyncClient, admin: Session, tenant: TenantInfo, clock: FixedClock, platform: StandInIssuer
) -> None:
    agent = await create_agent(admin, ["support"])
    workload = await register(admin, agent, await trust(admin, platform))
    now, meant = clock.now().timestamp(), {"sub": SUBJECT, "aud": f"honeybee/{tenant.slug}"}
    claims = {"iss": platform.url, "iat": now, "exp": now + 60, **meant}
    assert await refused(client, platform.token(now, key=private_key("a thief"), **meant))
    assert await refused(client, by_hand({"alg": "none", "kid": "key-1"}, claims))
    assert await refused(client, signed_with_a_secret({"alg": "HS256", "kid": "key-1"}, claims, b"secret"))
    assert await refused(
        client, platform.token(now, minutes=61 + 1, **meant)
    )  # good for longer than we allow
    assert not await refused(client, platform.token(now, **meant))

    seen = {e["title"]: e for e in await failures(admin)}
    assert set(seen) == {f"Workload token not accepted ({c})" for c in ("signature", "algorithm", "lifetime")}
    for event in seen.values():
        assert (event["severity"], event["agent_id"], event["action_taken"]) == (
            "medium",
            agent.id,
            "rejected",
        )
        evidence = event["evidence"]
        assert (evidence["key_id"], evidence["subject"]) == (workload["workload_id"], SUBJECT)
        assert evidence["issuer"] == platform.url


async def test_a_token_ends_and_so_does_a_registration(
    client: httpx.AsyncClient, admin: Session, tenant: TenantInfo, clock: FixedClock, platform: StandInIssuer
) -> None:
    agent = await create_agent(admin, ["support"])
    issuer = await trust(admin, platform)
    workload = await register(admin, agent, issuer)

    def token() -> str:
        return platform.token(clock.now().timestamp(), sub=SUBJECT, aud=f"honeybee/{tenant.slug}")

    old = token()
    assert not await refused(client, old)
    clock.advance(minutes=12)
    assert await refused(client, old)
    assert not await refused(client, token())

    # Switched off: every agent of this issuer is out at once, also with tokens that are still good.
    await admin.ok("patch", f"/v1/admin/identity-issuers/{issuer['id']}", {"enabled": False})
    assert await refused(client, token())
    detail = await admin.ok("get", f"/v1/admin/agents/{agent.id}")
    assert detail["workloads"][0]["state"] == "issuer_off"
    await admin.ok("patch", f"/v1/admin/identity-issuers/{issuer['id']}", {"enabled": True})
    assert not await refused(client, token())

    revoke = f"/v1/admin/agents/{agent.id}/workloads/{workload['workload_id']}/revoke"
    assert (await admin.ok("post", revoke))["state"] == "revoked"
    assert await refused(client, token())
    titles = {e["title"]: e["severity"] for e in await failures(admin)}
    assert titles == {
        "Workload token not accepted (expired)": "low",
        "Workload token of an issuer that is switched off": "low",
        "Revoked workload identity used": "medium",
    }
    # Then the same workload can be registered for another agent. As long as it is one, it is no other.
    other = await create_agent(admin, ["support"])
    moved = await register(admin, other, issuer)
    assert not await refused(client, token())
    r = await admin.post(
        f"/v1/admin/agents/{agent.id}/workloads", {"issuer_id": issuer["id"], "subject": SUBJECT}
    )
    assert (r.status_code, r.json()["error"]["code"]) == (409, "conflict")
    assert await admin.ok("post", revoke)  # the old one stays revoked, and that does not touch the new one
    assert not await refused(client, token())
    assert moved["workload_id"] != workload["workload_id"]


async def test_a_workload_that_nobody_registered_is_named_to_the_administrator(
    client: httpx.AsyncClient, admin: Session, tenant: TenantInfo, services: Services, clock: FixedClock,
    platform: StandInIssuer,
) -> None:  # fmt: skip
    """The usual first try. The event has what has to be registered."""
    await trust(admin, platform)
    now, aud = clock.now().timestamp(), f"honeybee/{tenant.slug}"
    assert await refused(client, platform.token(now, sub="system:serviceaccount:shop:new", aud=aud))
    [event] = await failures(admin)
    assert (event["title"], event["severity"]) == (
        "Genuine token of a workload that is registered for no agent", "low"
    )  # fmt: skip
    assert event["evidence"]["subject"] == "system:serviceaccount:shop:new"
    # Of an issuer that this company does not know there is only a number: anybody can make such tokens.
    before = counted(services.metrics, "agent_unknown")
    assert await refused(client, StandInIssuer("https://elsewhere.example").token(now, sub="s", aud=aud))
    assert counted(services.metrics, "agent_unknown") == before + 1
    assert len(await failures(admin)) == 1


async def test_when_an_issuer_is_away_its_agents_are_told_to_come_back(
    client: httpx.AsyncClient, admin: Session, services: Services, tenant: TenantInfo, clock: FixedClock,
    platform: StandInIssuer,
) -> None:  # fmt: skip
    """Not a 401: the agent's credential may be fine, and nothing about it has to be changed."""
    agent = await create_agent(admin, ["support"])
    await register(admin, agent, await trust(admin, platform))

    def headers() -> dict[str, str]:
        return bearer(platform.token(clock.now().timestamp(), sub=SUBJECT, aud=f"honeybee/{tenant.slug}"))

    platform.trouble = 503
    r = await client.get(TOOLS, headers=headers())  # its keys were never read
    assert (r.status_code, r.json()["error"]["code"]) == (503, "identity_unavailable")
    assert r.headers["Retry-After"] == "30"
    platform.trouble = None
    clock.advance(seconds=31)
    assert (await client.get(TOOLS, headers=headers())).status_code == 200
    platform.trouble = httpx.ConnectError("away")
    clock.advance(minutes=59)
    assert (await client.get(TOOLS, headers=headers())).status_code == 200  # its keys are still good
    clock.advance(minutes=2)
    assert (await client.get(TOOLS, headers=headers())).status_code == 503
    assert (await client.get(TOOLS, headers=agent.headers)).status_code == 200  # others do not notice
    later = await login(services, tenant.slug, tenant.admin_email, ADMIN_PASSWORD)
    assert await failures(later) == []


async def test_keys_that_were_given_need_no_network(
    client: httpx.AsyncClient, admin: Session, tenant: TenantInfo, clock: FixedClock, platform: StandInIssuer
) -> None:
    agent = await create_agent(admin, ["support"])
    platform.trouble = httpx.ConnectError("in a network of its own")
    issuer = await trust(admin, platform, jwks=platform.jwks())
    assert (issuer["jwks_url"], issuer["keys_given"]) == (None, True)
    await register(admin, agent, issuer)
    claims = {"sub": SUBJECT, "aud": f"honeybee/{tenant.slug}"}
    now = clock.now().timestamp()
    old = platform.token(now, **claims)
    assert not await refused(client, old)
    platform.change_key("key-2")
    assert await refused(client, platform.token(now, **claims))
    changed = {"jwks": platform.jwks(), "max_lifetime_minutes": 20}
    await admin.ok("patch", f"/v1/admin/identity-issuers/{issuer['id']}", changed)
    assert not await refused(client, platform.token(now, **claims))
    assert await refused(client, old)
    assert await refused(client, platform.token(now, minutes=25, **claims))
    assert platform.requests == []
    entries = (await admin.ok("get", "/v1/admin/audit?limit=50"))["entries"]
    [update] = [e for e in entries if e["action"] == "identity_issuer.update"]
    assert update["details"] == {"jwks": "replaced", "max_lifetime_minutes": {"from": 60, "to": 20}}


async def test_an_issuer_that_cannot_be_used_is_not_saved(admin: Session, platform: StandInIssuer) -> None:
    good = {"name": "cluster", "issuer": platform.url}
    secret = {"keys": [{"kty": "oct", "k": "c2VjcmV0", "kid": "s"}]}
    for change, code in (
        ({"jwks_url": "http://platform.example/keys"}, "address_not_allowed"),
        ({"jwks_url": "https://cluster.internal/keys"}, "address_not_allowed"),
        ({"issuer": "https://cluster.internal"}, "address_not_allowed"),
        ({"issuer": "kubernetes/serviceaccount"}, "address_not_allowed"),  # then its keys have to be named
        ({"jwks_url": "https://platform.example/elsewhere"}, "issuer_refused"),
        ({"jwks_url": f"{platform.url}/.well-known/openid-configuration"}, "keys_unreadable"),
        ({"issuer": f"{platform.url}/"}, "issuer_differs"),
        ({"jwks": secret}, "keys_private"),
        ({"jwks": {"keys": []}}, "keys_unreadable"),
        ({"jwks": platform.jwks(), "jwks_url": f"{platform.url}/keys"}, "validation_error"),
        ({"max_lifetime_minutes": 1441}, "validation_error"),
        ({"issuer": "https://platform.example/ x"}, "validation_error"),
    ):
        r = await admin.post("/v1/admin/identity-issuers", good | change)
        assert (r.status_code, r.json()["error"]["code"]) == (422, code), r.text
        assert "c2VjcmV0" not in r.text
    assert (await admin.ok("get", "/v1/admin/identity-issuers"))["issuers"] == []
    issuer = await trust(admin, platform, jwks_url=f"{platform.url}/keys")
    r = await admin.post("/v1/admin/identity-issuers", good)
    assert (r.status_code, r.json()["error"]["code"]) == (409, "conflict")
    path = f"/v1/admin/identity-issuers/{issuer['id']}"
    r = await admin.patch(path, {"jwks": platform.jwks()})  # they would never be looked at
    assert (r.status_code, r.json()["error"]["code"]) == (409, "keys_are_read")


async def test_only_administrators_say_whom_we_trust(
    admin: Session, services: Services, tenant: TenantInfo, platform: StandInIssuer
) -> None:
    """Whoever controls an issuer can be every agent that is registered with it."""
    issuer = await trust(admin, platform)
    agent = await create_agent(admin, ["support"])
    manager = await role_session(admin, services, tenant, "agent_manager")
    analyst = await role_session(admin, services, tenant, "security_analyst")
    viewer = await role_session(admin, services, tenant, "viewer")
    path = f"/v1/admin/identity-issuers/{issuer['id']}"
    for session in (manager, analyst, viewer):
        assert (
            await session.post("/v1/admin/identity-issuers", {"name": "x", "issuer": "x"})
        ).status_code == 403
        assert (await session.patch(path, {"enabled": False})).status_code == 403
        assert (await session.put("/v1/admin/tenant/static-keys", {"allowed": False})).status_code == 403
        assert (await session.get("/v1/admin/identity-issuers")).status_code == 200
    workloads = f"/v1/admin/agents/{agent.id}/workloads"
    body = {"issuer_id": issuer["id"], "subject": SUBJECT}
    assert (await viewer.post(workloads, body)).status_code == 403
    assert (await analyst.post(workloads, body)).status_code == 403
    created = await manager.ok("post", workloads, body)  # like an API key
    revoke = f"{workloads}/{created['workload_id']}/revoke"
    assert (await viewer.post(revoke)).status_code == 403
    assert (await analyst.post(revoke)).status_code == 200  # whoever sees misuse can end it
    assert (await analyst.post(f"{workloads}/wl_unknown/revoke")).status_code == 404


# --- Credentials that are bound to a certificate --------------------------------------


@pytest.fixture
def clients(tmp_path: Path) -> ClientCa:
    return ClientCa(tmp_path)


def showing(services: Services, certificate: ClientCertificateFiles | None) -> httpx.AsyncClient:
    """A client whose connection has this certificate."""
    app = with_client_certificate(create_app(services.settings, services), certificate)
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver")


async def bound_key(admin: Session, agent: AgentInfo, certificate: str) -> str:
    body = {
        "name": "bound",
        "certificate": certificate,
        "scopes": ["gateway:call", "gateway:read", "mcp", "llm:proxy"],
    }
    created = await admin.ok("post", f"/v1/admin/agents/{agent.id}/keys", body)
    assert created["certificate"].startswith(("sha256:", "uri:", "dns:"))
    return str(created["api_key"])


async def test_a_stolen_key_is_worth_nothing_without_the_certificate(
    admin: Session, services: Services, clients: ClientCa, clock: FixedClock
) -> None:
    await standard_setup(admin)
    agent = await create_agent(admin, ["support"])
    ours = clients.issue("support", uris=[SPIFFE], dns=["support.agents.example"])
    another = clients.issue("reports", uris=["spiffe://shop.example/agents/reports"])
    for binding in (f"sha256:{ours.fingerprint}", f"uri:{SPIFFE}", "dns:support.agents.example"):
        key = await bound_key(admin, agent, binding)
        async with showing(services, ours) as client:
            assert not await refused(client, key)
            done = await call(
                client, AgentInfo(agent.id, agent.slug, key), "crm.get_customer", {"customer_id": "c-1"}
            )
            assert done.json()["status"] == "executed"
        for thief in (None, another):
            async with showing(services, thief) as client:
                assert await refused(client, key)
                for path in ("/v1/gateway/tool-calls", "/v1/mcp", "/v1/llm/chat"):  # and nowhere else, either
                    assert (await client.post(path, headers=bearer(key), json={})).status_code == 401

    events = await failures(admin)
    assert {(e["title"], e["severity"], e["agent_id"]) for e in events} == {
        ("Bound agent API key used without its client certificate", "high", agent.id),
        ("Bound agent API key used with another client certificate", "high", agent.id),
    }
    assert len(events) == 6  # two for each of the three keys, however often it was tried
    assert {e["evidence"].get("client_certificate") for e in events} == {
        None,
        f"sha256:{another.fingerprint}",
    }

    # A connection can outlive the certificate that it was opened with.
    key = await bound_key(admin, agent, f"uri:{SPIFFE}")
    async with showing(services, ours) as client:
        assert not await refused(client, key)
        clock.advance(days=1, minutes=1)
        assert await refused(client, key)


async def test_a_token_can_be_bound_to_a_certificate_as_well(
    admin: Session, services: Services, tenant: TenantInfo, clients: ClientCa, clock: FixedClock,
    platform: StandInIssuer,
) -> None:  # fmt: skip
    agent = await create_agent(admin, ["support"])
    await register(admin, agent, await trust(admin, platform), certificate=f"uri:{SPIFFE}")
    token = platform.token(clock.now().timestamp(), sub=SUBJECT, aud=f"honeybee/{tenant.slug}")
    async with showing(services, clients.issue("support", uris=[SPIFFE])) as client:
        assert not await refused(client, token)
    async with showing(services, None) as client:
        assert await refused(client, token)
    [event] = await failures(admin)
    assert (event["title"], event["severity"]) == (
        "Bound workload token used without its client certificate",
        "high",
    )


async def test_a_company_can_do_without_keys_that_are_enough_alone(
    client: httpx.AsyncClient, admin: Session, services: Services, tenant: TenantInfo, clients: ClientCa,
    clock: FixedClock, platform: StandInIssuer,
) -> None:  # fmt: skip
    agent, careful = await create_agent(admin, ["support"]), await create_agent(admin, ["support"])
    ours = clients.issue("support", uris=[SPIFFE])
    bound = await bound_key(admin, agent, f"sha256:{ours.fingerprint}")
    await register(admin, agent, await trust(admin, platform))
    token = platform.token(clock.now().timestamp(), sub=SUBJECT, aud=f"honeybee/{tenant.slug}")

    # For one agent.
    await admin.ok("patch", f"/v1/admin/agents/{careful.id}", {"static_keys_allowed": False})
    assert await refused(client, careful.key)
    assert not await refused(client, agent.key)
    r = await admin.post(f"/v1/admin/agents/{careful.id}/keys", {"name": "another"})
    assert (r.status_code, r.json()["error"]["code"]) == (409, "static_keys_not_allowed")

    # For all of them: at once, and whatever an agent's own switch says.
    r = await admin.ok("put", "/v1/admin/tenant/static-keys", {"allowed": False})
    assert r == {"static_keys_allowed": False, "keys_refused": 2}
    assert (await admin.ok("get", "/v1/admin/tenant"))["static_keys_allowed"] is False
    assert await refused(client, agent.key)
    assert not await refused(client, token)
    async with showing(services, ours) as with_certificate:
        assert not await refused(with_certificate, bound)
        assert await refused(with_certificate, agent.key)  # a certificate does not make up for the binding
    r = await admin.post(f"/v1/admin/agents/{agent.id}/keys", {"name": "another"})
    assert (r.status_code, r.json()["error"]["code"]) == (409, "static_keys_not_allowed")
    await admin.ok("post", f"/v1/admin/agents/{agent.id}/keys", {"name": "b", "certificate": f"uri:{SPIFFE}"})
    titles = {e["title"] for e in await failures(admin)}
    assert titles == {"Agent API key used where a key alone is not enough"}

    # Allowing them again weakens every agent's sign-in, so it is reported.
    await admin.ok("put", "/v1/admin/tenant/static-keys", {"allowed": True})
    assert not await refused(client, agent.key)
    assert await refused(client, careful.key)
    [event] = (await admin.ok("get", "/v1/admin/events?category=authentication_weakened"))["events"]
    assert (event["title"], event["severity"]) == ("API keys alone are enough again", "medium")


async def test_whoever_runs_it_can_do_without_them_for_every_company(
    client: httpx.AsyncClient, admin: Session, stranger: Session, services: Services, tenant: TenantInfo,
    clients: ClientCa, clock: FixedClock, platform: StandInIssuer,
) -> None:  # fmt: skip
    agent, elsewhere = await create_agent(admin, ["support"]), await create_agent(stranger, ["support"])
    ours = clients.issue("support", uris=[SPIFFE])
    bound = await bound_key(admin, agent, f"sha256:{ours.fingerprint}")
    await register(admin, agent, await trust(admin, platform))
    token = platform.token(clock.now().timestamp(), sub=SUBJECT, aud=f"honeybee/{tenant.slug}")
    assert (await admin.ok("get", "/v1/admin/tenant"))["static_keys_allowed_by_operator"] is True
    assert not await refused(client, agent.key)

    services.settings.static_keys_allowed = False  # HONEYBEE_STATIC_KEYS_ALLOWED, and started again
    for key in (agent.key, elsewhere.key):
        assert await refused(client, key)
    assert not await refused(client, token)
    async with showing(services, ours) as with_certificate:
        assert not await refused(with_certificate, bound)
        assert await refused(with_certificate, agent.key)
    # No administrator can allow it for their company, and nobody makes a key that would not work.
    view = await admin.ok("get", "/v1/admin/tenant")
    assert (view["static_keys_allowed"], view["static_keys_allowed_by_operator"]) == (True, False)
    r = await admin.put("/v1/admin/tenant/static-keys", {"allowed": True})
    assert (r.status_code, r.json()["error"]["code"]) == (409, "static_keys_not_allowed")
    r = await admin.post(f"/v1/admin/agents/{agent.id}/keys", {"name": "another"})
    assert (r.status_code, r.json()["error"]["code"]) == (409, "static_keys_not_allowed")
    await admin.ok("post", f"/v1/admin/agents/{agent.id}/keys", {"name": "b", "certificate": f"uri:{SPIFFE}"})
    assert (await admin.ok("put", "/v1/admin/tenant/static-keys", {"allowed": False}))["keys_refused"] == 1


async def test_a_binding_that_makes_no_sense_is_refused(admin: Session, platform: StandInIssuer) -> None:
    agent = await create_agent(admin, ["support"])
    issuer = await trust(admin, platform)
    for certificate in ("", "CN=support", "dns:*.example", "sha256:1234"):
        for path, body in (
            ("keys", {"name": "x"}),
            ("workloads", {"issuer_id": issuer["id"], "subject": "s"}),
        ):
            r = await admin.post(f"/v1/admin/agents/{agent.id}/{path}", body | {"certificate": certificate})
            assert (r.status_code, r.json()["error"]["code"]) == (422, "validation_error"), r.text


async def test_the_server_process_tells_the_agents_apart(
    admin: Session, services: Services, tenant: TenantInfo, clients: ClientCa, tmp_path: Path,
    platform: StandInIssuer, clock: FixedClock,
) -> None:  # fmt: skip
    """``honeybee serve``, over TLS, as it is deployed."""
    await standard_setup(admin)
    agent = await create_agent(admin, ["support"])
    ours, another = clients.issue("support", uris=[SPIFFE]), clients.issue("reports")
    key = await bound_key(admin, agent, f"uri:{SPIFFE}")
    await register(admin, agent, await trust(admin, platform, jwks=platform.jwks()))
    token = platform.token(clock.now().timestamp(), sub=SUBJECT, aud=f"agents.shop.example/{tenant.slug}")
    pki = make_pki(tmp_path / "server", "localhost")
    settings = {
        "HONEYBEE_TLS_CERT_FILE": str(pki.cert_file),
        "HONEYBEE_TLS_KEY_FILE": str(pki.key_file),
        "HONEYBEE_TLS_CLIENT_CA_FILE": str(clients.ca_file),
        "HONEYBEE_AGENT_TOKEN_AUDIENCE": "agents.shop.example",
    }
    async with gateway_process(tls=client_context(pki.ca_file), **settings) as server:

        async def status(credential: str, shown: ClientCertificateFiles | None) -> int:
            context = client_context(pki.ca_file, shown)
            async with httpx.AsyncClient(base_url=server.url, verify=context, timeout=10) as c:
                return (await c.get(TOOLS, headers=bearer(credential))).status_code

        assert await status(key, ours) == 200
        assert [await status(key, None), await status(key, another)] == [401, 401]
        assert [await status(agent.key, None), await status(agent.key, another)] == [200, 200]
        assert await status(token, None) == 200
        assert await status(json.dumps({"not": "a token"}), None) == 401
