"""Administrative RBAC, separation of duties and tenant isolation via the API (SR-04, T31)."""

from __future__ import annotations

import pytest

from honeybee.db.session import Database
from honeybee.services import Services
from tests.integration.conftest import (
    ADMIN_PASSWORD,
    BASE_POLICY,
    USER_PASSWORD,
    Session,
    TenantInfo,
    create_agent,
    login,
    standard_setup,
)

pytestmark = pytest.mark.db


async def _user(admin: Session, services: Services, tenant: TenantInfo, role: str) -> Session:
    email = f"{role}@{tenant.slug}.example"
    await admin.ok(
        "post",
        "/v1/admin/users",
        {"email": email, "display_name": role, "password": USER_PASSWORD, "roles": [role]},
    )
    return await login(services, tenant.slug, email, USER_PASSWORD)


async def test_role_permissions(admin: Session, services: Services, tenant: TenantInfo) -> None:
    await standard_setup(admin)
    viewer = await _user(admin, services, tenant, "viewer")
    author = await _user(admin, services, tenant, "policy_author")
    approver = await _user(admin, services, tenant, "approver")
    analyst = await _user(admin, services, tenant, "security_analyst")
    try:
        assert (await viewer.get("/v1/admin/agents")).status_code == 200
        assert (await viewer.post("/v1/admin/agents", {"slug": "v-agent", "name": "v"})).status_code == 403
        assert (await viewer.get("/v1/admin/audit")).status_code == 403

        created = await author.ok("post", "/v1/admin/policies", {"document": BASE_POLICY})
        r = await author.post(f"/v1/admin/policies/{created['version']}/activate")
        assert r.status_code == 403  # authors draft, admins activate

        assert (await approver.post("/v1/admin/policies", {"document": BASE_POLICY})).status_code == 403
        assert (await approver.get("/v1/admin/approvals")).status_code == 200

        agent = await create_agent(admin, ["support"])
        await analyst.ok("post", f"/v1/admin/agents/{agent.id}/suspend", {"reason": "triage"})
        r = await analyst.post(f"/v1/admin/agents/{agent.id}/reactivate", {"reason": "undo"})
        assert r.status_code == 403  # only admins re-enable a suspended agent
        assert (await analyst.get("/v1/admin/audit/verify")).status_code == 200
        assert (await analyst.post("/v1/admin/users", {})).status_code == 403
    finally:
        for s in (viewer, author, approver, analyst):
            await s.client.aclose()


async def test_admin_cannot_lock_themselves_out(admin: Session) -> None:
    me = await admin.ok("get", "/v1/auth/me")
    r = await admin.patch(f"/v1/admin/users/{me['user']['user_id']}", {"roles": ["viewer"]})
    assert r.status_code == 409
    r = await admin.patch(f"/v1/admin/users/{me['user']['user_id']}", {"status": "disabled"})
    assert r.status_code == 409


async def test_cross_tenant_isolation_through_the_api(
    admin: Session, services: Services, owner_database: Database
) -> None:
    from honeybee.bootstrap import provision_tenant
    from tests.conftest import unique_slug

    await standard_setup(admin)
    agent = await create_agent(admin, ["support"])
    other_slug = unique_slug("other")
    await provision_tenant(owner_database, services.audit, slug=other_slug, name="Other",
                           admin_email="root@other.example", admin_password=ADMIN_PASSWORD)  # fmt: skip
    other = await login(services, other_slug, "root@other.example", ADMIN_PASSWORD)
    try:
        assert (await other.get(f"/v1/admin/agents/{agent.id}")).status_code == 404
        listing = await other.ok("get", "/v1/admin/agents")
        assert listing["agents"] == []
        tools = await other.ok("get", "/v1/admin/tools")
        assert tools["tools"] == []
        r = await other.post(f"/v1/admin/agents/{agent.id}/suspend", {"reason": "cross-tenant attempt"})
        assert r.status_code == 404
    finally:
        await other.client.aclose()
