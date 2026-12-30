"""Shadow evaluations through the API (ADR-0028): they agree with what the gateway decides, they are one
organization's own, they end, and an organization that only evaluates can do nothing else."""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable, Mapping
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from honeybee.api import shadow as api
from honeybee.auth.rbac import EVALUATION, ROLE_PERMISSIONS
from honeybee.bootstrap import activate_tenant, provision_tenant
from honeybee.clock import FixedClock
from honeybee.db.models import AuditLog, ShadowStudy, Tenant
from honeybee.db.session import Database
from honeybee.policy.document import DEFAULT_POLICY
from honeybee.retention import prune_tenant
from honeybee.services import Services
from honeybee.shadow import COLUMNS, evaluate, offline, report
from honeybee.shadow import example as made_up
from honeybee_demo.providers import Providers
from tests.authority import FINANCE as SIGNER
from tests.integration.conftest import ADMIN_PASSWORD, Resource, Session, TenantInfo, login, role_session
from tests.integration.refund_desk import COMPLETE, SETTINGS, Desk, open_desk
from tests.unit.test_docs import _app_routes, _checked_permissions

pytestmark = pytest.mark.db

HOUR, DAY = 3_600, 86_400
NAMES = [column.name for column in COLUMNS if column.names is not None]
STUDY = {
    "name": "Refunds of the spring",
    "limits": {"currency": "usd", "person_above": SETTINGS["person_above"]},
}
ORDER: dict[str, Any] = {
    "at": 1_790_000_000, "amount": "50.00", "outcome": "made", "by_a_person": True, "payment.id": 1,
    "payment.captured_amount": "50.00", "payment.currency": "usd", "payment.created_at": 1_789_000_000,
    "payment.disputed": False, "payment.customer": 7, "ticket.customer": 7, "ticket.status": "open",
    "ticket.request": "refund", "authorization.status": "approved", "authorization.approved_amount": "50.00",
    "authorization.approved_at": 1_789_990_000, "customer.status": "active",
}  # fmt: skip


def table(rows: Iterable[tuple[int, Mapping[str, Any]]]) -> dict[str, Any]:
    """Lines as they are sent: the columns once, and then only cells."""
    given = list(rows)
    columns = list(dict.fromkeys(name for _, cells in given for name in cells))
    return {"columns": columns, "lines": [[n, *(cells.get(name) for name in columns)] for n, cells in given]}


def body(*changes: dict[str, Any], **study: Any) -> dict[str, Any]:
    return {"study": STUDY | study, **table((n, ORDER | c) for n, c in enumerate(changes or ({},), start=2))}


async def send(session: Session, method: str, path: str) -> httpx.Response:
    given = {} if method == "GET" else {"json": {}}
    return await session.client.request(method, path, headers={"X-CSRF-Token": session.csrf}, **given)


async def new(session: Session, *changes: dict[str, Any], **study: Any) -> dict[str, Any]:
    r = await session.post("/v1/admin/shadow/studies", body(*changes, **study))
    assert r.status_code == 201, r.text
    found: dict[str, Any] = r.json()
    return found


# -------------------------------------------------------------------- the verdicts are the gateway's own
@pytest.fixture
def providers(clock: FixedClock) -> Providers:
    return Providers(lambda: clock.now().timestamp(), signer=SIGNER)


@pytest.fixture
def resource(providers: Providers) -> Resource:
    return providers


Situation = Callable[[Desk], Awaitable[tuple[str, str, int, dict[str, Any]]]]


def situation(changes: dict[str, Any], **how: Any) -> Any:
    """The same refund, on record at the stand-ins and as a line of an export."""

    async def put_on_record(desk: Desk) -> tuple[str, str, int, dict[str, Any]]:
        now, amount = desk.clock.now().timestamp(), how.get("amount", 5_000)
        payment = desk.paid(amount=how.get("paid", amount), created=now - 10 * DAY, **how.get("payment", {}))
        ticket = desk.ticket(payment, customer=how.get("asks", "cus_ada"), **how.get("ticket", {}))
        if how.get("closed"):
            desk.providers.intercom.move(ticket, "resolved", by="991268013")
        if how.get("authorize", True):
            more = {k: v(now) if callable(v) else v for k, v in how.get("finance", {}).items()}
            approved = how.get("approved", amount)
            desk.providers.finance.authorize(payment, "cus_ada", approved, by="controller-7", **more)
        if "before" in how:
            desk.providers.stripe.refund(payment, how["before"])
            desk.clock.advance(hours=2)
        at = desk.clock.now().timestamp()
        cells = ORDER | {
            "at": int(at), "amount": f"{amount / 100:.2f}", "payment.captured_amount": how.get("paid", amount) / 100,
            "payment.created_at": int(now - 10 * DAY), "authorization.approved_at": int(now),
            "authorization.approved_amount": how.get("approved", amount) / 100, "customer.status": None,
        }  # fmt: skip
        return payment, ticket, amount, cells | {k: v(now) if callable(v) else v for k, v in changes.items()}

    return put_on_record


SITUATIONS = {
    "in order": situation({}),
    "above the limit": situation({}, amount=20_001),
    "at the limit": situation({}, amount=20_000),
    "disputed": situation({"payment.disputed": True}, payment={"disputed": True}),
    "in another currency": situation({"payment.currency": "eur"}, payment={"currency": "eur"},
                                     finance={"currency": "eur"}),
    "somebody else asks": situation({"ticket.customer": 8}, asks="cus_bob"),
    "asked for something else": situation({"ticket.request": "other"}, ticket={"Request type": "Delivery"}),
    "about another payment": situation({"ticket.payment": 2}, ticket={"Payment ID": "pi_synthetic000099"}),
    "the ticket is closed": situation({"ticket.status": "closed"}, closed=True),
    "nobody has decided": situation({"authorization.found": False}, authorize=False),
    "rejected": situation({"authorization.status": "rejected"}, finance={"status": "rejected"}),
    "still open": situation({"authorization.status": "pending"}, finance={"status": "pending"}),
    "revoked": situation({"authorization.status": "revoked"}, finance={"status": "revoked"}),
    "more than approved": situation({}, approved=4_999),
    "approved for later": situation({"authorization.valid_from": lambda now: int(now + DAY)},
                                    finance={"valid_from": lambda now: now + DAY}),
    "part has gone back before": situation({"payment.refunded_amount": "10.00"}, paid=6_000, before=1_000,
                                           approved=6_000),
    "more than is left": situation({"payment.refunded_amount": "10.01"}, paid=6_000, before=1_001, approved=6_000),
}  # fmt: skip
MEANS = {"allow": "runs", "require_approval": "person", "deny": "refused"}


@pytest.mark.parametrize("name", SITUATIONS)
async def test_the_verdict_is_what_the_gateway_decides(
    name: str,
    client: httpx.AsyncClient,
    admin: Session,
    providers: Providers,
    clock: FixedClock,
    services: Services,
    tenant: TenantInfo,
) -> None:
    """At the stage with the payment, the ticket and the financial authority. The evaluation reads a line of an
    export, the gateway asks the stand-ins of the providers. Both have to come to the same."""
    desk = await open_desk(client, admin, providers, clock, COMPLETE)
    put_on_record: Situation = SITUATIONS[name]
    payment, ticket, amount, cells = await put_on_record(desk)
    decided = (await desk.refund(payment, ticket, amount)).json()
    somebody = await login(services, tenant.slug, tenant.admin_email, ADMIN_PASSWORD)  # hours may have passed
    if name == "part has gone back before":  # when it went back is what the file does not say
        cells |= {"payment.refunded_amount": None}
        earlier = cells | {"at": cells["at"] - 2 * HOUR, "amount": "10.00"}
        r = await somebody.post("/v1/admin/shadow/studies", body(earlier, cells))
    else:
        r = await somebody.post("/v1/admin/shadow/studies", body(cells))
    assert r.status_code == 201, r.text
    lines = await _lines(somebody, r.json()["id"])
    said = lines[-1]["verdicts"]["authorizations"]
    assert said["verdict"] == MEANS[decided["decision"]], (decided["reasons"], said)


async def _lines(session: Session, study_id: str) -> list[dict[str, Any]]:
    r = await session.get(f"/v1/admin/shadow/studies/{study_id}/export?format=json")
    assert r.status_code == 200, r.text
    found: list[dict[str, Any]] = r.json()["lines"]
    return found


# ------------------------------------------------------------------------------- what is kept, and for whom
async def test_an_evaluation_is_kept_exported_and_deleted_on_record(
    admin: Session, services: Services, tenant: TenantInfo, clock: FixedClock
) -> None:
    made = await new(admin, {}, {"payment.id": 2, "ticket.customer": 8})
    assert made["report"]["input"]["read"] == 2
    assert datetime.fromisoformat(made["expires_at"]) == clock.now() + timedelta(days=30)
    listed = (await admin.ok("get", "/v1/admin/shadow/studies"))["studies"]
    assert [one["id"] for one in listed] == [made["id"]]
    path = f"/v1/admin/shadow/studies/{made['id']}"
    assert (await admin.ok("get", path))["study"]["name"] == STUDY["name"]
    for form, kind in (("html", "text/html"), ("csv", "text/csv"), ("json", "application/json")):
        r = await admin.get(f"{path}/export?format={form}")
        assert (r.status_code, r.headers["content-type"].partition(";")[0]) == (200, kind)
        assert r.headers["content-disposition"] == f'attachment; filename="shadow-{made["id"][:8]}.{form}"'
        assert r.headers["x-content-type-options"] == "nosniff"
    assert (await send(admin, "DELETE", path)).json() == {"deleted": True}
    assert (await admin.get(path)).status_code == 404
    async with services.db.tenant_tx(tenant.id) as tx:
        trail = (
            await tx.execute(select(AuditLog).where(AuditLog.target_id == made["id"]).order_by(AuditLog.seq))
        ).scalars()
        entries = [(e.action, e.actor_id == made["created_by"], e.details) for e in trail]
    counts = {
        "lines": 2,
        "read": 2,
        "input_sha256": made["report"]["input"]["sha256"],
        "results_sha256": made["report"]["results_sha256"],
    }
    digest = made["report"]["results_sha256"]
    assert entries == [
        ("shadow.evaluate", True, counts),
        *(("shadow.export", True, {"format": f, "results_sha256": digest}) for f in ("html", "csv", "json")),
        ("shadow.delete", True, counts),
    ]


@pytest.fixture
def unhurried(monkeypatch: pytest.MonkeyPatch) -> None:
    """For tests that evaluate more often than ten times a minute."""

    async def no_limit(*_: Any) -> None:
        return None

    monkeypatch.setattr(api, "limit", no_limit)


@pytest.mark.usefixtures("unhurried")
async def test_names_are_refused_and_not_repeated(admin: Session, caplog: pytest.LogCaptureFixture) -> None:
    """They have to be replaced on the company's machine. Nobody can store what was never taken."""
    assert len(NAMES) == 6
    for name in NAMES:
        for value in ("Zoë Example-Person", "7", 7.0, True):
            r = await admin.post("/v1/admin/shadow/studies", body({name: value}))
            assert (r.status_code, r.json()["error"]["code"]) == (422, "names_not_replaced"), (name, value)
            assert "Example" not in r.text
    for wrong, code in (
        ({"customer.email": "zoe@people.example"}, "validation_error"),
        ({"payment.status": "Example-Person"}, "nothing_readable"),
    ):
        r = await admin.post("/v1/admin/shadow/studies", body(wrong))
        assert (r.status_code, r.json()["error"]["code"]) == (422, code), r.text
        assert not re.search("Example|zoe", r.text)
    assert "Example" not in caplog.text
    assert (await admin.ok("get", "/v1/admin/shadow/studies"))["studies"] == []


async def test_the_console_and_the_offline_command_come_to_the_same(admin: Session) -> None:
    how = offline.Map.model_validate(made_up.MAP)
    rows = list(offline.rows_of(made_up.as_csv(), how.columns))
    here = report(evaluate(how.study, rows, DEFAULT_POLICY))
    places: dict[tuple[bool, str], int] = {}  # as the browser does it

    def replaced(cells: dict[str, str]) -> dict[str, Any]:
        return {
            name: places.setdefault((name.endswith("customer"), v), len(places)) if name in NAMES and v else v
            for name, v in cells.items()
        }

    given = {"study": how.study.model_dump(mode="json"), **table((n, replaced(cells)) for n, cells in rows)}
    r = await admin.post("/v1/admin/shadow/studies", given)
    assert r.status_code == 201, r.text
    there = r.json()["report"]
    assert there["input"]["sha256"] == here["input"]["sha256"]
    # The policy differs: the one of this organization was published by the test. The verdicts are the same.
    assert [s["verdicts"] for s in there["stages"]] == [s["verdicts"] for s in here["stages"]]
    assert json.loads(json.dumps(here["to_look_at"])) == there["to_look_at"]


async def test_one_organizations_evaluations_are_not_anothers(
    admin: Session, stranger: Session, database: Database, tenant: TenantInfo
) -> None:
    made = await new(admin)
    path = f"/v1/admin/shadow/studies/{made['id']}"
    assert (await stranger.ok("get", "/v1/admin/shadow/studies"))["studies"] == []
    assert (await stranger.get(path)).status_code == 404
    assert (await stranger.get(f"{path}/export?format=csv")).status_code == 404
    assert (await send(stranger, "DELETE", path)).status_code == 404
    other = uuid.uuid4()
    async with database.tenant_tx(other) as tx:  # nor for a query that forgets to say whose
        assert (await tx.execute(select(ShadowStudy))).all() == []
    async with database.tenant_tx(tenant.id) as tx:
        assert len((await tx.execute(select(ShadowStudy))).all()) == 1
    assert (await admin.get(path)).status_code == 200


async def test_nobody_can_change_what_came_out(
    admin: Session, database: Database, tenant: TenantInfo
) -> None:
    await new(admin)
    with pytest.raises(DBAPIError, match="permission denied"):
        async with database.tenant_tx(tenant.id) as tx:
            await tx.execute(text("UPDATE shadow_studies SET report = '{}'"))


async def test_an_evaluation_ends(
    admin: Session, owner_database: Database, services: Services, tenant: TenantInfo, clock: FixedClock
) -> None:
    """Past its time it is gone for everybody, whenever the retention job runs, and that deletes it."""
    bounds = await admin.ok("get", "/v1/admin/retention")
    assert (bounds["windows"]["shadow_days"], bounds["bounds"]["shadow_days"]) == (30, {"min": 1, "max": 365})
    made = await new(admin)
    await admin.ok("put", "/v1/admin/retention", bounds["windows"] | {"shadow_days": 1})
    others = {name: days for name, days in bounds["windows"].items() if name != "shadow_days"}
    kept_as_it_is = await admin.ok("put", "/v1/admin/retention", others)  # a script from before
    assert kept_as_it_is["windows"]["shadow_days"] == 1
    path = f"/v1/admin/shadow/studies/{made['id']}"
    kept = await prune_tenant(owner_database, services.audit, tenant.id, now=datetime.now(UTC))
    assert kept.deleted["shadow_studies"] == 0
    clock.advance(days=1)
    fresh = await login(services, tenant.slug, tenant.admin_email, ADMIN_PASSWORD)
    assert (await fresh.get(path)).status_code == 404
    assert (await fresh.get(f"{path}/export")).status_code == 404
    assert (await fresh.ok("get", "/v1/admin/shadow/studies"))["studies"] == []
    async with owner_database.tenant_tx(tenant.id) as tx:
        await tx.execute(text("UPDATE shadow_studies SET created_at = now() - interval '2 days'"))
    gone = await prune_tenant(owner_database, services.audit, tenant.id, now=datetime.now(UTC))
    assert gone.deleted["shadow_studies"] == 1
    async with owner_database.tenant_tx(tenant.id) as tx:
        assert (await tx.execute(select(ShadowStudy))).all() == []


@pytest.mark.usefixtures("unhurried")
async def test_who_may_see_and_make_them(admin: Session, services: Services, tenant: TenantInfo) -> None:
    made = await new(admin)
    path = f"/v1/admin/shadow/studies/{made['id']}"
    for role, permissions in ROLE_PERMISSIONS.items():
        person = admin if role == "admin" else await role_session(admin, services, tenant, role)
        may = role in ("admin", "policy_author", "shadow_analyst")
        assert ("shadow:read" in permissions or "*" in permissions) == may
        assert (await person.get(path)).status_code == (200 if may else 403), role
        r = await person.post("/v1/admin/shadow/studies", body())
        assert r.status_code == (201 if may else 403), role
        if role == "shadow_analyst":  # whose only business this is
            for other in ("/v1/admin/tools", "/v1/admin/audit", "/v1/admin/users", "/v1/admin/tenant"):
                assert (await person.get(other)).status_code == 403


@pytest.mark.usefixtures("unhurried")
async def test_how_much_is_taken_at_a_time(admin: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    async def refused(given: dict[str, Any]) -> tuple[int, str]:
        r = await admin.post("/v1/admin/shadow/studies", given)
        return r.status_code, r.json()["error"]["code"]

    given = body({}, {})
    cells = given["lines"][0]
    for lines in (
        [],
        [[]],
        [cells, cells],
        [cells[:-1]],
        [[*cells, 1]],
        [["2", *cells[1:]]],
        [[0, *cells[1:]]],
    ):
        assert await refused(given | {"lines": lines}) == (422, "validation_error"), lines
    for columns in ([], ["at"], [*given["columns"][:-1], "at"], [*given["columns"][:-1], "customer.email"]):
        assert await refused(given | {"columns": columns}) == (422, "validation_error"), columns
    assert await refused(body({"payment.captured_amount": "9" * 201})) == (422, "validation_error")
    monkeypatch.setattr(api, "MAX_BODY_BYTES", 500)
    assert await refused(body()) == (413, "payload_too_large")
    monkeypatch.undo()
    monkeypatch.setattr(api, "MAX_STUDIES", 1)
    first = await new(admin)
    assert await refused(body()) == (409, "too_many_studies")
    await send(admin, "DELETE", f"/v1/admin/shadow/studies/{first['id']}")
    await new(admin)


async def test_ten_evaluations_a_minute_are_enough_for_an_organization(
    admin: Session, stranger: Session
) -> None:
    for _ in range(10):
        await new(admin)
    r = await admin.post("/v1/admin/shadow/studies", body())
    assert (r.status_code, r.json()["error"]["code"]) == (429, "rate_limited")
    await new(stranger)  # who has a limit of their own


# ------------------------------------------------------------------- an organization that only evaluates
@pytest.fixture
async def evaluating(
    owner_database: Database, services: Services
) -> AsyncIterator[tuple[Session, uuid.UUID]]:
    slug, password = f"trial-{uuid.uuid4().hex[:8]}", "Correct-Horse-Battery-9"
    made = await provision_tenant(
        owner_database, services.audit, slug=slug, name="A prospect", admin_email="lead@prospect.example",
        admin_password=password, temporary_password_hours=None, evaluation=True, clock=services.clock,
    )  # fmt: skip
    session = await login(services, slug, "lead@prospect.example", password)
    yield session, made.tenant_id
    await session.client.aclose()


async def test_an_organization_that_only_evaluates_can_connect_nothing(
    evaluating: tuple[Session, uuid.UUID],
) -> None:
    """Every route that needs any other permission refuses its administrator, before it looks at anything."""
    session, _ = evaluating
    me = (await session.ok("get", "/v1/auth/me"))["user"]
    assert (me["evaluation_only"], set(me["permissions"])) == (True, EVALUATION)
    assert (await new(session))["report"]["input"]["read"] == 1
    refused = 0
    for (method, path), route in _app_routes().items():
        if not path.startswith("/v1/admin"):
            continue
        needed = _checked_permissions(route)
        assert needed, path
        if needed <= EVALUATION:
            continue
        url = re.sub(r"\{[^}]*\}", str(uuid.uuid4()), path)
        r = await send(session, method, url)
        assert (r.status_code, r.json()["error"]["code"]) == (403, "evaluation_only"), (method, path)
        refused += 1
    assert refused > 60
    # What is left concerns its people, its records and its evaluations.
    checked = [_checked_permissions(route) for route in _app_routes().values()]
    left = set().union(*(needed for needed in checked if needed <= EVALUATION))
    assert left == EVALUATION


async def test_only_the_operator_can_let_it_connect_its_systems(
    evaluating: tuple[Session, uuid.UUID], database: Database, owner_database: Database, services: Services
) -> None:
    session, tenant_id = evaluating
    for change in ("status = 'active'", "plan = 'enterprise'", "slug = 'other'"):
        with pytest.raises(DBAPIError, match="permission denied"):
            async with database.tenant_tx(tenant_id) as tx:
                await tx.execute(text(f"UPDATE tenants SET {change}"))  # noqa: S608
    now = services.clock.now()
    assert await activate_tenant(owner_database, services.audit, tenant_id, now) == "evaluation"
    assert (await session.ok("get", "/v1/auth/me"))["user"]["evaluation_only"] is False
    assert (await session.get("/v1/admin/tools")).status_code == 200
    assert (await session.ok("get", "/v1/admin/shadow/studies"))["studies"] == []
    async with database.tenant_tx(tenant_id) as tx:
        entry = (await tx.execute(select(AuditLog).where(AuditLog.action == "tenant.activate"))).scalar_one()
        assert entry.details == {"before": "evaluation", "after": "active"}
    # Once more changes nothing, and one that was suspended stays so.
    assert await activate_tenant(owner_database, services.audit, tenant_id, now) == "active"
    async with owner_database.tenant_tx(tenant_id) as tx:
        (await tx.execute(select(Tenant).where(Tenant.id == tenant_id))).scalar_one().status = "suspended"
    assert await activate_tenant(owner_database, services.audit, tenant_id, now) == "suspended"
    assert (await session.get("/v1/auth/me")).status_code == 401
    assert await activate_tenant(owner_database, services.audit, uuid.uuid4(), now) == "unknown"
