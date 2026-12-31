"""Stand-ins for a payment provider and a support desk, with the company's own financial authority
(:mod:`honeybee_demo.authority`) beside them. Every record in them is synthetic.

They speak the parts of Stripe's and Intercom's APIs that Honeybee uses, in the form that the published
descriptions state (``tests/unit/demo/test_providers.py`` compares them), and they behave alike where it
matters here: a key that can only read cannot refund, more than what is left is not refunded, an
idempotency key is good for one operation, a parameter nobody knows is refused, and a ticket keeps a
history of who set what. **They are not Stripe or Intercom, and nothing here reaches those**: what the
real services do beyond that is not shown by any test that uses these.

:meth:`StripeLike.pay` and :meth:`IntercomLike.file` and the like play the customers and the staff: they
put things on record. No agent can reach them.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.utils import format_datetime
from typing import Any
from urllib.parse import parse_qsl

import httpx

from honeybee_demo.authority import FINANCE_HOST, AuthorityLike, Signer
from honeybee_demo.replies import Fault, Reply, bearer

Clock = Callable[[], float]
Params = Iterable[tuple[str, str]]

STRIPE_HOST, INTERCOM_HOST = "api.stripe.com", "api.intercom.io"
STRIPE_VERSION, INTERCOM_VERSION = "2026-09-30.endive", "2.19"
NUMBERED_BY = {"stripe": "Request-Id", "intercom": "X-Request-Id"}  # each answer has a number of its own
# Synthetic credentials. They open nothing but the stand-ins in this module.
READ_KEY, REFUND_KEY = "rk_test_synthetic-read-only", "rk_test_synthetic-refunds"
READ_TOKEN, WRITE_TOKEN = "synthetic-tickets-read", "synthetic-tickets-write"
REFUND_PARAMETERS = re.compile(r"charge|payment_intent|amount|reason|metadata\[[^\]]{1,40}\]")


def host_of(request: httpx.Request) -> str:
    """Whom a request is for. The gateway connects to the address that it has checked, so the URL of what
    arrives here names an address, and the ``Host`` header the host."""
    return request.headers["host"].partition(":")[0]


class StripeLike:
    """Charges, payment intents and refunds."""

    def __init__(self, clock: Clock) -> None:
        self.clock = clock
        self.charges: dict[str, dict[str, Any]] = {}
        self.intents: dict[str, dict[str, Any]] = {}
        self.refunds: list[dict[str, Any]] = []
        self.refunds_of: dict[str, list[dict[str, Any]]] = {}  # the same ones, by charge
        self.fault = Fault()
        self._kept: dict[str, tuple[str, Reply]] = {}  # by idempotency key
        # An approval rule of the company's own: a refund made with a key waits for somebody here.
        self.refunds_need_approval = False
        self.waiting: list[dict[str, Any]] = []

    # ------------------------------------------------------------ what customers and staff do
    def approve(self, number: int = 0) -> dict[str, Any]:
        """Somebody approves a refund that waits: it is made now, and whoever asked for it is not asked."""
        return self.refund(**self.waiting.pop(number))

    def pay(
        self,
        customer: str | None,
        amount: int,
        *,
        currency: str = "usd",
        created: float | None = None,
        status: str = "succeeded",
        captured: bool = True,
        disputed: bool = False,
        **more: Any,
    ) -> str:
        """A payment. Its intent's name, which goes with its charge's: ``pi_x`` and ``ch_x``."""
        number, at = f"synthetic{len(self.charges) + 1:06d}", int(created or self.clock())
        collected = status == "succeeded" and captured
        self.charges[f"ch_{number}"] = {
            "id": f"ch_{number}",
            "object": "charge",
            "amount": amount,
            "amount_captured": amount if collected else 0,
            "amount_refunded": 0,
            "billing_details": {"address": None, "email": None, "name": None, "phone": None, "tax_id": None},
            "captured": collected,
            "created": at,
            "currency": currency,
            "customer": customer,
            "disputed": disputed,
            "livemode": False,
            "metadata": {},
            "paid": status == "succeeded",
            "payment_intent": f"pi_{number}",
            "receipt_email": None,
            "refunded": False,
            "status": status,
        } | more
        self.intents[f"pi_{number}"] = {
            "id": f"pi_{number}",
            "object": "payment_intent",
            "amount": amount,
            "created": at,
            "currency": currency,
            "customer": customer,
            "latest_charge": f"ch_{number}",
            "livemode": False,
            "metadata": {},
            "status": "succeeded"
            if collected
            else "requires_capture"
            if status == "succeeded"
            else "processing",
        }
        return f"pi_{number}"

    def charge_of(self, payment: str) -> dict[str, Any]:
        return self.charges["ch_" + payment.removeprefix("pi_").removeprefix("ch_")]

    def refund(
        self, payment: str, amount: int, *, metadata: dict[str, str] | None = None, **more: Any
    ) -> dict[str, Any]:
        """Refunds without asking anybody, as staff can in the provider's own dashboard."""
        charge = self.charge_of(payment)
        made = {
            "id": f"re_synthetic{len(self.refunds) + 1:06d}",
            "object": "refund",
            "amount": amount,
            "charge": charge["id"],
            "created": int(self.clock()),
            "currency": charge["currency"],
            "metadata": metadata or {},
            "payment_intent": charge["payment_intent"],
            "reason": None,
            "status": "succeeded",
        } | more
        self.refunds.append(made)
        self.refunds_of.setdefault(charge["id"], []).append(made)
        if made["status"] not in ("failed", "canceled"):
            charge["amount_refunded"] += amount
            charge["refunded"] = charge["amount_refunded"] >= charge["amount_captured"]
        return made

    def refunded(self, payment: str) -> int:
        return int(self.charge_of(payment)["amount_refunded"])

    # ------------------------------------------------------------------------------- the API
    def handle(
        self, method: str, path: str, params: Params, headers: Mapping[str, str], body: bytes
    ) -> Reply:
        key = bearer(headers)
        if key not in (READ_KEY, REFUND_KEY):
            return self._error(401, "Invalid API Key provided")
        if headers.get("stripe-version", STRIPE_VERSION) != STRIPE_VERSION:
            return self._error(400, "Invalid Stripe API version")
        query = [(name.removesuffix("[]"), value) for name, value in params]
        found = re.fullmatch(r"/v1/(charges|payment_intents|refunds)(?:/([^/]+))?", path)
        if found is None:
            return self._error(404, f"Unrecognized request URL ({method}: {path})")
        objects, name = found.groups()
        if method == "GET" and name and objects != "refunds":
            return self._read(objects, name, [value for key, value in query if key == "expand"])
        if objects == "refunds" and not name and method == "GET":
            return self._list(dict(query))
        if objects == "refunds" and not name and method == "POST":
            if key != REFUND_KEY:
                return self._error(403, "The provided key does not have the required permissions")
            return self._once(headers.get("idempotency-key"), dict(parse_qsl(body.decode())))
        return self._error(404, f"Unrecognized request URL ({method}: {path})")

    @staticmethod
    def _error(status: int, message: str, kind: str = "invalid_request_error", **more: Any) -> Reply:
        return Reply(status, {"error": {"type": kind, "message": message, **more}})

    def _with_refunds(self, charge: dict[str, Any]) -> dict[str, Any]:
        mine = self.refunds_of.get(charge["id"], [])[::-1]
        url = f"/v1/charges/{charge['id']}/refunds"
        return charge | {
            "refunds": {"object": "list", "data": mine[:10], "has_more": len(mine) > 10, "url": url}
        }

    def _read(self, objects: str, name: str, expand: list[str]) -> Reply:
        wanted = (self.charges if objects == "charges" else self.intents).get(name)
        if wanted is None:
            return self._error(404, f"No such {objects.removesuffix('s')}: '{name}'", param="id")
        if objects == "charges":
            return Reply(200, self._with_refunds(wanted) if "refunds" in expand else dict(wanted))
        if any(path.startswith("latest_charge") for path in expand):
            charge = self.charges[wanted["latest_charge"]]
            if "latest_charge.refunds" in expand:
                charge = self._with_refunds(charge)
            return Reply(200, wanted | {"latest_charge": charge})
        return Reply(200, dict(wanted))

    def _list(self, query: dict[str, str]) -> Reply:
        limit, since = int(query.get("limit", 10)), int(query.get("created[gte]", 0))
        listed = [
            r
            for r in reversed(self.refunds)
            if r["created"] >= since
            and all(query.get(name) in (None, r[name]) for name in ("charge", "payment_intent"))
        ]
        page = {
            "object": "list",
            "url": "/v1/refunds",
            "data": listed[:limit],
            "has_more": len(listed) > limit,
        }
        return Reply(200, page)

    def _once(self, key: str | None, given: dict[str, str]) -> Reply:
        """One operation per idempotency key: the same request again gets the first one's answer."""
        same = hashlib.sha256(json.dumps(given, sort_keys=True).encode()).hexdigest()
        if key is not None and key in self._kept:
            first, reply = self._kept[key]
            if first != same:
                return self._error(400, "Keys for idempotent requests can only be used with the same "
                                   "parameters they were first used with", "idempotency_error")  # fmt: skip
            return Reply(reply.status, reply.body, {"Idempotent-Replayed": "true"})
        for name in given:
            if not REFUND_PARAMETERS.fullmatch(name):
                return self._error(400, f"Received unknown parameter: {name}", param=name)
        reply = self._make(given)
        if key is not None:
            self._kept[key] = (same, reply)
        return reply

    def _make(self, given: dict[str, str]) -> Reply:
        name = given.get("charge") or self.intents.get(given.get("payment_intent", ""), {}).get(
            "latest_charge"
        )
        charge = self.charges.get(str(name))
        if charge is None:
            return self._error(
                404, "No such payment", param="charge" if "charge" in given else "payment_intent"
            )
        left = charge["amount_captured"] - charge["amount_refunded"]
        if left <= 0:
            return self._error(400, "Charge has already been refunded.", code="charge_already_refunded")
        amount = given.get("amount", str(left))
        if not re.fullmatch(r"[1-9][0-9]{0,14}", amount):
            return self._error(400, "Invalid integer", param="amount")
        if int(amount) > left:
            return self._error(
                400, "Refund amount is greater than unrefunded amount on charge", param="amount"
            )
        metadata = {n[9:-1]: value for n, value in given.items() if n.startswith("metadata[")}
        wanted = {"payment": charge["id"], "amount": int(amount), "metadata": metadata}
        if self.refunds_need_approval:
            self.waiting.append(wanted)  # the status of this error is not published: 402 is a guess
            return self._error(402, "This request requires approval.", code="approval_required")
        return Reply(200, self.refund(**wanted))


# Who changes a ticket: a teammate by id, or one of these.
CUSTOMER, BOT = "customer", "bot"


class IntercomLike:
    """Tickets with attributes, and the history of both."""

    def __init__(self, clock: Clock) -> None:
        self.clock = clock
        self.tickets: dict[str, dict[str, Any]] = {}
        self.fault = Fault()
        self.history_shown = 500  # as many entries as an answer holds

    # ------------------------------------------------------------ what customers and staff do
    def file(self, customer: str, attributes: Mapping[str, Any], *, created: float | None = None) -> str:
        """A new ticket of a customer. What it says from the beginning is in no history."""
        number, at = str(7001 + len(self.tickets)), int(created or self.clock())
        contact = {
            "type": "contact",
            "id": hashlib.sha256(customer.encode()).hexdigest()[:24],
            "external_id": customer,
            "email": customer if "@" in customer else f"{customer}@people.example",
        }
        self.tickets[number] = {
            "type": "ticket",
            "id": number,
            "ticket_id": str(int(number) - 7000),  # what the inbox shows
            "category": "Customer",
            "ticket_attributes": dict(attributes),
            "ticket_state": self._state("submitted"),
            "ticket_type": {"type": "ticket_type", "id": "1", "name": "Refund", "category": "Customer"},
            "contacts": {"type": "contact.list", "contacts": [contact]},
            "created_at": at,
            "updated_at": at,
            "open": True,
            "ticket_parts": [],
        }
        return number

    @staticmethod
    def _state(category: str) -> dict[str, Any]:
        label = category.replace("_", " ").capitalize()
        return {"type": "ticket_state", "id": "1", "category": category, "internal_label": label,
                "external_label": label}  # fmt: skip

    def _note(self, ticket: str, by: str, at: float | None, part_type: str, **more: Any) -> None:
        when, parts = int(at or self.clock()), self.tickets[ticket]["ticket_parts"]
        kind = {CUSTOMER: "user", BOT: "bot"}.get(by, "admin")
        author = {
            "type": kind,
            "id": "991268012" if by == BOT else by,
            "name": "Synthetic",
            "email": f"{by}@people.example",
        }
        parts.append(
            {
                "type": "ticket_part",
                "id": str(len(parts) + 1),
                "part_type": part_type,
                "created_at": when,
                "updated_at": when,
                "author": author,
                "attachments": [],
                "redacted": False,
            }
            | more
        )
        self.tickets[ticket]["updated_at"] = when

    def set(
        self, ticket: str, name: str, value: Any, *, by: str, at: float | None = None, app: str | None = None
    ) -> None:
        """Somebody sets an attribute. ``app``: through a program, which the history shows here."""
        self.tickets[ticket]["ticket_attributes"][name] = value
        kind = "admin" if by not in (CUSTOMER, BOT) else "user"
        self._note(ticket, by, at, f"ticket_attribute_updated_by_{kind}",
                   updated_attribute_data={"attribute": {"type": "attribute", "id": "1", "label": name},
                                           "value": {"type": "value", "id": str(value), "label": str(value)}},
                   **({"app_package_code": app} if app else {}))  # fmt: skip

    def move(
        self, ticket: str, category: str, *, by: str, at: float | None = None, app: str | None = None
    ) -> None:
        """Somebody changes the ticket's state. ``app``: an app that acts for them."""
        before = self.tickets[ticket]["ticket_state"]["category"]
        self.tickets[ticket] |= {"ticket_state": self._state(category), "open": category != "resolved"}
        self._note(ticket, by, at, "ticket_state_updated_by_admin", ticket_state=category,
                   previous_ticket_state=before, **({"app_package_code": app} if app else {}))  # fmt: skip

    def comment(self, ticket: str, text: str, *, by: str, at: float | None = None) -> None:
        self._note(ticket, by, at, "comment", body=f"<p>{text}</p>")

    # ------------------------------------------------------------------------------- the API
    def handle(
        self, method: str, path: str, params: Params, headers: Mapping[str, str], body: bytes
    ) -> Reply:
        token = bearer(headers)
        found = re.fullmatch(r"/tickets/([^/]+)", path)
        if token not in (READ_TOKEN, WRITE_TOKEN) or (method != "GET" and token != WRITE_TOKEN):
            return self._error(401, "unauthorized", "Access Token Invalid")
        if headers.get("intercom-version", INTERCOM_VERSION) != INTERCOM_VERSION:
            return self._error(400, "intercom_version_invalid", "The requested version could not be found")
        ticket = found.group(1) if found else ""
        if ticket not in self.tickets or method not in ("GET", "PUT"):
            return self._error(404, "not_found", "Resource Not Found")
        if method == "PUT":
            self._change(ticket, json.loads(body or b"{}"))
        return Reply(200, self._shown(ticket))

    @staticmethod
    def _error(status: int, code: str, message: str) -> Reply:
        return Reply(status, {"type": "error.list", "request_id": "synthetic", "errors": [
            {"code": code, "message": message}]})  # fmt: skip

    def _change(self, ticket: str, given: dict[str, Any]) -> None:
        """With a token that may write, a program can act in a teammate's name (``admin_id``). In Intercom's
        own example the history then does not show the program, so it does not here either."""
        by = str(given.get("admin_id") or BOT)
        for name, value in (given.get("ticket_attributes") or {}).items():
            self.set(ticket, name, value, by=by)
        if (state := given.get("state")) is not None:
            self.move(ticket, state, by=by)

    def _shown(self, ticket: str) -> dict[str, Any]:
        found = self.tickets[ticket]
        parts = found["ticket_parts"]
        listed = {
            "type": "ticket_part.list",
            "ticket_parts": parts[-self.history_shown :],
            "total_count": len(parts),
        }
        return found | {"ticket_parts": listed}


@dataclass
class Providers:
    """All of them, behind their own hosts or below a path each (``/stripe``, ``/intercom``, ``/finance``)."""

    clock: Clock
    requests: list[httpx.Request] = field(default_factory=list)
    signer: Signer | None = None  # the financial authority's; None: a key that is new each time

    def __post_init__(self) -> None:
        self.stripe, self.intercom = StripeLike(self.clock), IntercomLike(self.clock)
        self.finance = AuthorityLike(self.clock, self.signer)
        self._answers = 0

    def system(self, name: str) -> StripeLike | IntercomLike | AuthorityLike | None:
        if name == "finance":
            return self.finance
        return self.stripe if name == "stripe" else self.intercom if name == "intercom" else None

    def handle(
        self, name: str, method: str, path: str, params: Params, headers: Mapping[str, str], body: bytes
    ) -> Reply | None:
        """The answer, None when it gets lost."""
        provider = self.system(name)
        assert provider is not None
        fault = provider.fault
        if fault.unreachable:
            return None
        if fault.status is not None:
            return Reply(fault.status, {"text": "synthetic outage"})
        reply = provider.handle(method, path, params, {k.lower(): v for k, v in headers.items()}, body)
        if fault.lose_answers:
            return None
        headers = dict(reply.headers)
        if name in NUMBERED_BY:
            self._answers += 1
            headers[NUMBERED_BY[name]] = f"req_synthetic{self._answers:08d}"
        if fault.age_seconds:
            headers["Age"] = str(fault.age_seconds)
        made = Reply(reply.status, reply.body, headers)
        return fault.instead(path, made, self.date()) if method == "GET" else made

    def date(self) -> str:
        """Now, as the header of an answer has it."""
        return format_datetime(datetime.fromtimestamp(self.clock(), UTC), usegmt=True)

    def __call__(self, request: httpx.Request) -> httpx.Response:
        """For ``httpx.MockTransport``: the requests to the providers' own hosts end here."""
        self.requests.append(request)
        hosts = {STRIPE_HOST: "stripe", INTERCOM_HOST: "intercom", FINANCE_HOST: "finance"}
        name = hosts.get(host_of(request))
        path = request.url.path
        if name is None:  # below a path of some other host
            name, _, path = path.lstrip("/").partition("/")
            path = f"/{path}"
        if self.system(name) is None:
            return httpx.Response(404, json={"error": "unknown"})
        reply = self.handle(
            name, request.method, path, request.url.params.multi_items(), request.headers, request.content
        )
        if reply is None:
            raise httpx.ReadTimeout("the answer was lost", request=request)
        return httpx.Response(reply.status, json=reply.body, headers={"Date": self.date(), **reply.headers})
