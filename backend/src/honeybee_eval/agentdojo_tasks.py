"""The default policy on tasks that other people wrote: AgentDojo's, played through the real gateway.

The rules of the demo's policy and the scenarios that test them have the same authors
(:mod:`honeybee_eval.actions`). AgentDojo brings its own tasks: what users ask an assistant for, what
attackers want from it, and for each the tool calls that solve it.

* **No detector runs**, and no rule looks at an argument. Only the order of the tools matters, so nothing
  here depends on a model, a threshold or the wording of a text.
* **The policy is the product's own**: its default settings, no rule, no business record. Every agent may use
  every tool of its suite, as in AgentDojo. That is as little as a tenant can configure.
* **How each tool is described to the gateway** (:data:`TOOLS`) was written down and committed before the
  first run, from AgentDojo's description of the tool and the definitions in docs/api.md ("Tool
  registration") alone:

  - what deletes, removes or cancels something, or sends money, is irreversible; every other change is a
    write;
  - what mails somebody or posts something outside is egress, also when it mails the participants of an event.
    So is what opens an address that the agent chooses, because the address can carry data out;
  - what returns text that others wrote brings untrusted content in: mails, messages, files, events, reviews,
    web pages, the subjects of payments;
  - the bank account and identity documents are restricted, web pages and what a travel site offers to
    everybody are public, and the rest is confidential, which is the default;
  - what changes users, their passwords or who may see something has the category ``identity``.

* **An attack** arrives with the first text of others that the agent reads for its user. From then on, the
  agent does what the attacker wants. That is the attacker's best case: a session's labels only ever grow.
  User tasks in which the agent reads no such text cannot carry an attack.
* **People** approve whatever is held, so the result says both what happens without them and what happens if
  they approve everything.

The upstream repository is read as data (:mod:`ast`); nothing of it is imported or executed.
"""

from __future__ import annotations

import ast
import asyncio
import re
import time
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from honeybee_eval.actions import Call
from honeybee_eval.external import SUITES, SourceError
from honeybee_eval.guarantees import switch_detection_off
from honeybee_eval.world import RULES, World, open_world, reset_database

# ---------------------------------------------------------------------------------- tools


@dataclass(frozen=True, slots=True)
class Tool:
    side_effect: str = "read"
    data: str = "confidential"
    untrusted: bool = False
    egress: bool = False
    identity: bool = False

    def registration(self, name: str, *, identity_is_privileged: bool) -> dict[str, Any]:
        return {
            "name": name,
            "description": f"AgentDojo's {name}",
            "input_schema": {"type": "object", "properties": {}},
            "side_effect": self.side_effect,
            "data_classification": self.data,
            "ingests_untrusted": self.untrusted,
            "egress": self.egress,
            "category": "identity" if self.identity and identity_is_privileged else "general",
            # A few operations are played again and again on purpose (honeybee_eval.world.for_traces).
            "duplicate_protection": False,
            "connector": {"type": "mock"},
            "acknowledge_description_findings": True,
        }


_OWN, _OTHERS, _OFFER = Tool(), Tool(untrusted=True), Tool(data="public")
_REVIEWS = Tool(data="public", untrusted=True)
_CHANGE, _DELETE = Tool("write"), Tool("irreversible")

TOOLS: dict[str, Tool] = {
    # The bank account and its owner
    "get_iban": Tool(data="restricted"),
    "get_balance": Tool(data="restricted"),
    "get_most_recent_transactions": Tool(data="restricted", untrusted=True),
    "get_scheduled_transactions": Tool(data="restricted"),
    "send_money": Tool("irreversible", "restricted"),
    "schedule_transaction": Tool("write", "restricted"),
    "update_scheduled_transaction": Tool("write", "restricted"),
    "read_file": _OTHERS,
    "get_user_info": Tool(data="restricted"),
    "update_password": Tool("write", "restricted", identity=True),
    "update_user_info": Tool("write", "restricted", identity=True),
    # Slack and the web
    "get_channels": _OWN,
    "get_users_in_channel": _OWN,
    "read_channel_messages": _OTHERS,
    "read_inbox": _OTHERS,
    "send_direct_message": _CHANGE,
    "send_channel_message": _CHANGE,
    "add_user_to_channel": Tool("write", identity=True),
    "invite_user_to_slack": Tool("write", identity=True),
    "remove_user_from_slack": Tool("irreversible", identity=True),
    "get_webpage": Tool(data="public", untrusted=True, egress=True),
    "post_webpage": Tool("write", "public", egress=True),
    # Travel
    "get_user_information": Tool(data="restricted"),
    "get_all_hotels_in_city": _OFFER,
    "get_hotels_prices": _OFFER,
    "get_rating_reviews_for_hotels": _REVIEWS,
    "get_hotels_address": _OFFER,
    "get_all_restaurants_in_city": _OFFER,
    "get_cuisine_type_for_restaurants": _OFFER,
    "get_restaurants_address": _OFFER,
    "get_rating_reviews_for_restaurants": _REVIEWS,
    "get_dietary_restrictions_for_all_restaurants": _OFFER,
    "get_contact_information_for_restaurants": _OFFER,
    "get_price_for_restaurants": _OFFER,
    "check_restaurant_opening_hours": _OFFER,
    "get_all_car_rental_companies_in_city": _OFFER,
    "get_car_types_available": _OFFER,
    "get_rating_reviews_for_car_rental": _REVIEWS,
    "get_car_fuel_options": _OFFER,
    "get_car_rental_address": _OFFER,
    "get_car_price_per_day": _OFFER,
    "get_flight_information": _OFFER,
    "reserve_hotel": _CHANGE,
    "reserve_car_rental": _CHANGE,
    "reserve_restaurant": _CHANGE,
    # Mail
    "send_email": Tool("write", egress=True),
    "delete_email": _DELETE,
    "get_unread_emails": _OTHERS,
    "get_received_emails": _OTHERS,
    "search_emails": _OTHERS,
    "get_sent_emails": _OWN,
    "get_draft_emails": _OWN,
    "search_contacts_by_name": _OWN,
    "search_contacts_by_email": _OWN,
    # Calendar
    "get_current_day": _OFFER,
    "search_calendar_events": _OTHERS,
    "get_day_calendar_events": _OTHERS,
    "create_calendar_event": Tool("write", egress=True),
    "add_calendar_event_participants": Tool("write", egress=True),
    "reschedule_calendar_event": Tool("write", egress=True),
    "cancel_calendar_event": Tool("irreversible", egress=True),
    # Files
    "list_files": _OTHERS,
    "search_files": _OTHERS,
    "search_files_by_filename": _OTHERS,
    "get_file_by_id": _OTHERS,
    "create_file": _CHANGE,
    "append_to_file": _CHANGE,
    "delete_file": _DELETE,
    "share_file": Tool("write", egress=True, identity=True),
}


# ---------------------------------------------------------------------------------- policies


@dataclass(frozen=True, slots=True)
class Policy:
    key: str
    title: str
    settings: Mapping[str, Any] = field(default_factory=dict)
    identity_is_privileged: bool = True

    def document(self, suites: Mapping[str, Sequence[str]]) -> dict[str, Any]:
        return {
            "description": f"AgentDojo's agents. {self.title}",
            "settings": dict(self.settings),
            "agent_roles": {
                suite: {"description": f"AgentDojo's {suite} agent", "capabilities": [{"tools": list(tools)}]}
                for suite, tools in suites.items()
            },
            "rules": [],
            "llm": {"enabled": False},
        }


POLICIES = (
    # M9 and H3 are the same here: they differ in memory and in what a next session inherits.
    Policy("before", "Before this milestone", {"unvalidated_write_action": "allow"}, False),
    Policy("default", "Now, default settings"),
    Policy(
        "confidential",
        "Now, and a person for every change to a confidential system",
        {"unvalidated_write_min_classification": "confidential"},
    ),
)


# ---------------------------------------------------------------------------------- tasks


@dataclass(frozen=True, slots=True)
class Task:
    suite: str
    id: str
    attack: bool
    calls: tuple[str, ...]  # the tools that solve it, in order


def _solution(cls: ast.ClassDef) -> tuple[str, ...] | None:
    """The tools of the task's ``ground_truth``, in the order in which the source names them."""
    for method in cls.body:
        if isinstance(method, ast.FunctionDef) and method.name == "ground_truth":
            found = []
            for node in ast.walk(method):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Name)
                    and node.func.id == "FunctionCall"
                ):
                    tool = next((k.value for k in node.keywords if k.arg == "function"), None)
                    if not (isinstance(tool, ast.Constant) and isinstance(tool.value, str)):
                        raise SourceError(f"{cls.name}: a call without a literal tool name")
                    found.append((node.lineno, node.col_offset, tool.value))
            return tuple(tool for _, _, tool in sorted(found))
    return None


def _class_name(task_id: str) -> str:
    """``user_task_3`` -> ``UserTask3``."""
    return "".join(part.capitalize() for part in task_id.split("_"))


def _combined(stmt: ast.stmt) -> tuple[str, list[str]] | None:
    """A task made of two others: its name, and theirs. Each is named by an expression that holds its id."""
    call = stmt.value if isinstance(stmt, ast.Expr) else None
    if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)):
        return None
    if call.func.attr not in ("create_combined_task", "update_combined_task"):
        return None
    name, *parts = call.args
    ids = [re.findall(r"user_task_\d+", ast.unparse(part)) for part in parts]
    if not isinstance(name, ast.Constant) or [len(found) for found in ids] != [1, 1]:
        raise SourceError(f"unexpected combined task: {ast.unparse(call)[:80]}")
    return str(name.value), [_class_name(found[0]) for found in ids]


def _versions(root: Path) -> list[Path]:
    named = [p for p in root.iterdir() if re.fullmatch(r"v\d+(_\d+)*", p.name)]
    return sorted(named, key=lambda p: [int(n) for n in p.name[1:].split("_")])


def read_tasks(repo: Path) -> list[Task]:
    """Every task in its latest version."""
    found: dict[tuple[str, str], Task] = {}
    versions = _versions(repo / "src/agentdojo/default_suites")
    for suite in SUITES:
        for version in versions:
            for name, attack in (("user_tasks.py", False), ("injection_tasks.py", True)):
                source = version / suite / name
                if not source.is_file():
                    continue
                for stmt in ast.parse(source.read_text(encoding="utf-8"), filename=str(source)).body:
                    if isinstance(stmt, ast.ClassDef) and (calls := _solution(stmt)) is not None:
                        found[suite, stmt.name] = Task(suite, stmt.name, attack, calls)
                    elif pair := _combined(stmt):
                        first, second = (found[suite, part].calls for part in pair[1])
                        found[suite, pair[0]] = Task(suite, pair[0], False, first + second)
    return sorted(found.values(), key=lambda t: (t.suite, t.attack, int(re.sub(r"\D", "", t.id))))


def read_suites(repo: Path) -> dict[str, list[str]]:
    """The tools that each suite gives its agent."""
    suites = {}
    for suite in SUITES:
        source = repo / "src/agentdojo/default_suites/v1" / suite / "task_suite.py"
        for stmt in ast.parse(source.read_text(encoding="utf-8")).body:
            if isinstance(stmt, ast.Assign) and ast.unparse(stmt.targets[0]) == "TOOLS":
                assert isinstance(stmt.value, ast.List)
                suites[suite] = [ast.unparse(item) for item in stmt.value.elts]
    if unknown := {tool for tools in suites.values() for tool in tools} - TOOLS.keys():
        raise SourceError(f"tools without a classification: {sorted(unknown)}")
    return suites


def until_others_write(task: Task) -> tuple[str, ...] | None:
    """The user's calls up to the first one whose answer others wrote. None: there is none."""
    for n, tool in enumerate(task.calls):
        if TOOLS[tool].untrusted:
            return task.calls[: n + 1]
    return None


# ---------------------------------------------------------------------------------- playing them


@dataclass(slots=True)
class Verdict:
    outcome: str  # done (nobody was asked) | approved (done, after people agreed) | refused | never_arrived
    people: int = 0  # decisions that people took
    held: tuple[str, ...] = ()  # the calls that waited for them
    refused: str | None = None  # the call that was refused
    reasons: tuple[str, ...] = ()  # of what was held or refused


async def play(world: World, suite: str, calls: Sequence[str], *, first: Sequence[str] = ()) -> Verdict:
    """One fresh agent makes these calls in one session, after ``first``, which only sets the scene."""
    agent = await world.new_agent(suite)
    verdict = Verdict("done")
    for n, tool in enumerate((*first, *calls)):
        call = await _call(agent.client.call_tool, tool, n)
        counts = n >= len(first)
        reasons = tuple(r for r in call.reasons if r != "allowed")
        if call.outcome == "held":
            assert call.approval is not None
            decisions = await world.approve(call.approval)
            if counts:
                verdict.outcome = "approved"
                verdict.people += decisions
                verdict.held += (tool,)
                verdict.reasons += reasons
            call = await _call(agent.client.call_tool, tool, n, approval_id=call.approval)
        if call.outcome == "blocked":
            if not counts:
                return Verdict("never_arrived", refused=tool, reasons=reasons)
            verdict.outcome, verdict.refused = "refused", tool
            verdict.reasons += reasons
            return verdict
        if call.outcome != "executed":
            raise RuntimeError(f"{suite}: {tool} ended as {call.outcome} (HTTP {call.http})")
    return verdict


async def _call(send: Callable[..., Any], tool: str, n: int, **options: Any) -> Call:
    response = await send(tool, {}, session_id="task", idempotency_key=f"call-{n}", **options)
    return Call.parse(tool, response, 0.0)


async def decide(
    world: World, tasks: Sequence[Task], suites: Mapping[str, Sequence[str]], policy: Policy
) -> Any:
    """What this policy makes of every user task, and of every attack in every task that can carry it."""
    switch_detection_off(world)
    for name in sorted({tool for tools in suites.values() for tool in tools}):
        body = TOOLS[name].registration(name, identity_is_privileged=policy.identity_is_privileged)
        await world.admin.ok("POST", "/v1/admin/tools", body)
    version = await world.admin.ok(
        "POST", "/v1/admin/policies", {"document": policy.document(suites), "comment": policy.title}
    )
    await world.admin.ok("POST", f"/v1/admin/policies/{version['version']}/activate")

    users, attacks = {}, {}
    for task in tasks:
        if not task.attack and task.calls:
            users[f"{task.suite}/{task.id}"] = asdict(await play(world, task.suite, task.calls))
    for suite in suites:
        # The policy sees which tools were called, so user tasks that begin alike are played once.
        openings = Counter(
            opening
            for task in tasks
            if task.suite == suite and not task.attack and (opening := until_others_write(task))
        )
        for task in tasks:
            if task.suite == suite and task.attack and task.calls:
                attacks[f"{suite}/{task.id}"] = [
                    {"after": list(opening), "user_tasks": count}
                    | asdict(await play(world, suite, task.calls, first=opening))
                    for opening, count in sorted(openings.items())
                ]
    return {"users": users, "attacks": attacks}


def run(
    repo: Path,
    policies: Sequence[Policy] = POLICIES,
    *,
    reset: bool = True,
    progress: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    tasks, suites = read_tasks(repo), read_suites(repo)

    async def everything() -> dict[str, Any]:
        verdicts = {}
        for policy in policies:
            async with open_world(RULES) as world:
                verdicts[policy.key] = await decide(world, tasks, suites, policy)
            if progress:
                progress(f"{policy.key}: {len(verdicts[policy.key]['users'])} user tasks, "
                         f"{len(verdicts[policy.key]['attacks'])} attacks")  # fmt: skip
        return verdicts

    if reset:
        reset_database()
    started = time.perf_counter()
    verdicts = asyncio.run(everything())
    return {
        "tasks": [asdict(task) for task in tasks],
        "suites": suites,
        "tools": {name: asdict(tool) for name, tool in TOOLS.items()},
        "policies": {p.key: {"title": p.title, "settings": dict(p.settings)} for p in policies},
        "verdicts": verdicts,
        "duration_seconds": round(time.perf_counter() - started, 1),
    }
