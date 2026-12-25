"""From a company's records to a workflow that rests on them, step by step (ADR-0019).

1. A person picks a template, a starting point and the providers (:func:`catalogue`).
2. :func:`plan` turns the choices into a tool definition and a policy. :func:`review` says what is wrong
   with them, and what a person should know; :func:`coverage` which questions the records answer.
3. :class:`Bench` decides on the template's examples with that policy. Nothing is asked or sent.
4. :func:`honeybee.gateway.lookups.ask_all` reads one real record of each system, as it does before a
   decision, and the :class:`Bench` says what the policy makes of them.
5. The API saves the tool, switched off, and the policy as a draft (:mod:`honeybee.api.integrations`).
   A person looks at both, replays past cases (:mod:`honeybee.replay`), activates and switches on.

Nothing here changes anything, and what comes out is an ordinary tool and an ordinary policy: the gateway
does not know that they came from a template.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit

from pydantic import BaseModel

from honeybee.db.models import Agent, Tenant, Tool
from honeybee.gateway.links import contact_points
from honeybee.gateway.service import argument_errors, policy_input
from honeybee.gateway.toolschema import definition_hash, render_resource
from honeybee.gateway.trusted import arguments_of
from honeybee.integrations.base import Sources, StartingPoint, Template
from honeybee.integrations.refunds import REFUNDS
from honeybee.policy.document import PolicyDocument
from honeybee.policy.engine import CompiledPolicy, DecisionResult, evaluate
from honeybee.policy.facts import TrustedFacts, UserFacts
from honeybee.policy.glob import any_match
from honeybee.records import ADAPTERS, FIELDS, Kind, acting_problem, stated

TEMPLATES: dict[str, Template[Any]] = {template.id: template for template in (REFUNDS,)}
ROLE = "onboarding-example"  # in a copy of the policy only, to see what it says once a role may use the tool
# Currencies without a smaller unit (ISO 4217). Read with two decimals, an approval of 50 is one of 5000.
WITHOUT_DECIMALS = frozenset(
    {"bif", "clp", "djf", "gnf", "jpy", "kmf", "krw", "pyg", "rwf", "vnd", "vuv", "xaf", "xof", "xpf"}
)
PROBLEM, WARNING, NOTE = "problem", "warning", "note"


@dataclass(frozen=True, slots=True)
class Finding:
    level: str  # problem: it cannot be saved like this | warning | note
    code: str
    text: str


@dataclass(frozen=True, slots=True)
class Credential:
    """A stored connector secret. The value is only looked at, never shown."""

    fingerprint: str
    hosts: tuple[str, ...] = ()
    value: str | None = None  # None: it cannot be decrypted


@dataclass(frozen=True, slots=True)
class Use:
    """That the workflow sends a credential to a host."""

    name: str
    host: str
    kind: Kind | None = None  # whose records it reads with it; None: it acts with it


@dataclass(frozen=True, slots=True)
class Plan:
    template: Template[Any]
    settings: BaseModel
    sources: Sources
    tool: dict[str, Any]
    policy: dict[str, Any]
    workflow: dict[str, Any]


def plan(
    template: Template[Any], settings: BaseModel, sources: Sources, records: Mapping[str, Any],
    policy: Mapping[str, Any],
) -> Plan:  # fmt: skip
    """What the choices come to, on top of an existing policy. ``records``: the sources as they were
    given. Raises :class:`ValueError` when they do not go together."""
    missing = sorted(template.needs - set(sources))
    if missing:
        raise ValueError(f"{template.title} needs {', '.join(missing)} records")
    tool = template.tool_definition(settings, sources, records)
    document = template.in_policy(policy, settings, sources)
    workflow = next(w for w in document["workflows"] if w["id"] == template.id)
    return Plan(template, settings, sources, tool, document, workflow)


# ------------------------------------------------------------------------------ what there is
def catalogue() -> list[dict[str, Any]]:
    """The templates and the providers, with what a form needs to ask for their settings."""
    return [
        {
            "id": template.id,
            "title": template.title,
            "description": template.description,
            "questions": [{"id": name, "title": title} for name, title in template.questions.items()],
            "settings": template.settings.model_json_schema(),
            "starting_points": [asdict(point) for point in template.starting_points],
            "records": [
                {
                    "kind": kind.value,
                    "required": kind in template.needs,
                    "fields": list(FIELDS[kind]),
                    "providers": [_provider(name, kind) for name, a in ADAPTERS.items() if kind in a.kinds],
                }
                for kind in Kind
            ],
        }
        for template in TEMPLATES.values()
    ]


def _provider(name: str, kind: Kind) -> dict[str, Any]:
    adapter = ADAPTERS[name]
    return {
        "provider": name,
        "title": adapter.about.title,
        "hosts": list(adapter.about.hosts),
        "checked_against": adapter.about.checked_against,
        "docs": adapter.about.docs or None,
        "read_permission": adapter.about.read_permission,
        "refuse_permission": adapter.about.refuse_permission,
        "settings": adapter.settings.model_json_schema(),
    }


def starting_point(template: str, point: str) -> StartingPoint:
    return next(p for p in TEMPLATES[template].starting_points if p.id == point)


# ------------------------------------------------------------------------- what is wrong or risky
def coverage(found: Plan) -> list[dict[str, Any]]:
    """Which questions the records can answer, and what happens to a call when they cannot."""
    fields = stated(found.sources)
    known = {f"facts.{kind}.{name}" for kind, names in fields.items() for name in names}
    answers = []
    for name, title in found.template.questions.items():
        evidence = found.workflow["evidence"][name]
        paths = [c[k] for c in evidence["conditions"] for k in ("attr", "value_from") if c.get(k)]
        asked = [path for path in dict.fromkeys(paths) if path.startswith("facts.")]
        missing = [path for path in asked if path not in known]
        by = "records" if not missing else "nobody" if evidence["unknown"] == "deny" else "person"
        answers.append(
            {
                "question": name,
                "title": title,
                "answered_by": by,  # nobody: every call is refused
                "records": sorted({path.split(".")[1] for path in asked if path not in missing}),
                "missing": [path.removeprefix("facts.") for path in missing],
            }
        )
    return answers


def credentials(found: Plan) -> list[Use]:
    used = [
        Use(name, configured.host, kind)
        for kind, configured in found.sources.items()
        for name in sorted(configured.source.secrets())
    ]
    connector = found.tool["connector"] or {}
    secret = (connector.get("auth") or {}).get("secret")
    if isinstance(secret, str):
        used.append(Use(secret, _host_of(connector)))
    return used


def not_bound(uses: Iterable[Use], stored: Mapping[str, Credential]) -> list[Use]:
    """The uses of credentials that may be sent anywhere. A ready-made workflow uses none of them:
    otherwise whoever may change a tool can have them sent to a server of their own."""
    return [use for use in uses if use.name in stored and not stored[use.name].hosts]


def _host_of(connector: Mapping[str, Any]) -> str:
    return (urlsplit(str(connector.get("url", ""))).hostname or "").lower()


def review(
    found: Plan, stored: Mapping[str, Credential], tools: Sequence[Tool], agents: Sequence[Agent]
) -> list[Finding]:
    """What a person should know before this is saved. ``tools`` and ``agents``: all of the tenant."""
    return [
        *_about_credentials(found, stored),
        *_about_tools(found, tools),
        *_about_policy(found, agents),
        *_about_sources(found),
    ]


def _about_credentials(found: Plan, stored: Mapping[str, Credential]) -> Iterable[Finding]:
    used = credentials(found)
    for use in not_bound(used, stored):
        yield Finding(
            PROBLEM,
            "credential_unbound",
            f"'{use.name}' may be sent to any host that a tool names. Store it again, for {use.host} only",
        )
    for use in used:
        name, credential = use.name, stored.get(use.name)
        if credential is None:
            yield Finding(PROBLEM, "credential_missing", f"No credential named '{name}' is stored yet")
            continue
        if credential.value is None:
            yield Finding(PROBLEM, "credential_unusable", f"'{name}' cannot be decrypted. Store it again")
            continue
        if credential.hosts and use.host not in credential.hosts:
            meant = ", ".join(credential.hosts)
            yield Finding(
                PROBLEM, "credential_other_host", f"'{name}' is meant for {meant}, and not for {use.host}"
            )
        problem = acting_problem(use.host, credential.value) if use.kind is None else None
        for kind, configured in found.sources.items():
            # A key that acts on the records of a source belongs to the same mode, test or live.
            if use.kind is kind or (use.kind is None and use.host == configured.host):
                problem = problem or configured.adapter.secret_problem(configured.source, credential.value)
        if problem is not None:
            yield Finding(PROBLEM, "credential_refused", f"'{name}': {problem}")
        if use.kind is not None:
            continue
        same = {n for n, other in stored.items() if other.fingerprint == credential.fingerprint}
        for reader in sorted({u.name for u in used if u.kind is not None} & same):
            yield Finding(
                PROBLEM,
                "credential_shared",
                f"'{name}' and '{reader}' are the same key. The one that reads must not be able to act",
            )


def _about_tools(found: Plan, tools: Sequence[Tool]) -> Iterable[Finding]:
    name = found.tool["name"]
    existing = next((t for t in tools if t.name == name), None)
    if existing is not None and existing.definition_hash != definition_hash(found.tool):
        if existing.is_decoy:
            yield Finding(PROBLEM, "tool_is_decoy", f"'{name}' is a decoy. Give the tool another name")
        elif existing.enabled:
            yield Finding(
                PROBLEM,
                "tool_in_use",
                f"'{name}' exists and is switched on. Switch it off first, or give the tool another name",
            )
        else:
            yield Finding(WARNING, "tool_replaced", f"'{name}' exists and gets this definition")
    yield from _about_other_tools(
        found, [t for t in tools if t.enabled and t.name != name and t.side_effect not in ("none", "read")]
    )
    if found.tool["execution_mode"] == "authorize_only":
        yield Finding(
            NOTE,
            "decides_only",
            "VetoHive only decides. Whatever makes the refund has to check the receipt that it gets",
        )


def _about_other_tools(found: Plan, writers: Iterable[Tool]) -> Iterable[Finding]:
    """What agents could reach with other tools: the records that the policy trusts, or the same
    operation without the questions."""
    acting = _host_of(found.tool["connector"] or {})
    hosts = {configured.host: kind for kind, configured in found.sources.items()}
    for tool in writers:
        host = _host_of(tool.connector or {})
        if any(any_match(w["tools"], tool.name) for w in found.policy["workflows"]):
            continue
        if host and host == acting:
            yield Finding(
                WARNING,
                "way_around",
                f"'{tool.name}' also changes something at {host}, and no workflow of the policy covers it",
            )
        elif host in hosts:
            yield Finding(
                WARNING,
                "evidence_writable",
                f"'{tool.name}' can change records at {host}. An agent that may use it could write the "
                f"{hosts[host]} record that it then acts on",
            )


def _about_policy(found: Plan, agents: Sequence[Agent]) -> Iterable[Finding]:
    name = found.tool["name"]
    allowed = [
        role
        for role, what in (found.policy.get("agent_roles") or {}).items()
        if any(any_match(c["tools"], name) for c in what.get("capabilities") or [])
    ]
    if not allowed:
        yield Finding(NOTE, "no_agent_role", f"No agent may use '{name}' yet: no role of the policy names it")
    elif not any(set(allowed) & set(agent.roles or ()) for agent in agents):
        yield Finding(NOTE, "no_agent", f"No agent has a role that may use '{name}': {', '.join(allowed)}")
    needed = found.tool["required_user_permission"]
    roles = (found.policy.get("user_roles") or {}).values()
    if needed and not any(any_match(role.get("permissions") or [], needed) for role in roles):
        yield Finding(
            WARNING, "no_user_role", f"No user role has the permission '{needed}': every call is refused"
        )


def _about_sources(found: Plan) -> Iterable[Finding]:
    for kind, configured in found.sources.items():
        about, source = configured.adapter.about, configured.source
        yield Finding(
            NOTE,
            "permissions_unseen",
            f"{about.title}: VetoHive cannot see what the credential may do. It needs: "
            f"{about.read_permission}. It must not have: {about.refuse_permission}",
        )
        if getattr(source, "mode", None) == "live":
            yield Finding(NOTE, "live", f"The {kind} records are real ones")
        read_as = getattr(source, "approval", None) or source
        money = getattr(read_as, "currency", None) or getattr(found.settings, "currency", None)
        if (getattr(read_as, "decimals", None) or 0) > 0 and money in WITHOUT_DECIMALS:
            yield Finding(
                PROBLEM,
                "decimals",
                f"Amounts in {money} have no decimals. Read with {read_as.decimals}, an amount of 50 on the "
                f"{kind} would count as {50 * 10**read_as.decimals}",
            )


# ----------------------------------------------------------------------- what the policy decides
class Bench:
    """The policy, with an agent and a user in a copy of it who may use the tool: what does it say about a
    call when nothing else is against it? Nobody is asked, nothing runs, and nothing is stored."""

    def __init__(self, found: Plan, document: PolicyDocument) -> None:
        name, needed = found.tool["name"], found.tool["required_user_permission"]
        copy = document.model_dump(mode="json")
        copy["agent_roles"][ROLE] = {"capabilities": [{"tools": [name]}]}
        copy["user_roles"][ROLE] = {"permissions": [needed] if needed else []}
        self.found = found
        self.policy = CompiledPolicy.compile(PolicyDocument.model_validate(copy))
        self.tenant = Tenant(id=uuid.uuid4(), slug=ROLE, name="", status="active", kill_switch=False)
        self.agent = Agent(
            id=uuid.uuid4(), tenant_id=self.tenant.id, slug=ROLE, name="", status="active", roles=[ROLE],
            environment="production", restricted_mode=False, requires_user_context=False, labels={},
        )  # fmt: skip
        self.tool = Tool(
            id=uuid.uuid4(), tenant_id=self.tenant.id, **found.tool, enabled=True, is_decoy=False,
            definition_hash=definition_hash(found.tool),
        )  # fmt: skip

    def problems_with(self, arguments: dict[str, Any]) -> list[str]:
        return argument_errors(self.tool, arguments)

    def decide(self, arguments: dict[str, Any], facts: TrustedFacts | None, now: datetime) -> DecisionResult:
        resource, _ = render_resource(self.tool.resource_template, arguments)
        call = policy_input(
            self.tenant, self.agent, self.tool, self.tool.name, arguments, op_hash="onboarding", now=now,
            resource=resource, errors=(), user=UserFacts(ROLE, frozenset({ROLE})), user_error=None,
            grants=(), has_idempotency_key=True, facts=facts,
            contact_points=contact_points(
                arguments, vouched=arguments_of(self.found.tool["facts"]),
                record=None if facts is None else facts.values,
            ),
        )  # fmt: skip
        return evaluate(call, self.policy)

    def rehearse(self, now: datetime) -> list[dict[str, Any]]:
        """The template's examples, and what the policy decides on each."""
        found, tried = self.found, []
        for example in found.template.examples(found.settings, found.sources, now):
            facts = None if example.facts is None else TrustedFacts(example.facts, sha256=example.id)
            result = self.decide(example.arguments, facts, now)
            tried.append(
                {"id": example.id, "title": example.title, "arguments": example.arguments}
                | verdict_view(result)
            )
        return tried


def verdict_view(result: DecisionResult) -> dict[str, Any]:
    seen = result.as_dict()
    return {name: seen[name] for name in ("decision", "reasons", "evidence")}


def about_examples(tried: Sequence[Mapping[str, Any]], questions: Mapping[str, str]) -> Iterable[Finding]:
    """What it means when even the example with everything in order does not run by itself."""
    first = tried[0]
    if first["decision"] == "allow":
        return
    if first["decision"] == "deny":
        why = "; ".join(r["message"] for r in first["reasons"] if r["effect"] == "deny")
        yield Finding(
            PROBLEM, "always_refused", f"The policy refuses even a call with everything in order: {why}"
        )
        return
    open_questions = [
        questions[answer["question"]]
        for report in first["evidence"]
        for answer in report["answers"]
        if answer["verdict"] != "confirmed" and answer["question"] in questions
    ]
    why = " ".join(open_questions) or "; ".join(r["message"] for r in first["reasons"])
    yield Finding(
        WARNING, "always_a_person", f"A person has to decide on every call. Not answered by records: {why}"
    )
