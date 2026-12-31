"""From a company's records to a workflow that rests on them, step by step (ADR-0019).

1. A person picks a template, a starting point and the providers (:func:`catalogue`).
2. :func:`plan` turns the choices into a tool definition and a policy. :func:`review` says what is wrong
   with them, and what a person should know; :func:`coverage` which questions the records answer.
3. A bench (:class:`honeybee.replay.Bench`) decides on the template's examples with that policy
   (:func:`rehearse`). Nothing is asked or sent.
4. :func:`honeybee.gateway.lookups.ask_all` reads one real record of each system, as it does before a
   decision, and the bench says what the policy makes of them.
5. The API saves the tool, switched off, and the policy as a draft (:mod:`honeybee.api.integrations`).
   A person looks at both, replays past cases (:mod:`honeybee.replay`), activates and switches on.

Nothing here changes anything, and what comes out is an ordinary tool and an ordinary policy: the gateway
does not know that they came from a template.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit

from pydantic import BaseModel

from honeybee.db.models import Agent, Tool
from honeybee.gateway.toolschema import definition_hash
from honeybee.gateway.trusted import changes_at
from honeybee.integrations.base import Sources, StartingPoint, Template
from honeybee.integrations.refunds import REFUNDS
from honeybee.policy.engine import DecisionResult
from honeybee.policy.glob import any_match
from honeybee.records import ADAPTERS, FIELDS, NONCE_HEADER, Kind, acting_problem, stated
from honeybee.records.authority import FinancialAuthority, thumbprint
from honeybee.records.intercom import IntercomTicket
from honeybee.replay import Bench

TEMPLATES: dict[str, Template[Any]] = {template.id: template for template in (REFUNDS,)}
# Currencies without a smaller unit (ISO 4217). Read with two decimals, an approval of 50 is one of 5000.
WITHOUT_DECIMALS = frozenset(
    {"bif", "clp", "djf", "gnf", "jpy", "kmf", "krw", "pyg", "rwf", "vnd", "vuv", "xaf", "xof", "xpf"}
)
PROBLEM, WARNING, NOTE = LEVELS = ("problem", "warning", "note")  # what a person reads first, first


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
    own = template.workflow_id(policy, settings)
    workflow = next(w for w in document["workflows"] if w["id"] == own)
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
        paths = [c[k] for c in evidence["conditions"] for k in ("attr", "plus", "value_from") if c.get(k)]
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


def credentials_view(found: Plan, stored: Mapping[str, Credential]) -> list[dict[str, Any]]:
    """For a person who has to store them: each with its host, and with what it has to be able to do."""
    return [
        {
            "name": use.name,
            "host": use.host,
            "reads": use.kind.value if use.kind is not None else None,  # None: it makes the change
            "permission": _permission(found, use),
            "stored": use.name in stored,
            "hosts": list(stored[use.name].hosts) if use.name in stored else [],
        }
        for use in credentials(found)
    ]


def _permission(found: Plan, use: Use) -> str:
    if use.kind is not None:
        return found.sources[use.kind].adapter.about.read_permission
    there = [s.adapter for s in found.sources.values() if s.host == use.host]
    there += [a for a in ADAPTERS.values() if use.host in a.about.hosts]
    known = (a.about.act_permission for a in there)
    return next((text for text in known if text), "What this operation takes, and nothing else")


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
        *_about_the_authority(found, tools),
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
        for reader in sorted({u.name for u in used if u.kind is not None} & _same_as(credential, stored)):
            yield Finding(
                PROBLEM,
                "credential_shared",
                f"'{name}' and '{reader}' are the same key. The one that reads must not be able to act",
            )
    for use in used:
        if use.kind is not Kind.AUTHORIZATION or use.name not in stored:
            continue
        same = _same_as(stored[use.name], stored) - {use.name}
        for other in sorted({u.name for u in used if u.kind is not None} & same):
            yield Finding(
                PROBLEM,
                "credential_shared",
                f"'{use.name}' and '{other}' are the same key. Your financial authority needs one of its own",
            )


def _same_as(credential: Credential, stored: Mapping[str, Credential]) -> set[str]:
    return {name for name, other in stored.items() if other.fingerprint == credential.fingerprint}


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
            "The gateway only decides. Whatever makes the refund has to check the receipt that it gets",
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


def _about_the_authority(found: Plan, tools: Sequence[Tool]) -> Iterable[Finding]:
    """Whether an agent could authorize itself, with this tool or with another, switched on or not."""
    authority = found.sources.get(Kind.AUTHORIZATION)
    if authority is None:
        return
    ours = (found.tool["name"], found.tool["connector"], found.tool["side_effect"])
    others = [(t.name, t.connector, t.side_effect) for t in tools if t.name != ours[0]]
    for name, connector, side_effect in (ours, *others):
        if changes_at(connector, side_effect) == authority.address:
            yield Finding(
                PROBLEM,
                "authority_writable",
                f"'{name}' can change something at {authority.address}. A financial authority is where no "
                "tool of an agent leads",
            )
    payment = found.sources[Kind.PAYMENT]
    if not payment.adapter.lists_refunds(payment.source):
        yield Finding(
            WARNING,
            "authorization_uncounted",
            "The payment records do not list their refunds, so nobody here can tell what is left of an "
            "authorization. A person decides on every refund for which your financial authority does not say "
            "so itself (open_amount)",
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
            f"{about.title}: the gateway cannot see what the credential may do. It needs: "
            f"{about.read_permission}. It must not have: {about.refuse_permission}",
        )
        if configured.adapter.shown_by(source) is None:
            yield Finding(
                WARNING,
                "not_current",
                f"Nothing but a date shows that a {kind} record of {configured.host} is no older copy, so a "
                "person decides on every call. Let the service repeat the value of the question's header "
                f"{NONCE_HEADER} in its answer, and name that field (echo)",
            )
        if isinstance(source, IntercomTicket) and not source.bots_may_file:
            yield _who_creates_tickets(source)
        if getattr(source, "mode", None) == "live":
            yield Finding(NOTE, "live", f"The {kind} records are real ones")
        if isinstance(source, FinancialAuthority):
            keys = "; ".join(f"{jwk['kid']} ({thumbprint(jwk)})" for jwk in source.keys)
            yield Finding(
                NOTE,
                "authority_keys",
                "Whatever these keys have signed lets money go. Compare them, over another way than the one "
                f"they came by, with those of the people who run {source.issuer}: {keys}",
            )
        elif "approval" in configured.adapter.states(source, kind):
            yield Finding(
                NOTE,
                "approval_not_used",
                f"What the {kind} says about an approval authorizes nothing: whoever can write there could "
                "write one. Only your financial authority's statement does",
            )
        read_as = getattr(source, "approval", None) or source
        money = getattr(read_as, "currency", None) or getattr(found.settings, "currency", None)
        if (written := configured.adapter.unusual_unit(str(money))) is not None:
            yield Finding(
                WARNING,
                "unusual_unit",
                f"{about.title} counts {money} in another unit than usual: 5 of them are {written} there. "
                "Every amount has to be in that unit: the limit here, what agents ask for, and what your "
                "financial authority signs",
            )
        if (getattr(read_as, "decimals", None) or 0) > 0 and money in WITHOUT_DECIMALS:
            yield Finding(
                PROBLEM,
                "decimals",
                f"Amounts in {money} have no decimals. Read with {read_as.decimals}, an amount of 50 on the "
                f"{kind} would count as {50 * 10**read_as.decimals}",
            )


def _who_creates_tickets(source: IntercomTicket) -> Finding:
    if source.only_people_create:
        return Finding(
            NOTE,
            "people_create_tickets",
            "You say that no agent, bot or app can create tickets. One that can would file the request for a "
            "refund that it then asks for, and Intercom does not show who has created a ticket",
        )
    return Finding(
        WARNING,
        "who_creates_tickets",
        "Intercom does not show who has created a ticket. So what one says from the start does not count, "
        "and a person decides on the refund, until a person has set what the customer wants and the payment. "
        "If no agent, bot or app can create tickets, say so (only_people_create)",
    )


# ----------------------------------------------------------------------- what the policy decides
def rehearse(found: Plan, bench: Bench, now: datetime) -> list[dict[str, Any]]:
    """The template's examples, and what the bench's policy decides on each."""
    tried = []
    for example in found.template.examples(found.settings, found.sources, now):
        facts = None
        if example.facts is not None:
            facts = bench.seen(example.facts, example.id, example.missing)
        result = bench.decide(example.arguments, facts, now)
        tried.append(
            {"id": example.id, "title": example.title, "arguments": example.arguments} | verdict_view(result)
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
