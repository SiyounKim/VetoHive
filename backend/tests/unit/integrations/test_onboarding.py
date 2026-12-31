"""Setting up a ready-made workflow: what the preview says about a person's choices (ADR-0019, ADR-0026)."""

from __future__ import annotations

import copy
from datetime import UTC, datetime
from typing import Any

import pytest

from honeybee.api.definitions import DEFINITION_FIELDS
from honeybee.db.models import Agent, Tool
from honeybee.gateway.toolschema import definition_hash
from honeybee.integrations import onboarding
from honeybee.integrations.onboarding import Credential, Plan
from honeybee.integrations.refunds import REFUNDS, RefundSettings
from honeybee.policy.document import PolicyDocument
from honeybee.records import SourceConfigError, parse_sources, stated
from honeybee.records.authority import thumbprint
from honeybee.replay import ROLE, Bench
from tests.authority import FINANCE

NOW = datetime(2026, 12, 25, 9, 0, tzinfo=UTC)
POINTS = {point.id: point for point in REFUNDS.starting_points}
ROLES = {"agent_roles": {"finance": {"capabilities": [{"tools": ["payments.*"]}]}}}
READ, WRITE = "rk_test_only-reads", "rk_test_only-refunds"


NOTED = {  # an approval that somebody keeps on the ticket
    "approval": {"attribute": "Refund approval", "approved": ["Approved"], "approvers": ["991268011"],
                 "amount": "Refund amount", "currency": "usd", "decimals": 2},
}  # fmt: skip


def chosen(point: str = "authorizations", **more: Any) -> dict[str, Any]:
    """A starting point as a person has filled it in."""
    sources = copy.deepcopy(dict(POINTS[point].sources))
    if "authorization" in sources:
        sources["authorization"]["keys"] = [FINANCE.public()]
    for kind, changes in more.items():
        sources[kind] = {**sources.get(kind, {}), **changes}
    return sources


def planned(
    sources: dict[str, Any] | None = None, policy: dict[str, Any] | None = None, **settings: Any
) -> Plan:
    records = chosen() if sources is None else sources
    choices = RefundSettings.model_validate(dict(POINTS["authorizations"].settings) | settings)
    base = PolicyDocument.model_validate(ROLES | (policy or {})).model_dump(mode="json")
    return onboarding.plan(REFUNDS, choices, parse_sources(records, frozenset()), records, base)


def stored(**changes: Credential | None) -> dict[str, Credential]:
    all_right: dict[str, Credential | None] = {
        "stripe-read": Credential("f1", ("api.stripe.com",), READ),
        "stripe-refunds": Credential("f2", ("api.stripe.com",), WRITE),
        "intercom-read": Credential("f3", ("api.intercom.io",), "token"),
        "crm-read": Credential("f4", ("crm.example.com",), "token"),
        "finance-read": Credential("f5", ("finance.example.com",), "token"),
    }
    named = {name.replace("_", "-"): value for name, value in changes.items()}
    return {name: value for name, value in (all_right | named).items() if value is not None}


def found(
    plan: Plan, credentials: dict[str, Credential] | None = None, tools: Any = ()
) -> dict[str, set[str]]:
    agents = [Agent(slug="a", name="", roles=["finance"])]
    codes: dict[str, set[str]] = {"problem": set(), "warning": set(), "note": set()}
    for finding in onboarding.review(plan, stored() if credentials is None else credentials, tools, agents):
        codes[finding.level].add(finding.code)
    return codes


def test_every_starting_point_becomes_a_tool_and_a_policy_once_it_is_filled_in() -> None:
    for name in POINTS:
        plan = planned(chosen(name))
        assert set(plan.tool) == set(DEFINITION_FIELDS), name
        PolicyDocument.model_validate(plan.policy)
        assert found(plan)["problem"] == set(), name


def test_a_starting_point_names_no_key_so_nobody_authorizes_by_accident() -> None:
    for point in ("authorizations", "customers"):
        with pytest.raises(SourceConfigError, match=r"records\.authorization\.keys"):
            parse_sources(POINTS[point].sources, frozenset())


def test_the_catalogue_says_what_to_ask_for_and_what_a_credential_may_do() -> None:
    (template,) = onboarding.catalogue()
    assert [q["id"] for q in template["questions"]] == list(planned().workflow["evidence"])
    required = {r["kind"]: r["required"] for r in template["records"]}
    assert required == {"payment": True, "ticket": False, "customer": False, "authorization": False}
    for records in template["records"]:
        for provider in records["providers"]:
            assert provider["read_permission"]
            assert provider["refuse_permission"]
            # A form cannot ask for a setting that has no title.
            for name, setting in provider["settings"]["properties"].items():
                assert name == "provider" or setting.get("title"), (provider["provider"], name)
    for name, setting in template["settings"]["properties"].items():
        assert setting.get("description"), name


@pytest.mark.parametrize(
    ("point", "by_records", "by_a_person"),
    [
        ("payments", {"payment_exists", "eligibility", "remaining_amount"},
         {"customer_intent", "financial_authorization", "execution_timing"}),
        ("requests", {"payment_exists", "eligibility", "remaining_amount", "customer_intent"},
         {"financial_authorization", "execution_timing"}),
        ("authorizations", set(REFUNDS.questions), set()),
        ("customers", set(REFUNDS.questions), set()),
    ],
)  # fmt: skip
def test_the_preview_says_which_questions_the_records_answer(
    point: str, by_records: set[str], by_a_person: set[str]
) -> None:
    answered = {a["question"]: a["answered_by"] for a in onboarding.coverage(planned(chosen(point)))}
    assert {q for q, by in answered.items() if by == "records"} == by_records
    assert {q for q, by in answered.items() if by == "person"} == by_a_person
    refusing = onboarding.coverage(planned(chosen(point), unasked="deny"))
    nobody = {a["question"] for a in refusing if a["answered_by"] == "nobody"}
    assert nobody == ({"customer_intent"} if point == "payments" else set())


def test_an_approval_on_a_ticket_answers_no_question() -> None:
    noted = planned(chosen("requests", ticket=NOTED))
    assert onboarding.coverage(noted) == onboarding.coverage(planned(chosen("requests")))
    assert "approval_not_used" in found(noted)["note"]
    assert "approval_not_used" in found(planned(chosen(ticket=NOTED)))["note"]
    assert "approval_not_used" not in found(planned())["note"]


def test_an_authorization_is_of_no_use_when_nobody_can_tell_what_is_left_of_it() -> None:
    """A payment source of one's own without its refunds: how much of the approval is used up is unknown."""
    own = {
        "provider": "json", "id": "payment_id", "url": "https://erp.example.com/payments/{id}",
        "fields": {"id": "id", "status": "state", "currency": "currency", "customer": "customer",
                   "captured_amount": "paid", "refunded_amount": "refunded", "created_at": "at",
                   "disputed": "disputed"},
        "values": {"status": {"paid": ["settled"]}},
    }  # fmt: skip
    settings = {"execution": None}
    without = planned(chosen() | {"payment": own}, **settings)
    # Only an authority that keeps track itself can say it, and whether this one does, nobody knows yet.
    assert "authorization_uncounted" in found(without)["warning"]
    whole = planned(chosen() | {"payment": own | {"refunds": {"path": "refunds"}}}, **settings)
    assert "authorization_uncounted" not in found(whole)["warning"]
    assert all(a["answered_by"] == "records" for a in onboarding.coverage(whole))


def test_the_records_state_what_the_sources_name_and_nothing_else() -> None:
    json = {"provider": "json", "id": "ticket_id", "url": "https://desk.example.com/{id}",
            "fields": {"id": "id", "status": "state"}, "values": {"status": {"open": ["new"]}}}  # fmt: skip
    records = {"payment": chosen("payments")["payment"], "ticket": json}
    fields = stated(parse_sources(records, frozenset()))
    assert {str(kind): sorted(names) for kind, names in fields.items()}["ticket"] == ["found", "id", "status"]
    amounts = {"provider": "json", "id": "payment_id", "url": "https://erp.example.com/{id}",
               "fields": {"id": "id", "remaining_amount": "left"}}  # fmt: skip
    (payment,) = stated(parse_sources({"payment": amounts}, frozenset())).values()
    assert payment == {"found", "id"}  # what is left alone does not say what was paid


# ------------------------------------------------------------------------------ what is wrong or risky
@pytest.mark.parametrize(
    ("credentials", "level", "code"),
    [
        (stored(stripe_read=None), "problem", "credential_missing"),
        (stored(stripe_read=Credential("f1", ("api.stripe.com",), None)), "problem", "credential_unusable"),
        (stored(stripe_read=Credential("f1", ("api.intercom.io",), READ)), "problem",
         "credential_other_host"),
        (stored(stripe_read=Credential("f1", (), READ)), "problem", "credential_unbound"),
        (stored(stripe_refunds=Credential("f2", (), WRITE)), "problem", "credential_unbound"),
        (stored(stripe_refunds=Credential("f2", ("api.stripe.com",), "rk_live_x")), "problem",
         "credential_refused"),
        (stored(stripe_read=Credential("f1", ("api.stripe.com",), "sk_test_everything")), "problem",
         "credential_refused"),
        (stored(stripe_read=Credential("f1", ("api.stripe.com",), "rk_live_x")), "problem",
         "credential_refused"),
        (stored(stripe_refunds=Credential("f2", ("api.stripe.com",), "sk_test_everything")), "problem",
         "credential_refused"),
        (stored(stripe_refunds=Credential("f1", ("api.stripe.com",), READ)), "problem", "credential_shared"),
        # The same value under two names: whoever has the support desk's token has finance's.
        (stored(finance_read=Credential("f3", ("finance.example.com",), "token-of-the-desk"),
                intercom_read=Credential("f3", ("api.intercom.io",), "token-of-the-desk")), "problem",
         "credential_shared"),
        (stored(finance_read=None), "problem", "credential_missing"),
        (stored(finance_read=Credential("f5", (), "token")), "problem", "credential_unbound"),
    ],
)  # fmt: skip
def test_what_the_review_says_about_credentials(
    credentials: dict[str, Credential], level: str, code: str
) -> None:
    assert found(planned())["problem"] == set()
    assert found(planned(), credentials)[level] == {code}


def test_one_credential_for_two_systems_is_looked_at_for_each() -> None:
    crm = {"provider": "json", "id": "customer_id", "url": "https://crm.example.com/{id}",
           "auth": {"type": "bearer", "secret": "intercom-read"}, "fields": {"id": "id"}}  # fmt: skip
    assert found(planned(chosen() | {"customer": crm}))["problem"] == {"credential_other_host"}


def _tool(definition: dict[str, Any], **state: Any) -> Tool:
    values = {"enabled": True, "is_decoy": False, "definition_hash": definition_hash(definition)} | state
    return Tool(**definition, **values)


def test_what_the_review_says_about_tools_that_exist() -> None:
    plan = planned()
    other = plan.tool | {"description": "Refunds of another kind"}
    assert found(plan, tools=[_tool(plan.tool)])["problem"] == set()  # the same definition: nothing to do
    assert found(plan, tools=[_tool(other)])["problem"] == {"tool_in_use"}
    assert "tool_replaced" in found(plan, tools=[_tool(other, enabled=False)])["warning"]
    assert found(plan, tools=[_tool(other, enabled=False, is_decoy=True)])["problem"] == {"tool_is_decoy"}


def test_a_tool_that_can_write_the_evidence_is_pointed_out() -> None:
    writer = planned().tool | {
        "name": "support.update_ticket",
        "connector": {"type": "http", "url": "https://api.intercom.io/tickets/{ticket_id}", "method": "PUT"},
    }
    assert "evidence_writable" in found(planned(), tools=[_tool(writer)])["warning"]
    assert "evidence_writable" not in found(planned(), tools=[_tool(writer, enabled=False)])["warning"]
    reader = writer | {"side_effect": "read"}
    assert "evidence_writable" not in found(planned(), tools=[_tool(reader)])["warning"]


def test_somebody_has_to_say_who_can_create_tickets() -> None:
    """Intercom does not show it. Until somebody says that no program can, a person decides."""
    assert POINTS["requests"].sources["ticket"]["only_people_create"] is False
    not_said, said = found(planned()), found(planned(chosen(ticket={"only_people_create": True})))
    assert "who_creates_tickets" in not_said["warning"] and "people_create_tickets" not in not_said["note"]
    assert "who_creates_tickets" not in said["warning"] and "people_create_tickets" in said["note"]
    whoever = found(planned(chosen(ticket={"bots_may_file": True})))
    assert not {"who_creates_tickets", "people_create_tickets"} & (whoever["warning"] | whoever["note"])


def test_no_tool_of_an_agent_leads_to_the_authority() -> None:
    """An agent that can write there could authorize its own refunds. That is a problem and no warning."""
    writer = planned().tool | {
        "name": "erp.post_entry", "facts": None,
        "connector": {"type": "http", "url": "https://finance.example.com/v1/entries", "method": "POST"},
    }  # fmt: skip
    assert found(planned(), tools=[_tool(writer)])["problem"] == {"authority_writable"}
    # Switched off, it still could be switched on by whoever manages the agents.
    assert found(planned(), tools=[_tool(writer, enabled=False)])["problem"] == {"authority_writable"}
    elsewhere = {"type": "http", "url": "https://finance.example.com:8443/v1/entries", "method": "POST"}
    assert found(planned(), tools=[_tool(writer | {"connector": elsewhere})])["problem"] == set()
    assert found(planned(chosen("requests")), tools=[_tool(writer)])["problem"] == set()
    reader = writer | {"side_effect": "read", "connector": writer["connector"] | {"method": "GET"}}
    assert found(planned(), tools=[_tool(reader)])["problem"] == set()


def test_the_authority_makes_no_refunds_itself() -> None:
    """Not even the refund's own tool may change something at its address."""
    for host, problem in (("finance.example.com", True), ("payments.example.com", False)):
        own = {"type": "http", "method": "POST", "url": f"https://{host}/refunds"}
        plan = planned(execution={"connector": own})
        assert ("authority_writable" in found(plan)["problem"]) == problem, host


def test_the_authoritys_keys_are_named_so_that_people_can_compare_them() -> None:
    notes = onboarding.review(planned(), stored(), [], [])
    [keys] = [f for f in notes if f.code == "authority_keys"]
    assert thumbprint(FINANCE.public()) in keys.text
    assert FINANCE.public()["kid"] in keys.text


def test_a_second_way_to_the_same_operation_is_pointed_out() -> None:
    second = planned().tool | {"name": "payments.pay_out"}
    assert "way_around" in found(planned(), tools=[_tool(second)])["warning"]
    also = {"workflows": [planned().workflow | {"id": "pay-outs", "tools": ["payments.pay_out"]}]}
    assert "way_around" not in found(planned(policy=also), tools=[_tool(second)])["warning"]


def test_whoever_sets_it_up_is_told_when_stripe_counts_a_currency_in_another_unit() -> None:
    """Finance and Stripe would mean different amounts by the same number."""
    assert "unusual_unit" not in found(planned())["warning"]
    for currency in ("isk", "ugx", "mga"):
        assert "unusual_unit" in found(planned(currency=currency))["warning"], currency


def test_an_amount_with_decimals_in_a_currency_without_any_is_a_problem() -> None:
    won = chosen(ticket=copy.deepcopy(NOTED))
    won["ticket"]["approval"] |= {"currency": "krw", "decimals": 2}
    assert "decimals" in found(planned(won, currency="krw"))["problem"]
    won["ticket"]["approval"]["decimals"] = 0
    assert found(planned(won, currency="krw"))["problem"] == set()


def test_who_may_use_the_tool() -> None:
    nobody = planned(policy={"agent_roles": {}})
    assert "no_agent_role" in found(nobody)["note"]
    unmanned = planned(policy={"agent_roles": {"till": {"capabilities": [{"tools": ["payments.refund"]}]}}})
    assert "no_agent" in found(unmanned)["note"]
    assert not {"no_agent", "no_agent_role"} & found(planned())["note"]
    assert "no_user_role" in found(planned(user_permission="refunds:ask"))["warning"]
    granted = {"user_roles": {"clerk": {"permissions": ["refunds:*"]}}}
    assert "no_user_role" not in found(planned(policy=granted, user_permission="refunds:ask"))["warning"]


# ---------------------------------------------------------------------------- what the policy decides
def rehearsed(plan: Plan) -> tuple[list[dict[str, Any]], set[str]]:
    tried = onboarding.rehearse(plan, Bench(plan.tool, PolicyDocument.model_validate(plan.policy)), NOW)
    return tried, {f.code for f in onboarding.about_examples(tried, REFUNDS.questions)}


def test_the_examples_run_through_the_whole_policy() -> None:
    tried, findings = rehearsed(planned())
    assert (tried[0]["id"], tried[0]["decision"], findings) == ("in-order", "allow", set())
    for point in ("payments", "requests"):
        _, findings = rehearsed(planned(chosen(point)))
        assert findings == {"always_a_person"}, point
    # Another rule of the company refuses what the template would let through.
    freeze = {"rules": [{"id": "freeze", "description": "No refunds this week", "effect": "deny",
                         "match": {"tools": ["payments.*"]}}]}  # fmt: skip
    tried, findings = rehearsed(planned(policy=freeze))
    assert (tried[0]["decision"], findings) == ("deny", {"always_refused"})


def test_the_rehearsal_gives_nobody_a_role() -> None:
    """The role that may use the tool is in a copy of the policy only."""
    plan = planned(policy={"agent_roles": {}})
    rehearsed(plan)
    assert plan.policy["agent_roles"] == {}
    assert ROLE not in str(plan.policy)


def test_a_second_visit_replaces_the_workflow_and_leaves_the_rest() -> None:
    mine = {"id": "mine", "effect": "deny", "match": {"tools": ["mail.*"]}}
    first = planned(policy={"rules": [mine]})
    again = onboarding.plan(
        REFUNDS, RefundSettings.model_validate({"currency": "eur", "person_above": 1, "execution": None}),
        first.sources, chosen(), first.policy,
    )  # fmt: skip
    assert [r["id"] for r in again.policy["rules"]].count("mine") == 1
    assert len(again.policy["rules"]) == len(first.policy["rules"])
    assert len(again.policy["workflows"]) == 1
    assert "'eur'" in str(again.policy["workflows"])


def test_a_second_shop_leaves_the_first_one_its_workflow() -> None:
    """The template's id is taken by another tool, so this one gets an id of its own, and keeps it."""
    one = planned()
    two = planned(policy=one.policy, tool="shop.refund", person_above=1)
    assert [(w["id"], w["tools"]) for w in two.policy["workflows"]] == [
        ("customer-refund", ["payments.refund"]),
        ("customer-refund-2", ["shop.refund"]),
    ]
    assert two.workflow["id"] == "customer-refund-2"
    assert "way_around" not in found(two, tools=[_tool(one.tool)])["warning"]
    assert planned(policy=two.policy, tool="shop.refund", person_above=1).policy == two.policy
    # Whoever comes back to the first one changes the first one, and nothing changes its place.
    back = planned(policy=two.policy, person_above=7)
    assert [w["id"] for w in back.policy["workflows"]] == ["customer-refund", "customer-refund-2"]
    limits = {r["id"]: r["conditions"][0]["value"] for r in back.policy["rules"] if "high" in r["id"]}
    assert limits == {"customer-refund-high-amount": 7, "customer-refund-2-high-amount": 1}


def test_a_workflow_that_somebody_has_widened_is_left_as_it_is() -> None:
    wide = {"workflows": [planned().workflow | {"tools": ["payments.*"]}]}
    both = planned(policy=wide).policy["workflows"]
    assert [(w["id"], w["tools"]) for w in both] == [
        ("customer-refund", ["payments.*"]),
        ("customer-refund-2", ["payments.refund"]),
    ]


def test_refunds_need_payment_records() -> None:
    with pytest.raises(ValueError, match="needs payment records"):
        planned({"ticket": chosen()["ticket"]})
