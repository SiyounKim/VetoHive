"""Policy document validation and limits (T11)."""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

from honeybee.policy.document import DEFAULT_POLICY, PolicyDocument


def test_default_policy_is_deny_by_default() -> None:
    assert DEFAULT_POLICY.agent_roles == {}
    assert DEFAULT_POLICY.settings.irreversible_requires_approval


@pytest.mark.parametrize(
    "doc",
    [
        {"unknown_field": 1},
        {"rules": [{"id": "Bad ID", "effect": "deny", "match": {"tools": ["x"]}}]},
        {"rules": [{"id": "r", "effect": "permit", "match": {"tools": ["x"]}}]},
        {"rules": [{"id": "r", "effect": "deny", "match": {"tools": []}}]},
        {"rules": [{"id": "r", "effect": "deny", "match": {"tools": ["(.*)+"]}}]},  # no regex
        {
            "rules": [
                {"id": "r", "effect": "deny", "match": {"tools": ["x"]}},
                {"id": "r", "effect": "deny", "match": {"tools": ["y"]}},
            ]
        },
        {
            "rules": [
                {
                    "id": "r",
                    "effect": "deny",
                    "match": {"tools": ["x"]},
                    "conditions": [{"attr": "secrets.x", "op": "eq", "value": 1}],
                }
            ]
        },
        {
            "rules": [
                {
                    "id": "r",
                    "effect": "deny",
                    "match": {"tools": ["x"]},
                    "conditions": [{"attr": "args.a", "op": "between", "value": [5, 1]}],
                }
            ]
        },
        {
            "rules": [
                {
                    "id": "r",
                    "effect": "deny",
                    "match": {"tools": ["x"]},
                    "conditions": [{"attr": "args.a", "op": "in", "value": "not-a-list"}],
                }
            ]
        },
        {"agent_roles": {"Bad Role": {"capabilities": []}}},
        {"settings": {"approval_ttl_seconds": 5}},
        {"rules": [{"id": f"r{i}", "effect": "deny", "match": {"tools": ["x"]}} for i in range(501)]},
    ],
)
def test_invalid_documents_rejected(doc: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        PolicyDocument.model_validate(doc)


RELEASE: dict[str, Any] = {
    "id": "r",
    "effect": "release",
    "match": {"tools": ["billing.refund"]},
    "releases": ["unvalidated_write"],
    "conditions": [{"attr": "facts.status", "op": "eq", "value": "approved"}],
}


def test_a_release_rule_rests_on_something_no_agent_controls() -> None:
    def valid(**change: Any) -> bool:
        try:
            PolicyDocument.model_validate({"rules": [RELEASE | change]})
        except ValidationError:
            return False
        return True

    assert valid()
    compared = {"attr": "args.amount", "op": "lte", "value_from": "facts.amount"}
    signed = {"attr": "user.attributes.manager", "op": "eq", "value": True}
    for condition in (compared, signed):
        assert valid(conditions=[condition])
    for condition in (
        {"attr": "args.status", "op": "eq", "value": "approved"},  # the agent's own words
        {"attr": "agent.labels.team", "op": "eq", "value": "billing"},
        {"attr": "user.roles", "op": "contains", "value": "customer"},
        {"attr": "facts.disputed", "op": "not_exists"},  # true where there is no record at all
    ):
        assert not valid(conditions=[condition])
        assert valid(conditions=[condition, compared])
    assert not valid(conditions=[])
    # It names what it lifts, and only what a record can answer.
    assert not valid(releases=[])
    for hold in ("irreversible_operation", "risk_threshold_approval", "privileged_write", "*"):
        assert not valid(releases=[hold])
    assert not valid(obligations={"redact_output": ["*"]})
    assert not valid(approvers=2)
    assert not valid(effect="allow") and not valid(effect="deny")


def test_a_release_rule_cannot_reward_risk() -> None:
    """Conditions on risk and session may only become false as the risk rises."""
    for attr, op, value, ok in (
        ("risk.level", "lt", "high", True),
        ("risk.level", "gte", "high", False),
        ("session.labels", "not_contains", "untrusted_content", True),
        ("session.labels", "contains", "untrusted_content", False),
        ("session.sensitive_resources", "all_in", ["customer:c-1"], True),
        ("session.sensitive_resources", "contains_any", ["customer:c-1"], False),
        ("session.sensitive_resources", "not_all_in", ["customer:c-1"], False),
        ("session.max_classification", "neq", "restricted", False),
    ):
        conditions = [*RELEASE["conditions"], {"attr": attr, "op": op, "value": value}]
        doc = {"rules": [RELEASE | {"conditions": conditions}]}
        if ok:
            PolicyDocument.model_validate(doc)
        else:
            with pytest.raises(ValidationError, match="release rules may only use"):
                PolicyDocument.model_validate(doc)


@pytest.mark.parametrize(
    "condition",
    [
        {"attr": "args.a", "op": "lte", "value": 1, "value_from": "facts.a"},
        {"attr": "args.a", "op": "exists", "value_from": "facts.a"},
        {"attr": "args.a", "op": "between", "value_from": "facts.a"},
        {"attr": "args.a", "op": "glob", "value_from": "facts.a"},  # no patterns out of data
        {"attr": "args.a", "op": "lte", "value_from": "secrets.a"},
        {"attr": "args.level", "op": "gt", "value_from": "risk.level"},
        {"attr": "args.names", "op": "all_in", "value_from": "session.labels"},
        {"attr": "args.names", "op": "all_in", "value": []},
        {"attr": "args.names", "op": "not_all_in", "value": []},
        {"attr": "args.names", "op": "not_all_in", "value": "acme.example"},
        # Totals are of amounts, and compared with an amount.
        {"attr": "args.a", "plus": "facts.a", "op": "eq", "value": 1},
        {"attr": "args.a", "plus": "facts.a", "op": "in", "value": [1]},
        {"attr": "args.a", "plus": "facts.a", "op": "exists"},
        {"attr": "args.a", "plus": "facts.a", "op": "between", "value": [1, 2]},
        {"attr": "args.a", "plus": "facts.a", "op": "older_than_days", "value": 1},
        {"attr": "args.a", "plus": "facts.a", "op": "gt", "value": "high"},
        {"attr": "args.a", "plus": "facts.a", "op": "gt"},
        {"attr": "args.a", "plus": "secrets.a", "op": "gt", "value": 1},
        {"attr": "args.a", "plus": "risk.score", "op": "gt", "value": 1},
        {"attr": "session.tool_call_count", "plus": "args.a", "op": "gt", "value": 1},
        {"attr": "args.a", "plus": ["facts.a", "facts.b"], "op": "gt", "value": 1},
    ],
)
def test_what_a_condition_cannot_compare(condition: dict[str, Any]) -> None:
    rule = {"id": "r", "effect": "deny", "match": {"tools": ["x"]}, "conditions": [condition]}
    with pytest.raises(ValidationError):
        PolicyDocument.model_validate({"rules": [rule]})


def test_a_policy_without_totals_keeps_its_hash() -> None:
    """Receipts and the audit trail name a policy by its hash, and hold it from before there were totals."""
    condition = {"attr": "args.amount", "op": "gt", "value": 500}
    rule = {"id": "r", "effect": "deny", "match": {"tools": ["x"]}, "conditions": [condition]}
    plain = PolicyDocument.model_validate({"rules": [rule]})
    assert "plus" not in plain.model_dump(mode="json")["rules"][0]["conditions"][0]
    total = {"rules": [rule | {"conditions": [condition | {"plus": "facts.refunded"}]}]}
    document = PolicyDocument.model_validate(total)
    assert document.model_dump(mode="json")["rules"][0]["conditions"][0]["plus"] == "facts.refunded"
    assert document.content_hash() != plain.content_hash()


def test_the_number_of_approvers_has_limits() -> None:
    rule = {"id": "r", "effect": "require_approval", "match": {"tools": ["x"]}}
    for people, ok in ((1, True), (5, True), (0, False), (6, False)):
        for doc in (
            {"rules": [rule | {"approvers": people}]},
            {"settings": {"irreversible_approvers": people}},
            {"settings": {"privileged_write_approvers": people}},
        ):
            if ok:
                PolicyDocument.model_validate(doc)
            else:
                with pytest.raises(ValidationError):
                    PolicyDocument.model_validate(doc)


def test_what_a_privileged_write_does_after_untrusted_content_cannot_be_switched_off() -> None:
    with pytest.raises(ValidationError):
        PolicyDocument.model_validate({"settings": {"untrusted_privileged_write_action": "allow"}})
    s = DEFAULT_POLICY.settings
    assert (s.unvalidated_write_action, s.untrusted_privileged_write_action) == ("require_approval", "deny")
    assert s.privileged_write_requires_approval


def test_content_hash_is_stable_and_sensitive() -> None:
    a = PolicyDocument.model_validate({"agent_roles": {"r": {"capabilities": [{"tools": ["x"]}]}}})
    b = PolicyDocument.model_validate({"agent_roles": {"r": {"capabilities": [{"tools": ["x"]}]}}})
    c = PolicyDocument.model_validate({"agent_roles": {"r": {"capabilities": [{"tools": ["y"]}]}}})
    assert a.content_hash() == b.content_hash() != c.content_hash()


def test_redaction_obligations_must_name_known_data_types() -> None:
    """A misspelled data type would silently redact nothing, so it is a validation error."""
    rule = {"id": "r", "effect": "allow", "match": {"tools": ["crm.*"]}}
    ok = PolicyDocument.model_validate(
        {"rules": [rule | {"obligations": {"redact_output": ["credit_card", "email_address", "*"]}}]}
    )
    assert ok.rules[0].obligations is not None
    with pytest.raises(ValidationError, match="unknown data types"):
        PolicyDocument.model_validate({"rules": [rule | {"obligations": {"redact_output": ["email"]}}]})
