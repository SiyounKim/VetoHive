"""Policy document validation and limits (T11)."""

from __future__ import annotations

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
