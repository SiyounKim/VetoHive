"""Tool definitions: JSON Schema validation of arguments, resource templates, definition hashes.

* Schemas must describe an object; only local ``$ref`` (``#/...``) is accepted, so validation
  never fetches remote documents.
* Undeclared top-level arguments are rejected unless the schema explicitly allows them: an
  agent cannot smuggle hidden parameters to a connector.
* Validation messages name the failing path and keyword but never echo the submitted value.
"""

from __future__ import annotations

import re
from functools import lru_cache
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker
from jsonschema.exceptions import SchemaError

from honeybee.canonical import canonical_json, sha256_canonical

TOOL_NAME = r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$"  # as the database wants it, too
USER_PERMISSION = r"^[A-Za-z0-9_.:/*-]{1,128}$"  # that a tool can require of the person served
MAX_SCHEMA_BYTES = 32 * 1024
MAX_ERRORS = 10
MAX_RESOURCE_CHARS = 512  # as on the call's record
_PLACEHOLDER = re.compile(r"\{([a-z_][a-z0-9_]{0,63})\}")
_RESOURCE_VALUE = re.compile(r"[A-Za-z0-9_.@-]{1,200}")


class ToolDefinitionError(ValueError):
    pass


def _walk_refs(node: Any) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            if key in ("$ref", "$dynamicRef") and (not isinstance(value, str) or not value.startswith("#")):
                raise ToolDefinitionError("only local '#/...' references are allowed in tool schemas")
            _walk_refs(value)
    elif isinstance(node, list):
        for item in node:
            _walk_refs(item)


def check_input_schema(schema: Any) -> None:
    if not isinstance(schema, dict):
        raise ToolDefinitionError("input_schema must be a JSON object")
    if len(canonical_json(schema).encode()) > MAX_SCHEMA_BYTES:
        raise ToolDefinitionError("input_schema is too large")
    if schema.get("type") != "object":
        raise ToolDefinitionError("input_schema must have type 'object'")
    _walk_refs(schema)
    try:
        Draft202012Validator.check_schema(schema)
    except SchemaError as exc:
        raise ToolDefinitionError(f"invalid JSON Schema: {exc.message[:200]}") from exc


def check_resource_template(template: str | None, schema: dict[str, Any]) -> None:
    if template is None:
        return
    if len(template) > 256 or not re.fullmatch(r"[A-Za-z0-9_.:/{}@*-]+", template):
        raise ToolDefinitionError("resource_template contains unsupported characters")
    props = schema.get("properties", {})
    for name in _PLACEHOLDER.findall(template):
        if name not in props:
            raise ToolDefinitionError(f"resource_template references unknown argument '{name}'")
    if "{" in _PLACEHOLDER.sub("", template) or "}" in _PLACEHOLDER.sub("", template):
        raise ToolDefinitionError("resource_template has malformed placeholders")


def check_identity_arguments(names: list[str], schema: dict[str, Any]) -> None:
    """The arguments that make two calls the same operation (honeybee.gateway.duplicates)."""
    declared = schema.get("properties", {})
    for name in names:
        if name not in declared:
            raise ToolDefinitionError(f"identity_arguments names unknown argument '{str(name)[:64]}'")


@lru_cache(maxsize=2048)
def _validator(schema_json: str) -> Draft202012Validator:
    import json

    return Draft202012Validator(json.loads(schema_json), format_checker=FormatChecker())


def validate_arguments(schema: dict[str, Any], args: Any) -> list[str]:
    """Return a bounded list of value-free error descriptions (empty when valid)."""
    if not isinstance(args, dict):
        return ["$: arguments must be an object"]
    errors: list[str] = []
    if schema.get("additionalProperties") is None and "patternProperties" not in schema:
        declared = set(schema.get("properties", {}))
        for key in sorted(set(args) - declared)[:MAX_ERRORS]:
            errors.append(f"$: unexpected argument '{key[:64]}'")
    validator = _validator(canonical_json(schema))
    for err in sorted(validator.iter_errors(args), key=lambda e: list(e.absolute_path))[:MAX_ERRORS]:
        path = "$" + "".join(f"[{p}]" if isinstance(p, int) else f".{p}" for p in err.absolute_path)
        errors.append(f"{path[:200]}: failed '{err.validator}' constraint")
    return errors[:MAX_ERRORS]


def render_resource(template: str | None, args: dict[str, Any]) -> tuple[str | None, str | None]:
    """Render ``customer:{customer_id}``. Returns (resource, error)."""
    if template is None:
        return None, None
    problems: list[str] = []

    def sub(m: re.Match[str]) -> str:
        value = args.get(m.group(1))
        if isinstance(value, bool) or not isinstance(value, str | int):
            problems.append(m.group(1))
            return ""
        text = str(value)
        if not _RESOURCE_VALUE.fullmatch(text):
            problems.append(m.group(1))
            return ""
        return text

    resource = _PLACEHOLDER.sub(sub, template)
    if problems:
        return None, f"argument(s) {', '.join(sorted(set(problems)))} cannot identify a resource"
    if len(resource) > MAX_RESOURCE_CHARS:
        return None, f"the resource's name is longer than {MAX_RESOURCE_CHARS} characters"
    return resource, None


# Added after tools were first registered. A tool that does not use them keeps the hash it has, so
# an upgrade does not invalidate approvals and "operation hash" values that are still in use.
_LATER_FIELDS: dict[str, Any] = {
    "requires_idempotency_key": False,
    "duplicate_protection": True,
    "identity_arguments": [],
    "facts": {},
    "privileged": False,
    "memory": {},
}


def definition_hash(definition: dict[str, Any]) -> str:
    """Hash of everything that changes what a tool does or how it is governed."""
    fields = (
        "name",
        "description",
        "input_schema",
        "side_effect",
        "data_classification",
        "egress",
        "ingests_untrusted",
        "category",
        "required_user_permission",
        "resource_template",
        "execution_mode",
        "connector",
        "egress_allowed_domains",
    )
    later = {k: definition[k] for k, unset in _LATER_FIELDS.items() if definition.get(k, unset) != unset}
    return sha256_canonical({k: definition.get(k) for k in fields} | later)
