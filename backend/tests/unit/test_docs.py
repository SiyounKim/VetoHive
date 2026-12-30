"""The reference documentation matches the code.

* docs/api.md lists every route with the scope or permission the code checks, and no other.
* docs/database.md lists every table and column, and no other.
* docs/configuration.md lists every setting with its default.
* docs/policy-language.md covers every field, default, operator, attribute and response action, every
  field of a record, and its example of a workflow is one.
* docs/threat-mappings.md lists every detection category with the framework IDs it records, and
  names every MITRE ATLAS ID the docs cite.
* docs/dependencies.md lists every Python package the API image installs and every npm package the
  dashboard image ships, and no other.
* The documents that count the alert rules and their tests count them right.
* IDs cited anywhere in the docs (T01, RR-1, AC-01, SR-01, W1, SA-1, TB1) exist where they are defined.
* Every test that a document cites as evidence exists.
* Relative links and #anchors in the Markdown files resolve, and no table is cut in two.
"""

from __future__ import annotations

import enum
import json
import re
import tomllib
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, get_args

import pytest
from fastapi.routing import APIRoute
from packaging.markers import Marker

from honeybee.app import create_app
from honeybee.config import Settings
from honeybee.db.models import Base
from honeybee.detection.dlp import DATA_TYPE_NAMES
from honeybee.detection.taxonomy import CATEGORIES
from honeybee.domain import AgentStatus, SideEffect, TenantStatus
from honeybee.policy import document as doc_model
from honeybee.policy.engine import build_context
from honeybee.policy.facts import AgentFacts, PolicyInput, TenantFacts, ToolFacts, UserFacts
from honeybee.records.base import FIELDS

ROOT = Path(__file__).resolve().parents[3]
DOCS = ROOT / "docs"
PROMETHEUS = ROOT / "deploy" / "observability" / "prometheus"
METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")


def _read(name: str) -> str:
    return (DOCS / name).read_text(encoding="utf-8")


def _section(text: str, heading: str) -> str:
    """The text under ``## <heading>`` up to the next second-level heading."""
    match = re.search(rf"^## {re.escape(heading)}\n(.*?)(?=^## |\Z)", text, re.M | re.S)
    assert match is not None, heading
    return match.group(1)


def _table_rows(text: str) -> list[list[str]]:
    """Cells of every Markdown table row outside code fences (separator rows dropped)."""
    rows: list[list[str]] = []
    in_code = False
    for line in text.splitlines():
        if line.startswith("```"):
            in_code = not in_code
        if in_code or not line.startswith("|"):
            continue
        cells = [c.strip() for c in re.split(r"(?<!\\)\|", line.strip())[1:-1]]
        if cells and not all(re.fullmatch(r":?-+:?", c) for c in cells):
            rows.append(cells)
    return rows


# ------------------------------------------------------------------------------------ API


def _app_routes() -> dict[tuple[str, str], APIRoute]:
    app = create_app(Settings(env="development", api_surface="all", deception_enabled=True))
    routes: dict[tuple[str, str], APIRoute] = {}

    def walk(items: list[Any]) -> None:
        for route in items:
            if isinstance(route, APIRoute):
                for method in route.methods & set(METHODS):
                    routes[(method, route.path)] = route
            elif (inner := getattr(route, "original_router", None)) is not None:
                walk(inner.routes)  # FastAPI wraps included routers; their own routes carry full paths

    walk(app.routes)
    # The OpenAPI schema is public API: every operation in it must have been found above.
    for path, operations in app.openapi()["paths"].items():
        for method in operations:
            assert (method.upper(), path) in routes, (method, path)
    return routes


def _checked_permissions(route: APIRoute) -> set[str]:
    """Scopes and permissions bound into the route's ``require(...)``/``agent_scope(...)`` dependencies."""
    found: set[str] = set()
    stack = list(route.dependant.dependencies)
    while stack:
        dep = stack.pop()
        call = dep.call
        qualname = getattr(call, "__qualname__", "")
        if qualname.startswith(("require.", "agent_scope.")) and getattr(call, "__closure__", None):
            for cell in call.__closure__:  # one scope, or the permissions that are needed together
                bound = cell.cell_contents
                found.update(
                    (bound,) if isinstance(bound, str) else bound if isinstance(bound, tuple) else ()
                )
        stack.extend(dep.dependencies)
    return found


def _documented_routes() -> dict[tuple[str, str], str]:
    """``(method, path) -> credential cell`` from every table row that starts with a route."""
    out: dict[tuple[str, str], str] = {}
    for cells in _table_rows(_read("api.md")):
        m = re.fullmatch(r"`(GET|POST|PUT|PATCH|DELETE) (/\S*)`", cells[0])
        if m and len(cells) > 1:
            key = (m.group(1), m.group(2))
            assert key not in out, f"{key} is listed twice in docs/api.md"
            out[key] = cells[1]
    return out


def test_api_doc_lists_every_route_and_no_other() -> None:
    routes, documented = set(_app_routes()), set(_documented_routes())
    assert routes - documented == set(), "routes missing from docs/api.md"
    assert documented - routes == set(), "docs/api.md lists routes the app does not have"


def test_api_doc_names_the_permission_each_route_checks() -> None:
    routes = _app_routes()
    for key, cell in _documented_routes().items():
        named = set(re.findall(r"`([a-z_]+:[a-z_]+|mcp)`", cell))
        assert named == _checked_permissions(routes[key]), f"{key}: docs say {cell!r}"


def test_api_doc_role_table_matches_rbac() -> None:
    from honeybee.auth.rbac import READ, ROLE_PERMISSIONS

    text = _section(_read("api.md"), "Role permissions")
    rows = {c[0].strip("`"): c[1] for c in _table_rows(text) if c[0].strip("`") in ROLE_PERMISSIONS}
    assert set(rows) == set(ROLE_PERMISSIONS)
    read_line = re.search(r"Read access is (.+?)\.\n", text, re.S)
    assert read_line is not None
    assert set(re.findall(r"`([a-z_]+:[a-z_]+)`", read_line.group(1))) == set(READ)
    for role, permissions in ROLE_PERMISSIONS.items():
        if role == "admin":
            assert "`*`" in rows[role]
            continue
        named = set(re.findall(r"`([a-z_]+:[a-z_]+)`", rows[role]))
        if "Read access" in rows[role]:
            named |= set(READ)
        assert named == set(permissions), role


# ------------------------------------------------------------------------------- database


def test_database_doc_lists_every_table_and_column_and_no_other() -> None:
    documented: dict[str, set[str]] = {}
    current: str | None = None
    in_code = False
    for line in _read("database.md").splitlines():
        if line.startswith("```"):
            in_code = not in_code
        if in_code:
            continue
        heading = re.fullmatch(r"### `([a-z_]+)`", line)
        if heading:
            current = heading.group(1)
            documented[current] = set()
        elif line.startswith("## "):
            current = None
        elif current and (col := re.match(r"\| `([a-z_0-9]+)` \|", line)):
            documented[current].add(col.group(1))
    actual = {name: set(table.c.keys()) for name, table in Base.metadata.tables.items()}
    assert set(documented) == set(actual)
    for name, columns in actual.items():
        assert documented[name] == columns, name


# -------------------------------------------------------------------------- configuration


def _doc_default(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, enum.Enum):
        return str(value.value)
    if value is None:
        return "null"
    return str(value)


def test_configuration_doc_lists_every_setting_with_its_default() -> None:
    extras = {
        "HONEYBEE_DB_APP_ROLE",
        "HONEYBEE_DB_AUTH_ROLE",
        "HONEYBEE_ALEMBIC_INI",
        "HONEYBEE_REQUIRE_DB_TESTS",
    }
    rows = {
        c[0].strip("`"): c[1]
        for c in _table_rows(_read("configuration.md"))
        if re.fullmatch(r"`HONEYBEE_[A-Z_]+`", c[0])
    }
    fields = {f"HONEYBEE_{name.upper()}": f for name, f in Settings.model_fields.items()}
    assert set(fields) - set(rows) == set(), "settings missing from docs/configuration.md"
    assert set(rows) - set(fields) - extras == set(), "docs/configuration.md lists unknown settings"
    for env_name, field in fields.items():
        cell = rows[env_name]
        default = field.default_factory() if field.default_factory is not None else field.default  # type: ignore[call-arg]
        literal = re.fullmatch(r"`([^`]*)`", cell)
        if cell == "none":
            assert default in (None, []), env_name
        elif literal:
            assert literal.group(1) == _doc_default(default), env_name


# ------------------------------------------------------------------------ policy language

POLICY_MODELS = (
    doc_model.PolicyDocument,
    doc_model.PolicySettings,
    doc_model.LLMPolicy,
    doc_model.ModelPrice,
    doc_model.Rule,
    doc_model.RuleMatch,
    doc_model.Condition,
    doc_model.Obligations,
    doc_model.Capability,
    doc_model.AgentRole,
    doc_model.UserRole,
    doc_model.ResponseRule,
    doc_model.ResponseTrigger,
)


def _backticked(text: str) -> str:
    """Inline code spans, outside fenced blocks."""
    return " ".join(re.findall(r"`([^`\n]+)`", re.sub(r"```.*?```", "", text, flags=re.S)))


def test_policy_doc_covers_every_field_operator_and_action() -> None:
    text = _read("policy-language.md")
    code = _backticked(text)
    for model in POLICY_MODELS:
        for name in model.model_fields:
            assert re.search(rf"(?<![A-Za-z_]){name}(?![A-Za-z_])", code), f"{model.__name__}.{name}"
    for op in get_args(doc_model.ConditionOp):
        assert f"`{op}`" in text, op
    for action in get_args(doc_model.ResponseActionName):
        assert f"`{action}`" in text, action
    for data_type in DATA_TYPE_NAMES:
        assert f"`{data_type}`" in text, data_type


def test_policy_doc_lists_every_condition_attribute() -> None:
    inp = PolicyInput(
        tenant=TenantFacts(id="t", status=TenantStatus.ACTIVE),
        agent=AgentFacts(id="a", slug="bot", status=AgentStatus.ACTIVE),
        tool=ToolFacts(name="crm.get_customer", side_effect=SideEffect.READ),
        tool_name="crm.get_customer",
        args={},
        operation_hash="0" * 64,
        now=datetime(2026, 1, 1, tzinfo=UTC),
        user=UserFacts(subject="u"),
    )
    code = _backticked(_read("policy-language.md"))
    for root, attrs in build_context(inp).items():
        assert root in doc_model.ATTRIBUTE_ROOTS
        if root in ("args", "facts"):  # the call's own arguments, and the fields a tool's facts name
            assert f"{root}.<name>" in code
            continue
        for key in attrs:
            assert re.search(rf"(?<![A-Za-z_.]){root}\.{key}(?![A-Za-z_])", code), f"{root}.{key}"


@pytest.mark.parametrize(
    ("model", "heading"), [(doc_model.PolicySettings, "Settings"), (doc_model.LLMPolicy, "LLM proxy")]
)
def test_policy_doc_defaults_match_the_model(model: Any, heading: str) -> None:
    section = _section(_read("policy-language.md"), heading)
    rows = {c[0].strip("`"): c[1] for c in _table_rows(section) if c[0].startswith("`")}
    instance = model()
    for name in model.model_fields:
        value = getattr(instance, name)
        expected = (
            {list: "[]", dict: "{}"}.get(type(value))
            if not value and isinstance(value, list | dict)
            else None
        )
        assert rows[name] == f"`{expected or _doc_default(value)}`", name


def test_policy_doc_lists_every_field_of_every_record() -> None:
    section = _section(_read("policy-language.md"), "Trusted records and release rules")
    rows = {cells[0]: cells[1] for cells in _table_rows(section)}
    for kind, fields in FIELDS.items():
        described = set(re.findall(r"`([a-z_]+)`", rows[f"`facts.{kind.value}`"]))
        words = {word for values in fields.values() if isinstance(values, tuple) for word in values}
        assert described == set(fields) | words, kind


def test_the_workflow_in_the_policy_doc_is_one() -> None:
    section = _section(_read("policy-language.md"), "Workflows that need evidence")
    match = re.search(r"```json\n(.*?)```", section, re.S)
    assert match is not None
    [workflow] = doc_model.PolicyDocument.model_validate(json.loads(f"{{{match.group(1)}}}")).workflows
    for name, evidence in workflow.evidence.questions():
        assert f"`{name}`" in section
        for given in ("refuted", "unknown"):
            default = doc_model.Evidence.model_fields[given].default
            assert f"| `evidence.<question>.{given}` | `{default}` |" in section
            assert getattr(evidence, given) in ("deny", "require_approval")


# ------------------------------------------------------------------------ threat mappings

ATLAS_ID = re.compile(r"AML\.[TM]\d{4}(?:\.\d{3})?")


def _atlas_rows() -> dict[str, list[str]]:
    """Rows of the ATLAS technique and mitigation tables in docs/threat-mappings.md, by ID."""
    text = _read("threat-mappings.md")
    rows: dict[str, list[str]] = {}
    for heading in ("MITRE ATLAS techniques", "MITRE ATLAS mitigations"):
        for cells in _table_rows(_section(text, heading)):
            ident = cells[0].strip("`")
            if ATLAS_ID.fullmatch(ident):
                assert ident not in rows, f"{ident} is listed twice"
                rows[ident] = cells
    return rows


def test_threat_mappings_list_the_taxonomy_with_its_framework_ids() -> None:
    text = _read("threat-mappings.md")
    crosswalk = {
        cells[1]: cells[0]
        for cells in _table_rows(_section(text, "OWASP Top 10 for LLM Applications"))
        if re.fullmatch(r"LLM\d{2}:2026", cells[0])
    }
    assert len(crosswalk) == 10
    assert all(re.fullmatch(r"LLM\d{2}:2025", old) for old in crosswalk)
    rows = {
        cells[0].strip("`"): cells
        for cells in _table_rows(_section(text, "Detection categories"))
        if cells[0].startswith("`")
    }
    assert set(rows) == set(CATEGORIES)
    for name, meta in CATEGORIES.items():
        _, _, atlas, owasp_2025, owasp_2026 = rows[name]
        assert ATLAS_ID.findall(atlas) == list(meta.atlas), name
        assert re.findall(r"LLM\d{2}:2025", owasp_2025) == list(meta.owasp_llm), name
        assert re.findall(r"LLM\d{2}:2026", owasp_2026) == [crosswalk[i] for i in meta.owasp_llm], name


def test_atlas_ids_cited_in_the_docs_are_listed_in_the_mappings() -> None:
    """One place names every ATLAS ID the docs use; it was checked against the ATLAS release."""
    rows = _atlas_rows()
    for path in _markdown_files():
        cited = set(ATLAS_ID.findall(path.read_text(encoding="utf-8")))
        assert cited - set(rows) == set(), path.relative_to(ROOT)
    for meta in CATEGORIES.values():
        assert set(meta.atlas) <= set(rows)
    provided = {
        ident.removeprefix("AML.")
        for ident, cells in rows.items()
        if ident.startswith("AML.M") and not cells[2].startswith("Not provided")
    }
    for ident, cells in rows.items():
        if ident.startswith("AML.T"):
            applied = set(re.findall(r"\bM\d{4}\b", cells[4].split("(")[0]))
            assert applied <= provided, ident


# --------------------------------------------------------------------------- dependencies

# The API image: CPython 3.13 on Debian 13, x86_64 (backend/Dockerfile).
IMAGE_ENVIRONMENT = {
    "implementation_name": "cpython",
    "implementation_version": "3.13.0",
    "os_name": "posix",
    "platform_machine": "x86_64",
    "platform_python_implementation": "CPython",
    "platform_release": "",
    "platform_system": "Linux",
    "platform_version": "",
    "python_full_version": "3.13.0",
    "python_version": "3.13",
    "sys_platform": "linux",
    "extra": "",
}


def _image_packages() -> set[str]:
    """What ``uv sync --frozen --no-dev --extra otel`` installs in the API image, from backend/uv.lock."""
    lock = tomllib.loads((ROOT / "backend" / "uv.lock").read_text(encoding="utf-8"))
    entries: dict[str, list[dict[str, Any]]] = {}
    for entry in lock["package"]:
        entries.setdefault(entry["name"], []).append(entry)
    installed: set[str] = set()
    todo: list[tuple[str, str | None, str | None]] = [
        ("honeybee-security", None, None),
        ("honeybee-security", None, "otel"),
    ]
    done: set[tuple[str, str | None, str | None]] = set()
    while todo:
        item = todo.pop()
        if item in done:
            continue
        done.add(item)
        name, version, extra = item
        for entry in entries[name]:
            if version is not None and entry["version"] != version:
                continue
            if extra is None:
                deps = entry.get("dependencies", [])
            else:
                deps = entry.get("optional-dependencies", {}).get(extra, [])
            for dep in deps:
                if "marker" in dep and not Marker(dep["marker"]).evaluate(IMAGE_ENVIRONMENT):
                    continue
                installed.add(dep["name"])
                todo.append((dep["name"], dep.get("version"), None))
                todo.extend((dep["name"], dep.get("version"), e) for e in dep.get("extra", []))
    return installed


def test_dependencies_doc_lists_what_the_api_image_installs() -> None:
    """A package entering or leaving the image's dependency set needs its licence recorded."""
    documented = [
        cells[0].strip("`")
        for cells in _table_rows(_section(_read("dependencies.md"), "API image (Python)"))
        if cells[0].startswith("`")
    ]
    assert len(documented) == len(set(documented))
    image = _image_packages()
    assert "certifi" in image and "uvicorn" in image
    assert image - set(documented) == set(), "in the API image but missing from docs/dependencies.md"
    assert set(documented) - image == set(), "docs/dependencies.md lists packages the API image lacks"


def test_dependencies_doc_lists_what_the_dashboard_image_ships() -> None:
    """The dashboard build stops on a package or licence that is not in shipped-packages.json."""
    shipped = json.loads((ROOT / "dashboard/scripts/shipped-packages.json").read_text(encoding="utf-8"))
    documented = {
        cells[0].strip("`"): cells[1]
        for cells in _table_rows(_section(_read("dependencies.md"), "Dashboard image (npm)"))
        if cells[0].startswith("`")
    }
    assert documented == shipped
    package = json.loads((ROOT / "dashboard" / "package.json").read_text(encoding="utf-8"))
    assert set(package["dependencies"]) <= set(shipped)


# ----------------------------------------------------------------------------- alert rules


def test_the_documents_count_the_alert_rules_and_their_tests_right() -> None:
    rules = (PROMETHEUS / "rules" / "honeybee.yml").read_text(encoding="utf-8")
    tests = (PROMETHEUS / "tests" / "honeybee.test.yml").read_text(encoding="utf-8")
    alerts = re.findall(r"^\s*- alert: (\w+)$", rules, re.M)
    fires = set(re.findall(r"alertname: (\w+)\n\s+exp_alerts:\n", tests))
    stays_silent = set(re.findall(r"alertname: (\w+)\n\s+exp_alerts: \[\]\n", tests))
    assert fires == stays_silent == set(alerts)

    groups = len(re.findall(r"^- interval:", tests, re.M))
    for name, stated in {
        "architecture.md": f"{len(alerts)} alert rules have `promtool` tests, both firing and silent",
        "observability.md": f"holds {groups} `promtool` test groups that cover all {len(alerts)} alerts",
        "threat-model.md": f"{groups} `promtool` test groups test all {len(alerts)} alerts, firing and silent",
        "deployment.md": f"loads every rule in the rules file ({len(alerts)} today)",
    }.items():
        assert stated in " ".join(_read(name).split()), name


# --------------------------------------------------------------------------- IDs and links

ID_PATTERN = re.compile(r"(?<![\w.-])(T\d{2,3}|RR-\d+|AC-\d{2}|SR-\d+|W\d{1,2}|SA-\d+|TB\d+)(?![\w-])")


def _markdown_files() -> list[Path]:
    files = sorted(DOCS.glob("*.md")) + sorted((DOCS / "adr").glob("*.md"))
    files += [
        ROOT / "README.md",
        ROOT / "backend" / "README.md",
        ROOT / "evaluation" / "results" / "README.md",
        ROOT / "evaluation" / "results" / "HISTORY.md",
    ]
    return [f for f in files if f.exists()]


def _defined_ids() -> set[str]:
    defined: set[str] = set()
    for name in ("threat-model.md", "requirements.md"):
        for cells in _table_rows(_read(name)):
            first = cells[0].strip("*")
            if ID_PATTERN.fullmatch(first):
                defined.add(first)
    defined |= set(re.findall(r"^## (W\d{1,2})\.", _read("security-design-review.md"), re.M))
    return defined


def test_cited_ids_exist() -> None:
    defined = _defined_ids()
    assert {"T01", "RR-1", "AC-01", "SR-01", "W1", "SA-1", "TB1"} <= defined
    for path in _markdown_files():
        cited = set(ID_PATTERN.findall(path.read_text(encoding="utf-8")))
        assert cited - defined == set(), path.relative_to(ROOT)


def _slugs(path: Path) -> set[str]:
    out: set[str] = set()
    seen: dict[str, int] = {}
    in_code = False
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("```"):
            in_code = not in_code
        if in_code or not line.startswith("#"):
            continue
        text = line.lstrip("#").strip().replace("`", "")
        slug = re.sub(r"[^\w\- ]", "", text.lower()).replace(" ", "-")
        n = seen.get(slug, 0)
        seen[slug] = n + 1
        out.add(slug if n == 0 else f"{slug}-{n}")
    return out


def test_every_test_that_a_document_cites_exists() -> None:
    files, functions = set(), set()
    for path in (ROOT / "backend" / "tests").rglob("*.py"):
        files.add(path.name)
        functions |= set(re.findall(r"^\s*(?:async )?def (test_\w+)", path.read_text(encoding="utf-8"), re.M))
    cited = [
        (doc.name, name)
        for doc in _markdown_files()
        for code in re.findall(r"`([^`\n]+)`", doc.read_text(encoding="utf-8"))
        for name in re.findall(r"\btest_\w+(?:\.py|\*)?", code)
    ]
    assert len(cited) > 300
    for doc_name, name in cited:
        if name.endswith("*"):
            assert any(f.startswith(name[:-1]) for f in functions), (doc_name, name)
        else:
            assert name in (files if name.endswith(".py") else functions), (doc_name, name)


def test_no_table_is_cut_in_two_by_an_empty_line() -> None:
    """What comes after the empty line would be shown as text with bars in it."""
    problems: list[str] = []
    for path in _markdown_files():
        text = re.sub(
            r"```.*?```", lambda m: "\n" * m.group().count("\n"), path.read_text("utf-8"), flags=re.S
        )
        lines = ["", *text.splitlines(), ""]
        problems += [
            f"{path.relative_to(ROOT)}:{number}"
            for number in range(1, len(lines) - 1)
            if lines[number].startswith("|") and not lines[number - 1].startswith("|")
            if not re.fullmatch(r"\|(\s*:?-+:?\s*\|)+", lines[number + 1].strip())
        ]
    assert problems == []


def test_relative_links_and_anchors_resolve() -> None:
    problems: list[str] = []
    for path in _markdown_files():
        text = re.sub(r"```.*?```", "", path.read_text(encoding="utf-8"), flags=re.S)
        for target in re.findall(r"\]\(([^)\s]+)\)", text):
            if re.match(r"[a-z]+://|mailto:", target):
                continue
            file_part, _, anchor = target.partition("#")
            dest = (path.parent / file_part).resolve() if file_part else path.resolve()
            if not dest.exists():
                problems.append(f"{path.relative_to(ROOT)}: no such file {target}")
            elif anchor and dest.suffix == ".md" and anchor not in _slugs(dest):
                problems.append(f"{path.relative_to(ROOT)}: no such anchor {target}")
    assert problems == []
