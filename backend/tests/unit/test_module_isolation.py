"""Static isolation of the optional deception module (SR-27, constraint: isolated deception).

* The core never imports the module; only ``honeybee.plugins`` loads it, by name.
* The module cannot reach the outside world or the places where real secrets live: no network
  libraries, no connectors, no egress, no webhooks, no keyring or stored connector secrets.

And what the vulnerability review relies on (docs/vulnerability-review.md): the parts of Python with known
flaws that nothing here uses.
"""

from __future__ import annotations

import ast
import json
import pathlib
import subprocess
import sys

import pytest

SRC = pathlib.Path(__file__).resolve().parents[2] / "src" / "honeybee"
DECEPTION = SRC / "deception"

FORBIDDEN_IN_DECEPTION = {
    "httpx",
    "requests",
    "urllib.request",
    "socket",
    "ssl",
    "subprocess",
    "asyncio.subprocess",
    "honeybee.gateway.connectors",
    "honeybee.egress",
    "honeybee.webhooks",
    "honeybee.security.crypto",
    "honeybee.response",
}


def _module_name(path: pathlib.Path) -> str:
    rel = path.relative_to(SRC.parent).with_suffix("")
    parts = list(rel.parts)
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def _imports(path: pathlib.Path) -> set[str]:
    """Absolute names of everything a file imports (relative imports resolved)."""
    tree = ast.parse(path.read_text())
    package = _module_name(path).rsplit(".", 1)[0] if path.name != "__init__.py" else _module_name(path)
    out: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            out.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if node.level:
                anchor = package.split(".")
                anchor = anchor[: len(anchor) - (node.level - 1)]
                base = ".".join([*anchor, base] if base else anchor)
            out.add(base)
            out.update(f"{base}.{a.name}" for a in node.names)
        elif isinstance(node, ast.Call) and getattr(node.func, "attr", "") == "import_module":
            out.update(a.value for a in node.args if isinstance(a, ast.Constant) and isinstance(a.value, str))
    return out


def _core_files() -> list[pathlib.Path]:
    return [p for p in SRC.rglob("*.py") if DECEPTION not in p.parents and p.name != "plugins.py"]


def test_the_core_never_imports_the_deception_module() -> None:
    offenders = {
        _module_name(p): sorted(i for i in _imports(p) if i.startswith("honeybee.deception"))
        for p in _core_files()
    }
    assert {m: i for m, i in offenders.items() if i} == {}
    assert len(_core_files()) > 50  # the walk really covers the code base


def test_only_the_plugin_loader_names_the_module() -> None:
    plugins = (SRC / "plugins.py").read_text()
    assert '"honeybee.deception.plugin"' in plugins
    for p in _core_files():
        assert "honeybee.deception" not in p.read_text(), p


def test_the_deception_module_cannot_reach_out_or_touch_real_secrets() -> None:
    files = list(DECEPTION.rglob("*.py"))
    assert {p.name for p in files} >= {"__init__.py", "api.py", "detector.py", "plugin.py", "tokens.py"}
    for p in files:
        imported = _imports(p)
        bad = {i for i in imported for f in FORBIDDEN_IN_DECEPTION if i == f or i.startswith(f + ".")}
        assert not bad, f"{p.name} imports {sorted(bad)}"
        source = p.read_text()
        for name in ("keyring", "ConnectorSecret", "secret_enc"):
            assert name not in source, f"{p.name} references {name}"


# ---------------------------------------------------------------------------------------
# The demo (M7) stands for a customer's systems: it must not be part of the product, and the
# protected services must not depend on Honeybee internals (only on HTTP and the receipt format).
# ---------------------------------------------------------------------------------------

DEMO = SRC.parent / "honeybee_demo"
CUSTOMER_SIDE = ("services.py", "data.py", "receipts.py", "ledger.py")


def test_the_product_never_imports_the_demo() -> None:
    for p in SRC.rglob("*.py"):
        assert not {i for i in _imports(p) if i.startswith("honeybee_demo")}, p


def test_demo_services_use_no_honeybee_internals() -> None:
    files = {p.name: p for p in DEMO.glob("*.py")}
    assert set(CUSTOMER_SIDE) <= set(files)
    for name in CUSTOMER_SIDE:
        imported = _imports(files[name])
        internal = {i for i in imported if i == "honeybee" or i.startswith("honeybee.")}
        assert not internal, f"{name} imports {sorted(internal)}"


# ---------------------------------------------------------------------------------------
# The base image has known vulnerabilities without a fix. The review calls most of them irrelevant because
# the gateway does not load the code they are in. That is a statement about today: it is checked here, and
# in the running containers by deploy/smoke-test.sh.
# ---------------------------------------------------------------------------------------

NOT_LOADED = {
    "curses": "ncurses",
    "gssapi": "Kerberos",
    "html.parser": "Python's HTML parser",
    "pyexpat": "expat, and the entropy of Python's XML parsers",
    "readline": "ncurses",
    "sqlite3": "SQLite",
    "tarfile": "Python's tar archives",
}
SERVERS = (
    "alembic.command",
    "asyncpg",
    "opentelemetry.exporter.otlp.proto.http.trace_exporter",
    "opentelemetry.sdk.trace",
    "redis.asyncio",
    "uvicorn.lifespan.on",
    "uvicorn.protocols.http.auto",
    "uvloop",
)
IMPORT_EVERYTHING = """
import importlib, json, pkgutil, sys
import honeybee
for module in pkgutil.walk_packages(honeybee.__path__, "honeybee."):
    if not module.name.endswith("__main__"):
        importlib.import_module(module.name)
for name in {servers!r}:
    importlib.import_module(name)
print(json.dumps(sorted(sys.modules)))
"""


@pytest.fixture(scope="module")
def loaded() -> set[str]:
    """The modules of a fresh interpreter that has imported the whole product and its servers."""
    pytest.importorskip("opentelemetry.sdk")
    command = [sys.executable, "-c", IMPORT_EVERYTHING.format(servers=SERVERS)]
    done = subprocess.run(command, capture_output=True, text=True, timeout=120, check=True)  # noqa: S603
    return set(json.loads(done.stdout))


def test_what_the_vulnerability_review_rules_out_is_not_loaded(loaded: set[str]) -> None:
    assert {"honeybee.cli", "honeybee.gateway.service", "ssl", "uvicorn"} <= loaded  # it did import them
    assert {name: NOT_LOADED[name] for name in NOT_LOADED if name in loaded} == {}


def test_no_tls_server_chooses_its_certificate_by_the_name_the_client_asks_for() -> None:
    """CVE-2026-19445 needs an ``sni_callback``, CVE-2026-19553 a ``wrap_bio`` without the server's name."""
    for p in SRC.rglob("*.py"):
        names = {node.attr for node in ast.walk(ast.parse(p.read_text())) if isinstance(node, ast.Attribute)}
        assert not names & {"sni_callback", "set_servername_callback", "wrap_bio", "wrap_socket"}, p
