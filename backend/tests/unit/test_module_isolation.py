"""Static isolation of the optional deception module (SR-27, constraint: isolated deception).

* The core never imports the module; only ``honeybee.plugins`` loads it, by name.
* The module cannot reach the outside world or the places where real secrets live: no network
  libraries, no connectors, no egress, no webhooks, no keyring or stored connector secrets.
"""

from __future__ import annotations

import ast
import pathlib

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
