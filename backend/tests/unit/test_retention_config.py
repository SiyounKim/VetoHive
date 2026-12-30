"""Retention windows (RR-36): the API, the model, the migration and the pruner agree."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType

from honeybee.api.admin import RetentionBody
from honeybee.audit import CHECKPOINT_ACTION
from honeybee.db.models import RETENTION_BOUNDS, AuditLog, TenantRetention
from honeybee.retention import RetentionWindows

MIGRATION = Path(__file__).resolve().parents[2] / "migrations" / "versions" / "0006_retention.py"


def _migration() -> ModuleType:
    spec = importlib.util.spec_from_file_location("migration_0006_retention", MIGRATION)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_migration_checks_the_bounds_the_api_enforces() -> None:
    bounds = {name: (low, high) for name, (_, low, high) in RETENTION_BOUNDS.items()}
    low, high = bounds.pop("shadow")  # which came later
    assert bounds == _migration().BOUNDS
    later = MIGRATION.with_name("0020_shadow_studies.py").read_text(encoding="utf-8")
    assert f'"shadow_days BETWEEN {low} AND {high}"' in later


def test_every_default_lies_within_its_bounds() -> None:
    for name, (default, low, high) in RETENTION_BOUNDS.items():
        assert low <= default <= high, name


def test_the_api_the_model_and_the_pruner_name_the_same_windows() -> None:
    windows = set(RetentionWindows.defaults().as_dict())
    assert set(RetentionBody.model_fields) == windows
    assert windows <= {c.name for c in TenantRetention.__table__.columns}
    for name, (_, low, high) in RETENTION_BOUNDS.items():
        field = RetentionBody.model_fields[f"{name}_days"]
        # A change states every window. Clients that are older than the last one do not know it: it stays.
        assert field.is_required() == (name != "shadow"), name
        limits = {type(m).__name__: m for m in field.metadata}
        assert (limits["Ge"].ge, limits["Le"].le) == (low, high), name


def test_the_checkpoint_index_covers_the_checkpoint_action() -> None:
    index = next(i for i in AuditLog.__table__.indexes if i.name == "ix_audit_log_checkpoints")
    assert str(index.dialect_options["postgresql"]["where"]) == f"action = '{CHECKPOINT_ACTION}'"
    assert f"action = '{CHECKPOINT_ACTION}'" in MIGRATION.read_text(encoding="utf-8")
