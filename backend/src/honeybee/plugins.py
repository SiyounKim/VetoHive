"""Optional modules, loaded by name so the core never imports them.

Only this file may reference optional packages; a test checks that no other core module does.
Each optional module exposes ``router`` (an APIRouter) and ``install(services)``.
"""

from __future__ import annotations

import importlib
from types import ModuleType

from honeybee.config import Settings

OPTIONAL_MODULES: dict[str, str] = {"deception": "honeybee.deception.plugin"}


def enabled_modules(settings: Settings) -> list[ModuleType]:
    names = []
    if settings.deception_enabled:
        names.append("deception")
    return [importlib.import_module(OPTIONAL_MODULES[n]) for n in names]
