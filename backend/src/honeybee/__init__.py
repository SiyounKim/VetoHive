"""Honeybee Security: zero-trust gateway, policy engine and threat detection for AI agents."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("honeybee-security")
except PackageNotFoundError:  # pragma: no cover - source checkout without install
    __version__ = "0.0.0"
