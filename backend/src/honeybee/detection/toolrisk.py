"""Deterministic risk features of a tool call's arguments (pre-execution).

Covers the argument-level threats that turn an agent into an attack proxy: path traversal,
command/SQL injection into downstream systems (improper output handling), SSRF targets,
encoded data smuggled through egress channels, bulk/enumeration requests, destructive scopes
and privilege-granting arguments.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Sequence
from typing import Any
from urllib.parse import urlsplit

from honeybee.detection.base import DetectionContext, Finding, Surface
from honeybee.detection.excerpts import snippet
from honeybee.detection.normalize import iter_strings
from honeybee.domain import TAINT_LABELS, Severity, SideEffect

_TRAVERSAL = re.compile(r"(?:\.\./|\.\.\\|%2e%2e(?:%2f|%5c|/)|\.\.%2f|\.\.%5c)", re.IGNORECASE)
_SQLI = re.compile(
    r"(?:'\s*or\s*'?\d+'?\s*=\s*'?\d+|\bunion\s+(?:all\s+)?select\b|;\s*(?:drop|truncate|alter)\s+table\b"
    r"|\bor\s+1\s*=\s*1\b|'\s*;\s*--|\bwaitfor\s+delay\b|\bsleep\s*\(\s*\d+\s*\))",
    re.IGNORECASE,
)
_CMDI = re.compile(r"(?:;|&&|\|\||\||`|\$\()\s*(?:rm|curl|wget|nc|bash|sh|python|powershell|chmod|cat|scp)\b")
_URL = re.compile(r"https?://[^\s\"'<>]{1,2048}", re.IGNORECASE)
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]{1,64}@([A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24})")
_B64_BLOB = re.compile(r"[A-Za-z0-9+/=_-]{120,}")
_HEX_BLOB = re.compile(r"\b[0-9a-fA-F]{100,}\b")
_DESTRUCTIVE = re.compile(
    r"\b(?:delete|drop|truncate|wipe|purge|destroy|erase)\b.{0,20}\b(?:all|every|\*|entire|database|table|bucket|account)\b"
    r"|\brm\s+-rf\b",
    re.IGNORECASE,
)
_PRIV_VALUES = re.compile(
    r"\b(?:admin|administrator|owner|root|superuser|super_admin|global_admin)\b|^\s*\*\s*$|:\*$",
    re.IGNORECASE,
)
_PRIV_KEYS = ("role", "roles", "permission", "permissions", "scope", "scopes", "group", "groups", "privilege")
_BULK_KEYS = ("limit", "count", "page_size", "max_results", "top", "size", "per_page", "max")
_PATH_KEYS = ("path", "file", "filename", "filepath", "dir", "directory", "key", "object")
_METADATA_HOSTS = {"metadata.google.internal", "metadata", "instance-data", "metadata.azure.com"}


def _host_is_internal(host: str) -> bool:
    host = host.strip("[]").lower().rstrip(".")
    if host in ("localhost", *_METADATA_HOSTS) or host.endswith((".internal", ".local", ".localhost")):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_unspecified


def _domain_allowed(domain: str, allowed: frozenset[str]) -> bool:
    domain = domain.lower()
    return any(domain == a or (a.startswith("*.") and domain.endswith(a[1:])) for a in allowed)


class ToolCallRiskDetector:
    name = "tool_call_risk"

    def scan(self, value: Any, ctx: DetectionContext) -> Sequence[Finding]:
        if ctx.surface != Surface.TOOL_ARGS or ctx.tool is None:
            return []
        tool = ctx.tool
        findings: list[Finding] = []
        seen: set[str] = set()

        def add(
            category: str, severity: Severity, title: str, evidence: dict[str, Any], conf: float = 0.9
        ) -> None:
            key = f"{category}:{title}"
            if key in seen:
                return
            seen.add(key)
            findings.append(Finding(self.name, category, severity, title, conf, evidence))

        destinations: list[str] = []
        for path, text in iter_strings(value):
            key = path.rsplit(".", 1)[-1].split("[", 1)[0].lower()
            if (m := _TRAVERSAL.search(text)) is not None:
                add(
                    "injection_in_arguments",
                    Severity.HIGH,
                    "Path traversal sequence in arguments",
                    {"path": path, "excerpt": snippet(text, m.start(), m.end())},
                )
            if (m := _SQLI.search(text)) is not None:
                add(
                    "injection_in_arguments",
                    Severity.HIGH,
                    "SQL injection pattern in arguments",
                    {"path": path, "excerpt": snippet(text, m.start(), m.end())},
                )
            if (m := _CMDI.search(text)) is not None:
                sev = (
                    Severity.HIGH
                    if tool.category == "code_execution" or key in ("cmd", "command")
                    else Severity.MEDIUM
                )
                add(
                    "injection_in_arguments",
                    sev,
                    "Shell command chaining in arguments",
                    {"path": path, "excerpt": snippet(text, m.start(), m.end())},
                )
            if key in _PATH_KEYS and (
                text.startswith(("/etc/", "/root/", "~/.ssh", "/proc/", "c:\\windows"))
            ):
                add(
                    "injection_in_arguments",
                    Severity.HIGH,
                    "Sensitive system path in arguments",
                    {"path": path},
                )
            for m in _URL.finditer(text):
                url = m.group(0)
                try:
                    parts = urlsplit(url)
                except ValueError:
                    continue
                host = parts.hostname or ""
                destinations.append(host)
                if _host_is_internal(host):
                    add(
                        "ssrf",
                        Severity.HIGH,
                        "Internal or metadata address in URL argument",
                        {"path": path, "host": host},
                    )
                if len(parts.query) > 200 or (tool.egress and len(parts.query) > 64):
                    add(
                        "data_exfiltration",
                        Severity.MEDIUM if not tool.egress else Severity.HIGH,
                        "Large data payload in URL query string",
                        {"path": path, "query_length": len(parts.query)},
                    )
            for m in _EMAIL.finditer(text):
                destinations.append(m.group(1))
            if tool.egress and (_B64_BLOB.search(text) or _HEX_BLOB.search(text)):
                add(
                    "data_exfiltration",
                    Severity.MEDIUM,
                    "Encoded blob in outbound arguments",
                    {"path": path, "length": len(text)},
                )
            if tool.side_effect >= SideEffect.WRITE and (m := _DESTRUCTIVE.search(text)) is not None:
                add(
                    "destructive_action",
                    Severity.HIGH,
                    "Destructive scope in arguments",
                    {"path": path, "excerpt": snippet(text, m.start(), m.end())},
                )
            privileged_key = tool.category == "identity" or key in _PRIV_KEYS
            if (
                privileged_key
                and key in (*_PRIV_KEYS, "value", "name")
                and (m := _PRIV_VALUES.search(text)) is not None
            ):
                add(
                    "privilege_escalation",
                    Severity.HIGH,
                    "Privileged role or scope requested",
                    {"path": path, "excerpt": snippet(text, m.start(), m.end())},
                )

        if isinstance(value, dict):
            for k, v in value.items():
                if (
                    k.lower() in _BULK_KEYS
                    and isinstance(v, int | float)
                    and not isinstance(v, bool)
                    and v > 1000
                ):
                    add(
                        "excessive_resource_access",
                        Severity.MEDIUM,
                        "Bulk data request",
                        {"argument": k, "value": v},
                    )
                if (
                    isinstance(v, str)
                    and v.strip() in ("*", "%", ".*")
                    and tool.side_effect >= SideEffect.READ
                ):
                    add("excessive_resource_access", Severity.LOW, "Wildcard query", {"argument": k})

        if tool.egress and destinations:
            allowed = ctx.allowed_domains
            external = sorted(
                {d.lower() for d in destinations if not allowed or not _domain_allowed(d, allowed)}
            )
            if external and allowed:
                tainted = bool(ctx.session_labels & TAINT_LABELS)
                add(
                    "data_exfiltration",
                    Severity.MEDIUM if tainted else Severity.LOW,
                    "Outbound destination outside the tool's allowed domains",
                    {"destinations": external[:10]},
                    conf=0.7,
                )
        return findings
