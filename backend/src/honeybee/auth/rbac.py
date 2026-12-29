"""Role-based access control for the administrative API (dashboard users).

Separation of duties is built into the default roles: approvers decide approvals but cannot
change policy; policy authors draft policies but cannot activate them; only admins activate
policies, name a company's financial authority (``authorities:write``), manage users and re-activate
suspended agents.
"""

from __future__ import annotations

READ = {
    "agents:read",
    "tools:read",
    "policies:read",
    "approvals:read",
    "events:read",
    "incidents:read",
    "tool_calls:read",
    "llm_requests:read",
    "metrics:read",
}

ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "admin": frozenset({"*"}),
    "security_analyst": frozenset(
        READ
        | {
            "events:write",
            "incidents:write",
            "audit:read",
            "agents:suspend",
            "keys:revoke",
            "grants:revoke",
            "tenant:kill_switch",
            "response:decide",
            "tool_calls:reconcile",
        }
    ),
    "approver": frozenset({"approvals:read", "approvals:decide", "agents:read", "tools:read", "events:read"}),
    "policy_author": frozenset(READ | {"policies:write", "policies:simulate"}),
    "agent_manager": frozenset(
        READ | {"agents:write", "keys:write", "keys:revoke", "tools:write", "grants:write", "grants:revoke"}
    ),
    "viewer": frozenset(READ),
}

ALL_ROLES = frozenset(ROLE_PERMISSIONS)


def permissions_for(roles: frozenset[str] | set[str]) -> frozenset[str]:
    perms: set[str] = set()
    for role in roles:
        perms |= ROLE_PERMISSIONS.get(role, frozenset())
    return frozenset(perms)


def has_permission(roles: frozenset[str] | set[str], permission: str) -> bool:
    perms = permissions_for(roles)
    return "*" in perms or permission in perms
