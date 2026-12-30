"""Role-based access control for the administrative API (dashboard users).

Separation of duties is built into the default roles: approvers decide approvals but cannot
change policy; policy authors draft policies but cannot activate them; only admins activate
policies, name a company's financial authority (``authorities:write``), manage users and re-activate
suspended agents.

Shadow evaluations hold a company's business figures, so reading them is no part of ``READ``. A
``shadow_analyst`` can do nothing else (ADR-0028).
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
    "policy_author": frozenset(READ | {"policies:write", "policies:simulate", "shadow:read", "shadow:write"}),
    "agent_manager": frozenset(
        READ | {"agents:write", "keys:write", "keys:revoke", "tools:write", "grants:write", "grants:revoke"}
    ),
    "viewer": frozenset(READ),
    "shadow_analyst": frozenset({"shadow:read", "shadow:write"}),
}

# All that anybody can do in an organization that only evaluates, whatever their role: run evaluations, and
# look after its people, its records and how long they are kept. Nothing that belongs to an agent, a tool, a
# policy or another system, so nothing can be connected and no secret of another system can be stored.
EVALUATION = frozenset({"shadow:read", "shadow:write", "users:manage", "tenant:manage", "audit:read"})

ALL_ROLES = frozenset(ROLE_PERMISSIONS)


def permissions_for(roles: frozenset[str] | set[str]) -> frozenset[str]:
    perms: set[str] = set()
    for role in roles:
        perms |= ROLE_PERMISSIONS.get(role, frozenset())
    return frozenset(perms)


def in_evaluation(permissions: frozenset[str]) -> frozenset[str]:
    """What is left of them in an organization that only evaluates."""
    return EVALUATION if "*" in permissions else permissions & EVALUATION


def has_permission(roles: frozenset[str] | set[str], permission: str) -> bool:
    perms = permissions_for(roles)
    return "*" in perms or permission in perms
