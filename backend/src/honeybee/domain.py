"""Domain vocabulary shared by the policy engine, detectors and persistence layer.

Everything here is plain data with total orderings where ordering matters, so that
"more restrictive" and "more sensitive" are well-defined and testable.
"""

from __future__ import annotations

from enum import StrEnum


class _Ordered(StrEnum):
    """StrEnum whose members compare by declaration order."""

    @classmethod
    def _order(cls) -> list[str]:
        return [m.value for m in cls]

    @property
    def rank(self) -> int:
        return self._order().index(self.value)

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, type(self)):
            return NotImplemented
        return self.rank < other.rank

    def __le__(self, other: object) -> bool:
        if not isinstance(other, type(self)):
            return NotImplemented
        return self.rank <= other.rank

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, type(self)):
            return NotImplemented
        return self.rank > other.rank

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, type(self)):
            return NotImplemented
        return self.rank >= other.rank


class Severity(_Ordered):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class DataClassification(_Ordered):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"


class SideEffect(_Ordered):
    NONE = "none"
    READ = "read"
    WRITE = "write"
    IRREVERSIBLE = "irreversible"


class Decision(_Ordered):
    """Ordered by strictness: ALLOW < REQUIRE_APPROVAL < DENY."""

    ALLOW = "allow"
    REQUIRE_APPROVAL = "require_approval"
    DENY = "deny"


class ToolCategory(StrEnum):
    GENERAL = "general"
    DATA_ACCESS = "data_access"
    COMMUNICATION = "communication"
    FINANCIAL = "financial"
    IDENTITY = "identity"
    MEMORY_WRITE = "memory_write"
    MEMORY_READ = "memory_read"
    CODE_EXECUTION = "code_execution"
    WEB = "web"


class AgentStatus(StrEnum):
    ACTIVE = "active"
    SUSPENDED = "suspended"
    DECOMMISSIONED = "decommissioned"


class TenantStatus(StrEnum):
    ACTIVE = "active"
    SUSPENDED = "suspended"
    # People sign in to run shadow evaluations. No agent gets in, and nothing can be connected (ADR-0028).
    EVALUATION = "evaluation"


class ApprovalStatus(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    DENIED = "denied"
    EXPIRED = "expired"
    CONSUMED = "consumed"
    CANCELLED = "cancelled"


class ExecutionMode(StrEnum):
    EXECUTE = "execute"
    AUTHORIZE_ONLY = "authorize_only"


class SessionLabel(StrEnum):
    UNTRUSTED_CONTENT = "untrusted_content"
    INJECTION_OBSERVED = "injection_observed"
    SENSITIVE_DATA_OBSERVED = "sensitive_data_observed"
    HONEYTOKEN_OBSERVED = "honeytoken_observed"


# Labels of a session whose agent may be acting on someone else's instructions.
TAINT_LABELS = frozenset({SessionLabel.UNTRUSTED_CONTENT.value, SessionLabel.INJECTION_OBSERVED.value})


class RecommendedAction(_Ordered):
    """Ordered by severity of the response."""

    ALLOW = "allow"
    MONITOR = "monitor"
    REQUIRE_APPROVAL = "require_approval"
    BLOCK = "block"
    SUSPEND_AGENT = "suspend_agent"


def severity_to_action(severity: Severity) -> RecommendedAction:
    return {
        Severity.INFO: RecommendedAction.ALLOW,
        Severity.LOW: RecommendedAction.MONITOR,
        Severity.MEDIUM: RecommendedAction.MONITOR,
        Severity.HIGH: RecommendedAction.REQUIRE_APPROVAL,
        Severity.CRITICAL: RecommendedAction.BLOCK,
    }[severity]
