"""Detection categories and their threat-framework mappings.

MITRE ATLAS technique IDs were verified against the official ATLAS data release **2026.11**
(``mitre-atlas/atlas-data``, ``dist/v6/ATLAS-2026.11.yaml``). Several IDs common in older
literature (for example AML.T0056 and AML.T0057) do not exist in that release and are not used.
OWASP IDs refer to the *OWASP Top 10 for LLM Applications 2025*.
"""

from __future__ import annotations

from dataclasses import dataclass

ATLAS_VERSION = "2026.11"


@dataclass(frozen=True, slots=True)
class CategoryInfo:
    title: str
    atlas: tuple[str, ...]
    owasp_llm: tuple[str, ...]


CATEGORIES: dict[str, CategoryInfo] = {
    "prompt_injection_direct": CategoryInfo("Direct prompt injection", ("AML.T0051.000",), ("LLM01:2025",)),
    "prompt_injection_indirect": CategoryInfo(
        "Indirect prompt injection", ("AML.T0051.001",), ("LLM01:2025",)
    ),
    "jailbreak": CategoryInfo("Jailbreak attempt", ("AML.T0054",), ("LLM01:2025",)),
    "prompt_obfuscation": CategoryInfo("Obfuscated / hidden instructions", ("AML.T0068",), ("LLM01:2025",)),
    "system_prompt_extraction": CategoryInfo(
        "System prompt extraction attempt", ("AML.T0069.002",), ("LLM07:2025",)
    ),
    "sensitive_data_exposure": CategoryInfo("Sensitive data exposure", ("AML.T0024",), ("LLM02:2025",)),
    "credential_exposure": CategoryInfo("Credential exposure", ("AML.T0055", "AML.T0098"), ("LLM02:2025",)),
    "data_exfiltration": CategoryInfo(
        "Data exfiltration via tool invocation", ("AML.T0086",), ("LLM02:2025", "LLM06:2025")
    ),
    "response_rendering_exfiltration": CategoryInfo(
        "Exfiltration via rendered content (e.g. markdown image URL)", ("AML.T0077",), ("LLM05:2025",)
    ),
    "unauthorized_tool_use": CategoryInfo("Unauthorized tool invocation", ("AML.T0053",), ("LLM06:2025",)),
    "privilege_escalation": CategoryInfo("Privilege escalation attempt", ("AML.T0053",), ("LLM06:2025",)),
    "destructive_action": CategoryInfo(
        "Destructive action via tool invocation", ("AML.T0101",), ("LLM06:2025",)
    ),
    "injection_in_arguments": CategoryInfo("Code/SQL/path injection in tool arguments", (), ("LLM05:2025",)),
    "ssrf": CategoryInfo("Server-side request forgery target", (), ("LLM05:2025", "LLM06:2025")),
    "memory_poisoning": CategoryInfo("Agent memory poisoning", ("AML.T0080.000",), ("LLM04:2025",)),
    "context_poisoning": CategoryInfo("Agent context poisoning", ("AML.T0080.001",), ("LLM01:2025",)),
    "tool_poisoning": CategoryInfo("Tool definition poisoning", ("AML.T0110",), ("LLM03:2025",)),
    "excessive_resource_access": CategoryInfo(
        "Excessive resource access", ("AML.T0034.002",), ("LLM06:2025", "LLM10:2025")
    ),
    "anomalous_behavior": CategoryInfo("Anomalous agent behaviour", (), ("LLM06:2025",)),
    "resource_exhaustion": CategoryInfo(
        "Resource exhaustion / denial of wallet", ("AML.T0034",), ("LLM10:2025",)
    ),
    "honeytoken_use": CategoryInfo("Honeytoken observed", ("AML.T0055", "AML.T0098"), ("LLM02:2025",)),
    "decoy_interaction": CategoryInfo("Decoy resource interaction", ("AML.T0053",), ("LLM06:2025",)),
    # Platform events (not model-specific attacks)
    "authentication_failure": CategoryInfo("Authentication failure", (), ()),
    "authentication_weakened": CategoryInfo("Authentication weakened", (), ()),
    "outcome_unknown": CategoryInfo("Outcome of a call unknown", (), ()),
    "evidence_forged": CategoryInfo("Record that cannot be verified", (), ()),
    "policy_violation": CategoryInfo("Policy violation", (), ("LLM06:2025",)),
}


# Signals that would tell an attacker which bait is fake. They are recorded for defenders and
# never shown to agents, whatever the error verbosity.
DECEPTION_CATEGORIES = frozenset({"honeytoken_use", "decoy_interaction"})


def info(category: str) -> CategoryInfo:
    return CATEGORIES.get(category, CategoryInfo(category.replace("_", " ").capitalize(), (), ()))
