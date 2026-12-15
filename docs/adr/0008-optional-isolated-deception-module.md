# ADR-0008: Deception as an optional, isolated module

**Status:** Accepted · **Date:** 2026-12-15

## Context
Design review W10: decoys can contain real secrets, leak into production, or fire on benign
retrieval. The platform's core controls must not depend on deception, and deception must not
widen what the platform can reach.

## Decision
- The module lives in `honeybee.deception` and is loaded **only** by `honeybee.plugins`, by
  name, when `HONEYBEE_DECEPTION_ENABLED` is true. It exposes `install(services)` (registers
  an async detector and an event-bus consumer) and a `router` mounted under
  `/v1/admin/deception` (permission `deception:manage`, administrators only).
- A static test (`tests/unit/test_module_isolation.py`) checks that no core module imports
  or names the package, and that the package imports no network library, connector, egress,
  webhook, response or key-management code and never touches the keyring or stored connector
  secrets.
- Artefacts are synthetic: honeytokens are generated from a CSPRNG in plausible formats
  (cloud access key ID, generic API key, database URL, canary e-mail address). Honeybee
  returns the value once and stores only an HMAC under a dedicated key
  (`HONEYBEE_HONEYTOKEN_HMAC_KEY`) plus a six-character hint.
- Decoy tools are ordinary registry rows marked `is_decoy`. The core policy engine denies
  every call to one (`decoy_tool`, a critical `decoy_interaction` event); the module only
  creates and retires them. With the module disabled, decoys are no longer listed to agents
  but are still denied.
- Detection severity depends on where a token is seen: tool arguments **critical** (the
  agent is using or moving it), memory writes high, LLM traffic medium, tool output **low**
  (a retrieval can be benign).
- Default response rule `deception-contain`: medium or higher `honeytoken_use` /
  `decoy_interaction` → incident, SOC notification, restricted mode. Not suspension.
- Agents are never told that they hit a deception asset: the decoy denial is reported as an
  ordinary `no_capability` denial and deception categories are removed from the risk block of
  verbose agent errors.

## Consequences
- The core platform works unchanged with the module disabled (integration test).
- The honeytoken index is cached per process for up to 30 seconds. A newly created token may
  take that long to be recognised on other replicas; deactivation is immediate on the replica
  that handled it.
- Credential-shaped tokens (cloud key IDs, database URLs) are also caught by core DLP, so tool
  outputs redact them like real credentials; they act as tripwires where agents obtain them
  outside the gateway (files, prompts, memory) and use them in arguments. The generic API key
  and the canary address pass through outputs and trip when an agent tries to use or send
  them.
- Tool-call records keep the arguments an agent sent (after DLP redaction) as evidence, so a
  token that DLP does not recognise can appear there. This is synthetic data, by design.
