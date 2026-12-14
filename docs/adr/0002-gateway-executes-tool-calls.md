# ADR-0002: The gateway executes tool calls (credential brokering)

**Status:** Accepted · **Date:** 2026-12-14

## Context
Two integration patterns exist:
1. *Authorize-then-agent-executes:* the agent asks "may I?" and then calls the resource itself.
2. *Gateway executes:* the agent submits an intent; the gateway executes it via connectors that
   alone hold resource credentials.

Pattern 1 is advisory: the agent holds credentials and can skip the question (W1).

## Decision
Pattern 2 is the default (`execution_mode = "execute"`). Connectors are configured by
administrators (fixed base URL, method, path template, credential reference). Agents influence
only schema-validated arguments. Path parameters are percent-encoded without safe characters;
redirects are not followed.

Pattern 1 is offered as `execution_mode = "authorize_only"` for tools that must run inside the
agent (e.g. local code execution). The gateway returns a decision plus an Ed25519-signed
**decision receipt** bound to the operation hash. That mode is explicitly documented as advisory
unless the resource server verifies receipts.

## Consequences
- The gateway concentrates credentials (accepted residual risk RR-2; mitigations in W16).
- Connector latency adds to request latency; the gateway records gateway overhead and upstream
  latency separately.
- Reference deployment uses Docker network segmentation so agents cannot reach resources.
