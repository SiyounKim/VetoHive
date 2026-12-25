# ADR-0002: The gateway executes tool calls (credential brokering)

**Status:** Accepted · **Date:** 2026-12-14 · **Amended:** 2026-12-16 (H1); extended by
[ADR-0013](0013-receipts-state-the-whole-decision.md) (2026-12-23)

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
redirects are not followed. Every argument is sent, in the path, the query or the body: a tool whose
request would leave one out is refused (*added in P6*, T108).

Pattern 1 is offered as `execution_mode = "authorize_only"` for tools that must run inside the
agent (e.g. local code execution). The gateway returns a decision plus an Ed25519-signed
**decision receipt** bound to the operation hash. That mode is explicitly documented as advisory
unless the resource server verifies receipts.

## Consequences
- The gateway concentrates credentials (accepted residual risk RR-2; mitigations in W16).
- Connector latency adds to request latency; the gateway records gateway overhead and upstream
  latency separately.
- Reference deployment uses Docker network segmentation so agents cannot reach resources.

## Amendment, 2026-12-16 (H1): receipts bind the request, over verified TLS

In `execute` mode the gateway also sends the resource a receipt with each call, so that a
resource can refuse calls that did not come through the gateway (W1). The evaluation's bypass
probe (M9) showed that this receipt named the tool, the tool call, the agent and the tenant,
but not the request. An attacker on the path between the gateway and a resource, holding a
request not yet delivered, could change its arguments and deliver it under the same receipt
(evaluation finding 2, RR-23). Changes:

- A receipt for an executed call carries the method and SHA-256 digests of the request target
  (path and query, as sent) and of the body. The gateway builds the request first and signs
  those exact bytes. The resource recomputes the digests from the bytes it received. It
  refuses a receipt that lacks them or does not match (`receipt_unbound`,
  `receipt_wrong_method`, `receipt_wrong_target`, `receipt_wrong_body`).
- Connectors verify the resource's certificate by name. An operator's private CA is added to
  the public roots (`HONEYBEE_OUTBOUND_CA_FILE`), never in their place. There is no setting
  that turns verification off.
- Pinned requests never reuse a connection (T80). A pool keyed by the pinned address would
  send one name's request over a connection whose certificate was checked for another name.

Consequences: each call to a resource costs a TCP and TLS handshake. A resource must verify
receipts where the bytes arrive, before a proxy re-encodes the path, query or body (RR-23).
