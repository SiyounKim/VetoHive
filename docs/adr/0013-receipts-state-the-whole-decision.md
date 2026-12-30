# ADR-0013: Receipts state the whole decision, and the resource checks all of it

**Status:** Accepted · **Date:** 2026-12-23 · Extends [ADR-0002](0002-gateway-executes-tool-calls.md)

## Context
Since H1 the gateway's receipt is bound to the bytes of the request (method, target, body), so an
attacker on the path can no longer change a refund's amount (RR-23). An inspection against the
requirement "bind the receipt to the complete canonical request" found what was still missing:

- **The delegated user was not in the receipt.** The gateway names the user in a plain header.
  Whoever could change the request on its way could change in whose name an operation was
  recorded, and the demo's payment service did record it from that header.
- **Nothing said at which service the request was meant.** Two services that accept the same
  service credential would each have accepted a request meant for the other.
- **The authority was missing**: which policy version decided, and which approval was used. The
  resource could not refuse, or even log, an operation that was let through without an approval it
  insists on.
- **Resource name and arguments were there only indirectly**, inside the operation hash, which a
  resource cannot recompute. A service that acts on something else than the body says (a proxy
  that rewrites it, a parser that reads it differently) had nothing to compare its own
  understanding with.
- **Every receipt was valid for 120 seconds**, although a request takes 10 at most by default.

## Decision
**A receipt (version 2) states the whole decision and the whole request.** The claims are listed in
the [API reference](../api.md#decision-receipts): who (tenant, agent, user), what (tool, resource,
arguments, operation), on whose authority (policy version and digest, approval), which request
(origin, method, target, body, idempotency key, tool call) and until when.

- **Every claim is always present**, `null` where it does not apply. A resource never has to guess
  whether a missing claim means "none" or "not checked".
- **Arguments are compared in one canonical form that is a standard**: RFC 8785 (JCS), so that a
  resource in any language can recompute the digest from the values it is about to use. Values that
  a log should not repeat are digests.
- **The receipt lives as long as the request may take**, plus 30 seconds for clocks that differ, and
  never longer than 120 seconds.
- **The resource checks in two steps.** Before it parses anything: signature, version, expiry,
  tenant, origin, tool, agent, user, idempotency key, method, target, body, and that this receipt was
  not used before. Then, with the values it has parsed and will act on: arguments and resource, and
  that there was an approval where it insists on one. The reference verifier
  (`honeybee_demo.receipts`) hands out the caller's identity only after the second step.
- **A refusal says why** in `X-Honeybee-Receipt-Error`. The gateway uses one of the values:
  `receipt_replayed` means that its own request arrived twice
  ([ADR-0014](0014-unknown-outcomes-are-reconciled.md)).

The operation hash stays as it is: approvals are bound to it.

**Added on 2026-12-24:** the claim `fct`, the digest of the trusted record that the decision rests on,
and the receipt kind `facts` for the gateway's question about such a record
([ADR-0015](0015-trusted-records-and-release-rules.md)).

**Added on 2026-12-29:** the claim `jti`, an identifier of the receipt. The gateway asks about the same
record twice now, before the decision and right before it sends the call
([ADR-0027](0027-records-are-of-now.md)). Without `jti`, two such receipts of the same second were the same
bytes, and a resource that accepts each receipt once left the second question unanswered.

### Alternatives considered
- **HTTP Message Signatures (RFC 9421)** sign the parts of a request in a standard way, but say
  nothing about the decision. A second signed object for tenant, user, arguments, policy and approval
  would still be needed, and a rule that ties the two together.
- **A JWT** would be a familiar container. The receipt has one fixed algorithm and no header that
  names another, so there is no algorithm to confuse; a resource needs an Ed25519 and a SHA-256
  implementation, and nothing else.
- **Clear values instead of digests**: the receipt would repeat user names and arguments in every
  access log that records headers, and could outgrow what proxies accept for a header.

## Consequences
- An intercepted, undelivered request cannot be changed in any part, nor used at another service, in
  another user's name or with another idempotency key. The evaluation's bypass probe tries 16 ways to
  use or alter one ([evaluation.md](../evaluation.md#63-enforcement-reliability)).
- **What only the resource can do stays the resource's**: one that does not verify receipts, or
  does it behind a proxy that rewrites requests, gains nothing (RR-23). In `authorize_only` mode
  the agent brings the receipt itself, and a resource that ignores it makes that mode advisory.
- A resource has to understand version 2. Version 1 is no longer issued: nothing was deployed that
  verified it.
- A receipt is 1.3 KB instead of about 0.7 KB. Signing one takes about 0.1 ms, and checking it about
  0.2 ms, on the evaluation machine.
- `tool_calls.args_sha256` is the same RFC 8785 digest, so a resource's log and the gateway's can be
  compared. For rows from before, it is a digest of Honeybee's own canonical form, which differs for
  some numbers.
