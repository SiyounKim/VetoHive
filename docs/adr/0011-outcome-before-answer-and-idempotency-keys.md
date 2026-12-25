# ADR-0011: Record the outcome before the answer, and idempotency keys for retries

**Status:** Accepted, partly replaced by [ADR-0014](0014-unknown-outcomes-are-reconciled.md) ·
**Date:** 2026-12-22

> **Changed by ADR-0014 (2026-12-23).** A 5xx, a timeout or a broken connection is no longer `failed`
> but `unknown`. `failed` promises that the call had no effect and gives its key back. A call no longer
> stays `executing`: it becomes `unknown` after five minutes, and is looked up or reconciled. A repeated
> operation is recognized without a key, too. The text below is the decision as it was made.

## Context
RR-24 and RR-25 in the [threat model](../threat-model.md), both shown by the M9 reliability
evaluation ([evaluation-history.md](../evaluation-history.md#6-enforcement-reliability-from-m9-to-p1)):

- **RR-25.** The gateway recorded a call's outcome in the same step that inspected the
  resource's answer (phase E). When the inspection raised, the agent got HTTP 500 for an
  operation that had happened: under the fault `output_inspection_fails`, a refund and a mail
  were executed and the agent was told 500. An agent that retries sends a new tool call with a
  new id, so a resource's replay protection, which is keyed by the tool call (T58), does not
  catch it, and the operation runs twice.
- **RR-24.** Every answer the gateway could parse was recorded as `executed`. Under the fault
  `resource_rejects_receipts`, the resources answered 403 because they no longer trusted the
  gateway's receipts; the gateway recorded four operations as executed that the services'
  records show did not happen, put the refusal inside the result, and raised no event.

An agent can also lose an answer with no fault in the gateway: a timeout, a dropped connection
or a restarted agent runtime. It then cannot tell whether its call ran. Payment APIs answer
this with a key the client chooses and repeats on every retry; the IETF HTTPAPI working group
has a draft header field for it (draft-ietf-httpapi-idempotency-key-header).

## Decision

### The outcome is recorded before anything touches the answer (phase D2)
- As soon as the connector returns, one transaction records the outcome: the status, the error
  code, the resource's HTTP status (`upstream_status`), the SHA-256 of the answer, the
  latencies, the completion time, and the audit entry `tool_call.execution`. Only after that
  commit does phase E inspect, redact or quarantine the answer and raise the session's labels.
  Phase E no longer writes the audit entry.
- If phase E fails, the record is already right and the agent is told what happened: `200`
  with the recorded status, no `result`, and `error.code` `output_withheld`. An answer that was
  not inspected is never handed over. A medium event and the
  `honeybee_tool_output_withheld_total{reason="inspection_failed"}` counter report it.

### The resource's HTTP status decides the outcome
- **2xx** is `executed`. **3xx and 4xx** are `rejected`: the resource reports that it did not
  perform the call (connectors follow no redirects, T16). **5xx**, no answer in time, or no
  connection is `failed` (`502`): the operation may or may not have happened.
- **The status decides even when the body cannot be read.** A 2xx answer that is not valid
  JSON though it says it is, is over 1 MiB, or stalls or breaks off after the status line is
  recorded as `executed` with that error code, and the agent gets no `result`, but learns that
  the call ran, so it does not try it again. Before, such a call was `failed` and looked safe
  to retry.
- **401 and 403** are `rejected` with `upstream_unauthorized`: the resource did not accept the
  gateway's credential, receipt or authority. They raise a medium `authentication_failure`
  event, count in `honeybee_upstream_refusals_total{status}` and fire an alert. The agent is
  not given the resource's answer: why the gateway was refused is for operators.
- **Other 3xx and 4xx** answers are inspected like any tool output (a refusal can carry an
  injection) and returned with the error.

### Idempotency keys
- **The key.** Optional, chosen by the agent: the `Idempotency-Key` header, or
  `_meta["honeybee/idempotency_key"]` on MCP `tools/call`. 1 to 128 characters from a
  restricted alphabet; the draft's quoted form is accepted. Only its SHA-256 is stored: the key
  is the agent's text, and equality is all that is needed.
- **What binds it.** The first call with the key that the policy lets through, per agent.
  Calls that were denied, held or rate limited bind nothing: nothing reached the resource. A
  held call binds the key when it is retried with its approval and allowed.
- **What a retry gets.** It is not inspected, decided or sent. With the same operation hash it
  gets the bound call's outcome: `executed` or `authorized` with a notice, `rejected` with its
  error, `failed` with its error (`502`), or `409` with `Retry-After` while the bound call is
  `executing`. With another operation hash it gets `422`. Replays are marked
  (`"replayed": true`, `Idempotent-Replayed: true`), counted and traced.
- **Concurrency.** The key is checked when the call is loaded, so a retry costs no inspection
  or policy evaluation, and again in the decision transaction under a transaction-level
  advisory lock on the agent and key, so of two concurrent calls with one key only one is let
  through. A partial unique index on `tool_calls (agent_id, idempotency_key_sha256)` is the
  backstop: with the second check removed, the concurrency test fails with a unique violation
  instead of a second execution.
- **Containment first.** A retry is answered from its key only while the agent and its tenant
  may make calls. For a suspended agent or tenant, or under the kill switch, it goes to the
  policy as a new call and is denied, so the replay path is no way around containment.
- **No stored answers.** The gateway keeps no outputs (only their SHA-256) and no receipts, so
  a replay cannot return them. Replaying an old answer would also skip the current policy's
  redaction and quarantine.

### Alternatives considered
- **Store the answer and replay it,** as payment APIs do: rejected, for the two reasons above.
- **Derive the key from the operation hash,** with no agent key: rejected. Two legitimate,
  identical operations, such as two equal refunds, would be merged; only the agent knows
  whether a call is a retry.
- **Rely on the resources' replay protection:** the reference verifier is keyed by the tool
  call id, which a retry changes, and resources outside the demo may have none.
- **Retry inside the gateway:** rejected. The gateway never repeats a side-effecting call on
  its own.

## Consequences
- An operation that ran is no longer reported as an error because something failed after it,
  a refusal is no longer recorded as an execution, and a retry with a key never reaches the
  resource twice.
- **A call can stay `executing`.** If the process stops, or the database fails, between
  sending a call and recording its outcome, the call keeps status `executing`: a retry with
  its key gets `409` for as long as the call is kept, and only the resource knows whether it
  ran. Operators reconcile these calls with the resource's own records; the console filters
  tool calls by status. Roadmap: a job that marks old `executing` calls as unknown and raises
  an event.
- **A failed call keeps its key.** A 5xx or a timeout may have performed the operation, so the
  same key never sends it again. To try again, the agent uses a new key and accepts that the
  operation may repeat.
- **A retry without a key is a new call**, as before.
- **A tool redefined between a call and its retry** changes the operation hash, so the retry
  gets `422`.
- **One more database transaction per executed call** (phase D2). The audit entry moved to
  D2, so the per-tenant audit serialization (RR-10) is unchanged. Measured with one call at a
  time, H2e adds about 8% to an executed call's latency; with 16 connections, any change was
  smaller than the noise ([evaluation-history.md](../evaluation-history.md#8-what-h2e-cost)).
- A resource that answers 2xx without performing a call, or 4xx after performing it, is
  believed: the gateway records what the resource says.
