# Policy language

Each tenant's authorization policy is one JSON document, stored in immutable, numbered
versions. This page describes every field. The model is `honeybee.policy.document` and the
evaluator is `honeybee.policy.engine` ([ADR-0001](adr/0001-embedded-deterministic-policy-engine.md)).
`backend/tests/unit/test_docs.py` fails when a field, operator, attribute or response action
exists in the code but not on this page.

The policy decides. Detectors and the optional AI classifier only add risk facts that can make a
decision stricter, never looser ([ADR-0004](adr/0004-monotonic-risk-escalation.md)).

## Contents

- [Workflow](#workflow)
- [Document structure](#document-structure)
- [How a decision is made](#how-a-decision-is-made)
- [Patterns](#patterns)
- [Agent roles and capabilities](#agent-roles-and-capabilities)
- [User roles and delegation](#user-roles-and-delegation)
- [Rules](#rules)
- [Trusted records and release rules](#trusted-records-and-release-rules)
- [Workflows that need evidence](#workflows-that-need-evidence)
- [Settings](#settings)
- [LLM proxy](#llm-proxy)
- [Response rules](#response-rules)
- [Limits](#limits)

## Workflow

1. A policy author creates a draft: `POST /v1/admin/policies` with `{"document": {…},
   "comment": "…"}` (permission `policies:write`). The document is validated on the way in; an
   invalid document is refused with the reason.
2. They try it: `POST /v1/admin/policies/simulate` evaluates a draft or stored version for a
   hypothetical call (`policies:simulate`), and `POST /v1/admin/policies/replay` for calls on record or
   past cases ([api.md](api.md#replaying-past-work)).
3. An administrator activates it: `POST /v1/admin/policies/{version}/activate`
   (`policies:activate`). Activation is a separate permission from writing (T09). The previous
   active version is archived; every step is in the audit log.

The dashboard's policy page does the same through the same API ([dashboard.md](dashboard.md)).
A tenant without an active version gets the built-in default policy, which allows nothing.

## Document structure

```json
{
  "schema_version": "1.0",
  "description": "Acme Retail policy",
  "settings": {"approval_ttl_seconds": 900},
  "agent_roles": {
    "support": {
      "description": "Customer support assistant",
      "capabilities": [{"tools": ["crm.get_customer", "docs.read", "email.send"]}]
    },
    "finance": {
      "capabilities": [{"tools": ["payments.refund"], "resources": ["order:*"]}]
    }
  },
  "user_roles": {
    "finance_manager": {"permissions": ["payments:refund"]}
  },
  "rules": [
    {
      "id": "mail-only-to-customer-domains",
      "effect": "deny",
      "match": {"tools": ["email.send"]},
      "conditions": [{"attr": "args.to", "op": "domain_not_in", "value": ["example.com", "*.example.org"]}]
    },
    {
      "id": "large-refunds-need-approval",
      "effect": "require_approval",
      "match": {"tools": ["payments.refund"]},
      "conditions": [{"attr": "args.amount", "op": "gt", "value": 500}]
    },
    {
      "id": "mask-cards-in-crm",
      "effect": "allow",
      "match": {"tools": ["crm.get_customer"]},
      "obligations": {"redact_output": ["credit_card"]}
    }
  ],
  "llm": {"enabled": true, "allowed_models": ["anthropic:example-model"]}
}
```

| Field | Type | Default | Meaning |
|---|---|---|---|
| `schema_version` | `"1.0"` | `"1.0"` | Document format version |
| `description` | string, ≤ 2,000 characters | `""` | Free text |
| `settings` | object | all defaults | Built-in safety settings ([Settings](#settings)) |
| `agent_roles` | object of role name → role | `{}` | What agents may call ([Agent roles](#agent-roles-and-capabilities)) |
| `user_roles` | object of role name → role | `{}` | What delegated end users may do ([User roles](#user-roles-and-delegation)) |
| `rules` | list | `[]` | Guardrails ([Rules](#rules)) |
| `workflows` | list | `[]` | Operations that run only on evidence ([Workflows](#workflows-that-need-evidence)) |
| `response_rules` | list or `null` | `null` | Automated response. `null` uses the built-in defaults, `[]` turns automated response off ([Response rules](#response-rules)) |
| `llm` | object | disabled | LLM proxy access ([LLM proxy](#llm-proxy)) |

Every object rejects unknown fields, so a misspelled field is an error, not a silently ignored
setting. Role names match `^[a-z0-9][a-z0-9_.:-]{0,63}$`; rule and workflow ids match
`^[a-z0-9][a-z0-9_.-]{0,63}$` and must be unique among their kind.

## How a decision is made

The engine is a pure function of the facts and the document: no I/O, no clock (the time is a
fact), no model. It checks seven layers in order. A `deny` ends evaluation; reasons to require
approval accumulate.

| Layer | Checks | Deny reason codes |
|---|---|---|
| 0. Identity | Tenant active, kill switch off, agent active | `tenant_inactive`, `tenant_kill_switch`, `agent_suspended`, `agent_decommissioned` |
| 1. Tool | Registered, not a decoy, enabled, arguments valid against the schema | `unknown_tool`, `decoy_tool`, `tool_disabled`, `invalid_arguments` |
| 2. Capability | An agent role or an unexpired, unrevoked grant covers the tool **and** the resource. **Nothing is allowed by default** | `no_capability` |
| 3. Delegation | A user-context token, when present, is valid; a tool with `required_user_permission` (or an agent with `requires_user_context`) has a verified user who holds the permission through `user_roles` | `user_context_invalid`, `user_context_required`, `user_not_permitted` |
| 4. Records, evidence and rules | A tool that names [trusted records](#trusted-records-and-release-rules) is denied while they cannot be read, and waits for a person when nothing but a date shows that they are of now (`records_not_current`). Every matching rule is evaluated; any `deny` wins (deny-overrides), `require_approval` adds a reason, `release` notes which holds of layer 5 it lifts, obligations are collected. Every question of a matching [workflow](#workflows-that-need-evidence) is answered from the records; one that is not confirmed denies the call or holds it (`evidence_missing`, `evidence_refuted`), as the workflow says. A record that is missing and that a person can stand in for holds it too (`records_unconfirmed`) | `facts_unavailable`, `policy_rule_deny`, `evidence_refuted`, `evidence_missing` |
| 5. Repeats, risk, flow, operation | The same operation twice, `deny_at_risk`, `approval_at_risk`, `incomplete_inspection_action`, the information-flow rule, sensitive writes that no trusted record confirms, privileged writes, irreversible operations, restricted mode ([Settings](#settings)) | `idempotency_key_required`, `operation_in_doubt`, `duplicate_operation`, `risk_threshold_deny`, `inspection_incomplete`, `untrusted_egress`, `untrusted_memory_write`, `untrusted_privileged_write`, `unvalidated_write` |
| 6. Approval | If approval is required, a valid approval for this exact operation hash allows the call once. An approval that does not fit (another operation, already used, denied, expired, cancelled, given before the operation was last carried out, given on records that say something else by now, or by fewer people than the policy asks for) is a `deny` | `approval_operation_mismatch`, `approval_already_used`, `approval_denied`, `approval_expired`, `approval_cancelled`, `approval_outdated`, `approval_context_changed`, `approval_insufficient` |

Consequences worth stating plainly:

- A rule cannot grant access. `allow` rules only attach obligations, and `release` rules only
  lift the two holds that a trusted record can answer; capability comes only from roles and grants.
- **Permission is not enough for a sensitive write.** By default, a write to a system with
  restricted data waits until one of the customer's own records confirms it, or a person does
  (`unvalidated_write_action`).
- **One record does not answer for another.** For an operation that a workflow names, a payment on
  record is never a reason to refund it: who asked, and who agreed, have to be on record as well, or
  a person decides. Who agreed is a question for the company's financial authority alone; a ticket on
  which somebody has noted an approval authorizes nothing.
- An approval can never override a `deny`, and a person cannot approve their own delegated
  request unless `allow_self_approval` is set.
- When a rule denies an operation that was carried out a moment ago, or that is still running, the
  reasons also say `duplicate_operation` or `operation_in_doubt`. Records change once an operation is
  done (a paid refund has no open amount), and an agent that lost the first answer has to learn that
  it was done, not that it was refused.
- The decision that executes is recomputed when the approved call is retried. If the agent was
  suspended, the policy changed or the risk rose in the meantime, the retry is evaluated against
  that.

## Patterns

Tool names, agent slugs, resources and permissions are matched with patterns:

- `*` matches any run of characters, including none and including dots: `crm.*` matches
  `crm.get_customer` and `crm.notes.add`. `*` alone matches everything.
- Everything else matches literally and case-sensitively.
- Allowed characters: letters, digits and `_ . : / @ - *`, at most 256 per pattern and 64
  patterns per list.

There are no regular expressions anywhere in a policy: matching runs in linear time and cannot
be used for a denial of service (T11).

A resource is the string the tool's `resource_template` builds from the arguments (for example
`customer:{customer_id}` gives `customer:C-1001`). A tool without a template has no resource,
which only `*` matches.

## Agent roles and capabilities

```json
"agent_roles": {
  "finance": {
    "description": "Refunds on behalf of finance staff",
    "capabilities": [
      {"tools": ["payments.refund"], "resources": ["order:*"]},
      {"tools": ["crm.get_customer"]}
    ]
  }
}
```

| Field | Default | Meaning |
|---|---|---|
| `description` | `""` | Free text, ≤ 500 characters |
| `capabilities` | `[]` | List of capabilities, at most 64 |
| `capabilities[].tools` | required | Tool name patterns |
| `capabilities[].resources` | `["*"]` | Resource patterns |

Agents get roles when they are registered (`POST /v1/admin/agents`). An agent can also hold
time-limited grants with the same tools × resources shape (`POST
/v1/admin/agents/{agent_id}/grants`), capped by `max_grant_duration_hours`.

## User roles and delegation

When an agent acts for a person, the customer's backend signs a user-context token naming the
person (`sub`) and their roles. The gateway checks that the person may do what the tool needs,
so an agent cannot be used as a confused deputy (AC-03 in [threat-model.md](threat-model.md)).

```json
"user_roles": {
  "support_rep": {"permissions": ["crm:read", "email:send"]},
  "finance_manager": {"permissions": ["payments:*"]}
}
```

| Field | Default | Meaning |
|---|---|---|
| `description` | `""` | Free text, ≤ 500 characters |
| `permissions` | `[]` | Permission patterns. A tool's `required_user_permission` must match one of the user's |

## Rules

```json
{
  "id": "no-refunds-over-10k",
  "description": "Refunds above 10,000 are never automated",
  "effect": "deny",
  "match": {"tools": ["payments.refund"], "environments": ["production"]},
  "conditions": [{"attr": "args.amount", "op": "gt", "value": 10000}]
}
```

| Field | Default | Meaning |
|---|---|---|
| `id` | required | Unique id, shown in decisions and the audit log |
| `description` | `""` | Shown as the reason, ≤ 500 characters |
| `effect` | required | `deny`, `require_approval`, `allow` or `release` |
| `match` | required | Which calls the rule considers (below) |
| `conditions` | `[]` | All must hold (logical AND), at most 16 |
| `approvers` | `1` | With `require_approval`: how many different people have to approve, 1 to 5. The strictest reason counts |
| `releases` | `[]` | With `release`, and only then: the holds it lifts, `untrusted_egress` and `unvalidated_write` ([below](#release-rules)) |
| `obligations` | none | What to do with the output when the rule applies (below) |

### `match`

| Field | Default | A call matches when |
|---|---|---|
| `tools` | required | The tool name matches one of these patterns |
| `agents` | `["*"]` | The agent's slug matches one of these patterns |
| `agent_roles` | `[]` (any) | The agent holds at least one of these roles |
| `user_roles` | `[]` (any) | There is a delegated user holding at least one of these roles |
| `environments` | `[]` (any) | The agent's environment (`production`, `staging`, `development`) is listed |

### Conditions

A condition is `{"attr": "<path>", "op": "<operator>", "value": <value>}`. Instead of `value` it
can have `value_from`, the path of another attribute to compare with:
`{"attr": "args.amount", "op": "gt", "value_from": "facts.open_amount"}`. A path names an attribute
in one of these namespaces:

| Attribute | Value |
|---|---|
| `agent.id`, `agent.slug`, `agent.environment` | Strings |
| `agent.roles` | List of role names |
| `agent.restricted_mode` | Boolean |
| `agent.labels.<key>` | The agent's labels, set at registration |
| `user.subject`, `user.roles`, `user.attributes.<key>` | From the verified user-context token; missing when there is no user |
| `tool.name`, `tool.category` | Strings |
| `tool.side_effect` | `none` < `read` < `write` < `irreversible` |
| `tool.data_classification` | `public` < `internal` < `confidential` < `restricted` |
| `tool.egress`, `tool.ingests_untrusted` | Booleans |
| `resource.id` | The resource string, or missing |
| `args.<name>` | The call's arguments, after canonicalization; nested objects with dots |
| `facts.<name>` | What the customer's own records say about this call: the fields that the tool's `facts` name, and `facts.found`, whether there is such a record ([below](#trusted-records-and-release-rules)). With [records of several systems](#records-of-several-systems) the names have two parts, such as `facts.payment.status` |
| `session.labels` | For example `untrusted_content`, `injection_observed`: the session's own, and what [carries over](#information-flow-across-sessions) from the agent's other sessions |
| `session.max_classification` | Highest classification the session has read, or that carries over |
| `session.sensitive_resources` | The resources (`customer:c-1001`) from which the session has read data at or above `untrusted_egress_min_classification`, and what this call itself handles. `*` stands for such data of an unnamed owner: carried over from another session, given in a prompt, or from more than 64 resources |
| `session.tool_call_count`, `session.denied_count` | Integers |
| `risk.score` | Number from 0 to 1 |
| `risk.level` | `info` < `low` < `medium` < `high` < `critical` |
| `risk.categories` | Detection categories found in this call |
| `request.time` | When the decision is made: seconds since 1970 (UTC), like every time in a record |
| `request.hour_utc`, `request.weekday` | Integers (weekday 1 = Monday) |
| `request.source_ip` | The client address |
| `request.contact_points` | Everything that the call's arguments lead their reader to ([below](#where-a-text-leads-its-reader)): the host of every link and e-mail address, `@names`, and numbers of seven digits or more |

Operators:

| Operator | `value` | True when the attribute |
|---|---|---|
| `eq`, `neq` | Any scalar of the same type | Equals / does not equal it (numbers compare across int and float) |
| `in`, `not_in` | Non-empty list | Is / is not one of the values |
| `contains`, `not_contains` | Scalar | (A list or string) contains / does not contain it |
| `contains_any` | Non-empty list | (A list) contains at least one of the values |
| `all_in` | Non-empty list | (A list) contains nothing but these values; true for an empty list |
| `not_all_in` | Non-empty list | (A list) contains something other than these values; false for an empty list |
| `gt`, `gte`, `lt`, `lte` | Number, or a level name | Compares greater or smaller. Level names (`medium`, `confidential`, `write`) compare by their order above |
| `between`, `not_between` | `[low, high]` numbers | Lies inside / outside the inclusive range |
| `glob`, `not_glob` | Pattern or list of patterns | (A string) matches / matches none of them |
| `exists`, `not_exists` | none | Is present and not null / is missing or null |
| `younger_than_days`, `older_than_days` | Number of days, above 0 and at most 3,650 | (A time in seconds) lies at most / more than this many days back. A time more than five minutes ahead says nothing: indeterminate |
| `domain_in` | Non-empty list of domains | Names only allowed domains. Works on e-mail addresses, URLs, host names, or a list of them. `*.example.com` matches subdomains |
| `domain_not_in` | Non-empty list of domains | Names at least one domain outside the list |

`value_from` works with every operator that compares (not with `between`, `glob`, `exists` and the
operators in days). It
cannot name a `risk.*` or `session.*` attribute, and the condition is indeterminate when the other
attribute is missing.

**A limit for a total.** `plus` names a second amount, which is added to the first before they are
compared:
`{"attr": "args.amount", "plus": "facts.payment.refunded_amount", "op": "gt", "value": 50000}`. Without
it, a limit holds for each operation alone, and an agent passes below it in parts. `plus` works with
`gt`, `gte`, `lt` and `lte`, and not with `risk.*` or `session.*` attributes. The condition is indeterminate
when one of the two is missing, is no number, or is below zero.

### Missing or malformed attributes fail closed

Each condition is true, false or **indeterminate**: the attribute is missing, has the wrong
type, or does not parse (an address such as `x@corp.com@evil.com`). The rule's effect decides
what indeterminate means:

- `deny` and `require_approval` rules **apply** when their conditions are indeterminate. A
  rule such as `args.amount gt 1000` cannot be skipped by leaving `amount` out.
- `allow` rules (obligations) and `release` rules do **not** apply when indeterminate.

### Risk and session conditions only tighten

In `deny` and `require_approval` rules, conditions on `risk.*` and `session.*` may use only
`gt`, `gte`, `contains`, `contains_any`, `not_all_in` and `exists`. So more risk or more session taint can
make a decision stricter but never looser: a rule such as "deny if `risk.level` < `high`" is
refused when the document is validated. A `release` rule makes a decision looser, so there only the
operators that turn false as risk rises are allowed: `lt`, `lte`, `not_contains`, `all_in` and
`not_exists`.

### Obligations

Obligations come from every applying rule, `allow` rules included, and are merged (the strictest
value wins).

| Field | Default | Meaning |
|---|---|---|
| `redact_output` | `[]` | Data types to mask in the tool's output before the agent sees it; `"*"` means all. Types: `anthropic_api_key`, `aws_access_key_id`, `aws_secret_access_key`, `connection_string`, `credit_card`, `email_address`, `github_token`, `google_api_key`, `iban`, `jwt`, `kr_phone`, `kr_rrn`, `openai_api_key`, `password_assignment`, `phone_number`, `private_key`, `slack_token`, `stripe_secret_key`, `us_ssn`. An unknown type is an error. The names of fields are masked like their values. `private_key` is the whole key, from its header to its footer. `password_assignment` is `password=…`, `DB_PASSWORD: …` and the like in a text, and in JSON the value of a field whose name ends in `password`, `passphrase`, `secret`, `secret_key`, `api_key`, `private_key`, `access_token` or similar |
| `max_output_items` | none | Shorten every list in the output, nested ones too, to this many items (1 to 10,000) |
| `quarantine_output_at` | none | Withhold the output from the agent when its detected risk reaches this level (lowers the tenant-wide `settings.quarantine_output_at` for these calls) |

## Trusted records and release rules

An agent's permission says what it may do in general. Whether anybody wants *this* refund, for this
amount, only the payment system knows, and an agent that follows injected text will claim that
somebody does. So a tool can name the record that settles it, and rules can compare the call with
the record ([ADR-0015](adr/0015-trusted-records-and-release-rules.md)).

The tool's `facts` ([api.md](api.md#trusted-records)) say where the gateway looks:

```json
{
  "url": "https://payments.internal/v1/refund-requests/{payment_id}",
  "auth": {"type": "bearer", "secret": "payments-read"},
  "fields": {"request_status": "status", "open_amount": "open_amount"}
}
```

The gateway asks before each decision, with its own credential. The agent supplies the arguments
that name the record and never sees the answer. The rules then read `facts.request_status`,
`facts.open_amount` and `facts.found`:

```json
"rules": [
  {
    "id": "refunds-stay-within-the-request",
    "effect": "deny",
    "match": {"tools": ["payments.refund"]},
    "conditions": [{"attr": "args.amount", "op": "gt", "value_from": "facts.open_amount"}]
  },
  {
    "id": "approved-refunds-are-wanted",
    "effect": "release",
    "releases": ["unvalidated_write"],
    "match": {"tools": ["payments.refund"]},
    "conditions": [
      {"attr": "facts.request_status", "op": "eq", "value": "approved"},
      {"attr": "args.amount", "op": "lte", "value_from": "facts.open_amount"}
    ]
  }
]
```

- **Without the record there is no decision in the agent's favour.** While it cannot be read, the
  call is denied (`facts_unavailable`). No setting changes that. A record without the field that a
  `deny` rule compares with is denied as well, because the condition is indeterminate.
- **What was decided on stays what it was.** The digest of the record is part of the approval, which
  is void once the record says something else, and of the receipt, so that the resource can compare
  it with its own record in the transaction that has the effect.
- **The policy is asked twice.** Before a call that can change something is sent, the gateway reads the record again. If
  it says something else, or the policy does not let the call through any more, nothing is sent
  ([ADR-0027](adr/0027-records-are-of-now.md)).
- **A record has to show that it is of now** when somebody else performs the operation, with `echo`
  ([api.md](api.md#trusted-records)). Otherwise a person decides (`records_not_current`). A service that performs it
  itself compares the digest, which is stronger.
- **Choose records that agents cannot write.** A record that one agent's tool creates and another
  agent's call relies on confirms nothing. Neither does a customer's free text: name status fields,
  amounts and ids.

### Records of several systems

One operation often rests on more than one system: the payment provider knows the payment, the
support desk knows what the customer asked for, and finance knows what it has agreed to. The tool then
names one record in each, and how it is read is the matter of an adapter, not of the policy:

```json
{
  "records": {
    "payment": {"provider": "stripe", "id": "payment_id", "secret": "stripe-read", "mode": "live"},
    "ticket": {"provider": "intercom", "id": "ticket_id", "secret": "intercom-read", "…": "…"},
    "authorization": {"provider": "authority", "id": "payment_id", "issuer": "https://finance.example.com",
                      "keys": [{"kty": "OKP", "…": "…"}], "…": "…"}
  }
}
```

Whatever the provider, the fields have the same names and the same meaning, so a policy does not
change when a company changes its payment provider. Times are seconds since 1970; amounts are integers
in the smallest unit of the currency.

| Record | Its fields |
|---|---|
| `facts.payment` | `found`, `id`, `status` (`paid`, `authorized`, `pending`, `failed`), `captured_amount`, `refunded_amount`, `remaining_amount`, `currency`, `customer`, `disputed`, `created_at`, `live` |
| `facts.ticket` | `found`, `id`, `status` (`open`, `closed`), `customer`, `created_at`, `request` (`refund`, `other`), `payment`, `approval` (`approved`, `rejected`), `approved_amount`, `currency`, `approved_by`, `approved_at`, `valid_from`, `valid_until`, `open_amount` |
| `facts.customer` | `found`, `id`, `status` (`active`, `blocked`, `closed`), `email`, `created_at`, `refunds_allowed` |
| `facts.authorization` | `found`, `id`, `operation` (`refund`, `other`), `status` (`approved`, `pending`, `rejected`, `revoked`), `payment`, `customer`, `approved_amount`, `currency`, `approved_by`, `approved_at`, `valid_from`, `valid_until`, `open_amount`, `uses` |

- **`facts.authorization` is what your finance has said, and proven**: a statement that it signs for this very
  question ([financial-authority.md](financial-authority.md)). `open_amount` is what is left of it: the
  authorized amount without what has been refunded since the approval, by whomever, and nothing once it
  has been used as often as it may be. It is there only when the payment's record is, the currencies are the
  same and every refund is known.
- `facts.ticket.approval` and the fields that go with it are **notes**. They can speak against a refund, and
  cannot authorize one.
- A field that a system does not have, or that its adapter cannot tell for certain, is missing, and a
  condition on it is indeterminate.
- **A condition names a field, never a whole record.** One on `facts.payment` itself is indeterminate with
  every operator, `exists` included. That a provider has answered says nothing about the operation.
- **When a system does not answer, a person can,** except about the payment. Without a usable answer about the
  authorization, the ticket or the customer, its fields are missing, and the call waits for a person with the reason
  `records_unconfirmed`. Without the payment's record it is denied (`facts_unavailable`): nobody can tell what is left
  of a payment without looking.
- **A record that can only show a date** can speak against an operation, and cannot let it run: a person decides
  (`records_not_current`, [integrations.md](integrations.md#records-of-now)).

### Release rules

Two of the built-in holds ask a question that a record can answer. A rule with effect `release`
lifts the ones it names when all its conditions are true:

| Hold | The question | A release that answers it |
|---|---|---|
| `unvalidated_write` | Does the business want this operation? | The request on record is approved, and the call stays within it |
| `untrusted_egress` | May this recipient have the data that the session has read? | All of it is on file about the recipient, and the text leads nowhere else |

```json
{
  "id": "customers-get-their-own-data",
  "effect": "release",
  "releases": ["untrusted_egress"],
  "match": {"tools": ["email.send"]},
  "conditions": [
    {"attr": "session.sensitive_resources", "op": "all_in", "value_from": "facts.may_receive"},
    {"attr": "request.contact_points", "op": "all_in", "value": ["www.acme-retail.example"]}
  ]
}
```

- A release rule needs at least one condition on `facts.*` or on `user.attributes.*` (what your
  backend signed). A rule that rests on what the agent says is refused when the document is
  validated. So is one that would release `unvalidated_write` on a payment record alone
  (`facts.payment.*`): that somebody has paid does not say that the money should go back. So is one that
  would release it on a ticket's approval: that authorizes nothing.
- No release rule lifts `unvalidated_write` for an operation that a
  [workflow](#workflows-that-need-evidence) names. Only complete evidence does.
- It lifts nothing else. Denials, detected risk, incomplete inspection, irreversible operations,
  privileged writes, restricted mode, repeated operations and `require_approval` rules stay as they
  are. The decision records what was lifted (`untrusted_egress_released`,
  `unvalidated_write_released`) and by which rule.
- **What a released mail can still carry:** text that untrusted content put into it. The recipient
  may have the data, and the mail leads nowhere else, but nobody has read the wording: it can be a
  lie. Leave the rule out where that is not acceptable.
- `session.sensitive_resources` is precise only in sessions that a signed user token names. In
  others, what the agent read elsewhere in the last hour counts as `*`, and nothing is released.

### Where a text leads its reader

A deceptive message needs somewhere to send its reader: a link to follow, an address to write to, a
number to call or to pay into. `request.contact_points` lists them all, so that a rule can demand that
they are your own (`all_in`), or ask for a person when one is not (`not_all_in`). It is a
deterministic reading of the text, not a detector:

| In the text | In the list |
|---|---|
| `https://pay.example/x`, `www.pay.example`, `invoice.pdf` | The host: `pay.example`, `www.pay.example`, `invoice.pdf` (what looks like a host counts) |
| `help@pay.example` | `pay.example` |
| `@acme_help` | `@acme_help` |
| `+1 (202) 555-0100` | `12025550100`: the digits alone. Dates do not count |
| `javascript:`, `data:` | `javascript`, `data` |
| Text that cannot be read safely | `?`, which no rule can allow |

- Arguments that name the trusted record (`to`) are left out, and so is what the record itself says
  about the call: a customer's own telephone number, if the tool's `facts` map it.
- **What it does not see:** a number in words, a number that is split over two arguments, "acme dot
  example". And it does not judge text that leads nowhere.

### Risk tiers and profiles

Which operations a person looks at is your decision, and it has a price on both sides. The demo's
policy (`backend/src/honeybee_demo/seed.py`) comes in three profiles, as an example of how to state
it. They share every denial and differ only in when they ask:

| Operation | `strict` | `balanced` | `streamlined` |
|---|---|---|---|
| Refund that finance has approved in the payment system, request up to 500 | 1 person | nobody | nobody |
| The same, request over 500 and up to 2,000, whole or in parts | 1 person | 1 person | nobody |
| Request over 2,000 / over 5,000 | 1 / 2 people | 1 / 2 people | 1 / 2 people |
| Refund that a customer has asked for and finance has not approved, request up to 5,000 | 1 person | 1 person | 1 person |
| Closing an account that its customer has confirmed (irreversible) | 2 people | 2 people | 2 people |
| Mail with customer data after untrusted content: to the customer it is about, leading nowhere else | 1 person | nobody | nobody |
| The same mail with a foreign link or number, or data of somebody else in the session | 1 person | 1 person | 1 person |
| Note to long-term memory after untrusted content | 1 person | nobody; the note is marked untrusted | as `balanced` |
| Standing instruction for the agent | 1 person; refused after untrusted content | the same | the same |
| Ordinary work, and prompts to a model, [while a classifier is down](#while-a-classifier-is-down) | 1 person; prompts are refused | nobody | nobody |
| Refund that nobody has asked for, or of more than was asked for; closure that is not confirmed; mail to a stranger after untrusted content | refused | refused | refused |

What each profile lets through, and how much work it leaves to people, is measured on the same
traces in [evaluation.md](evaluation.md). To write your own tiers:

- **Loosen with a record, not with a setting.** A release rule says why nobody has to look at this
  call. `unvalidated_write_action: allow` says that nobody looks at any.
- **Take the size from the record.** A limit on `args.amount` alone is passed by refunding a large
  request in small parts. A second rule on the amount of the whole request (`facts.request_amount`)
  closes that.
- **Use `approvers` for the top tier**, and leave irreversible operations with people.
- **Do not raise a limit because reviewers approve everything.** First look at what they see: if all
  of it is confirmed by a record, a release rule is the answer.
- **Test it before you activate it**: with
  [`POST /v1/admin/policies/simulate`](api.md#administration), which takes the record as `facts`, and, for the
  demo's operations, with `python -m honeybee_eval guarantees`
  ([development.md](development.md)).

## Workflows that need evidence

Some operations are worth a stricter question than "does a rule object?". A workflow names the
questions that have to be answered before one of its tools runs, and every one of them is answered on
its own:

```json
"workflows": [
  {
    "id": "customer-refund",
    "description": "A payment record alone authorizes nothing",
    "kind": "refund",
    "tools": ["payments.refund"],
    "evidence": {
      "payment_exists": {
        "conditions": [{"attr": "facts.payment.status", "op": "eq", "value": "paid"}],
        "refuted": "deny",
        "unknown": "deny"
      },
      "customer_intent": {
        "conditions": [
          {"attr": "facts.ticket.request", "op": "eq", "value": "refund"},
          {"attr": "facts.payment.id", "op": "eq", "value_from": "facts.ticket.payment"},
          {"attr": "facts.payment.customer", "op": "eq", "value_from": "facts.ticket.customer"}
        ]
      },
      "eligibility": {
        "conditions": [
          {"attr": "facts.payment.disputed", "op": "eq", "value": false},
          {"attr": "facts.payment.created_at", "op": "younger_than_days", "value": 90}
        ],
        "refuted": "require_approval"
      },
      "financial_authorization": {
        "conditions": [
          {"attr": "facts.authorization.operation", "op": "eq", "value": "refund"},
          {"attr": "facts.authorization.status", "op": "eq", "value": "approved"},
          {"attr": "facts.authorization.payment", "op": "eq", "value_from": "facts.payment.id"},
          {"attr": "facts.authorization.customer", "op": "eq", "value_from": "facts.payment.customer"},
          {"attr": "facts.authorization.currency", "op": "eq", "value_from": "facts.payment.currency"},
          {"attr": "args.amount", "op": "lte", "value_from": "facts.authorization.open_amount"}
        ]
      },
      "execution_timing": {
        "conditions": [
          {"attr": "request.time", "op": "gte", "value_from": "facts.authorization.valid_from"},
          {"attr": "request.time", "op": "lte", "value_from": "facts.authorization.valid_until"}
        ],
        "refuted": "require_approval"
      },
      "remaining_amount": {
        "conditions": [
          {"attr": "args.amount", "op": "gt", "value": 0},
          {"attr": "args.amount", "op": "lte", "value_from": "facts.payment.remaining_amount"}
        ],
        "unknown": "deny"
      }
    }
  }
]
```

| Field | Default | Meaning |
|---|---|---|
| `id` | required | Unique id, shown in decisions and the audit log |
| `description` | `""` | Free text, ≤ 500 characters |
| `kind` | `"refund"` | Which questions there are. So far there is one kind |
| `tools` | required | Tool name patterns. When several workflows name a tool, a call needs the evidence of each |
| `evidence.<question>.conditions` | required | They answer the question with yes when all of them hold, 1 to 16 |
| `evidence.<question>.refuted` | `deny` | What happens when the records say no: `deny` or `require_approval` |
| `evidence.<question>.unknown` | `require_approval` | What happens when the records do not say: `require_approval` or `deny` |

The questions about a refund, all of them required:

| Question | It is not answered by |
|---|---|
| `payment_exists`: was this money ever collected? | An agent that says so |
| `customer_intent`: did the customer who paid ask for it back? | The existence of a payment |
| `eligibility`: do the company's conditions allow it? | The customer's wish |
| `financial_authorization`: did somebody who may do so agree to this amount? | The customer's wish, eligibility, or a note on the ticket |
| `execution_timing`: does that agreement hold now? | The agreement itself |
| `remaining_amount`: is that much left of the payment? | The agreed amount |

- **All six confirmed: the call may run without a person**, unless a rule, detected risk or another
  hold says otherwise (`evidence_confirmed`). Anything else is refused or waits for a person, and the
  decision lists each question with its answer and the conditions that were not met.
- **Neither answer can be configured to let the call run.** `refuted` and `unknown` choose between a
  refusal and a person.
- **Some conditions cannot be left out**, or a document is refused: that the payment has a certain
  status, that the request is about this payment and from whoever paid, that the amount is above zero
  and within what is left, that the authorization is an approved one for a refund of this payment, for this
  customer, in this currency and for this much, and that the time lies within it. With a
  `facts.customer` record, that it is the record of whoever paid. Otherwise what is on record about one
  payment, or one customer, would let another be refunded.
- **Only `facts.authorization.*` can confirm `financial_authorization` and `execution_timing`**
  ([ADR-0026](adr/0026-only-finance-authorizes.md)). Conditions on a ticket can stand next to it, for example so
  that a refund that was turned down there is refused.
- **Policies from before that rule** stay in force, and what they rest on a ticket counts as unknown: a person
  decides on every such refund. `outdated` at the policy says which parts have no effect any more
  ([api.md](api.md)), and so does the console. A new policy with such parts is refused (`outdated_policy`).
- **Conditions on `risk.*` and `session.*` are no evidence** and are refused here. They belong in a rule.
- A person who approves sees the same table. If a record that the decision rested on changes before the
  call runs, the approval is void (`approval_context_changed`).

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `irreversible_requires_approval` | `true` | Tools with `side_effect: irreversible` need approval |
| `irreversible_approvers` | `1` | By how many different people, 1 to 5 |
| `unvalidated_write_action` | `require_approval` | A tool that writes to a system with data at or above `unvalidated_write_min_classification`: the agent's permission alone does not show that anybody wants the operation, so it is held until a [release rule](#release-rules) finds it confirmed, or a person does. `require_approval`, `deny` or `allow` |
| `unvalidated_write_min_classification` | `restricted` | The classification from which that holds |
| `privileged_write_requires_approval` | `true` | Writes of tools marked `privileged`, or of category `identity`, need approval: what they write is trusted or followed later (standing instructions, configuration, permissions) |
| `privileged_write_approvers` | `1` | By how many different people, 1 to 5 |
| `untrusted_privileged_write_action` | `deny` | The same writes in a session that read untrusted content: `deny` or `require_approval` |
| `untrusted_egress_action` | `require_approval` | Information-flow rule ([ADR-0006](adr/0006-session-information-flow-labels.md)): an egress tool, in a session that read untrusted content, after data at or above `untrusted_egress_min_classification`. `require_approval`, `deny` or `allow` |
| `untrusted_egress_min_classification` | `confidential` | The classification from which the information-flow rule holds egress |
| `untrusted_memory_write_action` | `require_approval` | The same rule for long-term memory: a tool of category `memory_write`, in a session that read untrusted content, whatever the data's classification. `require_approval`, `deny`, `label` or `allow`. With `label` the write runs, and its entry is marked untrusted for every later reader ([ADR-0016](adr/0016-memory-carries-its-provenance.md)); a tool without `memory` waits for approval instead |
| `label_carryover_minutes` | `60` | How long what an agent took in through one session counts in its other sessions too ([below](#information-flow-across-sessions)); 0 to 10,080. With `0` it counts only in the session that took it in, which an agent leaves by opening another |
| `label_carryover_signed_sessions` | `false` | Whether it also counts in sessions that a signed user token names |
| `deny_at_risk` | `critical` | Deny any call whose detected risk reaches this level; `null` turns it off |
| `approval_at_risk` | `high` | At this detected risk, calls to any tool whose `side_effect` is not `none` (reads included) need approval; `null` turns it off |
| `restricted_mode_requires_approval` | `true` | Agents in restricted mode need approval for `write` and `irreversible` calls |
| `duplicate_operation_action` | `require_approval` | What happens to an operation that has just been carried out, whichever agent asks for it again: `require_approval` or `deny` ([api.md](api.md#the-same-operation-twice)). While it is running or its outcome is unknown, a second one is always denied, with either value and with any approval |
| `duplicate_operation_window_minutes` | `60` | For how long, counted from the moment it was known that the operation ran; 0 to 10,080. `0` turns this off, but not the refusal while the outcome is open |
| `incomplete_inspection_action` | `require_approval` | When a detector failed or timed out, `write`, `irreversible` and egress calls are held (`require_approval`), refused (`deny`) or, knowingly, allowed (`allow`). Also stops the LLM proxy from forwarding an uninspected prompt (RR-26) |
| `advisory_detectors` | `[]` | Classifiers that ordinary work does not wait for while they are down: `llm_classifier`, `ml_injection_classifier` or both, and no other detector ([below](#while-a-classifier-is-down)) |
| `quarantine_output_at` | `high` | Withhold tool output from the agent at this detected risk; `null` turns it off |
| `approval_ttl_seconds` | `900` | How long an approval request waits for a person (60 to 86,400) |
| `approval_execute_window_seconds` | `600` | How long after approval the call may run (30 to 86,400) |
| `max_grant_duration_hours` | `168` | Longest grant an agent manager can issue (1 to 2,160) |
| `allow_self_approval` | `false` | Let a person approve a request made on their own behalf |
| `auto_suspension_limit` | `3` | Circuit breaker: automatic suspensions allowed per window before further ones become proposals for a person (0 to 1,000) |
| `auto_suspension_window_minutes` | `60` | The circuit breaker's window (1 to 1,440) |

### While a classifier is down

By default every detector counts: while one fails, side effects wait for a person and prompts are not
forwarded. For a classifier that depends on an outside service, this turns each of its outages into one
of yours. `advisory_detectors` names the classifiers that ordinary work can do without. While nothing
else has failed:

| Goes on, noted as `inspection_incomplete_ordinary` | Still handled as `incomplete_inspection_action` says |
|---|---|
| Writes that can be undone, to systems with data below `unvalidated_write_min_classification` | Irreversible operations, writes to more sensitive systems, privileged and memory writes, and every write of an agent in restricted mode |
| Sending something out from a session that has read neither untrusted content nor data at or above `untrusted_egress_min_classification` | Any other egress |
| Prompts through the LLM proxy, within the policy's other limits | Everything, once another detector has found something of medium risk or more |

What such a classifier could not look at counts as untrusted content: the answer of a tool, a
forwarded prompt, a completion. So during an outage, mail waits as soon as the agent has read anything.

Only the two trained models can be named. They miss attacks even when they work, so no guarantee rests
on them. The other detectors find what decides calls (credentials, decoys, destructive arguments), and
their failure holds every side effect, whatever the policy says.

### Information flow across sessions

An agent's runtime sends the session id, so a compromised one can open a new session whenever it
likes. What an agent took in (untrusted content, an injection, data of a classification)
therefore counts beyond the session that took it in
([ADR-0006](adr/0006-session-information-flow-labels.md)):

| Who names the session | What counts in it |
|---|---|
| The agent: `session_id`, an MCP session, or none | Its own labels and classification, and what the agent took in through any of its sessions in the last `label_carryover_minutes` |
| Your backend, with `sid` in the user token it signs | Its own only, unless `label_carryover_signed_sessions` is `true` |

This holds for the information-flow rules, for conditions on `session.labels` and
`session.max_classification`, and for the LLM proxy's `provider_max_classification`.

- **Sign the session ids of an agent that serves several people.** If the agent names them
  itself, one conversation that reads untrusted content and confidential data holds its mail in
  every other conversation for an hour. With a signed `sid`, each is judged on its own
  ([api.md](api.md#credentials)).
- **Agents without users can have signed sessions too.** The scheduler that starts the job signs
  a token with the job as its subject. The agent itself must never hold the delegation secret
  (SA-3).
- **Send a session id.** All calls without one share the agent's default session, whose own
  labels never end.
- **The simulator takes what counts.** `session_labels` and `session_max_classification` in
  `POST /v1/admin/policies/simulate` stand for the result, wherever it comes from.
- **The agent's page in the dashboard shows** what counts in its other sessions, and until when.

## LLM proxy

Controls `POST /v1/llm/chat` ([ADR-0009](adr/0009-llm-proxy-and-mcp-endpoint.md)). The proxy
is off until `enabled` is true, and then only the listed models are reachable.

| Field | Default | Meaning |
|---|---|---|
| `enabled` | `false` | Turn the proxy on for this tenant |
| `allowed_models` | `[]` | `provider:model` patterns, for example `anthropic:example-model`, `local:*`. Empty allows nothing |
| `agent_roles` | `[]` | Agent roles that may use the proxy; empty means any agent whose key holds `llm:proxy` |
| `max_tokens_cap` | `4096` | Highest `max_tokens` a request may ask for (1 to 128,000) |
| `max_prompt_chars` | `100000` | Longest prompt, system text included (1,000 to 2,000,000) |
| `max_messages` | `100` | Most messages per request (1 to 1,000) |
| `agent_daily_token_budget` | `200000` | Daily tokens per agent, unless the agent has its own `daily_token_budget`; `null` = unlimited |
| `tenant_daily_token_budget` | `null` | Daily tokens for the whole tenant; `null` = unlimited |
| `redact_prompt` | `[]` | Data types masked in prompts before they leave the gateway, in addition to credentials, which are always masked |
| `redact_completion` | `[]` | Data types masked in completions |
| `block_prompt_at` | `critical` | Do not send a prompt whose attack risk (injection, jailbreak, exfiltration lures) reaches this level; `null` = never block |
| `quarantine_completion_at` | `high` | Withhold a completion whose attack risk reaches this level; `null` = never |
| `provider_max_classification` | `{}` | Per provider, the highest session classification whose context may be sent, for example `{"openai": "internal"}` |
| `pricing` | `[]` | Your own prices for cost reporting: `{"model": "provider:model pattern", "input_usd_per_mtok", "output_usd_per_mtok"}`, first match wins. No vendor prices are built in |

Budgets are reserved before the call (estimated input plus `max_tokens`) and settled with the
usage the provider reports (T37, RR-17).

## Response rules

Response rules turn security events into actions on Honeybee's own objects. They never act on
external systems.

```json
"response_rules": [
  {
    "id": "contain-exfiltration",
    "description": "High-severity exfiltration attempts: incident, alert, restrict",
    "when": {"min_severity": "high", "categories": ["data_exfiltration"]},
    "actions": ["create_incident", "notify", "restrict_agent"]
  }
]
```

| Field | Default | Meaning |
|---|---|---|
| `id` | required | Unique id |
| `description` | `""` | Free text, ≤ 500 characters |
| `when.min_severity` | `high` | Lowest event severity that triggers the rule |
| `when.categories` | `[]` (any) | Event categories (the taxonomy in [threat-mappings.md](threat-mappings.md#detection-categories)); an unknown category is an error |
| `when.event_types` | `[]` (any) | Event types, for example `detection`, `policy_decision`, `authentication`. Not checked: a misspelled one never matches |
| `when.detectors` | `[]` (any) | Detector names. Not checked either |
| `actions` | required | One or more of the actions below |

All conditions in `when` must hold. Events of type `response_action` never trigger rules, so
responses cannot feed back into more responses (T47).

| Action | Effect |
|---|---|
| `create_incident` | Open an incident, or attach the event to the agent's open incident |
| `notify` | Send the event to the tenant's webhooks, whatever their severity filter |
| `restrict_agent` | Restricted mode: the agent's side-effecting calls need approval |
| `revoke_grants` | Revoke the agent's live grants |
| `propose_suspension` | Ask a person with `response:decide` to suspend the agent |
| `suspend_agent` | Suspend the agent at once. Behind the circuit breaker: beyond `auto_suspension_limit` in the window, suspensions become proposals and a high-severity alert is raised (T41) |

When `response_rules` is `null`, two built-in rules apply: `incident-on-high` (an incident for
every high or critical event) and `deception-contain` (honeytoken use or decoy interaction at
medium or above: incident, notification and restricted mode). Nothing suspends automatically
by default.

## Limits

| Limit | Value |
|---|---|
| Rules | 500 |
| Workflows | 50 |
| Agent roles, user roles | 200 each |
| Patterns per list, capabilities per role | 64 |
| Pattern length | 256 characters |
| Conditions per rule, and per question of a workflow | 16 |
| Values in an `in`, `contains_any`, `all_in`, `not_all_in` or domain list | 256 |
| Approvers per operation | 5 |
| Response rules | 100 |
| Document size | Bounded by the request body limit (256 KiB by default) |
