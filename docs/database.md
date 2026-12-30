# Database

Honeybee keeps all durable state in PostgreSQL 16. Valkey (or Redis) holds only rate-limit
counters, so losing it never loses security state (T35 in [threat-model.md](threat-model.md)).
The schema is created by the Alembic migrations in `backend/migrations/versions/` and described
by the SQLAlchemy models in `backend/src/honeybee/db/models.py`.

The table sections below are generated from those models. `backend/tests/unit/test_docs.py`
fails when a table or column is added, renamed or removed without updating this page.

## Contents

- [Roles and privileges](#roles-and-privileges)
- [Tenant isolation](#tenant-isolation)
- [Sign-in lookups](#sign-in-lookups)
- [What is stored, and how](#what-is-stored-and-how)
- [Relationships](#relationships)
- [Migrations](#migrations)
- [Retention](#retention)
- [Not provided](#not-provided)
- Tables: [tenants and people](#tenants-and-people), [agents and credentials](#agents-and-credentials),
  [tools and policy](#tools-and-policy), [gateway records](#gateway-records),
  [events and response](#events-and-response), [audit](#audit),
  [integrations and deception](#integrations-and-deception), [shadow evaluations](#shadow-evaluations),
  [the deployment itself](#the-deployment-itself)

## Roles and privileges

`deploy/postgres/init/01-roles.sh` creates three roles the first time the database starts, and
`deploy/backup/setup.sh` a fourth. The application never connects as a superuser or as the schema owner.

| Role | Login | Used by | Can |
|---|---|---|---|
| `honeybee_owner` | yes | `migrate`, `retention`, and the `ops` commands (`create-tenant`, `activate-tenant`, `prune`, `rotate-audit-key`, `verify-restore`, `check-readiness`, `check-rollback`, `check-policies`) | Owns the schema and runs migrations. Creates and deletes tenants. Deletes records past their retention windows, audit entries included ([Retention](#retention)) |
| `honeybee_app` | yes | the API processes | `SELECT`, `INSERT`, `UPDATE`, `DELETE` on tenant data, **except** `audit_log` (`INSERT` and `SELECT` only: the database enforces the append-only log), `tenant_retention`, `agent_exposures`, `sso_providers`, `identity_issuers` and `agent_workloads` (no `DELETE`), and `shadow_studies` (no `UPDATE`). On `audit_chain_heads` no `DELETE`, and `UPDATE` on every column but `key_version`. `SELECT` on `tenants`, and `UPDATE` on some of its columns, never on `status`, `slug` or `plan`; no `INSERT` or `DELETE`. `NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`, owns nothing, so row-level security always applies to it |
| `honeybee_auth` | no | owner of the sign-in and outbox lookup functions | Column-level `SELECT` on `tenants (id, slug, status)`, `agent_api_keys (key_id, tenant_id)`, `user_sessions (token_hash, tenant_id)` and `event_outbox (tenant_id, next_attempt_at, created_at)`, nothing else |
| `honeybee_backup` | yes | the service `backup`, where backups are set up | Reads everything, every tenant's rows included (`pg_read_all_data`, `BYPASSRLS`): a backup has to be complete. It writes nothing except that a backup was made (`INSERT` on `maintenance_runs`) |

The migrations read the role names from `HONEYBEE_DB_APP_ROLE` and `HONEYBEE_DB_AUTH_ROLE`
(defaults above) and accept plain identifiers only. Migration `0002` refuses to run until both
roles exist.

## Tenant isolation

Design: [ADR-0003](adr/0003-postgres-row-level-security.md).

- Every table that holds tenant data, `tenants` included, has `ENABLE` and `FORCE ROW LEVEL
  SECURITY` and a `tenant_isolation` policy:

  ```sql
  USING      (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  ```

  (`id = …` on `tenants`). `WITH CHECK` means a row cannot be written into another tenant either.
- Each unit of work runs in one transaction that starts with
  `set_config('app.tenant_id', '<uuid>', true)`. The setting is transaction-local and discarded
  at commit or rollback, so a pooled connection never carries one tenant's context into the
  next request (`honeybee.db.session.Database.tenant_tx`).
- The tenant id comes from the verified credential (API key, workload token or session), never from the
  request.
- Two tables have no tenant and no row-level security, because they say nothing about one:
  `alembic_version` and [`maintenance_runs`](#maintenance_runs). A test holds the list to these two.
- **The policies bind the owner of the tables as well, with one exception that matters to whoever writes a
  query for it.** `honeybee_owner` is a member of `honeybee_auth`, whose own policy lets it look up rows of
  every tenant, so in the seven tables of the lookup functions the owner reads all tenants' rows whatever
  the setting says. Its queries therefore name the tenant themselves. The application role is no member.
- A transaction without a tenant sees no rows at all. `NULLIF` matters: once a session has used
  the setting, `current_setting` returns `''` rather than NULL outside the transaction that set it.

`backend/tests/integration/test_tenant_isolation.py` runs as the application role against a real
PostgreSQL and checks that another tenant's rows can be neither read nor written (T04, T33).

## Sign-in lookups

Before authentication the API does not know the tenant, and row-level security hides every row.
Three `SECURITY DEFINER` functions in the `hb_auth` schema bridge that gap. They are owned by
`honeybee_auth`, run with `search_path = pg_catalog, pg_temp`, may be executed only by
`honeybee_app`, and return a tenant id and nothing else:

| Function | Maps |
|---|---|
| `hb_auth.resolve_api_key(p_key_id)` | API key id → tenant id |
| `hb_auth.resolve_session(p_token_hash)` | Session token hash → tenant id |
| `hb_auth.resolve_tenant(p_slug)` | Tenant slug → tenant id, active tenants only |

Everything after the lookup (comparing the key's hash, loading the session or user) runs under
row-level security in that tenant's context.

The background workers have the same problem: they must find work in every tenant. Five more
functions, built the same way, answer with ids and counts only. The workers then work in each
tenant's own context ([`event_outbox`](#event_outbox), [`tool_calls`](#tool_calls),
[`webhook_deliveries`](#webhook_deliveries)).

| Function | Returns |
|---|---|
| `hb_auth.outbox_due_tenants(p_due, p_limit)` | Ids of tenants with outbox rows due by `p_due`, the longest-waiting first |
| `hb_auth.outbox_backlog()` | How many rows wait, across all tenants, and the oldest one's age in seconds |
| `hb_auth.open_calls(p_overdue, p_now, p_limit)` | Ids of tenants with calls that were let through before `p_overdue` and still have no outcome, or with outcome lookups due at `p_now`, and how many of each; the longest-waiting tenant first |
| `hb_auth.webhooks_due(p_due, p_limit)` | Tenant and webhook ids: webhooks with a notification to send by `p_due`, unless their receiver is being left alone, or with one whose time is up; the one tried longest ago first |
| `hb_auth.webhook_backlog()` | How many notifications wait for enabled webhooks, across all tenants, and the oldest one's age in seconds |

## What is stored, and how

| Data | Stored as |
|---|---|
| Connector credentials, webhook signing secrets, tenant delegation secrets, client secrets for single sign-on, users' TOTP secrets | AES-256-GCM, with the key version in the ciphertext and the tenant and object bound in as associated data. Keys come from `HONEYBEE_ENCRYPTION_KEYS`; the highest version encrypts, older ones still decrypt |
| Agent API key secrets | HMAC-SHA256 under `HONEYBEE_API_KEY_PEPPER`; the secret is shown once |
| Honeytoken values | HMAC-SHA256 under `HONEYBEE_HONEYTOKEN_HMAC_KEY`, plus a six-character hint; the value is shown once |
| Dashboard session, CSRF and sign-in challenge tokens | SHA-256 |
| User passwords | Argon2id |
| Tool-call arguments | A redacted copy, with every data type the DLP detectors recognise masked (credentials, card numbers, national ids, e-mail addresses, phone numbers, IBANs), in the names of fields as well, and the SHA-256 of the canonical original. Personal data the detectors do not recognise, such as names, stays readable |
| What approvers are shown | A second copy of the arguments, and the agent's justification, with the same types masked except e-mail addresses and phone numbers: whoever decides has to see where a message goes and leads. The trusted record, with all of them masked. They last as long as the approval (`decisions_days`) |
| Tool outputs | SHA-256 only. The output goes to the agent and is not kept |
| LLM prompts and completions | SHA-256 only (prompt after redaction, completion before) |
| Event evidence and audit details | Snippets with secrets masked, and identifiers. Addresses in the evidence stay readable: they show where data was to go |
| Audit entries | HMAC chain under `HONEYBEE_AUDIT_HMAC_KEY`, held outside the database (ADR-0005), whose versions the entries name (ADR-0029) |

The keys never enter the database, and so no backup of it either ([recovery.md](recovery.md#setting-up-backups)).
Whoever holds both a database dump and the keys can read the encrypted secrets and forge audit entries; that
is attacker A6 in the threat model.

## Relationships

The main foreign keys. Every table also references `tenants`.

```mermaid
erDiagram
    tenants ||--o{ users : has
    tenants ||--o{ agents : has
    tenants ||--o{ tools : registers
    tenants ||--o{ policy_versions : versions
    users ||--o{ user_sessions : "signs in"
    tenants ||--o| sso_providers : "signs people in"
    agents ||--o{ agent_api_keys : holds
    agents ||--o{ agent_workloads : "is run as"
    identity_issuers ||--o{ agent_workloads : "vouches for"
    agents ||--o{ agent_grants : receives
    agents ||--o{ agent_sessions : runs
    agents ||--o| agent_exposures : "has taken in"
    agents ||--o{ tool_calls : requests
    agent_sessions ||--o{ tool_calls : groups
    tools ||--o{ tool_calls : "is called in"
    tool_calls ||--o| approvals : "may need"
    approvals ||--o{ approval_decisions : "decided by"
    agents ||--o{ llm_requests : sends
    agents ||--o{ security_events : "is subject of"
    security_events ||--o| event_outbox : "waits in"
    incidents ||--o{ incident_timeline : records
    incidents ||--o{ response_actions : proposes
    tenants ||--o| tenant_retention : "keeps records for"
    tenants ||--o{ shadow_studies : "evaluated its past in"
    tenants ||--|| audit_chain_heads : "chain head"
    tenants ||--o{ audit_log : "audit trail"
```

Some links are plain columns rather than foreign keys, so that records survive the deletion of
what they point to and so writes stay cheap: `security_events.tool_call_id`,
`security_events.session_id`, `security_events.incident_id`, `approvals.session_id`,
`approval_decisions.user_id`,
`response_actions.target_agent_id` and `llm_requests.session_id`.

## Migrations

| Revision | Adds |
|---|---|
| `0001_initial_schema` | All tables except `connector_secrets` |
| `0002_security_controls` | Row-level security and policies, the application role's grants, the append-only audit log, the `hb_auth` lookup functions |
| `0003_connector_secrets` | `connector_secrets` (with its row-level security) and the `ix_tool_calls_agent_tool` index |
| `0004_response_integrity` | One open incident per correlation key, one pending proposal per agent and action, webhook secret fingerprints |
| `0005_llm_proxy` | LLM proxy bookkeeping on `llm_requests`: budget reservation, outcome, digests, a stable sequence |
| `0006_retention` | `tenant_retention` (with its row-level security and bounds) and the `ix_audit_log_checkpoints` index |
| `0007_mfa` | The second factor: `tenants.mfa_required`, the TOTP and challenge columns of `users`, `user_sessions.mfa_verified` |
| `0008_event_outbox` | `event_outbox` (with its row-level security), the `security_events_outbox` trigger that fills it, and the two `hb_auth` functions its worker uses |
| `0009_tool_call_outcomes` | The `rejected` status, `tool_calls.upstream_status`, `tool_calls.idempotency_key_sha256` and its unique index `uq_tool_calls_agent_idempotency_key` |
| `0010_agent_exposures` | `agent_exposures` (with its row-level security). It starts empty: what an agent took in before the migration counts only in the session that took it in |
| `0011_password_change` | `users.password_change_required` and `users.password_expires_at`. Every existing user has to choose a new password; the old ones still sign in and do not expire |
| `0012_unknown_outcomes` | The `unknown` status and the reconciliation and lookup columns of `tool_calls`; `effect_sha256` with the unique index `uq_tool_calls_open_operation`; the three duplicate-protection columns of `tools`; `hb_auth.open_calls`. Calls that failed after they may have been sent become `unknown`, so they turn up for reconciliation. It locks `tool_calls` while it updates those rows |
| `0013_trusted_context` | `tools.facts`, `tools.privileged` and `tools.memory`; `agent_sessions.resources`; `approvals.facts`, `approvals.facts_sha256` and `approvals.approvers_required`; `approval_decisions` (with its row-level security), filled with the decisions made so far |
| `0014_webhook_deliveries` | `webhook_deliveries` (with its row-level security), `webhooks.retry_at`, and the two `hb_auth` functions the webhook worker uses. It starts empty: what the old version had in memory is lost when it stops |
| `0015_credential_hosts` | `connector_secrets.hosts`. Existing credentials keep an empty list, which means any host that a tool names |
| `0016_agent_identity` | `identity_issuers` and `agent_workloads` (with their row-level security), `agent_api_keys.certificate`, and `static_keys_allowed` on `tenants` and `agents`, which is true for all that exist: nothing changes for them |
| `0017_single_sign_on` | `sso_providers` (with its row-level security); `users.sso_issuer` and `users.sso_subject`, who somebody is at the identity provider, and `users.mfa_challenge_method`; `users.password_hash` may be empty from now on; `user_sessions.method` and `user_sessions.factor`, how a session began. Nothing changes for the users that exist |
| `0018_maintenance_runs` | `maintenance_runs`, for backups and the retention job |
| `0019_open_subject` | `tool_calls.subject_sha256` with the unique index `uq_tool_calls_open_subject`. Calls that are under way at the update have none: for them, only the same operation is held back, as before |
| `0020_shadow_studies` | `shadow_studies` (with its row-level security) and `tenant_retention.shadow_days`; the status `evaluation` of a tenant, with which people can sign in and agents cannot; and the application role can no longer change a tenant's status, name in web addresses or plan |
| `0021_audit_key_versions` | `audit_chain_heads.key_version`, 1 for every trail that exists, which the application role cannot change; the trigger `audit_log_key_in_use`, which refuses an entry under any other version than the trail's; and the task `audit` of `maintenance_runs` |

Apply them with `honeybee migrate` (the Compose `migrate` service runs it as `honeybee_owner`
before the API starts). Each migration has a downgrade; downgrading `0002` removes the
row-level security, so do not run it against a database in use.

**The first digit of a number is its generation.** Within a generation, a migration only adds what older
versions can do without, so that going back to the version before needs no downgrade
([recovery.md](recovery.md#updating-and-going-back)). `backend/tests/unit/test_schema_version.py` and
`backend/tests/integration/test_rollback.py` hold every migration to that.

## Retention

Each tenant sets how many days each kind of record is kept: `GET` and `PUT /v1/admin/retention`
([api.md](api.md)), stored in [`tenant_retention`](#tenant_retention). Without a row the
defaults apply. No window can be shorter than its minimum, so recent evidence cannot be cut
short; the database checks the bounds too. The service `retention` runs `honeybee prune` once a day as
the schema owner ([deployment.md](deployment.md#retention)). Each run handles one tenant at a time, in one
transaction per tenant, and deletes at most `--limit` rows of each kind per tenant, oldest first.

| Window | Deletes | Default | Min | Max |
|---|---|---|---|---|
| `decisions_days` | Tool calls, except those whose outcome is still open: that record is what keeps the operation from being repeated; approvals, never a pending one that has not expired; agent sessions not seen since, if they hold no labels, no classification above `public` and no denials; of the others, the names of whose data they read (`resources`) | 400 | 30 | 3650 |
| `events_days` | Security events, except those of an incident that is kept | 400 | 30 | 3650 |
| `incidents_days` | Resolved and closed incidents, counted from when they were resolved, with their timeline and response actions | 730 | 90 | 3650 |
| `llm_requests_days` | LLM proxy request records | 90 | 7 | 3650 |
| `usage_days` | Daily usage counters | 400 | 35 | 3650 |
| `audit_days` | The oldest audit entries, up to the first entry inside the window | 400 | 90 | 3650 |
| `sign_ins_days` | Dashboard sign-in sessions, counted from when they expired or were revoked | 30 | 1 | 365 |
| `shadow_days` | Shadow evaluations, with their lines. Past their time they are gone from every answer of the API at once, whenever `prune` runs | 30 | 1 | 365 |

- **The audit chain survives pruning.** A run that deletes anything appends a
  `retention.pruned` audit entry saying what it deleted, in the same transaction. When it
  deletes audit entries, that entry is the chain's checkpoint: it names the last deleted entry
  and its MAC. Verification starts from the oldest kept entry and requires it to follow the
  checkpoint, so entries deleted any other way are still detected
  ([ADR-0005](adr/0005-tamper-evident-audit-chain.md)).
- **Information-flow labels are never pruned.** An agent session that holds labels, a
  classification or denials is kept as long as its agent. Deleting it would reset the labels of
  a conversation that resumes later ([ADR-0006](adr/0006-session-information-flow-labels.md)).
  Whose data it read is not kept with it: the names go, and the data counts as an unnamed owner's
  from then on, so no release rule can take it for anybody's.
  `agent_exposures` has one row per agent and is not pruned either.
- **Configuration is not pruned.** Users, agents, keys, grants, tools, policy versions,
  webhooks and deception assets stay until they are deleted. Notifications that wait for a
  webhook need no window: the worker drops them after three days.
- **Plain links can dangle.** An event kept longer than its tool call refers to a tool call that
  is gone (see [Relationships](#relationships)).
- **A wrong clock deletes nothing.** The cutoffs come from the clock of the machine that runs
  `prune`. A run whose clock is more than five minutes from the database's refuses to start.
- **A dry run can count fewer events than a real run deletes.** The events of an incident that
  the same run deletes are counted only by the next run.
- **Space is reused, not returned.** PostgreSQL reuses the space of deleted rows (autovacuum);
  the volume itself does not shrink.
- **Backups remember.** What was deleted is still in the backups made before, 14 days with the defaults.
- **`maintenance_runs` is about the deployment**, and `prune` deletes its rows after 400 days.

## Not provided

- **Point-in-time recovery, replication and disk encryption.** The reference deployment keeps PostgreSQL on
  one Docker volume, and makes encrypted backups once a day where they are set up
  ([recovery.md](recovery.md), RR-33). What came after the last one is lost with the volume.
- **Partitioning.** `tool_calls`, `security_events`, `audit_log` and `llm_requests` grow with
  traffic; none is partitioned yet.

## Tenants and people

### `tenants`

One row per customer organisation. Every other table hangs off it. Created by the `create-tenant` command as the schema owner; the application role can read and update its own tenant row but cannot create or delete tenants.

| Column | Type | Null | Notes |
|---|---|---|---|
| `id` | uuid | no | PK |
| `slug` | varchar(63) | no | unique; Sign-in name (`^[a-z0-9][a-z0-9-]{1,62}$`) |
| `name` | varchar(200) | no |  |
| `status` | varchar(16) | no | `active`, `suspended` (its agents are denied) or `evaluation` (it can evaluate past refunds and nothing else, [ADR-0028](adr/0028-shadow-evaluations-know-no-names.md)). Only the schema owner can change it |
| `kill_switch` | boolean | no | Tenant-wide emergency stop: every tool call is denied while set |
| `kill_switch_reason` | text | yes |  |
| `kill_switch_changed_at` | timestamptz | yes |  |
| `plan` | varchar(32) | no |  |
| `settings` | jsonb | no | Not used by the current code (reserved) |
| `delegation_secret_enc` | text | yes | AES-256-GCM ciphertext of the HS256 secret that verifies user-context tokens |
| `mfa_required` | boolean | no | Every user needs a second factor: until they have one, their sessions reach only the sign-in and set-up routes ([api.md](api.md#dashboard-sign-in)) |
| `static_keys_allowed` | boolean | no | Whether an API key alone is enough for this tenant's agents ([ADR-0022](adr/0022-agents-prove-who-they-are.md)) |
| `created_at` | timestamptz | no |  |
| `updated_at` | timestamptz | no |  |

### `tenant_retention`

How many days each kind of record is kept, per tenant ([Retention](#retention)). No row means the defaults. The application role reads, creates and updates it, never deletes it; CHECK constraints hold each window within its bounds.

| Column | Type | Null | Notes |
|---|---|---|---|
| `tenant_id` | uuid | no | PK; → `tenants.id` |
| `decisions_days` | integer | no | 30 to 3650 |
| `events_days` | integer | no | 30 to 3650 |
| `incidents_days` | integer | no | 90 to 3650 |
| `llm_requests_days` | integer | no | 7 to 3650 |
| `usage_days` | integer | no | 35 to 3650 |
| `audit_days` | integer | no | 90 to 3650 |
| `sign_ins_days` | integer | no | 1 to 365 |
| `shadow_days` | integer | no | 1 to 365 |
| `updated_by` | varchar(128) | no | Who set the windows (`user:<id>`) |
| `updated_at` | timestamptz | no |  |

### `users`

Dashboard users: the tenant's security team, not the end users agents act for.

| Column | Type | Null | Notes |
|---|---|---|---|
| `id` | uuid | no | PK |
| `tenant_id` | uuid | no | → `tenants.id` |
| `email` | varchar(320) | no |  |
| `display_name` | varchar(200) | no |  |
| `password_hash` | text | yes | Argon2id. Null for somebody who only comes through the identity provider: no password opens the account |
| `password_change_required` | boolean | no | Someone other than the user chose the password: the API refuses every admin route until the user replaces it ([ADR-0012](adr/0012-temporary-passwords.md)). Defaults to true |
| `password_expires_at` | timestamptz | yes | When a temporary password stops working; null for the user's own, and for the passwords from before migration 0011 |
| `roles` | text[] | no | Dashboard roles ([api.md](api.md#role-permissions)) |
| `status` | varchar(16) | no |  |
| `external_subject` | varchar(256) | yes | The person's subject in delegation tokens, used to refuse self-approval (capitals do not matter) |
| `failed_login_count` | integer | no | Consecutive failures; the account locks at `login_max_failures` |
| `locked_until` | timestamptz | yes | Lockout expiry |
| `last_login_at` | timestamptz | yes |  |
| `totp_secret_enc` | text | yes | AES-256-GCM ciphertext of the TOTP secret, bound to the tenant and user. Set while the user is setting it up; it counts only once `totp_enabled_at` is set |
| `totp_enabled_at` | timestamptz | yes | When the second factor was turned on; null means the user has none |
| `totp_last_step` | bigint | yes | The 30-second step of the last accepted code. A code for this step or an earlier one is refused, so each code works once |
| `mfa_challenge_hash` | varchar(64) | yes | SHA-256 of the one-time challenge issued after a correct password or the provider's sign-in, for the code step. Cleared when it is used or the account locks |
| `mfa_challenge_expires_at` | timestamptz | yes | Five minutes after that step |
| `mfa_challenge_method` | varchar(16) | yes | How this sign-in began: `password` or `sso` |
| `sso_issuer` | varchar(512) | yes | The identity provider's issuer, for a user who is connected with an identity there ([ADR-0023](adr/0023-people-sign-in-at-their-company.md)) |
| `sso_subject` | varchar(512) | yes | And their subject there, which is never given to anybody else. Both or neither |
| `created_at` | timestamptz | no |  |
| `updated_at` | timestamptz | no |  |

Constraints: unique (tenant_id, email); unique (tenant_id, sso_issuer, sso_subject).

### `user_sessions`

Server-side dashboard sessions. The cookie holds a random token; only its hash is stored.

| Column | Type | Null | Notes |
|---|---|---|---|
| `id` | uuid | no | PK |
| `tenant_id` | uuid | no | → `tenants.id` |
| `user_id` | uuid | no | → `users.id` |
| `token_hash` | varchar(64) | no | unique; SHA-256 of the session token |
| `csrf_token_hash` | varchar(64) | no | SHA-256 of the CSRF token |
| `created_at` | timestamptz | no |  |
| `last_seen_at` | timestamptz | no | For the idle timeout |
| `expires_at` | timestamptz | no | Absolute timeout |
| `revoked_at` | timestamptz | yes | Set at sign-out |
| `mfa_verified` | boolean | no | The session was opened with a second factor, or the user turned theirs on in it |
| `factor` | varchar(16) | yes | Which one: `totp`, the user's own, counts only while they still have it; `provider` is the one that the identity provider asked for |
| `method` | varchar(16) | no | How the session began: `password` or `sso`. It is good for as long as the tenant lets this user in that way. Defaults to `password` |
| `ip` | varchar(64) | yes |  |
| `user_agent` | varchar(256) | yes |  |

### `sso_providers`

Who signs a tenant's people in, at most one per tenant ([ADR-0023](adr/0023-people-sign-in-at-their-company.md)). The application role creates and updates it, and never deletes it: a provider is switched off.

| Column | Type | Null | Notes |
|---|---|---|---|
| `id` | uuid | no | PK |
| `tenant_id` | uuid | no | → `tenants.id`; unique |
| `name` | varchar(100) | no |  |
| `issuer` | varchar(512) | no | Exactly what its ID tokens say in `iss` |
| `client_id` | varchar(512) | no |  |
| `client_secret_enc` | text | no | AES-256-GCM ciphertext, bound to the tenant |
| `authorization_endpoint` | varchar(2048) | no | Where people sign in. This and the next three: what the provider said of itself when it was set up |
| `token_endpoint` | varchar(2048) | no |  |
| `jwks_url` | varchar(2048) | no | Where it publishes its public keys |
| `client_authentication` | varchar(32) | no | `client_secret_basic` or `client_secret_post` |
| `scopes` | text[] | no | Asked for besides `openid`, `email` and `profile` |
| `email_domains` | text[] | no | Where a verified address connects an account |
| `required_claims` | jsonb | no | Claims that every ID token has to have, with exactly this value |
| `role_claim` | varchar(200) | yes | The claim that brings the roles; null: roles are given here |
| `roles` | jsonb | no | The roles for each value of the claim |
| `create_users` | boolean | no | Create accounts at the first sign-in; only with a `role_claim` |
| `asks_second_factor` | boolean | no | The administrator's word that the provider asks everybody for one |
| `passwords_allowed` | boolean | no | Whether people can also sign in with a password. Defaults to true; never false while `enabled` is false |
| `enabled` | boolean | no | While false, nobody signs in through it |
| `created_at` | timestamptz | no |  |
| `updated_at` | timestamptz | no |  |
| `updated_by` | varchar(128) | no |  |

## Agents and credentials

### `agents`

Registered AI agents: the principals the gateway authorizes.

| Column | Type | Null | Notes |
|---|---|---|---|
| `id` | uuid | no | PK |
| `tenant_id` | uuid | no | → `tenants.id` |
| `slug` | varchar(63) | no | Unique per tenant |
| `name` | varchar(200) | no |  |
| `description` | text | no |  |
| `owner_user_id` | uuid | yes | → `users.id` |
| `environment` | varchar(16) | no | `production`, `staging` or `development`; rules can match on it |
| `status` | varchar(16) | no | `active`, `suspended` (quarantine) or `decommissioned` |
| `status_reason` | text | yes |  |
| `status_changed_at` | timestamptz | yes |  |
| `status_changed_by` | varchar(128) | yes |  |
| `roles` | text[] | no | Agent roles from the policy document; they grant capabilities |
| `restricted_mode` | boolean | no | Graduated response: side-effecting calls need approval |
| `requires_user_context` | boolean | no | Every call must carry a user-context token |
| `static_keys_allowed` | boolean | no | Whether an API key alone is enough for this agent. The tenant's switch counts as well |
| `labels` | jsonb | no | Free-form attributes, visible to rules as `agent.labels.*` |
| `rate_limit_per_minute` | integer | yes | Overrides the default per-agent limit |
| `daily_token_budget` | integer | yes | Overrides the policy's per-agent LLM token budget |
| `created_at` | timestamptz | no |  |
| `updated_at` | timestamptz | no |  |

Constraints: unique (tenant_id, slug).

### `agent_api_keys`

Agent API keys. The key id is public; the secret is shown once and stored as a keyed hash.

| Column | Type | Null | Notes |
|---|---|---|---|
| `id` | uuid | no | PK |
| `tenant_id` | uuid | no | → `tenants.id` |
| `agent_id` | uuid | no | → `agents.id` |
| `key_id` | varchar(32) | no | unique; Public part of the key (`hb_ak_<key_id>_<secret>`) |
| `secret_hash` | varchar(64) | no | HMAC-SHA256 of the secret under the API-key pepper |
| `name` | varchar(200) | no |  |
| `scopes` | text[] | no | `gateway:call`, `gateway:read`, `llm:proxy`, `mcp` |
| `created_at` | timestamptz | no |  |
| `created_by` | varchar(128) | yes |  |
| `expires_at` | timestamptz | yes |  |
| `revoked_at` | timestamptz | yes |  |
| `revoked_by` | varchar(128) | yes |  |
| `last_used_at` | timestamptz | yes | Updated at most once a minute |
| `certificate` | varchar(512) | yes | The client certificate that has to come with the key: `sha256:<fingerprint>`, `uri:<name>` or `dns:<name>` |

### `identity_issuers`

Whose signed tokens a tenant accepts from its agents ([ADR-0022](adr/0022-agents-prove-who-they-are.md)). The application role creates and updates them, and never deletes one: an issuer is switched off.

| Column | Type | Null | Notes |
|---|---|---|---|
| `id` | uuid | no | PK |
| `tenant_id` | uuid | no | → `tenants.id` |
| `name` | varchar(200) | no |  |
| `issuer` | varchar(512) | no | Exactly what its tokens say in `iss` |
| `jwks_url` | varchar(2048) | yes | Where it publishes its public keys |
| `jwks` | jsonb | yes | Its public keys, for an issuer that the gateway cannot reach. Either this or `jwks_url` |
| `max_lifetime_minutes` | integer | no | Tokens with a longer life are refused; 1 to 1440 |
| `enabled` | boolean | no | While false, none of its workloads signs in |
| `created_at` | timestamptz | no |  |
| `created_by` | varchar(128) | no |  |

Constraints: unique (tenant_id, issuer).

### `agent_workloads`

Which workload of an issuer is which agent. The application role never deletes one: a workload is revoked.

| Column | Type | Null | Notes |
|---|---|---|---|
| `id` | uuid | no | PK |
| `tenant_id` | uuid | no | → `tenants.id` |
| `agent_id` | uuid | no | → `agents.id` |
| `issuer_id` | uuid | no | → `identity_issuers.id` |
| `workload_id` | varchar(32) | no | unique; What records call it (`wl_…`), where they would name the key id |
| `subject` | varchar(512) | no | Exactly what its tokens say in `sub` |
| `name` | varchar(200) | no |  |
| `scopes` | text[] | no | As for a key |
| `certificate` | varchar(512) | yes | As for a key |
| `created_at` | timestamptz | no |  |
| `created_by` | varchar(128) | no |  |
| `revoked_at` | timestamptz | yes |  |
| `revoked_by` | varchar(128) | yes |  |
| `last_used_at` | timestamptz | yes | Updated at most once a minute |

Constraints: unique (issuer_id, subject) among those that are not revoked.

### `agent_grants`

Time-limited extra capabilities for one agent (just-in-time access).

| Column | Type | Null | Notes |
|---|---|---|---|
| `id` | uuid | no | PK |
| `tenant_id` | uuid | no | → `tenants.id` |
| `agent_id` | uuid | no | → `agents.id` |
| `tools` | text[] | no | Tool name patterns |
| `resources` | text[] | no | Resource patterns |
| `reason` | text | no | Why the grant was issued (required) |
| `granted_by` | varchar(128) | no |  |
| `created_at` | timestamptz | no |  |
| `expires_at` | timestamptz | no | Grants always expire |
| `revoked_at` | timestamptz | yes |  |
| `revoked_by` | varchar(128) | yes |  |
| `revoke_reason` | text | yes |  |

## Tools and policy

### `tools`

The tool registry. Agents can call only registered, enabled tools; the definition hash is part of every operation hash, so changing a tool invalidates approvals for the old one.

| Column | Type | Null | Notes |
|---|---|---|---|
| `id` | uuid | no | PK |
| `tenant_id` | uuid | no | → `tenants.id` |
| `name` | varchar(128) | no |  |
| `description` | text | no |  |
| `input_schema` | jsonb | no | Restricted JSON Schema for the arguments |
| `side_effect` | varchar(16) | no | `none`, `read`, `write`, `irreversible` |
| `data_classification` | varchar(16) | no | `public`, `internal`, `confidential`, `restricted` |
| `egress` | boolean | no | Sends data outside the organisation |
| `ingests_untrusted` | boolean | no | Output contains third-party content; taints the session |
| `category` | varchar(32) | no |  |
| `required_user_permission` | varchar(128) | yes | Permission the delegated user must hold |
| `resource_template` | varchar(256) | yes | Builds the resource name from the arguments |
| `execution_mode` | varchar(16) | no | `execute` or `authorize_only` |
| `connector` | jsonb | no | How the gateway calls the resource; names a connector secret, never holds one |
| `egress_allowed_domains` | text[] | no | Expected destination domains (detection signal) |
| `requires_idempotency_key` | boolean | no | Calls without an idempotency key are refused |
| `duplicate_protection` | boolean | no | The same operation is not carried out twice by mistake ([api.md](api.md#the-same-operation-twice)) |
| `identity_arguments` | text[] | no | The arguments that make two calls the same operation; empty: all of them |
| `facts` | jsonb | no | Where the gateway looks up the trusted record that a decision on this tool depends on ([api.md](api.md#trusted-records)); names a connector secret, never holds one. Empty: none |
| `privileged` | boolean | no | What the tool writes is trusted or followed later (standing instructions, configuration, permissions) |
| `memory` | jsonb | no | The memory store behind the tool keeps the gateway's provenance labels ([ADR-0016](adr/0016-memory-carries-its-provenance.md)). Empty: it does not |
| `enabled` | boolean | no |  |
| `is_decoy` | boolean | no | Deception: calls are denied and raise a critical event |
| `definition_hash` | varchar(64) | no | SHA-256 of the canonical definition |
| `version` | integer | no |  |
| `description_findings` | jsonb | no | Result of the description scan (tool poisoning) |
| `created_at` | timestamptz | no |  |
| `updated_at` | timestamptz | no |  |

Constraints: unique (tenant_id, name).

### `connector_secrets`

Credentials the gateway uses to call protected resources (credential brokering). Agents never see them; the admin API never returns them.

| Column | Type | Null | Notes |
|---|---|---|---|
| `id` | uuid | no | PK |
| `tenant_id` | uuid | no | → `tenants.id` |
| `name` | varchar(63) | no |  |
| `secret_enc` | text | no | AES-256-GCM ciphertext, bound to tenant and secret name |
| `hint` | varchar(16) | no | First 12 hex characters of the secret's SHA-256: tells secrets apart without revealing them |
| `hosts` | text[] | no | The hosts the gateway may send it to. Empty: any host that a tool names |
| `created_by` | varchar(128) | no |  |
| `created_at` | timestamptz | no |  |
| `rotated_at` | timestamptz | yes |  |

Constraints: unique (tenant_id, name).

### `policy_versions`

Immutable, versioned policy documents ([policy-language.md](policy-language.md)). At most one version per tenant is `active` (partial unique index `uq_policy_versions_one_active`).

| Column | Type | Null | Notes |
|---|---|---|---|
| `id` | uuid | no | PK |
| `tenant_id` | uuid | no | → `tenants.id` |
| `version` | integer | no |  |
| `document` | jsonb | no | The validated policy document |
| `document_hash` | varchar(64) | no | SHA-256 of the canonical document |
| `status` | varchar(16) | no | `draft`, `active` or `archived` |
| `comment` | text | no |  |
| `created_by` | varchar(128) | no |  |
| `created_at` | timestamptz | no |  |
| `activated_by` | varchar(128) | yes | Separate permission from `created_by` (`policies:activate`) |
| `activated_at` | timestamptz | yes |  |

Constraints: unique (tenant_id, version); `uq_policy_versions_one_active`: unique (tenant_id) where status = 'active'.

## Gateway records

### `agent_sessions`

Information-flow state per agent session (ADR-0006). Labels only ever grow. Pruning deletes a session only when it holds no labels, no classification above `public` and no denials ([Retention](#retention)).

| Column | Type | Null | Notes |
|---|---|---|---|
| `id` | uuid | no | PK |
| `tenant_id` | uuid | no | → `tenants.id` |
| `agent_id` | uuid | no | → `agents.id` |
| `external_id` | varchar(128) | no | The `session_id` the agent sent (or the MCP session) |
| `labels` | text[] | no | For example `untrusted_content`, `injection_observed` |
| `max_classification` | varchar(16) | no | Highest data classification the session has read |
| `resources` | jsonb | no | Whose data the session has read: resource → highest classification of what it gave, at most 64. Data that no entry explains counts as data of an unnamed owner ([ADR-0015](adr/0015-trusted-records-and-release-rules.md)) |
| `tool_call_count` | integer | no |  |
| `denied_count` | integer | no |  |
| `created_at` | timestamptz | no |  |
| `last_seen_at` | timestamptz | no |  |

Constraints: unique (tenant_id, agent_id, external_id).

### `agent_exposures`

When an agent last took in what the labels of its sessions stand for, in any session. For the policy's `label_carryover_minutes` it counts in the agent's other sessions too ([ADR-0006](adr/0006-session-information-flow-labels.md)). Times are rounded up to the minute, so a busy agent writes its row at most once a minute per column.

| Column | Type | Null | Notes |
|---|---|---|---|
| `agent_id` | uuid | no | PK; → `agents.id` |
| `tenant_id` | uuid | no | → `tenants.id` |
| `untrusted_content_at` | timestamptz | yes | The label `untrusted_content` was last raised |
| `injection_observed_at` | timestamptz | yes | The label `injection_observed` was last raised |
| `internal_read_at` | timestamptz | yes | Data classified `internal` was last read |
| `confidential_read_at` | timestamptz | yes | Data classified `confidential` was last read |
| `restricted_read_at` | timestamptz | yes | Data classified `restricted` was last read |

### `tool_calls`

The decision log: one row per gateway request, written before anything executes. Arguments are stored redacted, with a SHA-256 of the canonical original. What the resource answered is written in its own transaction as soon as it answers, before the answer is inspected (RR-25). A call that the policy let through is `executing` until then; one that stays so for five minutes has lost its process and becomes `unknown` ([api.md](api.md#outcomes-nobody-knows)).

| Column | Type | Null | Notes |
|---|---|---|---|
| `id` | uuid | no | PK |
| `seq` | bigint | no | unique; Stable order for pagination |
| `tenant_id` | uuid | no | → `tenants.id` |
| `agent_id` | uuid | no | → `agents.id` |
| `session_id` | uuid | yes | → `agent_sessions.id` |
| `api_key_id` | varchar(32) | yes |  |
| `user_subject` | varchar(256) | yes | Delegated end user, from a verified token |
| `user_roles` | text[] | no |  |
| `tool_name` | varchar(128) | no |  |
| `tool_id` | uuid | yes | → `tools.id` |
| `operation_hash` | varchar(64) | no | Binds approvals to this exact operation |
| `args_redacted` | jsonb | no | Arguments with detected secrets and personal data masked |
| `args_sha256` | varchar(64) | no | SHA-256 of the arguments in their RFC 8785 form, as the receipt states it (before `0012`: of Honeybee's own canonical form, which differs only for some numbers) |
| `effect_sha256` | varchar(64) | yes | The operation, whoever asks for it: tenant, tool and identifying arguments. On calls that were let through, of tools with duplicate protection that can change something |
| `subject_sha256` | varchar(64) | yes | What the operation is about, whichever tool asks: the tenant, the payment provider and the payment's one name there. On calls that were let through, rest on a payment's record and can change something |
| `resource` | varchar(512) | yes |  |
| `decision` | varchar(20) | no | `allow`, `deny`, `require_approval` |
| `reason_codes` | text[] | no | Why, per policy layer |
| `decision_detail` | jsonb | no | Reasons, matched rules, obligations, what the decision rested on (`inputs`, for a [replay](api.md#replaying-past-work)), and what the look right before sending found (`confirmation`). Masked, at most 24 KiB |
| `policy_version` | integer | yes | The version that decided |
| `risk_score` | float | no |  |
| `risk_level` | varchar(16) | no |  |
| `findings_count` | integer | no |  |
| `approval_id` | uuid | yes |  |
| `status` | varchar(20) | no | `denied`, `pending_approval`, `executing`, `executed`, `rejected` (the resource answered 3xx or 4xx), `failed` (it certainly had no effect), `unknown` (it may or may not have had its effect), `authorized` |
| `error_code` | varchar(64) | yes | Why a call failed, was rejected or ran without an answer for the agent |
| `upstream_status` | smallint | yes | The resource's HTTP status, when it answered |
| `idempotency_key_sha256` | varchar(64) | yes | SHA-256 of the agent's idempotency key, on a call the policy let through ([api.md](api.md#idempotency)); the key itself is not stored |
| `output_sha256` | varchar(64) | yes | Digest of the resource's answer; the answer itself is not stored |
| `output_findings_count` | integer | no |  |
| `output_quarantined` | boolean | no | Output withheld from the agent |
| `lookup_attempts` | integer | no | How often the gateway has asked the resource what became of the call |
| `next_lookup_at` | timestamptz | yes | When it asks next |
| `reconciled_at` | timestamptz | yes | When a call of unknown outcome was settled |
| `reconciled_by` | varchar(320) | yes | By whom: a person's e-mail address, or `system:lookup` for the resource's own answer |
| `reconciliation_note` | text | yes | What the resource's records show |
| `gateway_latency_ms` | float | yes |  |
| `upstream_latency_ms` | float | yes |  |
| `created_at` | timestamptz | no |  |
| `completed_at` | timestamptz | yes |  |

Constraints: `uq_tool_calls_agent_idempotency_key`: unique (agent_id, idempotency_key_sha256) where idempotency_key_sha256 IS NOT NULL. `uq_tool_calls_open_operation`: unique (tenant_id, effect_sha256) where status is `executing` or `unknown`: of one operation, the database admits one call without a known outcome. `uq_tool_calls_open_subject`: the same for (tenant_id, subject_sha256): one at a time on a payment.

### `approvals`

Human approvals, bound to one operation hash, single use, with expiry.

| Column | Type | Null | Notes |
|---|---|---|---|
| `id` | uuid | no | PK |
| `tenant_id` | uuid | no | → `tenants.id` |
| `agent_id` | uuid | no | → `agents.id` |
| `tool_call_id` | uuid | yes | → `tool_calls.id` |
| `session_id` | uuid | yes |  |
| `operation_hash` | varchar(64) | no | Must match the retried call exactly |
| `tool_name` | varchar(128) | no |  |
| `args_redacted` | jsonb | no | Arguments as the approvers see them: secrets masked, e-mail addresses and phone numbers readable |
| `resource` | varchar(512) | yes |  |
| `user_subject` | varchar(256) | yes |  |
| `reasons` | jsonb | no | Why approval is required |
| `risk` | jsonb | no | Risk summary and manipulation signals shown to the approver |
| `facts` | jsonb | no | What the trusted record said, as shown to the approvers: every recognised data type masked |
| `facts_sha256` | varchar(64) | yes | Digest of that record: the approval is void once the record says something else |
| `approvers_required` | smallint | no | How many different people have to approve, 1 to 5 |
| `justification` | text | yes | Written by the agent: untrusted, shown framed as such; secrets masked |
| `status` | varchar(16) | no | `pending`, `approved`, `denied`, `expired`, `consumed`, `cancelled` |
| `requested_at` | timestamptz | no |  |
| `expires_at` | timestamptz | no | Unanswered approvals expire |
| `decided_by` | uuid | yes | → `users.id`. The person whose decision settled it; everybody's is in [`approval_decisions`](#approval_decisions) |
| `decided_by_email` | varchar(320) | yes |  |
| `decided_at` | timestamptz | yes |  |
| `decision_note` | text | yes |  |
| `execute_before` | timestamptz | yes | End of the execution window after approval |
| `consumed_at` | timestamptz | yes | Set atomically when the approved call runs (no replay) |
| `consumed_by_tool_call_id` | uuid | yes |  |

### `approval_decisions`

What each person decided about an approval ([ADR-0017](adr/0017-approval-by-several-people.md)). The primary key lets a person decide once, so counting rows counts people. The application role may only insert and read; rows go with their approval.

| Column | Type | Null | Notes |
|---|---|---|---|
| `approval_id` | uuid | no | PK; → `approvals.id` |
| `user_id` | uuid | no | PK. No foreign key: the decision stays on record when the user is deleted |
| `tenant_id` | uuid | no | → `tenants.id` |
| `user_email` | varchar(320) | no |  |
| `decision` | varchar(16) | no | `approved` or `denied` |
| `note` | text | yes |  |
| `decided_at` | timestamptz | no |  |

### `llm_requests`

One row per LLM proxy call, written before the provider is called and completed after. Neither prompt nor completion is stored.

| Column | Type | Null | Notes |
|---|---|---|---|
| `id` | uuid | no | PK |
| `seq` | bigint | no | unique; Stable order for pagination |
| `tenant_id` | uuid | no | → `tenants.id` |
| `agent_id` | uuid | no | → `agents.id` |
| `session_id` | uuid | yes |  |
| `api_key_id` | varchar(32) | yes |  |
| `provider` | varchar(32) | no |  |
| `model` | varchar(128) | no |  |
| `max_tokens` | integer | no |  |
| `reserved_tokens` | integer | no | Budget held at decision time (estimated input plus `max_tokens`) |
| `input_tokens` | integer | no |  |
| `output_tokens` | integer | no |  |
| `cost_micros` | bigint | no | Cost in millionths of a dollar, from the tenant's own prices |
| `latency_ms` | float | yes |  |
| `outcome` | varchar(32) | no | `pending`, `completed`, `quarantined`, `failed`, `denied`, `blocked`, `budget_exceeded` |
| `reason_codes` | text[] | no |  |
| `risk_level` | varchar(16) | no |  |
| `finish_reason` | varchar(32) | yes |  |
| `error_code` | varchar(64) | yes |  |
| `findings_count` | integer | no |  |
| `redactions_count` | integer | no |  |
| `prompt_sha256` | varchar(64) | no | Digest of the prompt as forwarded (after redaction) |
| `completion_sha256` | varchar(64) | yes | Digest of the completion before redaction |
| `created_at` | timestamptz | no |  |
| `completed_at` | timestamptz | yes |  |

### `usage_daily`

Daily counters per agent: decisions, LLM tokens and cost. Token budgets are checked against this table under row and advisory locks.

| Column | Type | Null | Notes |
|---|---|---|---|
| `tenant_id` | uuid | no | PK; → `tenants.id` |
| `agent_id` | uuid | no | PK; → `agents.id` |
| `day` | date | no | PK |
| `tool_calls` | bigint | no |  |
| `allowed` | bigint | no |  |
| `denied` | bigint | no |  |
| `approvals_requested` | bigint | no |  |
| `llm_requests` | bigint | no |  |
| `llm_input_tokens` | bigint | no |  |
| `llm_output_tokens` | bigint | no |  |
| `llm_cost_micros` | bigint | no | Millionths of a dollar |
| `classifier_tokens` | bigint | no | Tokens spent by the optional AI classifier |

## Events and response

### `security_events`

Detection findings and security-relevant decisions. Evidence is masked before storage.

| Column | Type | Null | Notes |
|---|---|---|---|
| `id` | bigint | no | PK |
| `event_uid` | uuid | no | unique; Stable id for export and deduplication |
| `tenant_id` | uuid | no | → `tenants.id` |
| `occurred_at` | timestamptz | no |  |
| `event_type` | varchar(32) | no | `detection`, `policy_decision`, `authentication`, `rate_limit`, `token_budget`, `detector_error`, `connector`, `memory_provenance` or `response_action` |
| `category` | varchar(48) | no | Taxonomy category ([threat-mappings.md](threat-mappings.md)) |
| `severity` | varchar(16) | no |  |
| `confidence` | float | yes |  |
| `title` | varchar(300) | no |  |
| `description` | text | no |  |
| `agent_id` | uuid | yes | → `agents.id` |
| `session_id` | uuid | yes |  |
| `tool_call_id` | uuid | yes |  |
| `user_subject` | varchar(256) | yes |  |
| `detector` | varchar(64) | yes |  |
| `evidence` | jsonb | no | Snippets with secrets masked, and context |
| `recommended_action` | varchar(32) | yes |  |
| `action_taken` | varchar(32) | yes |  |
| `atlas_techniques` | text[] | no | MITRE ATLAS 2026.11 technique ids for the category ([threat-mappings.md](threat-mappings.md#detection-categories)) |
| `owasp_categories` | text[] | no | OWASP Top 10 for LLM Applications **2025** ids for the category (exported as `owasp_llm_top10_2025`) |
| `incident_id` | uuid | yes |  |
| `status` | varchar(20) | no | `new`, `acknowledged`, `resolved`, `false_positive` |

### `event_outbox`

Committed security events that not every consumer has handled yet (RR-11, [ADR-0007](adr/0007-post-commit-event-bus.md)). The statement-level trigger `security_events_outbox` writes one row per new event, in the same transaction, so no code path can commit an event without its row; application code never inserts them. The delivery right after commit deletes the rows of the events that every consumer handled. The worker in the API processes delivers the others again (`honeybee/outbox.py`). Deleting an event deletes its row.

| Column | Type | Null | Notes |
|---|---|---|---|
| `event_id` | bigint | no | PK; → `security_events.id` |
| `tenant_id` | uuid | no | → `tenants.id` |
| `done` | text[] | no | Consumers that have handled the event: `response`, `webhooks`, `deception`. A consumer that writes to the database adds itself in the same transaction |
| `attempts` | integer | no | Raised when the delivery right after commit fails, and each time the worker claims the row |
| `next_attempt_at` | timestamptz | no | When the worker may deliver it: 30 seconds after the insert, then 30 seconds doubled per attempt, at most 15 minutes. A claim leases the row for 2 minutes |
| `created_at` | timestamptz | no |  |
| `last_error` | varchar(200) | yes | The consumers that failed last time and their exception types; no messages, no event data |

Indexes on `tenant_id` and `next_attempt_at`.

### `incidents`

Incidents grouping related events. At most one open incident per correlation key (partial unique index `uq_incidents_open_dedupe`).

| Column | Type | Null | Notes |
|---|---|---|---|
| `id` | uuid | no | PK |
| `tenant_id` | uuid | no | → `tenants.id` |
| `number` | integer | no | Per-tenant incident number |
| `title` | varchar(300) | no |  |
| `severity` | varchar(16) | no |  |
| `status` | varchar(20) | no | `open`, `investigating`, `contained`, `resolved`, `closed` |
| `summary` | text | no |  |
| `agent_id` | uuid | yes | → `agents.id` |
| `assignee_user_id` | uuid | yes | → `users.id` |
| `dedupe_key` | varchar(200) | yes | Correlation key: `agent:<id>`, or `category:<name>` for events without an agent |
| `evidence` | jsonb | no |  |
| `event_count` | integer | no |  |
| `created_at` | timestamptz | no |  |
| `updated_at` | timestamptz | no |  |
| `resolved_at` | timestamptz | yes |  |

Constraints: unique (tenant_id, number); `uq_incidents_open_dedupe`: unique (tenant_id, dedupe_key) where status IN ('open', 'investigating', 'contained') AND dedupe_key IS NOT NULL.

### `incident_timeline`

What happened to an incident, in order: events attached, actions, notes, status changes.

| Column | Type | Null | Notes |
|---|---|---|---|
| `id` | bigint | no | PK |
| `tenant_id` | uuid | no | → `tenants.id` |
| `incident_id` | uuid | no | → `incidents.id` |
| `occurred_at` | timestamptz | no |  |
| `actor_type` | varchar(16) | no | `user`, `agent` or `system` |
| `actor_id` | varchar(128) | yes |  |
| `kind` | varchar(32) | no |  |
| `message` | text | no |  |
| `data` | jsonb | no |  |

### `response_actions`

Automatic and proposed response actions. They act only on Honeybee objects. At most one pending proposal per agent and action (partial unique index `uq_response_actions_pending`).

| Column | Type | Null | Notes |
|---|---|---|---|
| `id` | uuid | no | PK |
| `tenant_id` | uuid | no | → `tenants.id` |
| `incident_id` | uuid | yes | → `incidents.id` |
| `action_type` | varchar(32) | no | `suspend_agent`, `restrict_agent`, `revoke_grants`, `revoke_keys`, `notify` |
| `target_agent_id` | uuid | yes |  |
| `status` | varchar(16) | no | `proposed`, `executed`, `rejected`, `failed`, `skipped` |
| `reason` | text | no |  |
| `automatic` | boolean | no | Run by a response rule rather than a person |
| `triggered_by_event_id` | bigint | yes |  |
| `proposed_at` | timestamptz | no |  |
| `decided_by` | varchar(128) | yes |  |
| `decided_at` | timestamptz | yes |  |
| `executed_at` | timestamptz | yes |  |
| `result` | jsonb | no |  |

Constraints: `uq_response_actions_pending`: unique (tenant_id, target_agent_id, action_type) where status = 'proposed'.

## Audit

### `audit_log`

Tamper-evident, append-only audit trail (ADR-0005). Each entry's MAC covers the previous entry's MAC; the key is held outside the database. The application role has `INSERT` and `SELECT` only. Only `honeybee prune`, as the schema owner, deletes entries: the oldest ones, after a checkpoint ([Retention](#retention)).

| Column | Type | Null | Notes |
|---|---|---|---|
| `id` | bigint | no | PK |
| `tenant_id` | uuid | no | → `tenants.id` |
| `seq` | bigint | no | Gap-free per tenant |
| `occurred_at` | timestamptz | no |  |
| `actor_type` | varchar(16) | no |  |
| `actor_id` | varchar(128) | no |  |
| `action` | varchar(64) | no |  |
| `target_type` | varchar(32) | yes |  |
| `target_id` | varchar(128) | yes |  |
| `outcome` | varchar(16) | no |  |
| `details` | jsonb | no | Redacted details of the action |
| `key_version` | integer | no | Which version of the audit key computed `mac`. The trigger `audit_log_key_in_use` refuses any other than that of the trail's head |
| `prev_mac` | varchar(64) | no | Previous entry's MAC (genesis value for the first) |
| `mac` | varchar(64) | no | HMAC-SHA256 over the canonical entry and `prev_mac` |

Constraints: unique (tenant_id, seq). Index `ix_audit_log_checkpoints` on (tenant_id, seq) where action = 'retention.pruned': finds the newest retention checkpoint without reading the whole chain.

### `audit_chain_heads`

The newest sequence number and MAC per tenant. Locked `FOR UPDATE` while appending, which serializes appends per tenant (RR-10).

| Column | Type | Null | Notes |
|---|---|---|---|
| `tenant_id` | uuid | no | PK; → `tenants.id` |
| `last_seq` | bigint | no |  |
| `last_mac` | varchar(64) | no |  |
| `updated_at` | timestamptz | no |  |
| `key_version` | integer | no | The version of the audit key that this trail is under. Only `honeybee rotate-audit-key`, as the schema owner, changes it ([ADR-0029](adr/0029-the-audit-key-can-be-changed.md)) |

## Integrations and deception

### `webhooks`

Tenant notification endpoints (SOC, SIEM, chat).

| Column | Type | Null | Notes |
|---|---|---|---|
| `id` | uuid | no | PK |
| `tenant_id` | uuid | no | → `tenants.id` |
| `name` | varchar(200) | no |  |
| `url` | varchar(2048) | no |  |
| `secret_enc` | text | no | AES-256-GCM ciphertext of the signing secret, bound to tenant and webhook |
| `secret_fingerprint` | varchar(16) | yes | Identifies the secret without revealing it |
| `min_severity` | varchar(16) | no | Lowest severity delivered |
| `event_types` | text[] | no |  |
| `enabled` | boolean | no |  |
| `created_by` | varchar(128) | no |  |
| `created_at` | timestamptz | no |  |
| `last_delivery_at` | timestamptz | yes | The last attempt, whatever came of it |
| `last_status` | varchar(64) | yes | What the receiver answered, or why there was no answer |
| `failure_count` | integer | no | Attempts that failed in a row |
| `retry_at` | timestamptz | yes | The receiver did not answer: nothing is sent to it before then |

### `webhook_deliveries`

Notifications that a webhook has not taken yet (RR-12, [ADR-0007](adr/0007-post-commit-event-bus.md#amendment-p4-notifications-wait-in-the-database)). A row is written in the transaction of what it reports, and deleted once the receiver has answered with 2xx, when its time is up, or with its webhook. The worker in the API processes sends the rows (`honeybee/webhooks.py`). At most 10,000 wait for one webhook.

| Column | Type | Null | Notes |
|---|---|---|---|
| `id` | uuid | no | PK. The notification's id, the same at every attempt |
| `tenant_id` | uuid | no | → `tenants.id` |
| `webhook_id` | uuid | no | → `webhooks.id` |
| `type` | varchar(64) | no | `security_event`, `incident.opened`, `approval.requested` and so on ([api.md](api.md#webhooks)) |
| `body` | text | no | The JSON that is signed and sent: a redacted event, or ids and facts about an incident, a response action or an approval. No tool arguments |
| `refusals` | integer | no | How often the receiver refused this notification |
| `next_attempt_at` | timestamptz | no | When the worker may send it. Taking it leases the row for 2 minutes |
| `created_at` | timestamptz | no |  |
| `expires_at` | timestamptz | no | Dropped after this: 3 days, or for a request for approval the approval's own end |

Indexes on `tenant_id`, `(webhook_id, next_attempt_at)` and `(webhook_id, expires_at)`.

### `deception_assets`

Honeytokens, decoy documents and decoy tools (ADR-0008). Token values are never stored.

| Column | Type | Null | Notes |
|---|---|---|---|
| `id` | uuid | no | PK |
| `tenant_id` | uuid | no | → `tenants.id` |
| `kind` | varchar(32) | no | `honeytoken`, `decoy_document`, `decoy_tool` |
| `label` | varchar(200) | no |  |
| `token_type` | varchar(32) | yes |  |
| `token_mac` | varchar(64) | yes | HMAC of the token value under the honeytoken key |
| `token_hint` | varchar(32) | yes | First four and last two characters of the token |
| `placement` | text | no | Where the administrator planted it |
| `active` | boolean | no |  |
| `created_by` | varchar(128) | no |  |
| `created_at` | timestamptz | no |  |
| `trigger_count` | integer | no |  |
| `last_triggered_at` | timestamptz | yes |  |

Constraints: unique (tenant_id, token_mac).

## Shadow evaluations

### `shadow_studies`

What the policy would have decided on a company's past refunds ([shadow-mode.md](shadow-mode.md)). No name of a payment or a
customer is in it, and no line of the company's file: only the line's number, amount, time and verdicts. The application
role can add and delete rows and cannot change one.

| Column | Type | Null | Notes |
|---|---|---|---|
| `id` | uuid | no | PK |
| `tenant_id` | uuid | no | → `tenants.id` |
| `name` | varchar(200) | no | What somebody called it |
| `created_at` | timestamptz | no | It ends `shadow_days` later |
| `created_by` | varchar(128) | no | `user:<id>` |
| `study` | jsonb | no | The settings: limits, words, what was the same for all lines |
| `report` | jsonb | no | Counts, amounts and digests |
| `lines` | jsonb | no | For each refund its line number, amount, time, what happened, and the verdicts with their reasons |

Index `ix_shadow_studies_tenant_created` on (tenant_id, created_at).

## The deployment itself

### `maintenance_runs`

One row for every backup, every run of the retention job that succeeded, and every time that all audit trails
were verified. From these the alerts `HoneybeeBackupOverdue`, `HoneybeePruneOverdue`,
`HoneybeeAuditTrailsUnverified` and `HoneybeeAuditTrailBroken` know when the last one was and what it found
([ADR-0024](adr/0024-a-backup-is-a-program-that-runs-as-superuser.md)). It is about the deployment and holds
nothing of a tenant's, so it has no `tenant_id` and no row-level security. The application role can only read
it: a compromised API cannot pretend that there is a backup.

| Column | Type | Null | Notes |
|---|---|---|---|
| `id` | bigint | no | PK |
| `task` | varchar(16) | no | `backup`, `prune` or `audit` |
| `started_at` | timestamptz | no |  |
| `finished_at` | timestamptz | no |  |
| `details` | jsonb | no | Of a backup the file's name and size; of the retention job how many tenants and rows; of `audit` how many trails and entries, and how many trails were not whole |

Index `ix_maintenance_runs_task_finished` on (task, finished_at).
