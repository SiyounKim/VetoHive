# Configuration

The API reads its configuration from `HONEYBEE_*` environment variables
(`honeybee.config.Settings`). This page lists every one; `backend/tests/unit/test_docs.py`
fails when a setting exists in the code but not here. For how the reference deployment sets
them, see [deployment.md](deployment.md); for the per-tenant settings that live in the policy
document instead, see [policy-language.md](policy-language.md#settings).

## How values are read

- **Secrets from files.** Every secret can come from a file: set `HONEYBEE_<NAME>_FILE` to its
  path (Docker and Kubernetes secrets). The reference deployment does this for all of them.
  Secrets are marked **secret** below; they are held as `SecretStr` and never logged.
- **Empty means unset.** `HONEYBEE_X=` keeps the default, so Compose files can pass
  `${X:-}` through.
- **Lists** are JSON (`'["crm.internal"]'`) or comma-separated (`crm.internal,erp.internal`).
- Settings are read once at start-up. Changing one needs a restart.

## Production checks

With `HONEYBEE_ENV=production` the process refuses to start when:

- `HONEYBEE_API_KEY_PEPPER`, `HONEYBEE_AUDIT_HMAC_KEY` (each version of it) or
  `HONEYBEE_HONEYTOKEN_HMAC_KEY` is a development value or shorter than 32 characters;
- `HONEYBEE_ENCRYPTION_KEYS` uses the development key;
- `HONEYBEE_COOKIE_SECURE` is not true;
- `HONEYBEE_DATABASE_URL` uses the development password;
- a provider base URL is not `https://`;
- the offline `mock` LLM provider is enabled;
- the process serves the gateway (`HONEYBEE_API_SURFACE` is `gateway` or `all`) and
  `HONEYBEE_RECEIPT_SIGNING_KEY` is not set. This one is checked when the API starts, so
  operator commands such as `create-tenant` do not need the key.

Production also turns off `/docs` and `/openapi.json`, makes agent errors coarse, and answers
`/metrics` with 404 unless a metrics token is set. `honeybee gen-secrets` prints a fresh set of
production secrets; `deploy/gen-secrets.sh` writes them as files for Compose.

## Core

| Variable | Default | Meaning |
|---|---|---|
| `HONEYBEE_ENV` | `development` | `development`, `test` or `production` |
| `HONEYBEE_API_SURFACE` | `all` | Which routes this process serves: `gateway`, `admin` or `all` ([api.md](api.md#surfaces)) |
| `HONEYBEE_DATABASE_URL` | development URL | **Secret.** `postgresql+asyncpg://` URL for the application role (`honeybee_app`) |
| `HONEYBEE_DATABASE_OWNER_URL` | none | **Secret.** URL for the schema owner (`honeybee_owner`), used only by `honeybee migrate` and `create-tenant` |
| `HONEYBEE_DATABASE_TLS` | `verify-full` in production, else `off` | `verify-full`: connect to PostgreSQL only if the connection is encrypted and the server shows a valid certificate for the name in the URL ([ADR-0021](adr/0021-stores-are-verified-or-not-used.md)). `off`: neither is asked for; the driver takes encryption if it is offered, without knowing by whom. The URL itself must not contain `ssl` options |
| `HONEYBEE_DATABASE_CA_FILE` | none | PEM file with the only CA certificates that count for the database, for example the bundle of your cloud provider. Without it, the public CAs do |
| `HONEYBEE_DB_POOL_SIZE` | `10` | Connections kept per process |
| `HONEYBEE_DB_MAX_OVERFLOW` | `10` | Extra connections under load |
| `HONEYBEE_DB_CONNECT_TIMEOUT_SECONDS` | `5.0` | Longest wait for a new connection to PostgreSQL (at most 60) |
| `HONEYBEE_DB_STATEMENT_TIMEOUT_SECONDS` | `15.0` | Longest time for one statement, a wait for a lock included, and longest wait for a free connection of the pool (1 to 600). A request that reaches it gets a `503` ([api.md](api.md#errors)). Keep it above 10: that is when PostgreSQL ends the transaction of a process that has vanished, and calls that wait for its locks should get them ([ADR-0018](adr/0018-connections-fail-and-outcomes-are-kept.md)) |
| `HONEYBEE_REDIS_URL` | none | **Secret.** Valkey or Redis URL for shared rate limits. Without it, limits are per process. Also while it does not answer: it gets half a second, and is then left alone for 5 seconds |
| `HONEYBEE_REDIS_TLS` | `verify-full` in production and for `rediss://`, else `off` | The same for Valkey. The URL has to fit: `rediss://` with `verify-full`, `redis://` with `off`. Otherwise the process does not start |
| `HONEYBEE_REDIS_CA_FILE` | none | The same as for the database, for Valkey |

## Keys

| Variable | Default | Meaning |
|---|---|---|
| `HONEYBEE_API_KEY_PEPPER` | development value | **Secret.** HMAC key for agent API key hashes. Changing it invalidates every API key |
| `HONEYBEE_AUDIT_HMAC_KEY` | development value | **Secret.** Key of the audit trail ([ADR-0005](adr/0005-tamper-evident-audit-chain.md)). Keep it away from the database. One key, or several versions of it, as in `1:<key>,2:<key>`: each version is named once, no key twice. A key that has always been alone is version 1. A trail goes on under the version that it is under, until it is [moved to the newest](recovery.md#changing-the-audit-key). With anything else that looks like a list, the process does not start |
| `HONEYBEE_HONEYTOKEN_HMAC_KEY` | development value | **Secret.** Key for honeytoken hashes |
| `HONEYBEE_ENCRYPTION_KEYS` | development key | **Secret.** `version:base64(32 bytes)` list, comma-separated. The highest version encrypts; older versions still decrypt, so add a new version to rotate |
| `HONEYBEE_RECEIPT_SIGNING_KEY` | none | **Secret.** Base64 of a raw 32-byte Ed25519 private key for decision receipts. Required for a production gateway, which refuses to start without it. Outside production, each process without it generates its own key at start-up and logs a warning: receipts then stop verifying after a restart, and replicas disagree |

## Dashboard sessions

| Variable | Default | Meaning |
|---|---|---|
| `HONEYBEE_CONSOLE_URL` | none | Where people open the console, for example `https://console.example.com`. Single sign-on needs it, for the address that identity providers send people back to, and is not available without it. HTTPS in production |
| `HONEYBEE_COOKIE_SECURE` | `false` | Send the session cookie over HTTPS only. Must be true in production |
| `HONEYBEE_SESSION_IDLE_MINUTES` | `30` | Session ends after this much inactivity |
| `HONEYBEE_SESSION_ABSOLUTE_HOURS` | `12` | Session ends this long after sign-in, whatever the activity |
| `HONEYBEE_LOGIN_MAX_FAILURES` | `5` | Failed sign-ins before the account locks: wrong passwords and wrong second-factor codes count alike |
| `HONEYBEE_LOGIN_LOCKOUT_MINUTES` | `15` | How long the lock lasts |
| `HONEYBEE_TEMPORARY_PASSWORD_HOURS` | `168` | How long a password that someone other than the user chose keeps working (a new user, a reset, `create-tenant`), 1 to 2,160. The user has to replace it at the first sign-in ([ADR-0012](adr/0012-temporary-passwords.md)) |
| `HONEYBEE_CORS_ORIGINS` | none | Browser origins allowed to call the API with credentials. Not needed when the dashboard calls the API from its server, as in the reference deployment |
| `HONEYBEE_TRUSTED_PROXY_COUNT` | `0` | How many reverse proxies in front of the API overwrite `X-Forwarded-For`. `0` ignores the header (T65, RR-22) |

## Gateway

| Variable | Default | Meaning |
|---|---|---|
| `HONEYBEE_VERBOSE_AGENT_ERRORS` | `true` outside production | Return reason codes, rule ids and risk to agents. Coarse in production (RR-14) |
| `HONEYBEE_MAX_REQUEST_BYTES` | `262144` | Largest request body (except the LLM proxy) |
| `HONEYBEE_MAX_JSON_DEPTH` | `32` | Deepest JSON nesting in gateway requests |
| `HONEYBEE_CONNECTOR_TIMEOUT_SECONDS` | `10.0` | Time limit for a whole call to a protected resource, unless the tool sets its own `timeout_seconds` (at most 60) |
| `HONEYBEE_CONNECTOR_PRIVATE_HOSTS` | none | Host names of protected resources on private networks. Other private addresses are refused; link-local and cloud metadata addresses always are (T16). Also the operator's consent to read a provider's records at a host that is not the provider's own (T114). Give both API surfaces the same list |
| `HONEYBEE_DEFAULT_AGENT_RATE_PER_MINUTE` | `120` | Requests per agent per minute, unless the agent sets its own |
| `HONEYBEE_DEFAULT_TENANT_RATE_PER_MINUTE` | `2400` | Requests per tenant per minute |
| `HONEYBEE_MAX_PENDING_APPROVALS_PER_AGENT` | `20` | Pending approvals per agent before new ones are refused (T23) |
| `HONEYBEE_MCP_ALLOWED_ORIGINS` | none | Browser origins allowed to call `/v1/mcp`. Requests with any other `Origin` are refused (T56) |
| `HONEYBEE_OUTBOUND_CA_FILE` | none | PEM file of extra CA certificates trusted for the HTTPS of connectors, webhooks and token issuers, alongside the public roots. Verification cannot be turned off |
| `HONEYBEE_AGENT_TOKEN_AUDIENCE` | `honeybee` | What the workload tokens of agents have to be issued for: `<this>/<tenant slug>` ([ADR-0022](adr/0022-agents-prove-who-they-are.md)). Give each installation a name of its own, so that a token for one is of no use at another |
| `HONEYBEE_STATIC_KEYS_ALLOWED` | `true` | `false`: no agent of any tenant signs in with an API key alone, whatever the tenant or the agent allows. It takes a workload token, or a key that is bound to a client certificate (RR-30). Give both API surfaces the same value |
| `HONEYBEE_ISSUER_PRIVATE_HOSTS` | none | Host names on private networks where token issuers may publish their keys, such as your cluster's API server or an identity provider in your own network. Give both API surfaces the same list: the admin API asks when an issuer is added and when people sign in, the gateway when an agent does |

## Detection

| Variable | Default | Meaning |
|---|---|---|
| `HONEYBEE_LLM_CLASSIFIER_PROVIDER` | none | Optional AI classifier: `anthropic`, `openai`, `gemini`, `local` or `mock`. Off when unset. It can only raise risk ([ADR-0004](adr/0004-monotonic-risk-escalation.md)) |
| `HONEYBEE_LLM_CLASSIFIER_MODEL` | none | Model for the classifier. Set both or neither; the provider must be configured (its key or URL set), or the process does not start |
| `HONEYBEE_LLM_CLASSIFIER_TIMEOUT_SECONDS` | `4.0` | A slower answer counts as a detector failure ([what waits then](policy-language.md#while-a-classifier-is-down), RR-26). After three slow failures in a row the provider is asked once every 30 seconds |
| `HONEYBEE_LLM_CLASSIFIER_MAX_INPUT_CHARS` | `6000` | Longest text sent to the classifier |
| `HONEYBEE_LLM_CLASSIFIER_DAILY_TOKENS` | `2000000` | Classifier tokens per tenant per day, per process |
| `HONEYBEE_ML_CLASSIFIER_ENABLED` | `false` | Local statistical injection classifier, trained on synthetic data. At its tuned thresholds about 8% of benign texts get a low signal ([evaluation.md](evaluation.md)) |

## LLM providers

A provider is available to the LLM proxy only when its key (or, for `local`, its URL) is set.
Base URLs are operator configuration: tenants and agents cannot choose where calls go.

| Variable | Default | Meaning |
|---|---|---|
| `HONEYBEE_OPENAI_API_KEY` | none | **Secret.** OpenAI key |
| `HONEYBEE_OPENAI_BASE_URL` | `https://api.openai.com/v1` | OpenAI endpoint |
| `HONEYBEE_ANTHROPIC_API_KEY` | none | **Secret.** Anthropic key |
| `HONEYBEE_ANTHROPIC_BASE_URL` | `https://api.anthropic.com` | Anthropic endpoint |
| `HONEYBEE_GEMINI_API_KEY` | none | **Secret.** Google Gemini key |
| `HONEYBEE_GEMINI_BASE_URL` | `https://generativelanguage.googleapis.com/v1beta` | Gemini endpoint |
| `HONEYBEE_LOCAL_LLM_BASE_URL` | none | An OpenAI-compatible server you run (vLLM, Ollama, llama.cpp) |
| `HONEYBEE_LOCAL_LLM_API_KEY` | none | **Secret.** Key for that server, if it needs one |
| `HONEYBEE_LLM_TIMEOUT_SECONDS` | `120.0` | Per attempt. Calls are not streamed, so this covers a whole completion |
| `HONEYBEE_LLM_MAX_REQUEST_BYTES` | `4194304` | Largest `POST /v1/llm/chat` body |
| `HONEYBEE_LLM_MAX_RETRIES` | `1` | Retries for requests never sent and retryable error statuses only (0 to 5), so nothing is billed twice unaccounted |
| `HONEYBEE_LLM_MOCK_ENABLED` | `true` outside production | The offline `mock` provider (canned completions, for tests and the demo). Refused in production |

## Modules, telemetry and logs

| Variable | Default | Meaning |
|---|---|---|
| `HONEYBEE_DECEPTION_ENABLED` | `true` | Mount the deception module ([ADR-0008](adr/0008-optional-isolated-deception-module.md)) |
| `HONEYBEE_METRICS_ENABLED` | `true` | Serve `/metrics` |
| `HONEYBEE_METRICS_TOKEN` | none | **Secret.** Bearer token `/metrics` requires. Without one, `/metrics` answers 404 in production |
| `HONEYBEE_OTEL_ENDPOINT` | none | OTLP/HTTP collector base URL, for example `http://otel-collector:4318`. Tracing is off when unset |
| `HONEYBEE_OTEL_SAMPLE_RATIO` | `1.0` | Share of traces kept (0 to 1) |
| `HONEYBEE_OTEL_TRUST_INCOMING_CONTEXT` | `false` | Continue a caller's `traceparent`. Off, because callers are untrusted agents (T72) |
| `HONEYBEE_LOG_FORMAT` | `text` | `text` or `json` |
| `HONEYBEE_LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING` or `ERROR` |
| `HONEYBEE_ACCESS_LOG` | `true` | One line per request: route template, status, duration, request id. Never raw paths or query strings |
| `HONEYBEE_WEBHOOK_PRIVATE_HOSTS` | none | Host names on private networks that webhooks may target, such as an internal SIEM collector (T43) |
| `HONEYBEE_BACKGROUND_TASKS_ENABLED` | `true` | Run the background workers in this process: the one that sends webhook notifications (every 5 seconds, and at once when this process has a new one), the event outbox worker that delivers committed events a consumer missed (every 10 seconds), and the one that looks after calls without a known outcome (every 15 seconds). Leave it on in every process that serves agents: only the process that got a resource's answer can record it later when the database was away. If no process has it on, nothing does this work and `HoneybeeBackgroundJobStopped` fires |

## TLS

| Variable | Default | Meaning |
|---|---|---|
| `HONEYBEE_TLS_CERT_FILE` | none | PEM certificate chain. With the key file set too, the API serves HTTPS itself (TLS 1.3, or TLS 1.2 with ECDHE and AES-GCM or ChaCha20). Leave both unset behind a TLS-terminating proxy |
| `HONEYBEE_TLS_KEY_FILE` | none | PEM private key. Must be set together with the certificate |
| `HONEYBEE_TLS_CLIENT_CA_FILE` | none | PEM file of the CA certificates for clients. With it, the API asks every client for a certificate; one that shows none connects all the same, and uses what is bound to none ([deployment.md](deployment.md#agent-identity)). Needs the two files above, because a client shows its certificate to whoever ends TLS |

## Outside `Settings`

These are read directly, not through `Settings`:

| Variable | Read by | Meaning |
|---|---|---|
| `HONEYBEE_DB_APP_ROLE` | migrations | Name of the application database role (default `honeybee_app`) |
| `HONEYBEE_DB_AUTH_ROLE` | migrations | Name of the sign-in lookup role (default `honeybee_auth`) |
| `HONEYBEE_ALEMBIC_INI` | `honeybee migrate` | Path to `alembic.ini`, when it is not next to the package |
| `HONEYBEE_REQUIRE_DB_TESTS` | test suite | `1` makes the integration tests fail, instead of skip, without PostgreSQL ([development.md](development.md)) |

The dashboard (`DASHBOARD_*`) and the demo services and agent (`DEMO_*`) have their own
variables, documented in [dashboard.md](dashboard.md) and [demo-scenario.md](demo-scenario.md).
