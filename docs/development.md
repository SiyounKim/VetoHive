# Development

How to set up a working copy, run the checks CI runs, and change Honeybee without breaking its guarantees. To run a deployment, see [deployment.md](deployment.md). To run the demo, see [demo-scenario.md](demo-scenario.md).

## Contents

- [Repository layout](#repository-layout)
- [Requirements](#requirements)
- [Backend](#backend)
- [Dashboard](#dashboard)
- [Images and the Compose stack](#images-and-the-compose-stack)
- [Evaluation](#evaluation)
- [Documentation](#documentation)
- [Dependencies](#dependencies)
- [Rules for changes](#rules-for-changes)

## Repository layout

| Path | What it holds |
|---|---|
| `backend/src/honeybee/` | The platform. `api/` (HTTP routes), `gateway/`, `policy/`, `records/`, `integrations/`, `detection/`, `response.py`, `llm/`, `deception/`, `auth/`, `security/`, `db/` and the `honeybee` command (`cli.py`) |
| `backend/src/honeybee_demo/` | The synthetic Acme Retail services, the demo agent and the seeding command |
| `backend/src/honeybee_eval/` | The evaluation harness |
| `backend/migrations/` | Alembic migrations, applied by `honeybee migrate` as the schema owner |
| `backend/tests/` | `unit/` needs nothing running. `integration/` needs PostgreSQL |
| `dashboard/` | The Next.js console. `tests/unit/` uses Vitest, `tests/e2e/` uses Playwright |
| `deploy/` | Compose files, `gen-secrets.sh`, `smoke-test.sh`, the PostgreSQL role script and the Prometheus and Grafana configuration |
| `evaluation/` | The evaluation datasets and committed results |
| `docs/` | This documentation and the design records in `docs/adr/` |
| `.github/` | CI workflows, the Dependabot configuration and the CI helper scripts |

[architecture.md](architecture.md) explains how the parts fit together.

## Requirements

- Python 3.12 or later (CI uses 3.13) and [uv](https://docs.astral.sh/uv/).
- PostgreSQL 16 for the integration tests. Row-level security cannot be emulated, so there is no SQLite fallback.
- Valkey or Redis is optional. Without it, the rate limits fall back to per-process buckets, and the one test that needs a real server skips itself.
- Node.js 22.12 or later for the dashboard (CI uses 22.24.0).
- Docker Engine with the Compose plugin, for the images, the stack and the easiest database setup.

## Backend

Run these commands from `backend/` unless a step says otherwise.

### Install

`--all-extras` adds the OpenTelemetry SDK and exporter, as in CI:

```bash
uv sync --all-extras
```

### A database for the tests

The simplest route is the pinned images that Compose deploys, started as CI starts them. Run these two commands from the repository root. They use the test suite's default passwords and listen on 127.0.0.1 only:

```bash
docker run -d --name honeybee-test-db -p 127.0.0.1:5432:5432 -e POSTGRES_PASSWORD="$(openssl rand -hex 16)" -e HONEYBEE_DB_NAME=honeybee_test -e HONEYBEE_OWNER_PASSWORD=honeybee_owner -e HONEYBEE_APP_PASSWORD=honeybee_app -v "$PWD/deploy/postgres/init:/docker-entrypoint-initdb.d:ro" "$(python3 .github/ci/image_pins.py --print postgres)"
```

```bash
docker run -d --name honeybee-test-valkey -p 127.0.0.1:6379:6379 "$(python3 .github/ci/image_pins.py --print valkey/valkey)"
```

With your own PostgreSQL instead, run `deploy/postgres/init/01-roles.sh` once as a superuser. Set `HONEYBEE_DB_NAME`, `HONEYBEE_OWNER_PASSWORD` and `HONEYBEE_APP_PASSWORD` for it, and `POSTGRES_USER` to the superuser's name. It creates the three roles and the database.

The tests read these variables:

| Variable | Default | Meaning |
|---|---|---|
| `HONEYBEE_TEST_DATABASE_URL` | `postgresql+asyncpg://honeybee_app:honeybee_app@localhost:5432/honeybee_test` | The application role, as the API uses it |
| `HONEYBEE_TEST_DATABASE_OWNER_URL` | `postgresql+asyncpg://honeybee_owner:honeybee_owner@localhost:5432/honeybee_test` | The owner role, for migrations |
| `HONEYBEE_TEST_REDIS_URL` | `redis://localhost:6379/15` | Used by the Valkey token-bucket test |
| `HONEYBEE_REQUIRE_DB_TESTS` | unset | `1` makes the integration tests fail, instead of skip, when the database is unreachable |

The suite sets `HONEYBEE_ENV=test` unless the variable is already set. Unset it if your shell exports another value.

`tests/integration/test_backup.py` starts a PostgreSQL server of its own, because it restores, renames and damages databases. It needs PostgreSQL's server programs (on Ubuntu the package `postgresql-16`) and `gpg`, and skips without them, or fails with `HONEYBEE_REQUIRE_DB_TESTS=1`.

`tests/integration/test_sso_keycloak.py` signs people in at a real identity provider. It skips unless `HONEYBEE_KEYCLOAK_HOME` names an unpacked release of [Keycloak](https://github.com/keycloak/keycloak/releases) (Apache-2.0; for tests only, no part of the product), which needs Java 21. CI fetches the version and checks the digest that are at the top of `.github/workflows/ci.yml`.

### Tests

Unit and integration tests. Integration tests skip when the database is unreachable:

```bash
uv run pytest -q
```

As CI runs them, where a missing database is an error:

```bash
HONEYBEE_REQUIRE_DB_TESTS=1 HONEYBEE_BACKGROUND_TASKS_ENABLED=false uv run pytest -q -p no:cacheprovider
```

Do the regression tests notice when a safeguard is missing? `tests/without_safeguards.py` removes one at a time, in memory, and expects the tests that belong to it to fail. CI runs it as well. It takes about seven minutes in CI:

```bash
uv run python -m tests.without_safeguards
```

### Static checks

CI runs each of these, and each must pass:

```bash
uv run ruff check src tests
```

```bash
uv run ruff format --check src tests
```

```bash
uv run mypy src
```

```bash
uv run bandit -q -c pyproject.toml -ll -r src
```

mypy runs in strict mode on `src/`. Ruff's rule set is in `backend/pyproject.toml`.

### Running the API

[demo-scenario.md](demo-scenario.md#running-it-locally) gives every step: the environment variables, `honeybee migrate`, `honeybee create-tenant`, `honeybee serve`, and the demo services and seed. `uv run honeybee --help` lists the other operator commands. The settings are in [configuration.md](configuration.md).

## Dashboard

Run these from `dashboard/`. Install the exact locked versions, with install scripts disabled as in CI:

```bash
npm ci --ignore-scripts
```

```bash
npm run typecheck
```

```bash
npm run lint
```

```bash
npm test
```

`HONEYBEE_API_URL=http://127.0.0.1:8000 npm run dev` starts the console against a local API. The end-to-end suite (`npm run e2e`) needs a running, seeded stack. [dashboard.md](dashboard.md#tests) explains how to provide one; `deploy/smoke-test.sh` does it all.

## Images and the Compose stack

- Build the images from the repository root with `docker build -t honeybee-api:local backend` and `docker build -t honeybee-dashboard:local dashboard`.
- [deployment.md](deployment.md#quick-start) starts the stack.
- `deploy/smoke-test.sh` builds, starts and checks the whole stack, including the dashboard's browser tests. CI runs it on every push ([deployment.md](deployment.md#smoke-test-recovery-test-and-ci)).
- `deploy/recovery-test.sh` makes a backup, loses the machine, gets it back, updates and goes back. CI runs it on every push too.
- `python3 .github/ci/image_pins.py` checks that every third-party image is pinned by digest. CI runs it too.

## A new migration

- Give it the next number, and write it so that the version before can work with the database afterwards: add tables and columns that may be empty or have a default, and leave out nothing that is there. Then `REVISION` in `honeybee/db/schema.py` is its number.
- If it brings a protection that an older version would ignore, add to `honeybee/rollback.py` what finds it in use. `tests/unit/test_schema_version.py` asks for a decision about every migration.
- A migration that older versions cannot live with begins a new generation (`1001`), and `update.sh` then tells operators that going back takes a restore.

## Evaluation

The harness (`python -m honeybee_eval`) rebuilds the datasets, trains the local classifier and runs the content, action, refund, reliability, connection, payment and performance evaluations. [evaluation.md](evaluation.md) has the commands and the method.

It needs a database of its own, because every study empties it, and `perf-compare` needs a second one. In the container from [above](#a-database-for-the-tests):

```bash
for db in honeybee_eval honeybee_eval_baseline; do docker exec honeybee-test-db psql -U postgres -v ON_ERROR_STOP=1 -c "CREATE DATABASE $db OWNER honeybee_owner"; docker exec honeybee-test-db psql -U postgres -d "$db" -v ON_ERROR_STOP=1 -c "REVOKE ALL ON SCHEMA public FROM PUBLIC; ALTER SCHEMA public OWNER TO honeybee_owner; GRANT USAGE ON SCHEMA public TO honeybee_app, honeybee_auth"; done
```

With other names or passwords, set `HONEYBEE_EVAL_DATABASE_URL` and `HONEYBEE_EVAL_DATABASE_OWNER_URL`. The name of the database has to contain `eval`. Two studies must not share one at the same time.

A change to the policy engine, the demo's policy or the gateway's pipeline should be tried against the harness before it is committed. Three runs take a few minutes at most and need only the committed synthetic data:

```bash
uv run python -m honeybee_eval guarantees --output guarantees-trial
```

It plays every scenario once, with detection switched off, against the demo's three profiles and the earlier configurations, and prints what the policy decides alone. `tests/integration/test_evaluation_harness.py` pins those decisions for the profiles, so an unintended change fails the tests.

```bash
uv run python -m honeybee_eval actions --split dev --attacks-per-source 4 --benign-per-source 4 --more-per-source 2 --configurations m9,balanced --workers 3
```

It runs a few traces of the action evaluation on development data, with detection on, under the policy of M9 and today's. Use the held-out data (`--split test`, the default) only to report results, never to tune a rule or a threshold. Files named `*-trial*` are ignored by git.

```bash
uv run python -m honeybee_eval connections --every 12
```

It breaks the connection to the database, Redis or a service at every twelfth request that a call makes, and looks whether the books, the call log and the audit trail still agree. Run it after a change to the pipeline or to anything that touches the database; without `--every` it breaks each request in turn.

```bash
uv run python -m honeybee_eval refunds-drawn --seed trial-1 --cases 1000 --levels complete
```

It plays refunds that chance has put together ([evaluation.md](evaluation.md#513-refunds-that-nobody-has-chosen)) and prints how many were made without a person although they must not be. That has to be none. Run it with a new seed after every change to the refund workflow, a record adapter or the last look before a call is sent. Leave `--seed` out only for a run that is to be published: that one draws its cases from the commit's name, and the first run on a commit counts.

Results are committed under `evaluation/results/`, with the commit they ran on. Report only numbers from such runs.

## A provider of records

The adapters in `backend/src/honeybee/records/` are the only code that knows a provider
([ADR-0019](adr/0019-evidence-from-several-systems.md)). To add one:

1. Get the provider's own machine-readable description. Take the operations and objects you need into
   `tests/unit/records/official.json` with `extract_official.py`, with commit, version and licence, and
   write the tests against them. Say in [integrations.md](integrations.md#what-was-verified) what you read
   there, what you know only from elsewhere, and what nobody says.
2. Write the adapter: its settings (a Pydantic model; the console builds its form from it), the request,
   what the answer means as a `payment`, `ticket` or `customer`, which credentials are too powerful, and
   what an answer says about an earlier moment (`before`, for the replay). What the provider leaves open is
   missing, never a default.
3. Register it in `records/__init__.py`. The gateway, the policy language, the set-up and the console need no
   change.
4. Give `honeybee_demo/providers.py` a stand-in that fails in the provider's own ways, and run the refunds of
   `tests/integration/test_record_sources.py` with it.

Never test against a provider's live accounts. A first test in its test mode needs an account, and the owner's
go-ahead.

## Documentation

`backend/tests/unit/test_docs.py` checks the reference documents against the code. A change that adds or removes any of the following fails the tests until the matching document is updated:

- a route or permission ([api.md](api.md));
- a table or column ([database.md](database.md));
- a setting ([configuration.md](configuration.md));
- a policy field or condition attribute ([policy-language.md](policy-language.md));
- a detection category ([threat-mappings.md](threat-mappings.md));
- a runtime Python package ([dependencies.md](dependencies.md)).

The same tests check that every cited threat, risk, requirement and ID exists, and that every relative link and anchor resolves. To run only them:

```bash
uv run pytest -q tests/unit/test_docs.py
```

- Diagrams are Mermaid blocks in the Markdown files, which GitHub renders. No generated images are committed.
- Design decisions get an ADR in `docs/adr/`. A decision that changes later gets an amendment section, not a rewrite.
- A milestone's entry in [milestones.md](milestones.md) records what it delivered and the test results.

## Dependencies

- Add a dependency only when it is needed, maintained and under a licence the project can ship.
  - Record its licence in [dependencies.md](dependencies.md). For a runtime Python package, the docs tests require it.
  - Copyleft licences need a decision recorded there.
- Lock files are committed: `backend/uv.lock` and `dashboard/package-lock.json`.
- Dependabot proposes weekly updates for both, and for the images ([deployment.md](deployment.md#image-updates)).
- CI audits the API image's Python packages (`pip-audit`), and the dashboard's production npm packages at high and critical severity (`npm audit`).

## Rules for changes

These follow from the [requirements](requirements.md) and the [threat model](threat-model.md). A change that breaks one of them needs a design record first.

- **The policy engine decides.**
  - Detectors and models can raise risk, never lower it ([ADR-0004](adr/0004-monotonic-risk-escalation.md)).
  - No model output authorises a privileged or irreversible operation.
- **Protected operations fail closed.** An error in inspection, the policy or an approval check must end in a refusal or a hold, never in an allow.
- **Approvals stay bound.** An approval covers one exact operation, expires and is checked again before execution.
- **Every new table carries `tenant_id` and a row-level security policy.** Write an integration test that shows another tenant cannot read it ([ADR-0003](adr/0003-postgres-row-level-security.md)).
- **No raw secrets or prompts at rest.** Store digests, redacted text or encrypted values, and keep secrets out of logs, events and errors.
- **No retaliation.** Response actions act only on Honeybee's own agents, sessions and credentials. Deception assets hold no real credentials or customer data and stay isolated ([ADR-0008](adr/0008-optional-isolated-deception-module.md)).
- **A fixed risk has a regression test.** Add the safeguard and its tests to `backend/tests/without_safeguards.py`, which shows that they fail without it.
- **Synthetic data only.** Tests, demos and evaluations use synthetic or published research data. Security testing runs only against isolated environments you are authorised to test.
- **Update the threat model.** A change that adds an entry point, a trust boundary or a stored secret updates the [threat model](threat-model.md). A risk the change leaves open becomes a residual risk (RR-…).
