# Deployment

Honeybee ships as two container images and a Docker Compose stack for one machine. The stack
starts in production mode and publishes its ports on 127.0.0.1 only. Agents sit on a network
where the gateway is the only thing they can reach.

Two overlays extend it:

- `compose.observability.yaml` adds Prometheus, Grafana and Jaeger
  ([observability.md](observability.md));
- `compose.demo.yaml` adds the synthetic Acme Retail demo ([demo-scenario.md](demo-scenario.md)).

`deploy/smoke-test.sh` runs the whole stack end to end, and CI runs that script on every push.

This is a reference deployment for evaluation, demos and small pilots on a single host. It is
not a high-availability setup; see [Limitations](#limitations).

## Images

| Image | Built from | Base image (pinned by digest) | Runs |
|---|---|---|---|
| `honeybee-api` | `backend/Dockerfile` | `gcr.io/distroless/python3-debian13` (Python 3.13) | `serve --surface gateway` or `--surface admin`, `migrate`, the operator commands, and the demo (`python -m honeybee_demo`) |
| `honeybee-dashboard` | `dashboard/Dockerfile` | `gcr.io/distroless/nodejs22-debian13` | The Next.js standalone server |

Both images:

- run as uid 65532, with no shell and no package manager at runtime;
- install exactly what the lockfile lists:
  - `uv.lock` pins every Python package by hash;
  - `npm ci --ignore-scripts` installs `package-lock.json` with install scripts disabled;
- fetch their one build tool at a fixed version with a pinned checksum: uv 0.11.32 from PyPI,
  npm 10.9.9 from the npm registry;
- compile nothing: a Python dependency without a wheel fails the build.

The API image includes the `otel` extra (the OpenTelemetry SDK and its OTLP/HTTP exporter).
Tracing stays off until an endpoint is configured. In the dashboard image, the server's code
belongs to root and is read-only for the user it runs as.

As built here, the images are 326 MB (API) and 303 MB (dashboard), uncompressed.

Behind a TLS-intercepting proxy, pass the proxy's CA bundle as a build secret. Only the
download steps use it, and it is never written to an image layer:

```bash
docker build --secret id=ca_bundle,src=/path/to/ca-bundle.crt -t honeybee-api:local backend
```

## Services

`deploy/compose.yaml`:

| Service | Image | Role | Published on |
|---|---|---|---|
| `postgres` | `postgres:16-trixie` | All state. On first start, `postgres/init/01-roles.sh` creates the schema owner, the runtime role (bound by row-level security) and the auth-lookup role | none |
| `valkey` | `valkey/valkey:8.1` | Rate-limit counters, nothing persisted | none |
| `migrate` | `honeybee-api` | Applies migrations as the schema owner, then exits. It holds the owner's database URL and nothing else | none |
| `api-gateway` | `honeybee-api` | Agent surface: tool calls, LLM proxy, MCP, receipt keys | `127.0.0.1:8000` |
| `api-admin` | `honeybee-api` | Admin surface: sign-in and the admin API. Reached only through the dashboard | none |
| `dashboard` | `honeybee-dashboard` | Operator console. Forwards `/v1/auth/*` and `/v1/admin/*` to `api-admin` | `127.0.0.1:3000` |
| `ops` | `honeybee-api` | Operator commands, run on demand (profile `ops`) | none |

Each API container runs one worker process, so one Prometheus scrape sees all of its counters.
Variables override the defaults:

- ports: `HONEYBEE_GATEWAY_PORT`, `HONEYBEE_DASHBOARD_PORT`;
- images: `HONEYBEE_API_IMAGE`, `HONEYBEE_DASHBOARD_IMAGE`, `HONEYBEE_POSTGRES_IMAGE`,
  `HONEYBEE_VALKEY_IMAGE` (and one for each observability image);
- `HONEYBEE_LOG_LEVEL` and `HONEYBEE_CONNECTOR_PRIVATE_HOSTS` (below).

## Quick start

Requirements: Docker Engine with the Compose plugin (`docker compose`). Tested with Docker
29.9.3 and Compose 5.7.1. Run the commands from `deploy/`.

Generate the secrets once:

```bash
./gen-secrets.sh
```

Build and start the stack. `--wait` returns once every service reports healthy:

```bash
docker compose up -d --build --wait
```

Create the first tenant and its administrator. The password is read from a secret file, never
from the command line:

```bash
docker compose run --rm ops create-tenant --slug acme --name "Acme" --admin-email admin@acme.example --admin-password-file /run/secrets/tenant_admin_password
```

Sign in at <http://127.0.0.1:3000> with organization `acme`, that e-mail address, and the
password in `deploy/secrets/tenant_admin_password`.

The API runs in production mode, so its session cookie is `Secure`. Chromium accepts it on
`http://127.0.0.1` and `http://localhost` (checked with Playwright's Chromium; other browsers
were not tested). To reach the dashboard from another address, put a TLS-terminating proxy in
front and set `DASHBOARD_TLS=true` ([dashboard.md](dashboard.md#deployment-notes)).

Other operator commands run the same way. For example, `verify-audit` recomputes a tenant's
audit chain, given the id that `create-tenant` printed:

```bash
docker compose run --rm ops verify-audit --tenant-id <tenant id>
```

Stop the stack with `docker compose down`. Add `--volumes` to delete the database as well.

### Registering agents and resources

Agents, connectors, the tool registry, webhooks, response rules and deception assets have no
dashboard screens yet. Configure them through the admin API. `backend/src/honeybee_demo/seed.py`
is a worked example that sets up a complete tenant that way. The admin API is not published:
call it through the dashboard's origin while signed in, or from a container on the `admin`
network, as `demo-seed` does.

Agents then use the gateway at `http://api-gateway:8000` from the `agents` network, or at
<http://127.0.0.1:8000> from the host. To put an agent container on that network, declare it in
your own Compose file:

```yaml
networks:
  agents:
    name: honeybee_agents
    external: true
```

Run agent containers with `cap_drop: [ALL]`, or at least without `NET_RAW`, which Docker grants
by default. Agents share this network and talk to the gateway over plain HTTP, so an agent
that can send raw packets could spoof ARP and read another agent's requests, API key included.
Give agents that do not trust each other separate networks (T75, RR-30).

Protected resources join the `resources` network. The gateway refuses to call private
addresses unless their host names are listed, so name them:
`HONEYBEE_CONNECTOR_PRIVATE_HOSTS='["crm", "payments"]'`.

## Network segmentation

Every network is internal (no route out) except `egress` and the two edge networks, which
exist to publish ports.

| Network | Members | What it is for |
|---|---|---|
| `agents` | `api-gateway`; your agents | Agents reach the gateway and nothing else |
| `resources` | `api-gateway`; the protected resources | Only the gateway holds the resources' credentials |
| `admin` | `dashboard`, `api-admin` | The console's only way into the admin API |
| `data` | `api-gateway`, `api-admin`, `migrate`, `ops`, `postgres`, `valkey` | State |
| `telemetry` | both APIs, `prometheus`, `grafana`, `jaeger` | Scrapes of `/metrics`; spans to Jaeger |
| `egress` | `api-gateway`, `api-admin` | LLM providers and webhook receivers; publishes the gateway port |
| `dashboard-edge` | `dashboard` | Publishes the dashboard port |
| `observability-edge` | `prometheus`, `grafana`, `jaeger` | Publishes their UIs on 127.0.0.1 |

The demo overlay adds `operator` (internal), through which the demo's operator plants
documents and checks what the services did.

The demo's `netcheck` service tests this from the `agents` network, with a bare TCP handshake
to each target:

```bash
docker compose run --rm netcheck
```

In every recorded run the gateway answered, and the other six targets (`api-admin`,
`dashboard`, `demo-services`, `postgres`, `valkey` and `pypi.org:443`) failed at name lookup.
On the `agents` network, Docker's DNS resolved only containers on that network, and no outside
names. This is the deployment half of SA-1 and threat T19 in the
[threat model](threat-model.md).

## Secrets

`gen-secrets.sh` writes one random value per file into `deploy/secrets/`, which git ignores.
Running it again keeps existing files, so it never rotates a password the database was
initialised with. To start over, delete `deploy/secrets/` together with the database volume
(`docker compose down --volumes`).

| File | Used by | Holds |
|---|---|---|
| `postgres_password` | `postgres` (first start only) | Superuser password |
| `db_owner_password`, `db_app_password` | `postgres` (first start only) | Passwords of the two login roles |
| `database_owner_url` | `migrate`, `ops` | Schema owner's connection URL |
| `database_url` | both APIs, `ops` | Runtime role's connection URL |
| `valkey_users.acl` | `valkey` | Valkey users, with only the password's SHA-256 |
| `redis_url` | both APIs, `ops` | Valkey URL with that password |
| `valkey_password` | nothing (kept for the operator) | The plaintext Valkey password |
| `api_key_pepper`, `audit_hmac_key`, `honeytoken_hmac_key`, `encryption_keys` | both APIs, `ops` | Application keys |
| `receipt_signing_key` | `api-gateway` only | Ed25519 key that signs decision receipts |
| `metrics_token` | both APIs, `prometheus` | Bearer token for `/metrics` |
| `tenant_admin_password` | `ops`, `demo-seed` | First tenant administrator's password |
| `grafana_admin_password` | `grafana` | Grafana `admin` password |
| `demo_service_token`, `demo_operator_token` | the demo only | The demo services' credential, which only the gateway holds, and the demo operator's token |

How they are handled:

- **Files, not environment variables.** Compose passes only paths (`HONEYBEE_<NAME>_FILE`),
  and each process reads the files when it starts. The values never appear in the container's
  configuration (`docker inspect`), in Compose files or on command lines.
- **Only what each service needs.** Each container receives only the files its service lists.
  The dashboard gets none, and `migrate` gets only the owner's URL.
- **Permissions.** The directory is 0700, so other users of the host cannot open the files.
  The files are 0644 because Compose bind-mounts them unchanged into containers that run as
  their own unprivileged users.
- **Valkey ACL.** The unauthenticated default user may only `PING` (for the health check).
  Honeybee's user is limited to the rate limiter's keys (`hb:*`) and the commands its script
  needs.

On a shared or production host, prefer a secret manager. Docker Swarm secrets, or Kubernetes
secrets mounted as files under `/run/secrets/`, work without code changes.

## Container hardening

Every long-running service:

- has a read-only root filesystem, with small `tmpfs` mounts where a process must write;
- drops all Linux capabilities and sets `no-new-privileges`;
- runs as an unprivileged user (uid 65532, or the image's own non-root user);
- has memory, CPU and process-count limits;
- rotates its logs (json-file, 3 × 10 MB);
- has a health check, except Grafana and Jaeger, and starts only once the services it depends
  on are healthy.

The Honeybee images have no shell, so their health checks use the runtime itself: Python's
urllib for the API (with proxies disabled) and Node's `fetch` for the dashboard.

## Production and demo settings

| Setting | `compose.yaml` | With `compose.demo.yaml` |
|---|---|---|
| `HONEYBEE_ENV` | `production` | `development` |
| Agent error details | Coarse reason codes | Detailed (RR-14) |
| Mock LLM provider | Refused at start-up | Allowed (the demo's assistant uses it) |
| `HONEYBEE_COOKIE_SECURE` | `true` | `false` on the admin API (the scripted analyst signs in over plain HTTP inside the network) |
| Private hosts the gateway may call | none | `demo-services` |

Production mode refuses to start with development keys or passwords, keys shorter than 32
characters, an insecure cookie, plain-HTTP provider URLs or the mock LLM provider. Never use the
demo overlay with real data.

## Observability overlay

```bash
export COMPOSE_FILE=compose.yaml:compose.observability.yaml
```

```bash
docker compose up -d --build --wait
```

This publishes Grafana on <http://127.0.0.1:3001> (user `admin`, password in
`secrets/grafana_admin_password`), Prometheus on <http://127.0.0.1:9090> and Jaeger on
<http://127.0.0.1:16686>. Metrics, alerts, traces and logs are described in
[observability.md](observability.md). On Windows, separate the files in `COMPOSE_FILE` with `;`.

## Smoke test and CI

`deploy/smoke-test.sh` checks the deployment end to end, as the Compose project
`honeybee-smoke`, and removes its containers, volumes and networks when it finishes:

1. **Production stack.** Start it and check that:
   - the gateway is ready, and its `/docs` and `/openapi.json` return 404;
   - `/metrics` refuses requests without the token, and serves `honeybee_build_info` with it;
   - Prometheus scrapes both APIs.
2. **Demo stack.**
   - Create a tenant, then seed it and run the scenario: all 22 steps must come out as
     expected.
   - Run `netcheck`.
3. **Alert rules.**
   - All 10 rules load, and their `promtool` unit tests pass.
   - The critical-event alert fires for the demo's decoy and honeytoken use.
4. **Grafana and Jaeger.**
   - Grafana is healthy, the provisioned dashboard has its 20 panels, and every data source
     Grafana provisions passes Grafana's health check.
   - Jaeger has traces from both APIs, with allow, deny and approval decisions. The test reads
     them through Jaeger's API v3 (`/api/v3/services` and `/api/v3/traces`): Jaeger 2.23.0 no
     longer serves the older `/api/services` and `/api/traces` search.
   - None of the tool arguments the demo sends appears in a gateway trace: the check looks
     for a customer's e-mail address, its domain and a payment id.
5. **Browser tests** (`SMOKE_E2E=1`). Seed a second tenant and run the scenario once, so every
   detail page has data, then run the dashboard's Playwright suite against the stack.

Run it from the repository root, after building the images:

```bash
docker build -t honeybee-api:local backend && docker build -t honeybee-dashboard:local dashboard
```

```bash
deploy/smoke-test.sh
```

`SMOKE_SKIP="grafana jaeger"` skips those checks. `SMOKE_EXTRA_COMPOSE` adds a Compose file,
for example one that swaps an image.

CI (`.github/workflows/ci.yml`) runs on every push and pull request:

| Job | What it does |
|---|---|
| Backend | ruff, mypy (strict), bandit, then the full test suite against `postgres:16-trixie` (initialised by `deploy/postgres/init`) and `valkey/valkey:8.1`, with database tests required |
| Dashboard | Type check, lint (zero warnings), unit tests |
| Dependency audit | `pip-audit --strict` on the packages in the API image; `npm audit --omit=dev --audit-level=high` on the dashboard's |
| Images and Compose | Builds both images, then runs `SMOKE_E2E=1 deploy/smoke-test.sh` with the real third-party images, and lists the image digests it used |

The workflow uses no third-party actions:

- it fetches the commit with git;
- uv and Node are fixed versions, checked against pinned SHA-256 digests;
- every package comes from the lockfiles;
- its token can only read the repository, and is never written into the checkout.

## What was verified where

| Check | Where it ran | Result |
|---|---|---|
| Both images build (amd64) | Here, Docker 29.9.3 | Passed |
| Smoke test with `SMOKE_E2E=1`, Grafana checks skipped | Here, with local stand-ins for the Docker Hub images | Passed: 22 of 22 scenario steps, 7 of 7 network checks, the Jaeger checks against the stand-in, 22 of 22 browser tests |
| Smoke test with the real `postgres`, `valkey`, `prom/prometheus`, `grafana/grafana` and `jaegertracing/jaeger` images | CI only (GitHub-hosted ubuntu-24.04) | Passed at `66085f7` on 2026-12-16, every check included. The two runs before it failed ([milestones.md](milestones.md#m10-contents)) |

Docker Hub refused pulls from this development environment (HTTP 429). The local runs
therefore used stand-ins:

- PostgreSQL 16, and Redis 7.0.15 in place of Valkey, built from Ubuntu 24.04 packages;
- Prometheus and promtool 2.45.3;
- in place of Jaeger, a small OTLP receiver that also answers the two API v3 queries the smoke
  test makes, shaped after Jaeger 2.23.0's source.

Grafana was not started locally, and the stand-in is not Jaeger. Grafana provisioning, and
the Jaeger checks against Jaeger itself, have run only in CI.

## Limitations

- **One host.** No replication, failover or rolling upgrade. PostgreSQL is a single instance
  on a local volume, and backups are up to you (`pg_dump` from a container on the `data`
  network).
- **No TLS inside the stack.** Traffic between containers is plain HTTP on internal bridge
  networks. Put TLS in front of the published ports, and between the gateway and resources on
  other hosts (RR-23). Agents that share the `agents` network must not be able to send raw
  packets (RR-30).
- **Valkey keeps nothing.** After a restart, rate-limit windows start again. While Valkey is
  unreachable, limits fall back to per-process buckets, and an alert fires.
- **Jaeger stores traces in memory.** They are lost when it restarts. Prometheus keeps 15 days
  of data.
- **No Jaeger data source in Grafana.** Grafana 13.4.0's Jaeger plugin calls an API that
  Jaeger 2.23.0 removed, so read traces in Jaeger's UI
  ([observability.md](observability.md#grafana-dashboard)).
- **Third-party images are pinned by tag, not digest.** The two Honeybee images pin their
  bases by digest; PostgreSQL, Valkey, Prometheus, Grafana and Jaeger use tags, so a re-pushed
  tag would change what runs. Pin digests for production (RR-29).
- **The observability UIs have no Honeybee sign-in.** Prometheus and Jaeger are open to anyone
  who can reach 127.0.0.1 on the host. Grafana has its own admin password (RR-32).
- **Single-host network isolation only.** On several hosts or in Kubernetes, rebuild the same
  segmentation with NetworkPolicies or security groups.

## Image licences

| Component | Licence | Note |
|---|---|---|
| distroless base images | Apache-2.0 (Debian packages under their own licences) | |
| uv | Apache-2.0 or MIT | Build only |
| Node.js | MIT | |
| PostgreSQL | PostgreSQL Licence | |
| Valkey | BSD-3-Clause | |
| Prometheus | Apache-2.0 | |
| Grafana | AGPL-3.0 | Used unmodified as a separate service. Check your obligations before offering a modified Grafana to others |
| Jaeger | Apache-2.0 | |
