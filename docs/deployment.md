# Deployment

Honeybee ships as two container images and a Docker Compose stack for one machine. The stack
starts in production mode and publishes its ports on 127.0.0.1 only. Agents sit on a network
where the gateway is the only thing they can reach, and talk to it over HTTPS.

Three overlays extend it:

- `compose.observability.yaml` adds Prometheus, Grafana and Jaeger
  ([observability.md](observability.md));
- `compose.backup.yaml` adds encrypted backups ([recovery.md](recovery.md));
- `compose.demo.yaml` adds the synthetic Acme Retail demo ([demo-scenario.md](demo-scenario.md)).

`deploy/smoke-test.sh` runs the whole stack end to end, `deploy/recovery-test.sh` loses it and gets it back,
and CI runs both on every push.

This is a reference deployment for evaluation, demos and small pilots on a single host. It is
not a high-availability setup; see [Limitations](#limitations).

## Images

| Image | Built from | Base image (pinned by digest) | Runs |
|---|---|---|---|
| `honeybee-api` | `backend/Dockerfile` | `gcr.io/distroless/cc-debian13`, with Python 3.13 from python-build-standalone | `serve --surface gateway` or `--surface admin`, `migrate`, the operator commands, and the demo (`python -m honeybee_demo`) |
| `honeybee-dashboard` | `dashboard/Dockerfile` | `gcr.io/distroless/nodejs22-debian13` | The Next.js standalone server |

Both images:

- run as uid 65532, with no shell and no package manager at runtime;
- install exactly what the lockfile lists:
  - `uv.lock` pins every Python package by hash;
  - `npm ci --ignore-scripts` installs `package-lock.json` with install scripts disabled;
- fetch their one build tool at a fixed version with a pinned checksum: uv 0.11.32 from PyPI,
  npm 10.9.9 from the npm registry;
- compile nothing: a Python dependency without a wheel fails the build;
- name their base images by digest in the `FROM` lines ([Image updates](#image-updates)).

The API image includes the `otel` extra (the OpenTelemetry SDK and its OTLP/HTTP exporter).
Tracing stays off until an endpoint is configured. In the dashboard image, the server's code
belongs to root and is read-only for the user it runs as.

As built here, the images are 326 MB (API) and 234 MB (dashboard), uncompressed.

Behind a TLS-intercepting proxy, pass the proxy's CA bundle as a build secret. Only the
download steps use it, and it is never written to an image layer:

```bash
docker build --secret id=ca_bundle,src=/path/to/ca-bundle.crt -t honeybee-api:local backend
```

## Services

`deploy/compose.yaml`:

| Service | Image | Role | Published on |
|---|---|---|---|
| `postgres` | `postgres:16-trixie` (by digest) | All state. On first start, `postgres/init/01-roles.sh` creates the schema owner, the runtime role (bound by row-level security) and the auth-lookup role | none |
| `valkey` | `valkey/valkey:8.1` (by digest) | Rate-limit counters, nothing persisted | none |
| `migrate` | `honeybee-api` | Applies migrations as the schema owner, then exits. It holds the owner's database URL and nothing else | none |
| `api-gateway` | `honeybee-api` | Agent surface: tool calls, LLM proxy, MCP, receipt keys. HTTPS only | `127.0.0.1:8000` |
| `api-admin` | `honeybee-api` | Admin surface: sign-in and the admin API. Reached only through the dashboard | none |
| `dashboard` | `honeybee-dashboard` | Operator console. Forwards `/v1/auth/*` and `/v1/admin/*` to `api-admin` | `127.0.0.1:3000` |
| `retention` | `honeybee-api` | Deletes once a day what is past its tenant's [retention windows](#retention), as the schema owner | none |
| `ops` | `honeybee-api` | Operator commands, run on demand (profile `ops`) | none |

With `compose.backup.yaml` there are two more, both from the database's own image, which has `pg_dump` and
GnuPG: `backup` makes an encrypted backup every day, and `backup-tools` runs on demand, without a network, for
keys and restores ([recovery.md](recovery.md)).

Each API container runs one worker process, so one Prometheus scrape sees all of its counters.
Variables override the defaults:

- ports: `HONEYBEE_GATEWAY_PORT`, `HONEYBEE_DASHBOARD_PORT`;
- the two images built here: `HONEYBEE_API_IMAGE`, `HONEYBEE_DASHBOARD_IMAGE`. Third-party
  images are pinned by digest in the Compose files; to pull them from a mirror, set `image:`
  in a `compose.override.yaml`;
- `HONEYBEE_LOG_LEVEL`, `HONEYBEE_CONNECTOR_PRIVATE_HOSTS` and `HONEYBEE_CONSOLE_URL` (below).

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
password in `deploy/secrets/tenant_admin_password`. The console then asks for a new one, which only
the administrator knows. The password from the file stops working once it is replaced, and after
seven days in any case. If the administrator chose the password in the file, add
`--no-password-change` ([ADR-0012](adr/0012-temporary-passwords.md)).

The API runs in production mode, so its session cookie is `Secure`. Chromium accepts it on
`http://127.0.0.1` and `http://localhost` (checked with Playwright's Chromium; other browsers
were not tested). To reach the dashboard from another address, put a TLS-terminating proxy in
front and set `DASHBOARD_TLS=true` ([dashboard.md](dashboard.md#deployment-notes)).

The gateway answers HTTPS only, with a certificate from the deployment's own CA
([TLS](#tls)):

```bash
curl --cacert secrets/tls_ca.crt https://127.0.0.1:8000/healthz
```

Other operator commands run the same way. For example, `verify-audit` recomputes a tenant's
audit chain, given the id that `create-tenant` printed:

```bash
docker compose run --rm ops verify-audit --tenant-id <tenant id>
```

And this says what is still missing before real systems are connected, as far as the settings and the database can tell:
one line for each point, with what to do about it. It ends with status 2 while anything is missing.
[pilot-readiness.md](pilot-readiness.md) has the rest of the list:

```bash
docker compose run --rm ops check-readiness
```

Stop the stack with `docker compose down`. Add `--volumes` to delete the database as well.

### An organization that only evaluates

For a prospect who wants to see what the gateway would have decided on their past refunds before anything is connected
([shadow-mode.md](shadow-mode.md)):

```bash
docker compose run --rm ops create-tenant --slug prospect --name "A prospect" --admin-email lead@prospect.example --evaluation
```

Its people can sign in, evaluate and look after their accounts. Agents, tools, credentials, policies and connections are
refused to everybody, administrators included. `activate-tenant --tenant-id <id>` lifts that, and nothing else does. The
command `shadow` needs no deployment at all: the same image runs it on the prospect's own machine.

### Backups

Nothing is backed up until you set it up, because the key that reads the backups has to go to a person and
off this machine. Two commands do it, and [recovery.md](recovery.md) says what belongs where, how to try a
restore, and what to do on the day it is needed.

### Retention

Each tenant sets how long each kind of record is kept with `PUT /v1/admin/retention`, which
needs the `tenant:manage` permission ([api.md](api.md)). The defaults, the limits and what each
window deletes are in [database.md](database.md#retention). The service `retention` deletes what is past
them once a day, by running `prune` as the schema owner. In a new deployment it begins at once. See what it
would delete:

```bash
docker compose run --rm ops prune --dry-run
```

And what its last runs deleted:

```bash
docker compose logs retention
```

- It prints one JSON line per tenant: the windows, the cutoffs and how many rows of each kind
  it deleted (or, with `--dry-run`, would delete).
- `--tenant-id` limits a run to one tenant. `--limit` (default 50 000) caps the rows of each
  kind deleted per tenant and run, which keeps transactions short; a backlog is worked off over
  several runs.
- It exits with status 3 when another run was busy with a tenant. That tenant is skipped and
  the next run picks it up.
- It exits with status 4, deleting nothing, when the clock of the machine that runs it is more
  than five minutes from the database's: the cutoffs come from that clock.
- Afterwards it verifies every audit trail from end to end, prints how many trails and entries that were, and
  names those that are not whole. The alerts `HoneybeeAuditTrailBroken` and `HoneybeeAuditTrailsUnverified` rest on
  that ([ADR-0029](adr/0029-the-audit-key-can-be-changed.md)). A run with `--tenant-id` or `--dry-run` leaves it out.
- A run that deletes anything writes a `retention.pruned` audit entry. When it deletes audit
  entries, that entry is the checkpoint `verify-audit` starts from
  ([ADR-0005](adr/0005-tamper-evident-audit-chain.md)).
- With `--every-hours`, as the service runs it, it goes on after a failure and tries again ten minutes
  later. A run that worked is put on record, so that a restart does not begin another, and the alert
  `HoneybeePruneOverdue` fires when there has been none for two days
  ([observability.md](observability.md#alerts)). The runtime role cannot write that record.
- To delete by hand only, leave the service out (`docker compose up -d --scale retention=0 …`), run `prune`
  without `--every-hours` from your own scheduler, and expect the alert if you forget.
- What has been deleted is still in the backups made before, until those are gone as well
  ([recovery.md](recovery.md#setting-up-backups)).

### Lost passwords and second factors

**A forgotten password.** An administrator with `users:manage` sets a temporary one on the Users
page and passes it on; the user has to replace it at the next sign-in
([ADR-0012](adr/0012-temporary-passwords.md)). Confirm out of band that the request comes from the
user. When no administrator can sign in, the operator does it from the `ops` container:

```bash
docker compose run --rm ops reset-password --tenant-id <tenant id> --email admin@acme.example
```

- It asks for the temporary password on the terminal. A script can pass `--password-file` instead,
  with a file that is mounted into the container.
- It ends the user's sessions, lifts a lockout, keeps a second factor, raises an
  `authentication_weakened` event and writes a `user.password.reset` audit entry with the actor
  `system:cli`.
- It prints `{"expires_at": …, "sessions_revoked": …, "user_id": …}`. A password that is easy to
  guess, or an unknown e-mail address, exits with an error and changes nothing.

**A lost second factor.** Users turn the second factor on themselves, on the dashboard's Account security page, and a
tenant can require it ([ADR-0010](adr/0010-totp-second-factor.md)). There are no recovery
codes. When a user loses the device, an administrator with `users:manage` resets it on the
Users page. Before resetting, confirm out of band that the request comes from the user: until
the user enrols again, the password alone signs in.

When no administrator can sign in, for example because the only one lost the device, the
operator resets it from the `ops` container:

```bash
docker compose run --rm ops reset-mfa --tenant-id <tenant id> --email admin@acme.example
```

- It removes the user's second factor, ends all of their sessions, raises an
  `authentication_weakened` event and writes a `user.mfa.reset` audit entry with the actor
  `system:cli`.
- It prints `{"reset": true, "sessions_revoked": …, "user_id": …}`, or `"reset": false` when
  the user has no second factor. An unknown e-mail address exits with an error and changes
  nothing.
- It connects as the application role, so row-level security confines it to that tenant.
- The tenant's requirement stays on: the user is asked to set up a new factor at the next
  sign-in.

### Single sign-on

People can sign in to the console at your identity provider, instead of with a password of their own here
([ADR-0023](adr/0023-people-sign-in-at-their-company.md), RR-7). What you need is OpenID Connect, an
application with a client secret at the provider, and an address of the console that people's browsers reach
over HTTPS.

1. **Say where the console is**: `HONEYBEE_CONSOLE_URL=https://console.example.com`, and recreate `api-admin`.
   Identity providers send people back to this address. The dashboard itself is published over plain HTTP on
   127.0.0.1, so put your TLS proxy in front of it.
2. **Register Honeybee at the provider** as a web application with a client secret, for the authorization code
   flow. The redirect address is shown on the Tenant page, for example
   `https://console.example.com/v1/auth/sso/acme/callback`. Every tenant has its own.
3. **Enter it on the Tenant page**, as an administrator. Honeybee asks the provider before it saves anything
   ([api.md](api.md#single-sign-on)).
4. **Connect your own account** on the Account page, sign out, and come back through the provider.
5. **Then refuse passwords**, if you want the provider to be the only way in. The button is there for
   somebody who has come through the provider.

| | Issuer | Roles | Accounts | Second factor |
|---|---|---|---|---|
| Microsoft Entra ID | `https://login.microsoftonline.com/<tenant id>/v2.0`, with your directory's id, not `common` | App roles, in the claim `roles`. The claim `groups` holds ids, and is missing for somebody in more than 200 groups | Its tokens do not say that an address is verified. Create accounts from app roles, or let users connect their own | `mfa` is in `amr` once you have added that optional claim to the application. Or tick that the provider asks everybody, if one of your access policies does |
| Okta | `https://<your domain>`, the organization's authorization server | A groups claim for the application, with a filter, and the scope `groups` | Connected by verified address, created from groups, or by the users themselves | `mfa` is in `amr` |
| Google Workspace | `https://accounts.google.com` | Google's tokens name no groups: give roles here | Connected by verified address | Nothing in the token says so. Tick it if your organization enforces two-step verification; otherwise users keep a code of Honeybee's |
| Keycloak | `https://<host>/realms/<realm>` | The mapper "Group Membership" writes a claim. Switch off "Full group path", or map the whole path | Connected by verified address, or created from groups | The mapper "Authentication Method Reference (AMR)" writes what you have named the steps of your login flow. Give the step that asks for the code the reference `mfa`, and a maximum age as long as a session there: without one, it counts in that second only. Or tick that it asks everybody |

- **Google signs for everybody who has an account with it.** Honeybee therefore asks for the claim `hd` with your
  organization's domain, and refuses to save the set-up without.
- **An identity provider in your own network**: add its host name to `HONEYBEE_ISSUER_PRIVATE_HOSTS`, and its
  CA to `HONEYBEE_OUTBOUND_CA_FILE`. `api-admin` is what asks it.
- **Change the client secret** at the provider and here on the same day: until both agree, nobody signs in
  through it. Honeybee tells you while you save if it is not accepted.
- **Somebody leaves**: disable them at the provider, and they cannot sign in again. The session that they have
  goes on for up to 12 hours, or half an hour without activity. Disable the user here as well to end it.
- **The provider fails**, and passwords are refused: let them in again from the `ops` container, until it is
  back.

  ```bash
  docker compose run --rm ops allow-passwords --tenant-id <tenant id>
  ```

  It prints `{"changed": true}`, raises an `authentication_weakened` event, and writes the audit entry
  `sso.passwords.update` with the actor `system:cli`. Somebody who has no password needs one first
  (`reset-password`, above).

The table says what the providers' documents say, as of 2026-12-26: Microsoft's on
[ID tokens](https://learn.microsoft.com/en-us/entra/identity-platform/id-token-claims-reference) and
[optional claims](https://learn.microsoft.com/en-us/entra/identity-platform/optional-claims-reference), Okta's on
[groups](https://developer.okta.com/docs/guides/customize-tokens-groups-claim/main/), Google's on
[OpenID Connect](https://developers.google.com/identity/openid-connect/openid-connect), Keycloak's
[Server Administration Guide](https://www.keycloak.org/docs/latest/server_admin/index.html). **Keycloak has been
tried**: CI starts one (26.8.4) for every change and signs people in at it who do not exist, by group, by verified
address and with a second factor, with keys that change, a wrong client secret and a disabled account
(`backend/tests/integration/test_sso_keycloak.py`). None of the others has been tried with a real account.

### Registering agents and resources

Agents, connectors, the tool registry, webhooks, response rules and deception assets have no
dashboard screens yet. Configure them through the admin API. `backend/src/honeybee_demo/seed.py`
is a worked example that sets up a complete tenant that way. The admin API is not published:
call it through the dashboard's origin while signed in, or from a container on the `admin`
network, as `demo-seed` does.

Agents then use the gateway at `https://api-gateway:8000` from the `agents` network, or at
<https://127.0.0.1:8000> from the host, and verify its certificate against
`secrets/tls_ca.crt`.

### Agent containers

An agent container joins the `agents` network and nothing else, trusts the deployment's CA,
and gives up what it does not need. In your own Compose file:

```yaml
services:
  my-agent:
    image: my-agent@sha256:...          # pinned, like every image here
    read_only: true
    cap_drop: [ALL]                     # above all NET_RAW, which Docker grants by default
    security_opt: ["no-new-privileges:true"]
    user: "10001:10001"
    environment:                        # your agent's own settings; the gateway is
      SSL_CERT_FILE: /run/secrets/tls_ca.crt   # https://api-gateway:8000
    secrets: [tls_ca.crt]
    networks: [agents]

networks:
  agents:
    name: honeybee_agents
    external: true

secrets:
  tls_ca.crt:
    file: ./secrets/tls_ca.crt
```

`SSL_CERT_FILE` replaces the default roots for OpenSSL-based clients and Go; Node adds a CA
with `NODE_EXTRA_CA_CERTS`, and other HTTP clients have their own setting. An agent that also
calls public services needs a bundle with both.

Agents share the `agents` network. Without `NET_RAW` an agent cannot open raw sockets, so it
cannot spoof ARP to sit between another agent and the gateway; and since the gateway serves
only HTTPS, an agent that could would still not read or alter the traffic. Give agents that do
not trust each other separate networks anyway (T75, RR-30). The demo's `netcheck` service
shows what the `agents` network and these settings allow ([Network
segmentation](#network-segmentation)); for your own agent, check that
`docker inspect --format '{{.HostConfig.CapDrop}}' <container>` lists `ALL`.

### Agent identity

An agent signs in with an API key unless you do more. Two things make a copied key worth less, and you can
use either or both ([ADR-0022](adr/0022-agents-prove-who-they-are.md), RR-30).

**Tokens of the platform that the agent runs on.** Whoever signs them is an *issuer*, and each agent is a
*subject*. An administrator adds the issuer once, then registers a subject for each agent
([api.md](api.md#agents-that-prove-who-they-are)):

```bash
curl --cacert deploy/secrets/tls_ca.crt … -X POST …/v1/admin/identity-issuers \
  -d '{"name": "Production cluster", "issuer": "https://oidc.cluster-1.example"}'
curl … -X POST …/v1/admin/agents/<agent id>/workloads \
  -d '{"issuer_id": "<issuer id>", "subject": "system:serviceaccount:support:refund-bot"}'
```

The tokens have to be issued for the audience that `GET /v1/admin/identity-issuers` names, `honeybee/` and the
tenant's slug. In **Kubernetes**, the pod asks for one in its manifest:

```yaml
spec:
  serviceAccountName: refund-bot
  containers:
    - name: agent
      volumeMounts: [{ name: honeybee, mountPath: /var/run/honeybee, readOnly: true }]
  volumes:
    - name: honeybee
      projected:
        sources:
          - serviceAccountToken: { path: token, audience: honeybee/acme, expirationSeconds: 3600 }
```

- The agent sends the content of that file as its bearer token. The kubelet replaces the file before the
  token expires, so read it again for each call, or at least every few minutes.
- `iss` is what the API server was given as `--service-account-issuer`, and `sub` is
  `system:serviceaccount:<namespace>:<name>`. Use a service account for each agent: whoever may start pods in
  a namespace can start one as any service account there.
- The cluster publishes its keys, by default to its own service accounts only. Some providers of clusters
  serve them at a public address. If the gateway cannot read them, give the keys
  (`kubectl get --raw /openid/v1/jwks`) in `jwks`, and replace them when the cluster changes its signing key.
- An API server inside your network: add its host name to `HONEYBEE_ISSUER_PRIVATE_HOSTS`, and its CA to
  `HONEYBEE_OUTBOUND_CA_FILE`.

With **SPIRE**, an agent fetches a JWT-SVID for the same audience, and its SPIFFE ID is the subject. SPIRE
names an issuer in its tokens only if its server has a `jwt_issuer`. Set one: a token without an issuer is not
accepted.

This describes what the documents of Kubernetes
([service accounts](https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/)) and SPIRE
([server](https://github.com/spiffe/spire/blob/main/doc/spire_server.md)) say, as of 2026-12-26. Neither has been
tried with Honeybee yet. The tests sign their own tokens.

**Client certificates.** Give the gateway the CA that issues your agents' certificates in
`HONEYBEE_TLS_CLIENT_CA_FILE`, and bind each key or workload to its certificate: by a name in it, which stays the
same when the certificate is renewed, or by fingerprint. In Compose, that is an override like this one:

```yaml
services:
  api-gateway:
    environment: { HONEYBEE_TLS_CLIENT_CA_FILE: /run/secrets/agents_ca.crt }
    secrets: [agents_ca.crt]
secrets:
  agents_ca.crt: { file: /path/to/your/agents-ca.crt }
```

- **Any certificate of that CA counts for any tenant**, by the names that the CA has put into it. Use a CA that
  issues names to their owners only, and none that companies share who do not trust each other; or bind to
  fingerprints.
- **The gateway has to end TLS itself.** Behind a proxy that does, it never sees the certificate, and what is
  bound to one is refused. Let the proxy pass the TLS connection through.
- Adding a CA, or taking one away, needs a restart of the gateway.
- The demo binds one key of its support bot to a certificate. Its CA (`demo_agents_ca.crt`) signed that one
  certificate, and its key is gone. For your own agents, use your own.

When every agent has a workload or a bound key, say that a key alone is no longer enough, for the tenant
(Tenant page) or agent by agent. The Agents pages show when each key was used last.

**For the whole installation**, set `HONEYBEE_STATIC_KEYS_ALLOWED=false` where you start it, for example in
`deploy/.env`. Then no agent of any tenant signs in with a key alone, no administrator can allow it for theirs, and nobody can
make such a key. `honeybee check-readiness` counts the keys that would stop working. Look at that first:

```bash
docker compose run --rm ops check-readiness
```

### Protected resources

Protected resources join the `resources` network. The gateway refuses to call private
addresses unless their host names are listed, so name them:
`HONEYBEE_CONNECTOR_PRIVATE_HOSTS='["crm", "payments"]'`. The Compose file gives the same list to both
APIs: the admin API needs it to accept a set-up that reads records there. To *check* such a set-up with a
real case it would also have to reach the system, and in this deployment it does not: it is not on
`resources`, so that the console cannot get at protected resources. Leave the check out for those systems,
and try the first refund with a person looking on. Everything else (preview, replay, saving) sends nothing.
Providers on the internet are reached over `egress`, from both APIs. The demo overlay does put `api-admin`
on `resources`, because the stand-ins of its providers are there.

Serve them over HTTPS. The gateway verifies their certificates by name, against the public
roots plus `HONEYBEE_OUTBOUND_CA_FILE` (the demo overlay sets it to `demo_cas.crt`, because the certificate of the
demo services comes from the deployment's CA, and that of the demo's finance system from one of its own).

**Your financial authority** ([financial-authority.md](financial-authority.md)) is one more system that both APIs have
to reach, and that no agent may. If it is inside your network, its host name goes into
`HONEYBEE_CONNECTOR_PRIVATE_HOSTS`. Run it apart from the support desk and from everything that agents use: what
protects refunds is that nobody gets at both.

What a resource should do, most important first. The demo's payment service does all of it
([demo-scenario.md](demo-scenario.md)):

1. **Verify the decision receipt on every call**, all of it, before acting: the signature, its own
   address, the request as the bytes it received, and then the arguments it is about to use
   ([api.md](api.md#decision-receipts)). `honeybee_demo.receipts` is a reference verifier. Without
   this, whoever holds the service credential and reaches the resource can bypass the gateway.
2. **Remember which receipts were used**, where all copies of the service look and a restart forgets
   nothing: in the service's own database, never in Honeybee's. `honeybee_demo.used_receipts` does it with
   PostgreSQL or a file. In any language it is one statement, committed before the service acts, or part of
   the transaction that has the effect. A row means that the receipt is new. Without a row
   (`receipt_replayed`), or after an error, the call has to be refused with a `403`:

   ```sql
   CREATE TABLE used_receipts (digest text PRIMARY KEY, expires_at timestamptz NOT NULL);

   -- $1: SHA-256 of the receipt's signed part, $2: its "exp". Remove rows an hour after they expired.
   INSERT INTO used_receipts SELECT $1, to_timestamp($2)
   WHERE to_timestamp($2) > now() - interval '1 hour'
   ON CONFLICT DO NOTHING RETURNING digest;
   ```

   Without it, somebody who has captured a request can send it once more to every other copy, and after a
   restart, for up to 120 seconds
   ([ADR-0020](adr/0020-copies-share-the-memory-of-used-receipts.md)).
3. **Perform each `Idempotency-Key` once**, and record the key in the transaction that performs the
   operation. The gateway sends one with every call that can change something and never repeats a call
   itself, but a network can deliver a request twice.
4. **Say what became of a key.** With an `outcome_lookup` in the tool's connector
   ([api.md](api.md#tool-registration)) the gateway settles calls without an answer itself; without
   one, each of them waits for a person, and the same operation is refused until then.

## Network segmentation

Every network is internal (no route out) except `egress` and the two edge networks, which
exist to publish ports.

| Network | Members | What it is for |
|---|---|---|
| `agents` | `api-gateway`; your agents | Agents reach the gateway and nothing else |
| `resources` | `api-gateway`; the protected resources | Only the gateway holds the resources' credentials |
| `admin` | `dashboard`, `api-admin` | The console's only way into the admin API |
| `data` | `api-gateway`, `api-admin`, `migrate`, `retention`, `ops`, `backup`, `postgres`, `valkey` | State |
| `telemetry` | both APIs, `prometheus`, `grafana`, `jaeger` | Scrapes of `/metrics`; spans to Jaeger |
| `egress` | `api-gateway`, `api-admin` | LLM providers, webhook receivers, and the payment provider, support desk or CRM that hold your records; publishes the gateway port |
| `dashboard-edge` | `dashboard` | Publishes the dashboard port |
| `observability-edge` | `prometheus`, `grafana`, `jaeger` | Publishes their UIs on 127.0.0.1 |

The demo overlay adds `operator` (internal), through which the demo's operator plants
documents and checks what the services did.

The demo's `netcheck` service tests this from the `agents` network, with a bare TCP handshake
to each target, and then tries to open a packet socket and a raw IP socket (both need
`NET_RAW`):

```bash
docker compose run --rm netcheck
```

In every recorded run the gateway answered, and the other six targets (`api-admin`,
`dashboard`, `demo-services`, `postgres`, `valkey` and `pypi.org:443`) failed at name lookup.
On the `agents` network, Docker's DNS resolved only containers on that network, and no outside
names. Since H1 the two raw sockets must be refused as well, so a passing run reports 9 of 9
expectations. This is the deployment half of SA-1 and threats T19 and T75 in the
[threat model](threat-model.md).

## TLS

Everything that carries credentials between containers, or customers' data out of one, goes over TLS, and the
client verifies the server each time: agents to the gateway, the gateway to protected resources, and both
APIs to PostgreSQL and Valkey. The admin API behind the dashboard and the telemetry links stay plain TCP on
internal networks (RR-35).

- **The gateway serves HTTPS only**, with `HONEYBEE_TLS_CERT_FILE` and
  `HONEYBEE_TLS_KEY_FILE` (PEM; both or neither). It accepts TLS 1.3, and TLS 1.2 with
  forward-secret AEAD suites only (`ECDHE+AESGCM:ECDHE+CHACHA20`). Its health check, the
  smoke test and Prometheus all verify its certificate.
- **Outbound, the gateway verifies every certificate by name**: connectors and webhooks trust
  the public roots plus `HONEYBEE_OUTBOUND_CA_FILE`, if set. A request is pinned to the address
  that passed the egress check, and its name still drives SNI and verification. Pinned
  requests never reuse a connection: a pool keyed by address would carry a request for one
  name on a connection verified for another name at the same address (T80, found in H1).
  Each call therefore pays for a TCP and TLS handshake to the resource.
- **PostgreSQL and Valkey take encrypted connections only**, and Honeybee connects only to a server
  that shows a valid certificate for its name
  ([ADR-0021](adr/0021-stores-are-verified-or-not-used.md)). `deploy/postgres/pg_hba.conf` refuses
  everybody who comes over the network without TLS, and the superuser altogether; Valkey has no port
  without TLS. To look into the database by hand, use the socket inside its container:
  `docker compose exec postgres psql -U postgres honeybee`.
- **The certificates.** `gen-secrets.sh` creates two private CAs, each with two ECDSA P-256 server
  certificates, valid for 397 days and also good for `localhost` and `127.0.0.1`. Agents, resources and
  Prometheus trust `tls_ca.crt`. Only Honeybee's own processes trust `data_ca.crt`, which vouches for the
  database and Valkey. Each CA's name constraints limit it to its servers' names, so even a leaked CA
  could not vouch for anyone else's, and its key is deleted once the certificates are issued. Two more are for the
  demo: `demo_agents_ca.crt` vouches for the client certificate of one agent, and for no server;
  `demo_finance_ca.crt` for the server of Acme's finance, which has nothing to do with the deployment.

| File | Used by | Holds |
|---|---|---|
| `tls_ca.crt` | everything that connects to the gateway or the demo services | The deployment's CA certificate (public) |
| `gateway_tls.crt`, `gateway_tls.key` | `api-gateway` | Its certificate and key |
| `demo_services_tls.crt`, `demo_services_tls.key` | `demo-services` | Its certificate and key |
| `demo_agents_ca.crt` | `api-gateway`, in the demo only | The CA certificate for the clients of the demo (public) |
| `demo_finance_tls.crt`, `demo_finance_tls.key`, `demo_finance_ca.crt` | `demo-finance` | Its certificate and key, and the CA that has issued it |
| `demo_cas.crt` | both APIs and `demo-run`, in the demo only | `tls_ca.crt` and `demo_finance_ca.crt` together (public) |
| `demo_agent_tls.crt`, `demo_agent_tls.key` | `demo-run` | The client certificate of the demo's support bot, and its key |
| `data_ca.crt` | both APIs, `migrate`, `retention`, `ops`, `backup`, `valkey` (its health check) | The CA certificate for the two stores (public) |
| `postgres_tls.crt`, `postgres_tls.key` | `postgres` | Its certificate and key |
| `valkey_tls.crt`, `valkey_tls.key` | `valkey` | Its certificate and key |

**Renewal.** `gen-secrets.sh` reissues a CA together with its certificates once they are within 30
days of expiry. The APIs export the expiry dates, so the alerts `HoneybeeTLSCertificateExpiresSoon` and
`HoneybeeStoreCertificateExpiresSoon` fire 30 days ahead ([observability.md](observability.md#alerts)).
Then run:

```bash
./gen-secrets.sh
```

```bash
docker compose up -d --force-recreate
```

Every client in the stack mounts `tls_ca.crt` and picks up the new CA when it is recreated.
Agents and resources outside the stack need the new `tls_ca.crt` before the switch (RR-34).

**Your own certificates.** Point `HONEYBEE_TLS_CERT_FILE` and `HONEYBEE_TLS_KEY_FILE` at
certificates from your PKI or ACME, and give clients your CA. With a certificate from a public
CA, clients need no CA file at all.

**Your own database or Valkey**, at a cloud provider for example. Put its host name, as in its
certificate, into `HONEYBEE_DATABASE_URL` and `HONEYBEE_DATABASE_OWNER_URL`, without `ssl` options, and
the provider's CA bundle into `HONEYBEE_DATABASE_CA_FILE`. If its certificate comes from a public CA, leave
that out. For Valkey the URL starts with `rediss://`, and the file is `HONEYBEE_REDIS_CA_FILE`. The process
tells you on its first connection if a name or a CA does not fit; it then uses neither store.
`HONEYBEE_DATABASE_TLS=off` is for a database that is reached through a socket file, or through a proxy on
the same machine that verifies the server itself.

## Secrets

`gen-secrets.sh` writes one random value per file into `deploy/secrets/`, which git ignores.
Running it again keeps existing files, so it never rotates a password the database was
initialised with. The TLS files ([TLS](#tls)) are the exception: it reissues them when they
are close to expiry. To start over, delete `deploy/secrets/` together with the database volume
(`docker compose down --volumes`).

| File | Used by | Holds |
|---|---|---|
| `postgres_password` | `postgres` (first start only) | Superuser password |
| `db_owner_password`, `db_app_password` | `postgres` (first start only) | Passwords of the two login roles |
| `database_owner_url` | `migrate`, `retention`, `ops` | Schema owner's connection URL |
| `database_url` | both APIs, `ops` | Runtime role's connection URL |
| `valkey_users.acl` | `valkey` | Valkey users, with only the password's SHA-256 |
| `redis_url` | both APIs, `ops` | Valkey URL with that password (`rediss://`: with TLS) |
| `valkey_password` | nothing (kept for the operator) | The plaintext Valkey password |
| `api_key_pepper`, `audit_hmac_key`, `honeytoken_hmac_key`, `encryption_keys` | both APIs, `ops`; `audit_hmac_key` also `retention`, which writes audit entries | Application keys |
| `receipt_signing_key` | `api-gateway` only | Ed25519 key that signs decision receipts |
| `metrics_token` | both APIs, `prometheus` | Bearer token for `/metrics` |
| `tenant_admin_password` | `ops`, `demo-seed` | First tenant administrator's password |
| `grafana_admin_password` | `grafana` | Grafana `admin` password |
| `db_backup_password` | `backup` | Password of the role that makes the backups |
| `backup_recipient.asc`, `backup_signing_key.asc`, `backup_signer.asc` | `backup` (the first two) | Public part of the key that reads the backups; the key that signs them, and its public part. Made by `backup/setup.sh`. The key that reads them is not here ([recovery.md](recovery.md#setting-up-backups)) |
| `demo_service_token`, `demo_operator_token` | the demo only | The demo services' credential, which only the gateway holds, and the demo operator's token |
| `demo_finance_key.pem`, `demo_finance_key.pem.pub` | `demo-finance` (the key), `demo-seed` (its public half) | The key with which the demo's finance signs what it authorizes. No process of Honeybee gets it |
| `tls_ca.crt`, `data_ca.crt`, `*_tls.crt`, `*_tls.key` | see [TLS](#tls) | The deployment's CAs and server certificates |

How they are handled:

- **How to change one**, and what it breaks if you do, is in
  [recovery.md](recovery.md#when-somebody-else-may-have-a-key).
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
- has a health check, except Grafana, Jaeger and `retention` (its alert says when it does not work), and
  starts only once the services it depends on are healthy.

The Honeybee images have no shell, so their health checks use the runtime itself: Python's
urllib for the API (with proxies disabled) and Node's `fetch` for the dashboard.

## Production and demo settings

| Setting | `compose.yaml` | With `compose.demo.yaml` |
|---|---|---|
| `HONEYBEE_ENV` | `production` | `development` |
| Agent error details | Coarse reason codes | Detailed (RR-14) |
| Mock LLM provider | Refused at start-up | Allowed (the demo's assistant uses it) |
| `HONEYBEE_COOKIE_SECURE` | `true` | `false` on the admin API (the scripted analyst signs in over plain HTTP inside the network) |
| Private hosts the gateway may call | none | `demo-services`, `demo-finance` |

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

## Smoke test, recovery test and CI

`deploy/smoke-test.sh` checks the deployment end to end, as the Compose project
`honeybee-smoke`, and removes its containers, volumes and networks when it finishes:

1. **Production stack.** Start it and check that:
   - the gateway answers HTTPS only, with a certificate that verifies against `tls_ca.crt`;
   - the gateway is ready, and its `/docs` and `/openapi.json` return 404;
   - `/metrics` refuses requests without the token, and serves `honeybee_build_info` and the
     certificate's expiry with it;
   - Prometheus scrapes both APIs, the gateway over HTTPS;
   - PostgreSQL and Valkey refuse everybody who comes without TLS, every connection to the database
     has it, and Honeybee refuses a database that its CA does not vouch for.
2. **Demo stack.**
   - Create a tenant, then seed it and run the scenario: all 48 steps must come out as
     expected. The gateway and the demo services talk HTTPS, and the services check every
     receipt against the request it came with. One agent's key works only with its client certificate.
   - Replace the demo services' container: the receipts that they had used are still on record.
   - From the `ops` container, verify the tenant's audit chain, run `reset-mfa` for the
     administrator, who has no second factor, so nothing changes, and give them a temporary
     password with `reset-password`.
   - Run the image by itself, without a network, on the made-up refunds of the [shadow evaluation](shadow-mode.md):
     it comes to the verdicts that that page names.
   - Run `netcheck`: the gateway only, and no raw sockets.
3. **Alert rules.**
   - Prometheus loads every rule in the rules file (30 today), all healthy, and their
     `promtool` unit tests pass.
   - The critical-event alert fires for the demo's decoy and honeytoken use.
4. **Grafana and Jaeger.**
   - Grafana is healthy, the provisioned dashboard has every panel in its file (30 today),
     and every data source Grafana provisions passes Grafana's health check.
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

`deploy/recovery-test.sh` does what [recovery.md](recovery.md) says, in a checkout and a Compose project
(`honeybee-recovery`) of its own:

1. **Backups.** Set them up, make one, and look for the tenant's name in it: it is encrypted.
2. **An exercise.** Restore it next to the database in use, with every check, and throw the copy away.
3. **The machine is lost.** Remove the containers, the volumes, the secrets and the backups. Bring back the
   secrets and the database from the copies kept elsewhere: the audit chain verifies, every agent is
   stopped, the administrator signs in and releases the stop.
4. **An update and the way back.** `update.sh` to a version with one more migration, back to the one before
   with the newer schema in place, and then to a version that does not become healthy: the script has to
   notice, and go back by itself.
5. **The Python in the image** goes back to Debian's with an update, comes again with the next one, and goes
   with `--back`. Each time the agent's call is allowed, the administrator signs in and the audit chain verifies.

CI (`.github/workflows/ci.yml`) runs on every push and pull request. Dependabot's branches
are tested through their pull requests only, so each commit runs once:

| Job | What it does |
|---|---|
| Backend | On AMD64 and ARM64, on the very Python that the API image has: ruff, mypy (strict), bandit, then the full test suite against the pinned `postgres` (initialised by `deploy/postgres/init`) and `valkey` images that Compose deploys, with database tests required |
| Dashboard | Type check, lint (zero warnings), unit tests |
| Dependency audit | `pip-audit --strict` on the packages in the API image; `npm audit --omit=dev --audit-level=high` on the dashboard's |
| Image pins | Every third-party image is pinned by digest; each pin is a multi-platform index with linux/amd64 and linux/arm64; a pin whose tag has moved since is reported as a warning ([Image updates](#image-updates)). The Python of the API image: pin, list and licences fit together, and its publisher's release workflow has signed both builds |
| Image scan | Builds both images and scans them for known vulnerabilities; fails when a finding awaits a decision ([Vulnerability scans](#vulnerability-scans)) |
| Images and Compose | On AMD64 and ARM64: builds both images, compares Python with its list, then runs `deploy/smoke-test.sh` with the real third-party images, and lists the image digests it used. The browser tests (`SMOKE_E2E=1`) run on AMD64 |
| Recovery | Builds both images, then runs `deploy/recovery-test.sh`: backup, restore, a lost machine, an update and the way back |

The workflow uses no third-party actions:

- it fetches the commit with git;
- uv, Python and Node are fixed versions, checked against pinned SHA-256 digests;
- every package comes from the lockfiles;
- its token can only read the repository, and is never written into the checkout.

## Updating a deployment

`./update.sh <version>` makes a backup, builds the version, starts it, and goes back by itself if it does not
become healthy ([recovery.md](recovery.md#updating-and-going-back)). It comes with C3. An update *to* C3 from
a version before it is made by hand: back up the database, update the checkout, and run the commands of the
first start again. `migrate` applies new migrations before the APIs start:

```bash
./gen-secrets.sh && docker compose up -d --build --wait --force-recreate
```

Three changes of the hardening milestone H2 can surprise a deployment made before it:

- **Memory writes after untrusted content wait for approval** (H2f), in every tenant, whenever
  its policy was written. To accept the risk instead, publish a policy with
  `untrusted_memory_write_action` set to `allow` ([policy-language.md](policy-language.md#settings)).
- **A call that the resource refused has the status `rejected`** (H2e). It was `executed` before,
  so agents and scripts that read the status must know the new one ([api.md](api.md)).
- **A production gateway without a receipt signing key does not start** (H2a). `gen-secrets.sh`
  writes one.

Changes of the milestone H3:

- **What an agent reads counts in its other sessions for an hour** (H3a), in every tenant,
  whenever its policy was written. An agent that names its own sessions and serves several people
  can then wait for approvals in all of them. Sign the session ids in your backend, or set
  `label_carryover_minutes`
  ([policy-language.md](policy-language.md#information-flow-across-sessions)). What agents read
  before the update does not count in other sessions.
- **Every dashboard user has to choose a new password** (H3b), because whoever created the account
  knows the current one. Open sessions are asked at their next request; the current password still
  signs in and does not expire. A script that signs in to the admin API is held back too, until its
  user has a new password. New users get a temporary password that expires after seven days
  (`HONEYBEE_TEMPORARY_PASSWORD_HOURS`), and passwords that are easy to guess are refused.
- **`create-tenant` marks the administrator's password as temporary** (H3b). Scripts that sign in
  with it need `--no-password-change`.

Changes of the milestone "security hardening and benchmark improvement"
([milestones.md](milestones.md)):

- **Receipts have a new format, version 2.** A resource that verifies them needs the new verifier
  before the gateway is updated, or it refuses every call ([api.md](api.md#decision-receipts)).
- **Failed calls may turn up for reconciliation.** Migration `0012` marks calls that failed after they
  may have been sent as `unknown`, because nobody knows whether they ran. Settle them on their pages in
  the console with the resource's records at hand; while one is open, the same operation is refused.
  The migration locks `tool_calls` while it updates those rows.
- **A call without a conclusive answer has the status `unknown`** and is not `failed` any more. Agents
  and scripts that read the status must know the new one. `failed` now means that the call had no
  effect, so that it can be sent again.
- **The same operation twice within an hour waits for approval**, in every tenant, for every tool that
  can change something. For a tool whose operations are meant to be repeated, set
  `duplicate_protection` to `false`; for a whole tenant, change `duplicate_operation_action` or
  `duplicate_operation_window_minutes` ([policy-language.md](policy-language.md#settings)).
- **Writes to systems with restricted data wait for a person**, in every tenant, whenever its policy was
  written, unless a trusted record confirms them: an agent's permission alone does not show that
  anybody wants the operation. Name the records in the tools' `facts` and write release rules
  ([policy-language.md](policy-language.md#trusted-records-and-release-rules)), or accept the risk
  with `unvalidated_write_action` set to `allow`.
- **Writes of tools of category `identity` always need a person**, and are denied after untrusted
  content (`privileged_write_requires_approval`, `untrusted_privileged_write_action`). Mark tools that
  write standing instructions or configuration as `privileged`, so the same holds for them.
- **The category `memory_read` is new.** Give it to tools that read an agent's memory back. Until the
  store keeps the gateway's labels ([api.md](api.md#memory-that-carries-its-provenance)), what they
  return is untrusted, and so it marks the session.
- **Receipts have one more claim**, `fct` ([api.md](api.md#decision-receipts)). A verifier that insists on
  the exact set of claims has to know it.
- **Give the gateway time to stop.** It finishes the calls under way before it exits, which can take a
  little over a minute. Compose waits 75 seconds (`stop_grace_period`). In Kubernetes, set
  `terminationGracePeriodSeconds: 75`; its default of 30 is too short for tools with a long
  `timeout_seconds`. A process that is killed earlier leaves calls of unknown outcome behind.
- **A database that cannot be used is a `503`**, no longer a `500`, and statements have a limit of 15
  seconds ([configuration.md](configuration.md#core)). During a database outage, do not restart the
  gateway: its processes keep the outcomes that they could not record
  ([ADR-0018](adr/0018-connections-fail-and-outcomes-are-kept.md)).
- **Work can go on while a classifier is down.** The profiles `balanced` and `streamlined` allow that for
  ordinary operations. A policy that does not name the classifier in `advisory_detectors` behaves as before
  ([policy-language.md](policy-language.md#settings)).
- **Notifications wait in the database** (migration `0014`), so a webhook gets the ones it missed, up to
  three days of them, when it is back. It is asked every few seconds to minutes until then.

Changes of the milestone "pilot hardening" (C3):

- **In production, PostgreSQL and Valkey are used only over verified TLS** ([TLS](#tls)). In this Compose
  deployment, run `gen-secrets.sh` first: it creates the servers' certificates, with a CA of their own, and
  changes `redis_url` to `rediss://`. The CA that your agents know stays as it is. Then recreate the
  containers, all at once. Elsewhere, give the processes the CA file of your database and of Valkey, and
  remove `ssl` options from the URLs. Until then nothing is allowed, because the database is not used.
- **Agents can sign in without a stored secret**, or with a key that is bound to a client certificate
  ([Agent identity](#agent-identity)). Migration `0016` changes nothing for agents and keys that exist.
- **People can sign in at your identity provider** ([Single sign-on](#single-sign-on)). Migration `0017`
  changes nothing for the users that exist, who go on with their passwords until you set it up.
- **The deployment deletes by itself what is past its retention**, once a day ([Retention](#retention)). If
  you never ran `prune`, its first run deletes everything older than the windows, up to 50,000 rows of a kind
  at a time: look first (`prune --dry-run`), and set the windows of each tenant that needs longer ones. If
  you ran it from cron, take that entry out.
- **There are encrypted backups to set up** ([recovery.md](recovery.md)). Until you do, the alert
  `HoneybeeBackupOverdue` fires. If something else backs up your database, take the rule out.
- **`/readyz` answers 503 while the database's schema is older than the version needs**, not only while the
  database is away ([observability.md](observability.md)). An orchestrator then waits for the migrations by
  itself.

Changes of the milestone "controlled pilot" (C6 and later):

- **An approval on a support ticket no longer authorizes a refund** (C6,
  [ADR-0026](adr/0026-only-finance-authorizes.md)), in every tenant, whenever its policy was written. **Refunds that ran
  by themselves on such an approval wait for a person from this update on**, until the company connects its
  financial authority ([financial-authority.md](financial-authority.md)). Nothing else changes for them. Tell the
  people who decide in the console before you update. Which policies it concerns:

  ```bash
  docker compose run --rm ops check-policies
  ```

  `migrate` prints the same when it has run, the console says it at the policy and at the tool, and from this version on
  `update.sh` asks before it replaces anything ([recovery.md](recovery.md#updating-and-going-back)).
- **Whoever sets up such tools needs a new permission** for the part about finance, `authorities:write`, which only
  administrators have.
- **A record that has only a date to show that it is of now runs nothing by itself any more** (C7,
  [ADR-0027](adr/0027-records-are-of-now.md)). Stripe, Intercom and a financial authority need nothing. **People decide on
  every call of these tools from this update on,** until the service repeats the value of the question
  ([integrations.md](integrations.md#records-of-now)):
  - tools with a record from a plain JSON API (`json`) without `echo`, typically the CRM;
  - tools with a record of your own (`facts.url`) without `echo`, if another company performs the operation. Where your own
    service performs it and compares the digest in the receipt, nothing changes.

  `check-policies` lists them as well, and so do `migrate` and `update.sh`.
- **Somebody has to say whether only people can create tickets at Intercom** (C8). Intercom does not show who has created
  one, so what a ticket says from the start counts only after that. **Until then people decide on every refund whose
  request was on the ticket from the start,** which are most of them. If no agent, bot or app of yours can create
  tickets, define the tool again with `only_people_create` on
  ([integrations.md](integrations.md#intercom-intercom-support-tickets)); `check-policies` lists the tools concerned. A closed
  ticket that a bot or an app has opened again does not count as open any more, and needs no setting.
- **Every refund asks its records twice**, so expect twice as many reads at your providers for refunds that run by
  themselves, and one more round trip to them in how long a refund takes.
- **An outage of the support desk or the CRM no longer refuses refunds:** a person decides on them, as they do when
  finance does not answer. Without the payment provider nothing is refunded, as before.
- **Agents get two new answers**, `409 records_changed` and `409 decision_outdated`: the call was not made, and may be made
  again ([api.md](api.md#right-before-a-call-is-sent)).
- **One operation at a time on a payment**, whichever tool asks. Migration `0019` adds what that needs. A call whose
  outcome nobody knows holds up every other one on its payment, so settle those that are open.
- **`max_age_seconds` of a source means nothing any more.** Tools that have it keep working, and new definitions with it
  are refused.
- **Receipts have a new claim, `jti`.** A service that checks them as [api.md](api.md) describes needs no change. One that
  refuses claims that it does not know has to learn this one first.

## Image updates

Every third-party image is written as `name:tag@sha256:<digest>`, in the Dockerfiles' `FROM`
lines and the Compose files alike. The tag says which release is meant; the digest, of the
multi-platform index, fixes which image is pulled, so a re-pushed tag cannot change what runs.
`.github/ci/image_pins.py` enforces this (the pins job in CI).

Pins must still move, or the images keep their known vulnerabilities:

- **Dependabot** (`.github/dependabot.yml`) checks the Compose files, both Dockerfiles, the
  scanner's pin, `uv.lock` and `package-lock.json` every Monday, and again whenever the file
  changes on the default branch.
  - Minor and patch updates of each ecosystem come as one pull request, and majors one by one.
    A release is proposed once it is 7 days old.
  - Two kinds of major update are ignored. PostgreSQL majors: a new major version cannot read
    the old data directory, so it is a planned migration (`pg_upgrade`, or dump and restore).
    `@types/node` majors: those types follow the Node major that CI and the images run (22).
  - In its first run (2026-12-16) Dependabot read all five Compose images and both
    Dockerfiles. For Valkey it proposed 8.1 to 9.2, with the tag and the digest changed
    together, and CI passed on that pull request.
  - For the distroless bases, whose `nonroot` and `debug` tags are not versions, it compared
    each tag's current digest with the pin and found nothing to update.
  - It skips the cooldown for the images on gcr.io and ghcr.io, because it finds no publication
    dates it can verify there. A moved distroless tag or a new scanner release is therefore
    proposed at once. Check its age before you merge (RR-29).
- **A weekly check** (`.github/workflows/image-pins.yml`) fails when the tag of any pin has
  moved, which is how publishers ship fixes to a release's base packages. Its log names the
  pin and the new digest.
- **Vulnerability scans** say which updates cannot wait ([below](#vulnerability-scans)).

To update a pin by hand, look up the digest of the index the tag names now, review what
changed (release notes, and a [scan](#vulnerability-scans) of the new image), replace the
digest, and let CI run:

```bash
docker buildx imagetools inspect postgres:16-trixie --format '{{json .Manifest}}'
```

**The Python in the API image** comes from python-build-standalone ([ADR-0025](adr/0025-the-python-in-the-api-image.md)).
`backend/runtime/python.json` pins the release and the digests of both architectures. Dependabot does not follow
these releases, so the weekly run compares the pin with the newest one. It fails when that has another version of
Python, or of a library inside it, and names what is new. This writes the pin, the list of the libraries, their
licences and the lines of the Dockerfile (it needs git, zstd and Python 3.12 or later):

```bash
python3 .github/ci/python_runtime.py --update 20261215
```

CI then checks all that is there to check: that the publisher's own release workflow has signed both files, that
the tests pass on that very Python on AMD64 and ARM64, that the image has the libraries on the list, and that no
flaw known in them awaits a decision.

The build tools are pinned by checksum and updated by hand: uv (in `backend/Dockerfile` and
`.github/ci/uv-requirements.txt`, the same release), npm (in `dashboard/Dockerfile`) and Node
(`NODE_VERSION` and `NODE_SHA256` in the CI workflow).

## Vulnerability scans

`.github/ci/image_scan.py` scans images with Grype (Apache-2.0) and applies fixed rules to what
it finds:

- **A finding needs a decision** if the vulnerability is known to be exploited (it is in CISA's
  catalogue), or if any source rates it high or critical and a fixed version exists. The run
  then fails.
- **Every other finding is listed**, not judged. The run's log names each vulnerability rated high
  or critical that has no fix, with its packages. Leaving the package out of the image may be the
  answer.
- **The decision** is to update the package or the image, or to accept the finding for a limited
  time in `.github/ci/vulnerability-exceptions.toml`. An exception names the image, the packages
  and the vulnerabilities, gives a reason, and expires within 90 days. After that the finding
  fails again.
- **An exception may leave out the vulnerabilities** if nothing in the container runs or loads the
  packages. It then covers whatever is found in them, except a vulnerability that is being
  exploited: that one always needs an exception with its ID.
- **What is linked into Python is looked up as well.** The scanner cannot see these libraries, so the API image
  brings a list of them. Each is looked up in two sources: by the name of the product, as the American database
  (NVD) has it, and as the package that Debian has of it. The second is there because NVD often says only weeks
  later which versions a flaw is in.
- **A scan that could not work fails too:** no database, a database older than five days, a
  scanner error, an image in which the scanner recognises no package, or an API image without its list. Before
  the list is looked up, an old version of each library is, in which a flaw is known. If that is not found, the
  scan is blind, and it fails.

| Where | Images | When |
|---|---|---|
| CI, "Image scan" | API and dashboard, as built from the commit | Every push and pull request |
| CI, "Image scan" | The third-party images in the Compose files | When a push or pull request changes a Compose file, the scan or its exceptions, so a new pin is scanned before it is merged |
| `.github/workflows/image-pins.yml`, "No known vulnerability awaits a decision" | All of them | Weekly, because new vulnerabilities become known without a push |

To scan by hand (it needs Docker and Python 3.11 or later):

```bash
python3 .github/ci/image_scan.py honeybee-api:local honeybee-dashboard:local --services
```

`--services` pulls the third-party images of the Compose files. The script also takes the name of
any other image that Docker has, such as a new release you are considering.

The scanner is pinned by digest like every other image (`deploy/scanner/Dockerfile`). Only the
step that downloads its vulnerability database (from `grype.anchore.io`) has a network. The
containers that read the images have no network, no capabilities and a read-only file system.

What a scan does not show:

- It finds known vulnerabilities in packages that the scanner recognises. Code compiled into a
  binary without package data can go unnoticed. Python's libraries are on a list for that reason. For five
  small ones on it (mpdecimal, libuuid, HACL*, libb2, mimalloc) no flaw is known that the look-up could be
  tried with.
- It says nothing about whether the vulnerable code can be reached. That has to be read, finding by
  finding: [vulnerability-review.md](vulnerability-review.md) does so for 2026-12-28. A good start is
  which libraries the running process has loaded (`/proc/<pid>/maps` on the host): of the 42 severe
  findings without a fix in the API image, 16 were in libraries it never loads. The smoke test checks
  that this stays so.
- It knows what the public databases know. A project can publish a security fix that none of them lists
  yet, and Dependabot then proposes it as an ordinary update, a week later. Read the release notes of
  its weekly proposals, and merge security fixes first.
- "No fix" means that the package's publisher has none. Such findings are listed and do not fail the run, so
  read them (RR-29).
- It scans the linux/amd64 images. The arm64 images hold the same releases, but are not scanned.
- The result is only as good as the database and the scanner. Honeybee trusts Anchore for both.

## What was verified where

| Check | Where it ran | Result |
|---|---|---|
| Both images build (amd64) | Here, Docker 29.9.3 | Passed (M10; in H1, from the base images pinned by digest in the `FROM` lines; in H2) |
| Smoke test with `SMOKE_E2E=1`, Grafana checks skipped | Here, with local stand-ins for the Docker Hub images | H1: passed. The gateway answered over HTTPS only, refused plain HTTP and exported its certificate's expiry. Also: 22 of 22 scenario steps in each of two runs, 9 of 9 network checks (raw sockets refused), 11 of 11 alert rules, the Jaeger checks against the stand-in, and 22 of 22 browser tests over HTTPS. M10: passed, with 7 of 7 network checks |
| The third-party pins are multi-platform indexes (amd64 and arm64), and their tags have not moved | Here, for the 4 gcr.io pins; in CI, for every pin (the pins job; 10 since H2) | Passed (the registry check of `image_pins.py`; in CI at `605b83b`) |
| Smoke test with the real `postgres`, `valkey`, `prom/prometheus`, `grafana/grafana` and `jaegertracing/jaeger` images | CI only (GitHub-hosted ubuntu-24.04) | C3: passed at `83a83df` on 2026-12-28, every check included: PostgreSQL and Valkey refuse connections without TLS, 45 of 45 scenario steps, used receipts that outlive a container, 24 of 24 alert rules, Grafana, Jaeger, and 36 of 36 browser tests ([milestones.md](milestones.md#c3-contents)). H2: passed at `605b83b` on 2026-12-22, every check included ([milestones.md](milestones.md#h2-contents)). H1: passed at `20a71e2` on 2026-12-16, every check included: the pinned images, raw sockets refused, Grafana, Jaeger itself and 22 of 22 browser tests over HTTPS ([milestones.md](milestones.md#h1-contents)). M10: passed at `66085f7`, after two failed runs ([milestones.md](milestones.md#m10-contents)) |
| Backup, restore, a new machine, an update, and the way back after one that fails (`recovery-test.sh`) | CI only, with the real images | C3: passed at `83a83df` on 2026-12-28 ([recovery.md](recovery.md) has the times) |
| Sign-in with OpenID Connect at a real Keycloak 26.8.4 | Here and in CI | C3: passed at `83a83df` |

Docker Hub refused pulls from this development environment (HTTP 429). The local runs
therefore used stand-ins:

- PostgreSQL 16, and Redis 7.0.15 in place of Valkey, built from Ubuntu 24.04 packages;
- Prometheus and promtool 2.45.3;
- in place of Jaeger, a small OTLP receiver that also answers the two API v3 queries the smoke
  test makes, shaped after Jaeger 2.23.0's source.

Grafana was not started locally, and the stand-in is not Jaeger. Grafana provisioning, and
the Jaeger checks against Jaeger itself, have run only in CI.

## Limitations

- **One host.** No replication, failover or rolling upgrade: an update stops the gateway for a moment.
  PostgreSQL is a single instance on a local volume. Its backups are made once a day, so what came after the
  last one is lost with the machine, and copying them to another machine is up to you
  ([recovery.md](recovery.md#what-can-be-lost-and-how-long-it-takes), RR-33).
- **Two links without TLS.** The dashboard reaches the admin API, and the telemetry services reach the
  APIs, over plain TCP on internal networks that no agent or resource joins (RR-35). The dashboard is
  published over plain HTTP on 127.0.0.1; put a TLS-terminating proxy in front to reach it from elsewhere.
- **Private CAs, renewed by hand.** Renewal replaces the CA, so clients outside the stack
  need the new `tls_ca.crt` (RR-34).
- **No keep-alive to resources.** Each tool call opens its own TCP and TLS connection to the
  resource (T80).
- **Valkey keeps nothing.** After a restart, rate-limit windows start again. While Valkey is
  unreachable, limits fall back to per-process buckets, and an alert fires.
- **Jaeger stores traces in memory.** They are lost when it restarts. Prometheus keeps 15 days
  of data.
- **No Jaeger data source in Grafana.** Grafana 13.4.0's Jaeger plugin calls an API that
  Jaeger 2.23.0 removed, so read traces in Jaeger's UI
  ([observability.md](observability.md#grafana-dashboard)).
- **Pinned images age.** A pinned image keeps its known vulnerabilities until the pin is
  updated, and an update is only as safe as its review. The scans show when that matters, but
  only GitHub runs them on a schedule: a copy of this repository elsewhere needs its own
  (RR-29).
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
