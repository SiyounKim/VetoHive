# ADR-0021: PostgreSQL and Valkey show who they are, or are not used

**Status:** Accepted · **Date:** 2026-12-26

## Context
Everything Honeybee knows goes through its connection to PostgreSQL: what agents asked for, who approved
it, users and their password hashes, encrypted credentials, the audit trail. The connection to Valkey
carries that server's password. In the reference deployment both were plain TCP, on a network that only
Honeybee's own services join. That holds on one host. A pilot often has its database elsewhere: at a cloud
provider, or on another machine, across a network that belongs to somebody else.

Asking for encryption is not enough, and it looks as if it were:

- **Without being told, the PostgreSQL driver takes what it is offered**: encryption if the server has it,
  none if not, from whoever answers.
- **`ssl=require` encrypts, and checks nobody.** Whoever answers at the database's address, because of a
  changed DNS entry for example, gets the sign-in, and then the data.

## Decision
**One setting for each store, with two values** (`HONEYBEE_DATABASE_TLS`, `HONEYBEE_REDIS_TLS`):

| Value | The connection |
|---|---|
| `verify-full`, the default in production | TLS 1.2 or later, and only after the server has shown a certificate that is valid now, is for the name in the URL, and comes from the CA in `HONEYBEE_DATABASE_CA_FILE` or `HONEYBEE_REDIS_CA_FILE` (without such a file, from a public CA) |
| `off` | As before. In production, each start says so in the log |

- **Nothing in between.** There is no value for "encrypted, but not checked", and a URL that tries to say so
  (`ssl=require`, `ssl_cert_reqs=none`) stops the process at its start. So does a URL that contradicts the
  setting: `redis://` with `verify-full`, or a socket file, where the driver has no TLS whatever it is told.
- **A CA file replaces the public CAs**, it does not add to them. A certificate for the right name from any
  other CA that the machine trusts is refused.
- **Before the certificate is checked, eight bytes go out**: the question whether the server has TLS. No
  user name, no password, no query. A server that says no, or that answers with an error in the clear, is
  not used, and its text is not repeated in our logs or errors.
- **All of Honeybee does the same**: both APIs, the background jobs, every `honeybee` command and the
  migrations, which sign in as the owner of all tables.
- **What follows is what follows any failure of a store.** Without a verified database no call is allowed.
  Without a verified Valkey, each process keeps its limits itself, and an alert fires.
- **The certificate's end is watched from here.** Each time a connection is made, the process exports when
  the certificate that it was shown expires, and `HoneybeeStoreCertificateExpiresSoon` fires 30 days ahead.
  Honeybee does not hold that certificate, but it is what stops when it lapses.

**The reference deployment** takes no other connections:

- PostgreSQL refuses everybody who comes over the network without TLS, and its superuser altogether, who can
  only sign in at the socket inside the container. Valkey has no port without TLS.
- `gen-secrets.sh` issues their certificates from a **CA of their own**. Agents and protected resources know
  the other one. So a deployment that exists gets certificates for its stores without a change for its
  agents, and neither CA can vouch for what the other one is for. Both keys are thrown away after use.

### What it is not
- **It does not protect data from whoever runs the database.** They have it. The audit chain and the keys for
  credentials are kept elsewhere for that reason
  ([ADR-0005](0005-tamper-evident-audit-chain.md)).
- **The stores know their clients by a password**, not by a certificate. Over a verified connection it goes to
  the right server only.
- **No list of revoked certificates is asked.** To stop trusting a certificate, change the CA file.
- **Two links are still plain TCP on internal networks**: from the dashboard to the admin API, and to and from
  the telemetry services (RR-35).

### Alternatives considered
- **A third value for encryption without verification**, as an easy first step. It protects from those who only
  listen, and people would stop there.
- **Client certificates instead of passwords.** One more thing to issue, distribute and renew, for a client that
  the network and a password already tell apart. It can be added at the server without a change here, except
  for two more files.
- **A proxy next to each process** (stunnel, a service mesh). Works, with `off` and an address on the same
  machine. But then nothing in Honeybee notices when it is missing.

## Consequences
- **A production deployment without TLS to its stores does not connect after the update**, until it gets TLS or
  is told `off`. In Compose: run `gen-secrets.sh` again, then recreate the containers
  ([deployment.md](../deployment.md#updating-a-deployment)).
- Every new connection costs one handshake. The gateway keeps its connections, so a call seldom pays for it. The
  published latencies were measured with an encrypted connection to PostgreSQL, because the server there offers
  it, and with an unencrypted one to Valkey.
- A test puts a front with a certificate of its choice before the real servers and keeps what clients send
  (`tests/integration/test_store_tls.py`): wrong CA, wrong name, expired, no TLS, an error in the clear. One more
  shows that without the setting the same impostor gets the sign-in.
