# ADR-0022: An agent can prove who it is without a stored secret

**Status:** Accepted · **Date:** 2026-12-26

## Context
Agents signed in with an API key and nothing else. A key is a secret that the agent stores, for months, and
whoever has a copy of it is the agent, from anywhere: a copy from an image, a log, a backup, or from an
agent that was talked into printing its environment. Honeybee notices a key that was revoked or mistyped. It
cannot notice a good copy of a good key (RR-30).

What agents run on can do better:

- **The platform can vouch for them.** Kubernetes gives a pod a token of its own that names its service
  account and is replaced before it expires. Clouds do the same for their machines and functions, SPIRE does
  it anywhere. Nobody has to hand out a secret, and nobody has to remember to replace one.
- **A private key can stay where it is.** Whoever proves that they hold one, in the TLS handshake, does not
  give it away. A log, a prompt or a man in the middle has nothing to copy.

## Decision
**Two more ways to show who an agent is.** They can be combined:

| The agent sends | What is checked | Whoever copies it |
|---|---|---|
| An API key, as before | The secret | is the agent, until somebody notices |
| A workload token: a JWT that the agent's platform has signed | Signature, issuer, audience, times, and that its subject is registered for the agent | is the agent, for the minutes that are left |
| One of these, bound to a client certificate | In addition, that this connection's client holds the certificate's private key | has nothing |

**A tenant says whose tokens it accepts, and who is who:**

- **Only an administrator names an issuer** (`identity:write`). Whoever controls an issuer can be every agent
  that is registered with it. To register a workload takes what it takes to create a key (`keys:write`).
- **One subject is one agent.** `system:serviceaccount:support:refunds`, exactly: no patterns, and the
  database takes no second registration of the same subject.
- **The audience names the tenant**: `honeybee/<tenant>`. A token for one tenant is of no use at another that
  trusts the same cluster, and neither is one that the pod was given for something else, such as the
  cluster's own API.
- **Short-lived means short-lived.** A token whose whole life is longer than the issuer's limit is refused, on
  its first minute too (one hour unless set otherwise, a day at most). So is one that does not say when it
  was issued and when it ends.
- **The key decides how a signature is checked**, not the token: RSA from 2,048 bits, the NIST curves P-256,
  P-384 and P-521, Ed25519. What would sign with a secret that both sides know is never accepted: the
  "secret" would be the key that the issuer publishes.

**The issuer's keys** are read from where it publishes them, or given by the administrator, for a cluster that
the gateway cannot reach. The gateway asks over HTTPS, follows no redirect, and reaches no private address
that the operator has not listed (`HONEYBEE_ISSUER_PRIVATE_HOSTS`). It keeps the keys for ten minutes, asks
again when a token names one that it does not know, at most twice a minute, and goes on for an hour with
those it has while the issuer does not answer. After that nobody can tell whether a token is genuine: the
agent gets `503 identity_unavailable`, nothing is executed, and an alert fires. It never becomes a yes.

**Certificates** are asked for once `HONEYBEE_TLS_CLIENT_CA_FILE` names the CA that they come from. A client
that shows none is let in all the same, because agents that need none use the same port. One whose
certificate does not verify gets no connection. A key or a workload names its certificate by fingerprint, or
by a name in it (`uri:spiffe://…`, `dns:…`), which stays the same when the certificate is renewed. Without
the right one, the answer is 401, and the SOC gets a high event: somebody has a credential, and not what
belongs to it.

**A tenant can say that a key alone is not enough**, for one agent or for all. The keys that are bound to no
certificate then stop working at once. *Amendment (2026-12-30):* so can whoever runs the installation, for every
tenant (`HONEYBEE_STATIC_KEYS_ALLOWED=false`). No administrator can allow it for theirs then.

**What an agent may do does not depend on how it signed in.** Roles, capabilities, grants, scopes, limits,
risk and approvals are the same. The records name the workload (`wl_…`) where they would name the key.

### What it is not
- **It does not tell a compromised agent from a sound one.** Whoever runs code where the agent runs has its
  token and can use its private key. That is what the policy is for.
- **A token that is bound to no certificate can be used by whoever copies it**, until it expires.
- **It is worth what the issuer is worth.** In Kubernetes, whoever may start a pod in a namespace may start
  it as any service account of that namespace.
- **No list of revoked certificates is asked.** Revoke the key or the workload instead: that works at once.
- **Bound credentials do not work behind a proxy that ends TLS**, because the certificate ends there, too. They
  are refused then. No header is believed in its place.

### Alternatives considered
- **Exchanging the token for one of our own** (RFC 8693). One more credential to keep, revoke and lose, to save
  the check of one signature per call.
- **Demanding a certificate from every client.** All agents would have to change on the same day, and those
  whose framework cannot send a certificate would stay outside.
- **Taking the certificate from a header of the proxy** (`X-Forwarded-Client-Cert`). Whoever finds a way around
  the proxy writes into the header whatever they like.
- **A proof of possession in every request** (DPoP, RFC 9449). It works behind any proxy, and needs code in
  every agent. It can be added beside what is here.

## Consequences
- Agents and keys that exist work as before, and nothing is required of anybody until a tenant says so.
- An agent that signs in with tokens depends on its issuer's keys. Those that were read bridge an hour.
- **An installation has one file of client CAs for all its tenants**, and a name in a certificate is worth what
  the CA that wrote it is worth. Where companies that do not trust each other share an installation, bind
  to fingerprints, or put in only CAs that all of them trust with names.
- Registering issuers and workloads is done through the API, like creating agents and keys. The dashboard shows
  them, revokes workloads and switches issuers off.
- Tests sign their own tokens and try what is known to go wrong with them: another key, another algorithm,
  `none`, the public key as a shared secret, another tenant, another issuer's description, too long a life
  (`tests/unit/test_issuers.py`). Certificates are checked on real connections, with `honeybee serve` in a
  process of its own (`tests/integration/test_agent_identity.py`). No real platform has been tried:
  Kubernetes and SPIRE are described in [deployment.md](../deployment.md#agent-identity) from their documents.
