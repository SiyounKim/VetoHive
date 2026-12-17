# ADR-0010: TOTP second factor for dashboard sign-in

**Status:** Accepted · **Date:** 2026-12-17

## Context
RR-7 in the [threat model](../threat-model.md): dashboard sign-in was a tenant slug, an e-mail
address and a password, with lockout and throttling (T29). Whoever learns an administrator's
password, through phishing, reuse or malware, can engage the kill switch, approve held
operations, activate policies, issue agent keys or shorten retention windows. The threat
model listed it as a high-priority roadmap item.

The options were TOTP (RFC 6238), WebAuthn/passkeys, and single sign-on through the
customer's identity provider (OIDC, SAML). SSO is the long-term answer for enterprises, but it
needs an identity provider to test against and changes how users are provisioned. WebAuthn
resists phishing, but it needs a browser ceremony, a trusted origin and a dependency to verify
attestations. TOTP works with any authenticator app, needs no third-party service, and fits in
the existing sign-in with the standard library.

## Decision

### The factor
- **TOTP as RFC 6238 specifies it**: HMAC-SHA1, six digits, 30-second steps, implemented
  with the standard library (`honeybee.security.totp`) and tested against the RFC 4226 and
  RFC 6238 vectors. SHA-1 is the algorithm authenticator apps support everywhere; HMAC does
  not depend on SHA-1's collision resistance.
- **Clock drift:** a code for the step before or after the current one is accepted.
- **Each code works once.** The user's last accepted step is stored, and a code for that step
  or an earlier one is refused. A code read over a shoulder, from a log or by a phishing page
  cannot be used again after the user has signed in with it.
- **The secret** is 160 random bits (RFC 4226's recommendation), stored AES-256-GCM encrypted
  with the tenant and user bound in as associated data, so a ciphertext copied to another row
  does not decrypt. A secret that does not decrypt fails the request (500); it never counts as
  a match. It is shown once at set-up, with an `otpauth://` URI and a QR code rendered as SVG on
  the server ([segno](https://pypi.org/project/segno/), BSD-3-Clause, pure Python, no
  dependencies), so the secret is never sent to a third-party QR service.

### Sign-in in two steps, with no session in between
- A correct password for a user with a second factor returns a **challenge**, not a session:
  256 random bits, stored as a SHA-256 hash on the user, valid for five minutes, one at a time.
  No cookie is set, so a stolen password never yields a session with any privilege.
- `POST /v1/auth/login/code` takes the tenant, the challenge and a code. The challenge is
  looked up under the tenant's row-level security, so a challenge from one tenant is unknown in
  another. The user row is locked for the check, so two concurrent submissions cannot both
  succeed. A session starts, and the challenge is cleared, only when the code matches.
- **Wrong codes count toward the same lockout as wrong passwords** (five failures, 15 minutes).
  A correct password does not reset the count, only a correct code does: otherwise someone who
  knows the password could alternate password and code guesses forever without locking the
  account. A lockout also clears the pending challenge.
- A lockout caused by wrong codes raises a **high**-severity `authentication_failure` event
  (a password-only lockout is medium): the password was right, so someone other than the user
  may know it.
- Rate limits: 30 sign-in requests a minute per client address and 10 a minute per challenge,
  besides the existing 10 a minute per account on the password step.

### Turning it on and off
- Set-up is self-service from the dashboard's Account security page. `POST /v1/auth/mfa/setup`
  stores a new secret that does not count until `POST /v1/auth/mfa/enable` checks the
  password and a code from it, so a user cannot lock themselves out with a mistyped secret.
- **Enabling ends the user's other sessions.** Sessions opened with the password alone,
  possibly by someone else, do not survive the switch. The session the user enabled it from
  counts as verified.
- **Turning it off needs the password and a current code**, and raises a medium
  `authentication_weakened` event. Wrong answers count toward the lockout. A wrong code at
  *enable* does not: the user holds the new secret, so it is a typo or a clock that is off, and
  it is rate limited instead.

### The tenant requirement
- An administrator with `tenant:manage` can require a second factor from every user
  (`PUT /v1/admin/tenant/mfa`). Only someone whose own session is verified with one can turn
  it on, so the tenant cannot end up with nobody able to use the admin API. Turning it off
  raises an `authentication_weakened` event.
- **Enforcement is in the API, not the dashboard.** While the requirement holds, a session
  without a verified second factor reaches only `/v1/auth/*`; every other admin route answers
  `403 mfa_required` before its permission is checked. The dashboard follows: it shows only the
  Account security page and a banner until the user turns a factor on.
- A session counts as verified only while the user still has a factor: the flag on the session
  is combined with the user's current state each time the session is resolved, and turning the
  factor off also clears the flag on every session. Users cannot turn their factor off while it
  is required.

### Recovery
- **No recovery codes.** They would be a second long-lived secret per user to store and
  protect, for a small team that can reach an administrator. A user who loses their device
  asks an administrator, who resets the factor (`POST /v1/admin/users/{id}/mfa/reset`,
  `users:manage`): the factor is removed, the user's sessions end, and the user enrols again at
  the next sign-in. Administrators cannot reset their own.
- **Break-glass:** when no administrator can sign in, the operator runs
  `honeybee reset-mfa --tenant-id … --email …` ([deployment.md](../deployment.md)). It uses the
  application role, so row-level security confines it to that tenant, and it is audited as
  `system:cli`.
- Every reset raises a medium `authentication_weakened` event and is audited.

### What is recorded
Audit entries: `auth.login.password` (the password step passed, a code is next),
`auth.login` with `factor: "totp"`, failures with the factor that failed, `auth.mfa.setup`,
`auth.mfa.enable`, `auth.mfa.disable`, `user.mfa.reset` and `tenant.mfa.update`. Codes and
secrets never reach the audit log, events or logs.

## Consequences
- A stolen password alone no longer opens a session for a user with a second factor, and a
  tenant can require one from everyone.
- **TOTP can be phished in real time.** A proxy that relays the password and the code within
  their 30 to 90 seconds gets a session. Each code works once, so the relay must use it before
  the user does. Roadmap: WebAuthn/passkeys, which bind the sign-in to the origin.
- **Guessing codes is slow but not capped.** Someone who knows the password gets five guesses
  per 15 minutes, about 480 a day; with three codes accepted per guess out of a million, about a
  0.14 % chance a day, and a high-severity event after every five wrong codes. NIST SP 800-63B
  asks for at most 100 consecutive failures on an account, which this does not enforce.
  Roadmap: a hard cap that keeps the account locked until an administrator acts.
- **A reset is a social-engineering target.** After a reset the password alone signs in until
  the user enrols again. The administrator must confirm who is asking, out of band.
- **Passwords cannot be changed yet.** The administrator who creates a user chooses the
  password and keeps knowing it. With a second factor that knowledge alone no longer signs in;
  using it would take a reset, which raises an event and ends the user's sessions. Roadmap:
  password change, required at first sign-in.
- A user who loses the device and every administrator's help needs the operator's CLI.
- The server's clock must be within about 30 seconds of real time; the containers use the
  host's clock.
- Single sign-on (OIDC, SAML) remains on the roadmap; a tenant using it would rely on its
  identity provider's MFA.
