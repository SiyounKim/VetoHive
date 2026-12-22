# ADR-0012: A password that someone else chose is temporary

**Status:** Accepted · **Date:** 2026-12-22

## Context
RR-7 in the [threat model](../threat-model.md): the administrator who created a dashboard user chose
the password, and nobody could change it. So:

- the audit log's "user X approved this" could also mean whoever created X's account, which
  undermines the separation of duties between the person who manages users and the people who
  approve operations;
- a password that leaked or was forgotten could only be replaced with a new account;
- the Users page said that common and weak passwords were refused, but only the length and the
  number of different characters were checked. `password1234` was accepted.

A new user's first credential has to get to them somehow. The options were a link sent by e-mail,
single sign-on, or a password that is handed over and has to be replaced. Honeybee sends no
e-mail, and a mail service would be one more system to run and to trust with sign-in links. Single
sign-on remains the long-term answer ([roadmap](../roadmap.md)).

## Decision

### Until its owner has replaced it, a handed-over password opens nothing else
- A password set by an administrator (a new user, a reset) or from the command line is marked
  temporary (`users.password_change_required`) and stops working after
  `HONEYBEE_TEMPORARY_PASSWORD_HOURS`, seven days by default.
- **Enforcement is in the API, not the dashboard.** A session opened with a temporary password
  reaches only `/v1/auth/*`. Every admin route answers `403 password_change_required`, before the
  second-factor requirement and the permission are looked at. The dashboard follows: it shows only
  the Account security page.
- After it has expired, the right password gets `401 password_expired`, which tells the user to ask
  for a new one. It gives nothing away, because nobody can use that password any more. It is
  audited and does not count toward the lockout.
- **`create-tenant` treats the first administrator's password the same way**, unless
  `--no-password-change` says that the administrator chose it. That is for scripted set-ups and for
  an operator who is also the administrator.
- **It fails closed.** The column defaults to true, for a row that some later code adds without a
  word on it, and for every user that exists when the migration runs: whoever created them knows
  their password. Those do not expire, so the update locks nobody out.

### Changing one's own password
- `POST /v1/auth/password` takes the current password and the new one. A wrong current password
  counts toward the lockout, so a hijacked session cannot be used to guess it.
- It ends the user's other sessions, and any sign-in that has passed the password step and waits for
  a code. Whoever else knew the old password is out.

### A forgotten password
- `POST /v1/admin/users/{id}/password/reset` (`users:manage`) sets another temporary password, ends
  the user's sessions and lifts a lockout. Administrators cannot reset their own.
- **A second factor stays on.** For a user who has one, a password reset alone does not hand over
  the account.
- **Break-glass:** when no administrator can sign in, the operator runs `honeybee reset-password`
  ([deployment.md](../deployment.md#lost-passwords-and-second-factors)). It uses the application
  role, so row-level security confines it to that tenant.
- Both raise a medium `authentication_weakened` event and are audited.

### What a new password needs
- At least 12 characters, at least six of them different, and a score of 3 or 4 from
  [zxcvbn](https://pypi.org/project/zxcvbn/): an estimated 10^8 guesses or more. zxcvbn knows common
  passwords, English words, names, dates, keyboard rows and the usual substitutions. The user's name
  and e-mail address count as words that someone guessing would try first.
- **It works offline.** A breached-password service was ruled out: even the kind that receives only
  the start of a hash tells a third party that someone is choosing a password.
- **No rules on character types, and no change every few months**, in line with NIST SP 800-63B. Both
  push people toward predictable passwords.
- **The estimate looks at the first 32 characters.** Its running time grows with the length, and a
  password written for the purpose takes it seconds: 1.6 to 2.3 s were measured at 72 characters,
  0.35 s at 32. It runs in a thread, one estimate at a time.
- **Only new passwords are checked.** Sign-in, which also brings old hashes up to today's Argon2id
  parameters, accepts the password it has always accepted.

### What is recorded
Audit entries: `auth.password.change` (with whether the old one was temporary and how many sessions
ended), its failures, `user.password.reset`, and `auth.login` with `reason: password_expired`.
Passwords never reach the audit log, events or logs.

## Consequences
- After the first sign-in only the user knows the password, so an entry under their name points to
  them, as far as a password can show that. A second factor shows it better.
- **Whoever uses the temporary password first gets the account**: the administrator who set it, or
  someone who read the message it travelled in. The user notices, because their password no longer
  works, and the audit log shows the address of each sign-in. The expiry limits how long a forgotten
  message is worth finding.
- **An administrator can still take over an account** by resetting its password, and its second
  factor if it has one. Neither can happen quietly: the user is signed out, and each reset raises an
  event and an audit entry. This matters most for approvers, so a rule that asks for two approvers
  is only as strong as the separation between the people who manage users and those who approve.
- **Every user has to choose a new password** at their next request after the update.
- **12 characters are fewer than the 15 that NIST SP 800-63B-4 asks for** where a password is the
  only factor. It allows shorter ones as part of two. A tenant that follows it should require the
  second factor ([ADR-0010](0010-totp-second-factor.md)).
- **An estimate is not a breach check.** A strong-looking password that leaked from another site is
  accepted. zxcvbn's word lists are English, so it overrates words from other languages.
- One more dependency in the API image: zxcvbn 4.5.0 (MIT, pure Python, no dependencies of its own).
  Its word lists take 14 MB, loaded the first time a process checks a password, which the agent
  gateway never does.
