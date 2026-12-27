# ADR-0023: People can sign in at their company's identity provider

**Status:** Accepted · **Date:** 2026-12-26

## Context
The console's users approve refunds, change policies and stop agents. Until C3 each of them had one more
password, kept here (RR-7). For a company that has an identity provider, that means:

- **Somebody who leaves keeps their account** until an administrator thinks of Honeybee as well.
- **Its rules for signing in do not apply here**: its second factor, its managed devices, its limits by place.
- **Roles are given twice**, once in its directory and once here.

OpenID Connect is what the usual providers have in common. A sign-in through a third party has mistakes of its
own, though, and they are well known: an answer handed in by somebody else, a token that was made for another
application, an e-mail address taken for a person.

## Decision
**The provider's sign-in takes the place of the password, and of nothing else.** Who may use the console, and
what they may do there, is decided here. Each tenant names one provider, and only an administrator can
(`identity:write`), because whoever controls it can be every user that is connected with it.

**The way there and back** is the authorization code flow with everything that protects it:

| What could go wrong | What prevents it |
|---|---|
| Somebody is sent a link that signs them in as somebody else | What belongs to one sign-in (`state`, `nonce`, the PKCE secret, the tenant, the page to go on to) is sealed into a cookie of the browser that began it. An answer in any other browser counts for nothing. So nobody fills the database by beginning sign-ins, either |
| A code is stolen on its way | PKCE with S256, and the client's secret |
| A stolen code is slipped into another sign-in | The ID token has to carry the nonce of the very sign-in |
| A token that was made for another application, or by another issuer | Audience, authorized party and issuer, to the letter. The signature is checked as for agents' tokens ([ADR-0022](0022-agents-prove-who-they-are.md)): the key decides how, never the token |
| An answer for one tenant is handed in at another | Every tenant has a callback address of its own, and the cookie names the tenant |
| The address to go on to leads to another site | Only a page of the console is accepted |
| The API is made to ask internal addresses | HTTPS only, no redirects, and no private address that the operator has not listed (`HONEYBEE_ISSUER_PRIVATE_HOSTS`) |

**Who somebody is: the issuer and the subject of the token.** A provider gives a subject to nobody else. An
e-mail address is given to other people, changes, and can be what a user has typed in. There are three ways
to connect an account with a subject:

1. **The user does it**, signed in, with their password.
2. **At the first sign-in**, if the provider says that it has verified the address (`email_verified`) and the
   tenant has named its domain. This happens once. If the address belongs to an account that is already
   connected with somebody, the sign-in is refused: the address has a new owner, and the account has not.
3. **A new account**, if the tenant wants that and the token brings a role.

**Roles can come from a claim** (`groups`, `roles`), by a mapping that the administrator writes. They are then
set at every sign-in, and not here. Somebody whose claim brings none does not get in, and loses the roles
that they had. One exception: the last administrator does not lose the role this way. That sign-in is
refused instead, and nothing changes, because a mistake in the mapping would otherwise leave nobody who can
correct it.

**The second factor** is the provider's if its token says so (`amr` contains `mfa`), or if the administrator
declares that it asks everybody. If neither, Honeybee asks for the user's own. Where the tenant requires a
second factor and there is none, the sign-in ends.

**A tenant can refuse passwords.** Then the provider is the only way in: sessions that began with a password
end, and so does everything that would hand one out. Only somebody who has come through the provider
themselves can switch this on, which shows that it works. If the provider fails, the operator lets passwords
in again (`honeybee allow-passwords`), and the SOC sees an event.

**A session is good for as long as its way in is open.** Every request checks it. When the provider is switched
off or replaced, or the account disconnected, the session ends with the next request.

**A provider is tried before it is saved**: its description, its keys, PKCE, and with a made-up code whether it
takes the client's id and secret. What an administrator mistypes shows then, and not when somebody wants to
sign in.

### What it is not
- **It does not end sessions when somebody leaves.** Honeybee hears of a user when they sign in, and not
  between. Somebody who is disabled at the provider keeps the session that they have, for 12 hours at most
  and half an hour without activity. Disable them here as well if that matters. There is no provisioning
  (SCIM) and no logout that starts at the provider.
- **It does not make a weak provider strong.** Whoever can put themselves into the group that brings `admin` is
  an administrator here.
- **No SAML.** The usual providers offer both.
- **One provider per tenant.** A company that has several connects them behind one.

### Alternatives considered
- **A proxy in front of the console** (for example oauth2-proxy). It says who somebody is in a header, and
  whoever finds a way around the proxy writes that header. The API would also know nothing of the way in, so
  it could neither refuse passwords nor count a second factor.
- **A library for the whole flow** (Authlib). PyJWT and httpx are already here, and checked. What is left is
  short, and the part that goes wrong in practice, whose account it is, no library decides.
- **Matching accounts by e-mail address at every sign-in.** The simplest, and how accounts are taken over at
  providers that let users enter an address themselves. Microsoft's documents say of Entra ID that the claim
  must never be used for this.
- **Keeping the state of a sign-in in the database.** Everybody can begin a sign-in, so everybody could write
  there.

## Consequences
- Nothing changes for a tenant that names no provider. The operator has to say where the console is
  (`HONEYBEE_CONSOLE_URL`): it is never taken from what a request says.
- A user can have no password. Such an account can only be opened through the provider, or after an
  administrator has given it one.
- The console's session cookie stays `SameSite=Strict`. The cookie of a sign-in in progress has to be `Lax`,
  because the browser comes back from another site. It is good for ten minutes, and for nothing else.
- In production, both cookies have names that begin with `__Host-`, so that no other name of the domain can
  set them. The session's got its new name with this decision: whoever is signed in during the update
  signs in once more.
- Tests run every row of the table above against a provider of their own that is as strict as a real one
  should be (`tests/integration/test_sso.py`).
