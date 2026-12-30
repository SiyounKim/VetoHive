# Operator dashboard

The dashboard is the console for tenant administrators, SOC analysts and approvers. It reads
and changes state only through the Honeybee admin API (`/v1/auth/*` and `/v1/admin/*`). It has
no database access, no keys and no server-side state of its own. Code: `dashboard/`.

The UI hides controls that the signed-in user lacks the permission for. That keeps the
console honest about what will work. It is not access control: the API checks every
permission on every request, so a hand-crafted request gets the same answer as a click.

## Pages

| Section | Page | What it is for | Permission |
|---|---|---|---|
| Monitor | Overview | Key figures (tool calls, denied, awaiting approval, open incidents, untriaged high and critical events, median gateway overhead), decisions over time, events by severity, top event categories, most denied agents | `metrics:read` |
| | Approvals | Pending requests: the exact operation, the agent's justification (untrusted), what your own records say about it, which questions they confirm and where each came from, risk and manipulation signals, who has approved so far, and the latest calls that carried out the same operation before. Approve or deny. Approving authorizes that one operation; the policy engine checks it again when the agent retries | `approvals:read`, `approvals:decide` |
| | Security events | Filterable findings with evidence, recommended response and triage | `events:read`, `events:write` |
| | Incidents | Events grouped for response, with evidence, a timeline, notes and proposed response actions to approve or reject | `incidents:read`, `incidents:write`, `response:decide` |
| | Tool calls | Every gateway decision with its reasons, risk, redacted arguments, operation hash and related events, what the records said where a decision rests on them, how each showed that it was of now, and what the look right before sending found. A call whose outcome nobody knows says so, with its lookups so far, and is settled here with the resource's records at hand | `tool_calls:read`; `tool_calls:reconcile` to settle |
| Govern | Agents | Status, restricted mode, configuration, API keys, workloads that sign in with tokens of their platform, time-limited grants, recent sessions and calls. Suspend, reactivate, revoke keys, workloads and grants | `agents:read`, `agents:suspend`, `agents:reactivate`, `keys:revoke`, `grants:revoke` |
| | Policies | Versions and their documents. Write a new draft from a version, simulate a request against it (with an assumed record, untrusted content and data the session has read), replay past work against it, activate it | `policies:read`, `policies:write`, `policies:simulate`, `policies:activate`; `tool_calls:read` too for a replay |
| | Integrations | The tools that are decided on with records of other systems: which systems, whether their credentials are stored and for which hosts, the thumbprints of a financial authority's keys, how each shows that its answers are of now, what the last day's lookups came to, and which parts of an older policy have no effect any more. Switch such a tool on or off. Set up customer refunds, step by step | `tools:read`; `policies:simulate` to preview, `tools:write` for credentials, the check and the switch, `tools:write` and `policies:write` to save, and `authorities:write` with a financial authority |
| | Audit log | The hash-chained audit trail, with on-demand chain verification that says in words what it found | `audit:read` |
| Analyze | Usage and cost | Tool calls and LLM tokens per UTC day, estimated LLM cost by agent and by model | `metrics:read` |
| | Detection | Findings by source (detectors and deterministic controls), why tool calls were denied, LLM proxy outcomes, and the share of analyst-labelled findings that were confirmed, with a 95% Wilson interval | `metrics:read` |
| | Shadow evaluation | What the policy would have decided on refunds of the past, from a CSV file that is read in the browser. A form for the file, its columns and your limits; the evaluations that are kept; and for each a report with the verdicts at every stage, the reasons, what the file does not say, two lists to look up, time and money from your own figures, and the exports | `shadow:read`, `shadow:write` |
| Administer | Users | Create users with a temporary password, change roles, enter the name that user tokens have for a person (so that nobody approves their own request), disable or enable accounts, reset a forgotten password, see who has a second factor and reset a lost one, see who comes through the identity provider and disconnect an account | `users:manage` |
| | Tenant | Organization details, the tenant-wide kill switch, the two-factor requirement, how agents may sign in (whether an API key alone is enough, unless whoever runs the installation has decided that already; whose tokens are accepted; switching an issuer off), who signs people in (single sign-on, and whether passwords are still accepted), and how long each kind of record is kept (retention windows) | `metrics:read`, `tenant:kill_switch`, `tenant:manage`; `agents:read` to see the issuers and `identity:write` to switch them; `users:manage` to see the identity provider and `identity:write` to change it; `audit:read` to see the retention windows |
| | Account security | Change the user's own password; turn their second factor on (QR code or key, then the password and a code) or off; connect the account with the user's identity at the provider | any signed-in user |

While the kill switch is engaged, every page shows a banner with the reason.

**Approval by several people.** Where the policy asks for more than one person, the card says how many
have approved and who they are. After approving, a person sees no second button: the API counts each
person once ([ADR-0017](adr/0017-approval-by-several-people.md)).

**Setting up customer refunds** ([integrations.md](integrations.md#setting-it-up)). The page follows the
order in which things can go wrong: choose the systems and settings, look at the preview, store the
credentials that the preview names, try one real case, replay past cases, save. The forms are built from the
schemas that the API sends, so a new provider needs no change here. Each step works on the choices of the
last preview: a change of a setting closes the later steps until there is a new one. A credential goes only
to the hosts that the preview names for it, and is gone from the page once it is stored. Saving leaves the
tool switched off and the policy a draft.

**Replaying past work.** The page of a policy version takes the calls on record of some days, or a file of
past cases, and shows what this version would have allowed, held and refused, next to what happened. What
contradicts a person's decision of the time comes first. What was left out is counted with the reason. A
file is read in the browser and sent for this one answer; nobody stores it.

**Evaluating past refunds** ([shadow-mode.md](shadow-mode.md)). The browser reads the file, sends the columns that
somebody has picked, and puts numbers in the place of names. Before it sends anything, the page shows exactly what that
will be. In an organization that only evaluates, the console has this page, the users, the audit log, the tenant settings and
nothing else, and a line at the top says so.

**Settling a call of unknown outcome.** The page of such a call asks for what the resource's own
records say: it ran, or it had no effect. A note is required, and the entry goes into the audit log.
Recording "had no effect" lets agents send the operation again, so the API refuses it for the first
minutes, while a delayed request could still arrive ([ADR-0014](adr/0014-unknown-outcomes-are-reconciled.md)).
Recording a wrong outcome is threat T95 in the [threat model](threat-model.md).

**First sign-in.** A user signs in with the temporary password an administrator gave them and sees
only Account security, with a banner, until they have chosen their own. The API refuses every admin
route to such a session (`403 password_change_required`), so here too the dashboard's hold is a
convenience ([ADR-0012](adr/0012-temporary-passwords.md)). When a session that is already open starts
to be held back, for example because an administrator has just required a second factor, the first
refused request takes the user to the same page.

**Two-factor sign-in.** For a user with a second factor, sign-in asks for the code from the
authenticator app after the password. While the tenant requires a second factor, a user
without one sees only Account security, with a banner, until they turn one on; the API refuses
every other admin route to such a session (`403 mfa_required`), so the dashboard's hold is a
convenience, not the control ([ADR-0010](adr/0010-totp-second-factor.md)).

**Single sign-on.** The user enters the organization and chooses "Use single sign-on". The browser goes to the
organization's identity provider and comes back with the session, on the page that the user wanted to see. If
the user still has to enter a code of their own, the sign-in page asks for it. If it did not work, the page
says why, and what to do. The answers, the checks and the wording of the addresses are the API's
([api.md](api.md#single-sign-on), [ADR-0023](adr/0023-people-sign-in-at-their-company.md)).

## Architecture

```mermaid
flowchart LR
  B["Browser"] -->|"pages, /v1/auth/*, /v1/admin/*"| D["Dashboard<br/>Next.js standalone server"]
  D -->|"/v1/auth/*, /v1/admin/* only"| A["Honeybee admin API<br/>honeybee serve --surface admin"]
  D -. "404 from the dashboard itself" .-x G["/v1/gateway, /v1/llm, /v1/mcp"]
```

- **Next.js App Router, rendered on demand.** Each page is a client component that fetches from
  the API through the dashboard's own origin. The server process holds no session data.
- **`src/proxy.ts`** runs before every request.
  - It forwards only `/v1/auth/*` and `/v1/admin/*` to `HONEYBEE_API_URL`. Any other `/v1/` path
    gets a 404 from the dashboard, so the agent gateway, the LLM proxy and the MCP endpoint
    cannot be reached through the dashboard origin.
  - Paths that contain encoded slashes, backslashes, dots or NUL bytes are refused before
    forwarding.
  - The target origin is fixed configuration. Only the path and the query come from the request.
  - It sets a Content-Security-Policy with a fresh nonce on every page request.
- **The session cookie stays first-party.** The API sets it with these attributes:
  - `HttpOnly` and `SameSite=Strict`;
  - `Secure` when `HONEYBEE_COOKIE_SECURE=true` (production mode refuses to start without it). Its name
    then begins with `__Host-`: browsers take such a cookie from this very host only, so whoever controls
    another name of your domain cannot put people into a session of theirs;
  - a 12-hour absolute limit and a 30-minute idle limit.

  Because the browser only ever talks to the dashboard origin, no CORS is involved.
- **Client-address headers.** Next passes request headers through a rewrite unchanged. So
  `X-Forwarded-For`, `Forwarded` and `X-Real-IP` are whatever the browser sent, unless a proxy
  you trust overwrote them. The dashboard drops them unless `DASHBOARD_TRUST_PROXY_HEADERS=true`.
  Without this, a script could pick a new address for every login attempt and escape the API's
  per-IP throttle.

## Security model

| Concern | What the dashboard does |
|---|---|
| Cross-site scripting | React renders all data as text. ESLint fails the build on `dangerouslySetInnerHTML`, `innerHTML`, `outerHTML`, `eval` and `new Function`. The CSP is `script-src 'self' 'nonce-…' 'strict-dynamic'` and `style-src 'self' 'nonce-…'`, with no `unsafe-inline`. `unsafe-eval` is allowed only in `next dev`. The end-to-end suite fails on any CSP violation, page error or console error |
| Untrusted text | Agent justifications, tool arguments, evidence and documents are shown in a dashed *untrusted* frame. They are never turned into links |
| Invisible characters | Bidi overrides (Trojan Source), zero-width characters, tag characters (ASCII smuggling), variation selectors and C0/C1 controls are shown as visible `⟨U+…⟩` markers, with a count. Untrusted blocks are laid out left-to-right and bidi-isolated |
| Approver manipulation | The approval header shows the risk level and the number of manipulation signals the detectors found in the justification, so pressure ("CEO says skip review") is flagged next to the request |
| Temporary passwords | A new user's password can be generated: 20 random characters (99 bits) from the browser's cryptographic generator, without look-alikes. It is readable while the administrator sets it and once afterwards, because they have to pass it on, and it is kept only in the page's memory. Fields for one's own password are masked and marked for password managers |
| Second factor | The secret is shown once, as a QR code drawn on the server (an SVG data URI, allowed by `img-src data:`) and as a key, and kept only in the page's memory. The sign-in challenge is held in memory too, never stored. Codes are typed with `autocomplete="one-time-code"` |
| Single sign-on | What belongs to a sign-in is in a sealed, HttpOnly cookie, which no script reads. If a code is still needed, its challenge comes after the `#` of the address, which browsers do not send to servers, and the page removes it from the address at once. What went wrong is one word in the address, shown only if it is one that the page knows |
| CSRF | State-changing requests carry `X-CSRF-Token`. The token comes from `/v1/auth/me` and is held in memory only, never in storage or cookies. The cookie is `SameSite=Strict` |
| Open redirect | The `next` parameter on the sign-in page accepts same-origin paths only. Absolute URLs, `//host`, backslashes, control characters, `/login` and `/v1/…` all fall back to `/` |
| Clickjacking | `frame-ancestors 'none'` and `X-Frame-Options: DENY` |
| Caching | Pages and API responses are `Cache-Control: no-store`, and `fetch` uses `cache: "no-store"`. Shared or back-button caches keep no security data |
| Other headers | `nosniff`, `Referrer-Policy: no-referrer`, COOP and CORP `same-origin`, a restrictive `Permissions-Policy`, and HSTS when `DASHBOARD_TLS=true`. `X-Powered-By` is off |
| Path tricks | API paths are built with `apiPath`, which encodes each value as exactly one segment, and `withQuery` refuses anything outside the admin and auth APIs |
| Failure | A 401 sends the user to sign-in, keeping the current page as a same-origin `next` (except the sign-in calls themselves, where a 401 is a wrong password or code). Errors show the API's message and request id, never a stack trace |

## Running it

Requirements: Node.js 22.12 or later, and a running Honeybee API (see
[demo-scenario.md](demo-scenario.md) for a seeded local setup).

Install the exact versions from the lockfile:

```bash
cd dashboard && npm ci
```

For development, with hot reload. `next dev` relaxes the CSP for React's dev tooling:

```bash
HONEYBEE_API_URL=http://127.0.0.1:8000 npm run dev
```

Production build. It produces `.next/standalone/` and copies the static assets next to its
`server.js`:

```bash
npm run build
```

Start the production server:

```bash
HONEYBEE_API_URL=http://127.0.0.1:8000 PORT=3000 HOSTNAME=127.0.0.1 npm start
```

Then open http://127.0.0.1:3000 and sign in with a tenant user (tenant slug, e-mail and password,
and a code if the user has a second factor).

| Variable | Default | Meaning |
|---|---|---|
| `HONEYBEE_API_URL` | `http://127.0.0.1:8000` | Admin API origin. Read per request, so one build can serve any environment |
| `PORT`, `HOSTNAME` | `3000`, `0.0.0.0` | Listen address of the standalone server. Bind to `127.0.0.1` behind a local reverse proxy |
| `DASHBOARD_TLS` | unset | `true` adds HSTS and `upgrade-insecure-requests`. Set it when users reach the dashboard over HTTPS |
| `DASHBOARD_TRUST_PROXY_HEADERS` | unset | `true` forwards `X-Forwarded-For`, `Forwarded` and `X-Real-IP` to the API. Set it only behind a proxy that overwrites them |
| `NEXT_TELEMETRY_DISABLED` | unset | `1` turns off Next.js telemetry |

### Deployment notes

- Put a TLS-terminating reverse proxy in front of the dashboard. Have it **overwrite**
  `X-Forwarded-For` with the client address rather than append to it. Then set
  `DASHBOARD_TRUST_PROXY_HEADERS=true` on the dashboard and `HONEYBEE_TRUSTED_PROXY_COUNT=1` on the
  API, so the API's per-IP sign-in throttle sees real client addresses.
- Without such a proxy, every sign-in reaches the API from the dashboard's own address. They
  then share one per-IP bucket (30 attempts a minute), which an attacker can exhaust to block
  sign-ins for everyone. Per-account lockout still applies. See RR-22 in the
  [threat model](threat-model.md).
- Run the admin surface separately from the agent gateway (`honeybee serve --surface admin`)
  and let only the dashboard reach it.
- The dashboard needs no secrets. Session security rests on the API's cookie settings. Run the
  API with `HONEYBEE_ENV=production`, which refuses to start unless `HONEYBEE_COOKIE_SECURE=true`.

## Tests

All from `dashboard/`:

| Check | Command | What it covers |
|---|---|---|
| Types | `npm run typecheck` | TypeScript strict |
| Lint | `npm run lint` | Next.js rules, plus the raw-HTML and `eval` bans; zero warnings allowed |
| Unit | `npm test` | Vitest: proxy allowlist, header dropping, CSP, redirect sanitizer, invisible-character reveal, API client, chart scales, Wilson interval, formatting, two-factor helpers, forms built from a schema, files of past cases, the wording of a replay |
| End to end | `npm run e2e` | Playwright with axe-core against a running, seeded stack (below) |

The end-to-end suite needs the API, the demo services and a production build of the dashboard,
all running. It also needs a tenant seeded by `python -m honeybee_demo seed` and run through
the scenario once, so that the detail pages have an incident, approvals and events to open.
`SMOKE_E2E=1 deploy/smoke-test.sh` does all of this against the Compose stack, and CI runs it
on every push ([deployment.md](deployment.md#smoke-test-recovery-test-and-ci)). The suite reads:

| Variable | Meaning |
|---|---|
| `E2E_BASE_URL` | Dashboard URL (default `http://127.0.0.1:3000`) |
| `E2E_API_URL` | Gateway URL, used to act as an agent (default `https://127.0.0.1:8000`). Node must trust the gateway's CA: set `NODE_EXTRA_CA_CERTS=deploy/secrets/tls_ca.crt` |
| `E2E_TENANT`, `E2E_ADMIN_EMAIL` | Tenant slug and the tenant admin's e-mail |
| `E2E_ADMIN_PASSWORD_FILE` | File holding the admin password |
| `E2E_CREDENTIALS_FILE` | The seed's credentials file (agent keys, delegation secret) |

It checks:

- every page, in light and dark mode, with axe (WCAG 2.2 A and AA, serious and critical
  findings fail the run), and no CSP violation or console error on any of them;
- a hostile justification that contains markup, a script tag, a bidi override and a zero-width
  space is shown as inert text;
- approve, deny and triage flows;
- a mail whose answer is lost: the call shows as unknown, "it did not run" is refused while the
  request could still arrive, and an operator settles it with a note;
- customer refunds are set up on the stand-ins of a payment provider and a support desk: a missing approver
  is asked for, the preview's answers, a credential, a check with a real case, a replay of a file, saving as a
  draft, and a replay of calls on record; an approval shows what the records confirm; a refund that ran shows what
  it rested on and that nothing had changed right before it was sent;
- suspending an agent cuts it off at the gateway (`403 agent_suspended`, including tool
  listing) and reactivating it restores access;
- audit chain verification, the kill switch banner, the sign-in page's headers and error
  wording, and the post-login redirect;
- single sign-on, with a provider played by the test: what the sign-in page says to each outcome, a code that is
  still needed, a set-up in the form with an answer that refuses it, connecting an account;
- two-factor sign-in, end to end: a new user turns it on from the QR code's key, signs in with
  a code (a wrong code is refused), and an administrator's reset signs them out;
- a first sign-in, end to end: an administrator creates a user with a generated password, the user
  can do nothing before replacing it, a common password is refused, and a reset signs the user out
  and starts over.

The kill-switch test runs last because it cancels pending approvals.

## Charts and accessibility

- **Hand-built SVG, no chart library.** Bars are at most 24 px wide with a rounded 4 px data end
  and 2 px gaps. Gridlines and axes are recessive. Every chart has a hover and focus tooltip, a
  legend when it shows two or more series, and a "Show table" view with the same numbers.
- **Fixed colour assignment.** Allowed is slot 1 (blue), denied slot 2 (orange), needs approval
  slot 3 (aqua), in every chart. Dark mode uses its own steps rather than an automatic
  inversion.
  - The palettes pass the dataviz validator's lightness, chroma, colour-vision-deficiency and
    normal-vision checks: worst adjacent pair ΔE 12.6 (deutan) in light mode and 12.8 in dark.
  - In light mode, orange and aqua are below 3:1 against white (2.88 and 2.54). Legends, direct
    labels and the table view carry that information, so colour is never the only cue.
- **Status colours** (critical, high, medium, low, info) are reserved for severity. They always
  come with an icon and a text label.
- **Texture toggle.** The header has a texture toggle for colour-vision deficiency. Textures
  switch on automatically in print and in forced-colours mode.
- **Keyboard and screen readers.**
  - Skip link to the main content.
  - Visible focus rings.
  - Scrollable tables and code blocks become focusable regions only when they overflow.
  - Bar values are announced with their share of the total.
  - Status badges carry text, not just colour.
  - Links in body text are underlined.
- **Times are UTC**, shown with a "UTC" suffix so analysts in different time zones read the
  same clock.

## Dependencies

Versions are pinned exactly in `package.json` and the lockfile. Runtime dependencies are
`next` 16.5.3, `react` and `react-dom` 19.3.1, all MIT. Development tools include:

- TypeScript 6.0.3 and Playwright 1.66.1, both Apache-2.0;
- `@axe-core/playwright` 4.14.1, MPL-2.0, used only in tests and not distributed;
- Tailwind CSS 4.3.5, Vitest 5.1.2 and ESLint 10.17.0, all MIT.

ESLint 10 arrived through Dependabot. Three plugins that `eslint-config-next` 16.5.3 bundles
(`eslint-plugin-import`, `eslint-plugin-jsx-a11y` and `eslint-plugin-react`) still declare peer
ranges that end at ESLint 9, so `npm ci` warns and overrides them. The rules the dashboard relies
on still fire: `tests/unit/lint-rules.test.ts` lints a sample containing every forbidden construct
and fails if any rule stays silent. ESLint runs only on developer machines and in CI, against this
repository's own code, and is not part of the built server.

## Known limitations

- No WebAuthn and no recovery codes (RR-7). Sign-in is through the organization's identity provider, or with
  tenant slug, e-mail and password, with lockout and throttling, then a TOTP code where the user has one.
- No reset link for a forgotten password: Honeybee sends no e-mail, so an administrator sets a
  temporary one.
- English only. Times are shown in UTC only.
- The UI polls every 15–30 seconds, pausing while the tab is hidden. It does not stream.
- Without a trusted reverse proxy, all sign-ins share one per-IP throttle bucket (RR-22).
- Policy drafts are edited as raw JSON, with no structured editor. The API validates them on save
  and again on activation.
- These have no screens yet and use the admin API directly: agent registration, connectors, the
  tool registry, webhooks, response rules and deception assets. A ready-made workflow registers its own
  tool, but giving an agent role the right to use it is an edit of the policy.
- A set-up that is in use is changed by going through the steps again. The form starts from a starting
  point, not from the choices that were saved.
- The end-to-end suite needs a running, seeded stack. CI provides one with Docker Compose.
