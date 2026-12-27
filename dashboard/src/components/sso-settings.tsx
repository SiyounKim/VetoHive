"use client";

import { useState, type FormEvent } from "react";
import { useAuth } from "@/components/auth";
import { StatusBadge } from "@/components/badges";
import { ConfirmDialog } from "@/components/dialog";
import { Button, Card, ErrorBanner, Field, Input, KeyValues, Mono, Textarea } from "@/components/ui";
import { api, ApiError } from "@/lib/api";
import { fmtCount } from "@/lib/format";
import { advice, asLines, LineError, parseClaims, parseRoles, words } from "@/lib/sso";
import type { SsoProvider, SsoSettings } from "@/lib/types";
import { useApi } from "@/lib/use-api";

function Check({ label, hint, checked, onChange }: { label: string; hint: string; checked: boolean; onChange: (on: boolean) => void }) {
  return (
    <label className="flex items-start gap-2 text-sm">
      <input type="checkbox" className="mt-1" checked={checked} onChange={(e) => onChange(e.target.checked)} />
      <span>
        <span className="font-medium text-ink">{label}</span>
        <span className="block text-xs text-ink-2">{hint}</span>
      </span>
    </label>
  );
}

function SetUp({ settings, onSaved, onCancel }: { settings: SsoSettings; onSaved: (s: SsoSettings) => void; onCancel: () => void }) {
  const now = settings.provider;
  const [name, setName] = useState(now?.name ?? "");
  const [issuer, setIssuer] = useState(now?.issuer ?? "");
  const [clientId, setClientId] = useState(now?.client_id ?? "");
  const [secret, setSecret] = useState("");
  const [domains, setDomains] = useState(now?.email_domains.join(", ") ?? "");
  const [scopes, setScopes] = useState(now?.scopes.join(" ") ?? "");
  const [claims, setClaims] = useState(asLines(now?.required_claims ?? {}));
  const [roleClaim, setRoleClaim] = useState(now?.role_claim ?? "");
  const [roles, setRoles] = useState(asLines(now?.roles ?? {}));
  const [createUsers, setCreateUsers] = useState(now?.create_users ?? false);
  const [asksFactor, setAsksFactor] = useState(now?.asks_second_factor ?? false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const same = now !== null && now.issuer === issuer.trim() && now.client_id === clientId.trim();

  async function save(event: FormEvent) {
    event.preventDefault();
    setError(null);
    let body: Record<string, unknown>;
    try {
      body = {
        name: name.trim(),
        issuer: issuer.trim(),
        client_id: clientId.trim(),
        ...(secret ? { client_secret: secret } : {}),
        enabled: now?.enabled ?? true,
        email_domains: words(domains),
        scopes: words(scopes),
        required_claims: parseClaims(claims),
        role_claim: roleClaim.trim() || null,
        roles: parseRoles(roles),
        create_users: createUsers,
        asks_second_factor: asksFactor,
      };
    } catch (err) {
      setError(err instanceof LineError ? new ApiError(0, "invalid_input", err.message) : err);
      return;
    }
    setBusy(true);
    try {
      onSaved(await api.put<SsoSettings>("/v1/admin/sso", body));
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={save} className="flex flex-col gap-4" aria-label="Identity provider">
      <p className="text-sm text-ink-2">
        Register Honeybee at your identity provider as a web application with this redirect address, and enter what it gives you.
      </p>
      <div className="text-sm">
        <Mono>{settings.redirect_uri}</Mono>
      </div>
      <div className="grid gap-4 md:grid-cols-2">
        <Field label="Name" hint="For the people here, for example Acme SSO.">
          <Input required maxLength={100} value={name} onChange={(e) => setName(e.target.value)} autoComplete="off" />
        </Field>
        <Field label="Issuer" hint="The address before /.well-known/openid-configuration.">
          <Input required type="url" maxLength={512} value={issuer} onChange={(e) => setIssuer(e.target.value)} autoComplete="off" spellCheck={false} />
        </Field>
        <Field label="Client ID">
          <Input required maxLength={512} value={clientId} onChange={(e) => setClientId(e.target.value)} autoComplete="off" spellCheck={false} />
        </Field>
        <Field label="Client secret" hint={same ? "Leave it empty to keep the one that is stored. It is never shown." : "Stored encrypted, and never shown again."}>
          <Input required={!same} type="password" maxLength={1024} value={secret} onChange={(e) => setSecret(e.target.value)} autoComplete="new-password" />
        </Field>
        <Field
          label="Domains of your e-mail addresses (optional)"
          hint="A user whose address in one of these is verified by the provider is connected at their first sign-in. Everybody else connects their account themselves."
        >
          <Input value={domains} onChange={(e) => setDomains(e.target.value)} placeholder="example.com, example.org" autoComplete="off" spellCheck={false} />
        </Field>
        <Field label="Further scopes (optional)" hint="Asked for besides openid, email and profile, for example groups.">
          <Input value={scopes} onChange={(e) => setScopes(e.target.value)} autoComplete="off" spellCheck={false} />
        </Field>
        <Field label="Claim with the roles (optional)" hint="For example groups or roles. Without it, roles are given here, under Users.">
          <Input maxLength={200} value={roleClaim} onChange={(e) => setRoleClaim(e.target.value)} autoComplete="off" spellCheck={false} />
        </Field>
        <Field label="Required claims (optional)" hint="One on each line: name = value. Google needs hd = your domain.">
          <Textarea rows={2} value={claims} onChange={(e) => setClaims(e.target.value)} spellCheck={false} />
        </Field>
        <Field label="Roles for its values" className="md:col-span-2" hint="One value on each line: secops = security_analyst, approver. Somebody whose values are not named here gets no role, and does not get in.">
          <Textarea rows={4} value={roles} onChange={(e) => setRoles(e.target.value)} spellCheck={false} disabled={!roleClaim.trim()} />
        </Field>
      </div>
      <Check
        label="Create an account at the first sign-in"
        hint="For everybody whom the claim gives a role. Otherwise an administrator adds each user first."
        checked={createUsers}
        onChange={setCreateUsers}
      />
      <Check
        label="The provider asks everybody for a second factor"
        hint="Honeybee takes your word for it. Leave it off if its tokens say so themselves (amr contains mfa)."
        checked={asksFactor}
        onChange={setAsksFactor}
      />
      <ErrorBanner error={error} title="Not saved" />
      <div className="flex gap-2">
        <Button type="submit" variant="primary" disabled={busy}>
          {busy ? "Asking the provider…" : "Check and save"}
        </Button>
        <Button onClick={onCancel} disabled={busy}>
          Cancel
        </Button>
      </div>
    </form>
  );
}

function Shown({ settings, provider }: { settings: SsoSettings; provider: SsoProvider }) {
  const groups = Object.entries(provider.roles);
  const notes = advice(provider);
  return (
    <>
      <KeyValues
        items={[
          ["Provider", provider.name],
          ["Issuer", <Mono key="i">{provider.issuer}</Mono>],
          ["Client ID", <Mono key="c">{provider.client_id}</Mono>],
          ["Redirect address", settings.redirect_uri ? <Mono key="r">{settings.redirect_uri}</Mono> : "The operator has not set HONEYBEE_CONSOLE_URL"],
          ["Connected by address in", provider.email_domains.join(", ") || "No domain"],
          [
            "Roles",
            provider.role_claim === null ? (
              "Given here, under Users"
            ) : (
              <ul key="g" className="space-y-1">
                {groups.map(([group, roles]) => (
                  <li key={group}>
                    <Mono>{group}</Mono> in <Mono>{provider.role_claim}</Mono>: {roles.join(", ")}
                  </li>
                ))}
              </ul>
            ),
          ],
          ["New accounts", provider.create_users ? "Created at the first sign-in" : "Added by an administrator"],
          ["Second factor", provider.asks_second_factor ? "The provider asks everybody, by your word" : "As the provider's tokens say, or the user's own"],
          ["People", `${fmtCount(settings.users_connected, "active user")} connected, ${settings.users_not_connected} not`],
          [
            "Passwords",
            provider.passwords_allowed ? (
              <StatusBadge key="p" tone="neutral" label="Accepted as well" />
            ) : (
              <StatusBadge key="p" tone="good" label="Refused" />
            ),
          ],
        ]}
      />
      {notes.length > 0 && (
        <ul className="mt-3 list-disc space-y-1 pl-5 text-sm text-ink-2">
          {notes.map((note) => (
            <li key={note}>{note}</li>
          ))}
        </ul>
      )}
    </>
  );
}

type Pending = "passwords" | "enabled";

/** Who signs people in for this organization (ADR-0023). */
export function SsoSettingsCard({ onChanged }: { onChanged: (message: string) => void }) {
  const { user, can } = useAuth();
  const { data, error, reload } = useApi<SsoSettings>(can("users:manage") ? "/v1/admin/sso" : null);
  const [editing, setEditing] = useState(false);
  const [pending, setPending] = useState<Pending | null>(null);

  if (!can("users:manage")) return null;
  const provider = data?.provider ?? null;
  const mayChange = can("identity:write");
  const waiting = data && provider?.passwords_allowed && user.signed_in_with !== "sso";
  // Refusing passwords and letting people in through the provider are the good directions.
  const stricter = pending === "passwords" ? provider?.passwords_allowed === true : provider?.enabled === false;

  async function confirmed() {
    if (!provider) return;
    if (pending === "passwords") {
      const allowed = !provider.passwords_allowed;
      const result = await api.put<{ sessions_revoked: number }>("/v1/admin/sso/passwords", { allowed });
      onChanged(
        allowed
          ? "People can sign in with a password again."
          : `Passwords are refused. ${fmtCount(result.sessions_revoked, "session")} that began with one ended.`,
      );
    } else {
      const { name, issuer, client_id, enabled, scopes, email_domains, required_claims, role_claim, roles, create_users, asks_second_factor } = provider;
      await api.put<SsoSettings>("/v1/admin/sso", {
        name, issuer, client_id, enabled: !enabled, scopes, email_domains, required_claims, role_claim, roles, create_users, asks_second_factor,
      });
      onChanged(enabled ? `Nobody can sign in through ${name} any more.` : `People can sign in through ${name} again.`);
    }
    reload();
  }

  return (
    <Card
      title="Single sign-on"
      className="xl:col-span-2"
      actions={
        <>
          {provider ? (
            <StatusBadge tone={provider.enabled ? "good" : "neutral"} label={provider.enabled ? "On" : "Switched off"} />
          ) : (
            <StatusBadge tone="neutral" label="Not set up" />
          )}
          {mayChange && data?.redirect_uri && !editing && (
            <>
              <Button onClick={() => setEditing(true)}>{provider ? "Change…" : "Set up…"}</Button>
              {provider && (
                <>
                  {provider.enabled && (
                    <Button variant={provider.passwords_allowed ? "primary" : "danger"} disabled={!!waiting} onClick={() => setPending("passwords")}>
                      {provider.passwords_allowed ? "Refuse passwords…" : "Accept passwords…"}
                    </Button>
                  )}
                  <Button
                    variant={provider.enabled ? "danger" : "primary"}
                    disabled={provider.enabled && !provider.passwords_allowed}
                    onClick={() => setPending("enabled")}
                  >
                    {provider.enabled ? "Switch off…" : "Switch on…"}
                  </Button>
                </>
              )}
            </>
          )}
        </>
      }
    >
      <ErrorBanner error={error} title="Could not load the set-up" />
      {data && editing ? (
        <SetUp
          settings={data}
          onSaved={(saved) => {
            setEditing(false);
            reload();
            onChanged(`${saved.provider?.name ?? "The identity provider"} answers and accepts Honeybee. People can sign in through it.`);
          }}
          onCancel={() => setEditing(false)}
        />
      ) : data && provider ? (
        <Shown settings={data} provider={provider} />
      ) : (
        <p className="text-sm text-ink-2">
          People sign in at your organization&rsquo;s identity provider (OpenID Connect), and keep no password here.
          {data && !data.redirect_uri && " The operator has to say first where this console is (HONEYBEE_CONSOLE_URL)."}
        </p>
      )}
      {waiting && !editing && mayChange && (
        <p className="mt-3 text-sm text-ink-2">
          To refuse passwords, sign in through the provider first. That shows that it works, for you at least.
        </p>
      )}
      <ConfirmDialog
        open={pending !== null}
        title={
          pending === "passwords"
            ? provider?.passwords_allowed
              ? "Refuse passwords?"
              : "Accept passwords again?"
            : provider?.enabled
              ? `Switch off ${provider.name}?`
              : `Switch on ${provider?.name ?? "it"}?`
        }
        confirmLabel={
          pending === "passwords" ? (provider?.passwords_allowed ? "Refuse passwords" : "Accept passwords") : provider?.enabled ? "Switch off" : "Switch on"
        }
        variant={stricter ? "primary" : "danger"}
        onConfirm={confirmed}
        onClose={() => setPending(null)}
      >
        {pending === "passwords"
          ? provider?.passwords_allowed
            ? `Everybody signs in through ${provider.name} from now on. Sessions that began with a password end at once. ${fmtCount(data?.users_not_connected ?? 0, "active user")} not connected yet cannot sign in until the provider vouches for their address. If the provider fails, the operator can accept passwords again.`
            : "Whoever knows a user's password can sign in without your identity provider. Security analysts see an event for this change."
          : provider?.enabled
            ? "Everybody who came through it is signed out at once. Users without a password cannot sign in until it is on again."
            : "The provider is asked first whether it still knows Honeybee."}
      </ConfirmDialog>
    </Card>
  );
}
