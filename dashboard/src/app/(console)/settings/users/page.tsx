"use client";

import { useState, type FormEvent } from "react";
import { useAuth } from "@/components/auth";
import { StateBadge, StatusBadge } from "@/components/badges";
import { ConfirmDialog } from "@/components/dialog";
import { Button, Card, Chips, ErrorBanner, Field, Input, Loading, Mono, Notice, PageHeader, Refetch, Table, Td } from "@/components/ui";
import { api, apiPath } from "@/lib/api";
import { useApi } from "@/lib/use-api";
import { fmtDateTime, fmtRelative, humanize } from "@/lib/format";
import { generatePassword, passwordNote } from "@/lib/password";
import { ROLES, type User } from "@/lib/types";

const ROLE_HELP: Record<(typeof ROLES)[number], string> = {
  admin: "Everything, including users, policy activation and reactivating agents",
  security_analyst: "Triage, incidents, audit, suspend agents, revoke keys, kill switch",
  approver: "Decide approvals (never their own requests)",
  policy_author: "Draft and simulate policies (activation needs an admin)",
  agent_manager: "Agents, keys, tools and grants",
  viewer: "Read-only",
};

function RolePicker({ value, onChange }: { value: string[]; onChange: (roles: string[]) => void }) {
  return (
    <fieldset className="flex flex-col gap-1.5">
      <legend className="mb-1 text-sm font-medium text-ink">Roles</legend>
      {ROLES.map((role) => (
        <label key={role} className="flex items-start gap-2 text-sm">
          <input
            type="checkbox"
            className="mt-1"
            checked={value.includes(role)}
            onChange={(e) => onChange(e.target.checked ? [...value, role] : value.filter((r) => r !== role))}
          />
          <span>
            <span className="font-medium text-ink">{humanize(role)}</span>
            <span className="block text-xs text-ink-2">{ROLE_HELP[role]}</span>
          </span>
        </label>
      ))}
    </fieldset>
  );
}

/** Readable on purpose: the administrator has to pass it on. */
function TemporaryPassword({ value, onChange }: { value: string; onChange: (password: string) => void }) {
  return (
    <div className="flex flex-col items-start gap-2">
      <Field
        label="Temporary password"
        hint="Pass it on over a channel you trust. It expires, and the user has to choose their own at the next sign-in."
        className="w-full"
      >
        <Input
          required
          minLength={12}
          maxLength={1024}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          autoComplete="off"
          autoCapitalize="none"
          spellCheck={false}
          className="font-mono"
        />
      </Field>
      <Button size="sm" onClick={() => onChange(generatePassword())}>
        Generate a password
      </Button>
    </div>
  );
}

/** By this name, or by the address they sign in with, Honeybee recognises the user an agent acts for. */
function TokenSubject({ value, onChange }: { value: string; onChange: (subject: string) => void }) {
  return (
    <Field
      label="Subject in user tokens (optional)"
      hint="How your identity system names this person in the tokens that agents present. Leave it empty if that is the address they sign in with. Honeybee uses it to refuse decisions on one's own requests."
    >
      <Input
        maxLength={256}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        autoComplete="off"
        autoCapitalize="none"
        spellCheck={false}
      />
    </Field>
  );
}

function CreateUser({ onCreated }: { onCreated: (u: User, password: string | null) => void }) {
  const { user: me } = useAuth();
  const [throughProvider, setThroughProvider] = useState(me.sso.available && me.signed_in_with === "sso");
  const [email, setEmail] = useState("");
  const [name, setName] = useState("");
  const [subject, setSubject] = useState("");
  const [password, setPassword] = useState("");
  const [roles, setRoles] = useState<string[]>(["viewer"]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const user = await api.post<User>("/v1/admin/users", {
        email,
        display_name: name,
        ...(throughProvider ? {} : { password }),
        roles,
        external_subject: subject.trim() || null,
      });
      setEmail("");
      setName("");
      setSubject("");
      setPassword("");
      setRoles(["viewer"]);
      onCreated(user, throughProvider ? null : password);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card title="Add a user">
      <form onSubmit={submit} className="flex flex-col gap-3">
        <Field label="Email">
          <Input type="email" required maxLength={320} value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="off" />
        </Field>
        <Field label="Display name">
          <Input required maxLength={200} value={name} onChange={(e) => setName(e.target.value)} autoComplete="off" />
        </Field>
        <TokenSubject value={subject} onChange={setSubject} />
        {me.sso.available && (
          <label className="flex items-start gap-2 text-sm">
            <input type="checkbox" className="mt-1" checked={throughProvider} onChange={(e) => setThroughProvider(e.target.checked)} />
            <span>
              <span className="font-medium text-ink">Signs in through the identity provider only</span>
              <span className="block text-xs text-ink-2">
                Without a password here. The account is connected at the first sign-in, if the provider vouches for this address.
              </span>
            </span>
          </label>
        )}
        {!throughProvider && <TemporaryPassword value={password} onChange={setPassword} />}
        <RolePicker value={roles} onChange={setRoles} />
        <ErrorBanner error={error} title="Could not add the user" />
        <Button type="submit" variant="primary" disabled={busy || roles.length === 0}>
          {busy ? "Adding…" : "Add user"}
        </Button>
      </form>
    </Card>
  );
}

type Pending =
  | { kind: "roles"; user: User }
  | { kind: "subject"; user: User }
  | { kind: "status"; user: User; to: "active" | "disabled" }
  | { kind: "password_reset"; user: User }
  | { kind: "sso_disconnect"; user: User }
  | { kind: "mfa_reset"; user: User };

interface Done {
  text: string;
  /** Shown once, so that the administrator can pass it on. Kept in this page's memory only. */
  password?: string;
}

function handedOver(user: User, password: string): Done {
  return { text: `${user.email} can sign in with this password until ${fmtDateTime(user.password_expires_at)}. It is not shown again:`, password };
}

export default function UsersPage() {
  const { user: me } = useAuth();
  const { data, error, loading, reload } = useApi<{ users: User[] }>("/v1/admin/users");
  const [pending, setPending] = useState<Pending | null>(null);
  const [roles, setRoles] = useState<string[]>([]);
  const [subject, setSubject] = useState("");
  const [password, setPassword] = useState("");
  const [notice, setNotice] = useState<Done | null>(null);

  async function perform() {
    if (!pending) return;
    if (pending.kind === "roles") {
      await api.patch(apiPath`/v1/admin/users/${pending.user.id}`, { roles });
      setNotice({ text: `Roles updated for ${pending.user.email}.` });
    } else if (pending.kind === "subject") {
      await api.patch(apiPath`/v1/admin/users/${pending.user.id}`, { external_subject: subject.trim() });
      setNotice({ text: `Subject in user tokens updated for ${pending.user.email}.` });
    } else if (pending.kind === "status") {
      await api.patch(apiPath`/v1/admin/users/${pending.user.id}`, { status: pending.to });
      setNotice({ text: `${pending.user.email} is ${pending.to}.` });
    } else if (pending.kind === "password_reset") {
      const user = await api.post<User>(apiPath`/v1/admin/users/${pending.user.id}/password/reset`, { password });
      setNotice(handedOver(user, password));
      setPassword("");
    } else if (pending.kind === "sso_disconnect") {
      await api.post(apiPath`/v1/admin/users/${pending.user.id}/sso/disconnect`);
      setNotice({ text: `${pending.user.email} is no longer connected with the identity provider and was signed out.` });
    } else {
      await api.post(apiPath`/v1/admin/users/${pending.user.id}/mfa/reset`);
      setNotice({ text: `${pending.user.email} has no second factor now and was signed out.` });
    }
    reload();
  }

  return (
    <>
      <PageHeader
        title="Users"
        description="People who can sign in to this console. Roles separate duties: approvers cannot change policy, policy authors cannot activate it."
      />
      {notice && (
        <Notice tone="success">
          {notice.text}
          {notice.password && (
            <>
              {" "}
              <Mono>{notice.password}</Mono>
            </>
          )}
        </Notice>
      )}
      <ErrorBanner error={error} title="Could not load users" />
      <div className="grid gap-4 2xl:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
        <div>
          {!data ? (
            !error && <Loading />
          ) : (
            <Refetch loading={loading}>
              <div className="rounded-lg border border-line bg-surface">
                <Table label="Users" headers={["User", "Roles", "Status", "Two-factor", "Last sign-in", ""]}>
                  {data.users.map((u) => (
                    <tr key={u.id}>
                      <Td>
                        <div className="font-medium">{u.display_name}</div>
                        <div className="text-xs text-ink-2">{u.email}</div>
                        {u.external_subject && <div className="text-xs text-ink-2">In user tokens: {u.external_subject}</div>}
                        {(u.sso_connected || !u.has_password) && (
                          <div className="text-xs text-ink-2">
                            {u.sso_connected ? "Single sign-on" : "Single sign-on, not used yet"}
                            {!u.has_password && ", no password"}
                          </div>
                        )}
                      </Td>
                      <Td>
                        <Chips items={u.roles} />
                      </Td>
                      <Td>
                        <span className="flex flex-wrap gap-1">
                          <StateBadge state={u.status} />
                          {u.locked && <StateBadge state="suspended" label="Locked out" />}
                        </span>
                        {u.password_change_required && <div className="mt-1 text-xs text-ink-2">{passwordNote(u)}</div>}
                      </Td>
                      <Td className="whitespace-nowrap">
                        {u.mfa_enabled ? <StatusBadge tone="good" label="On" /> : <span className="text-ink-2">Off</span>}
                      </Td>
                      <Td className="whitespace-nowrap text-ink-2">{fmtRelative(u.last_login_at)}</Td>
                      <Td>
                        <span className="flex flex-wrap gap-1 whitespace-nowrap">
                          {u.id !== me.user_id && (
                            <Button
                              size="sm"
                              onClick={() => {
                                setRoles(u.roles);
                                setPending({ kind: "roles", user: u });
                              }}
                            >
                              Roles…
                            </Button>
                          )}
                          <Button
                            size="sm"
                            onClick={() => {
                              setSubject(u.external_subject ?? "");
                              setPending({ kind: "subject", user: u });
                            }}
                          >
                            Subject…
                          </Button>
                          {u.id !== me.user_id && (
                            <>
                              <Button
                                size="sm"
                                variant={u.status === "active" ? "danger" : "secondary"}
                                onClick={() => setPending({ kind: "status", user: u, to: u.status === "active" ? "disabled" : "active" })}
                              >
                                {u.status === "active" ? "Disable…" : "Enable…"}
                              </Button>
                              <Button
                                size="sm"
                                onClick={() => {
                                  setPassword(generatePassword());
                                  setPending({ kind: "password_reset", user: u });
                                }}
                              >
                                {u.has_password ? "Reset password…" : "Give a password…"}
                              </Button>
                              {u.sso_connected && (
                                <Button size="sm" onClick={() => setPending({ kind: "sso_disconnect", user: u })}>
                                  Disconnect…
                                </Button>
                              )}
                              {u.mfa_enabled && (
                                <Button size="sm" onClick={() => setPending({ kind: "mfa_reset", user: u })}>
                                  Reset two-factor…
                                </Button>
                              )}
                            </>
                          )}
                        </span>
                      </Td>
                    </tr>
                  ))}
                </Table>
              </div>
            </Refetch>
          )}
        </div>
        <CreateUser
          onCreated={(u, temporary) => {
            setNotice(
              temporary === null
                ? { text: `${u.email} can sign in through the identity provider, if it vouches for that address.` }
                : handedOver(u, temporary),
            );
            reload();
          }}
        />
      </div>
      <ConfirmDialog
        open={pending !== null}
        title={
          pending?.kind === "roles"
            ? `Roles for ${pending.user.email}`
            : pending?.kind === "subject"
              ? `Subject of ${pending.user.email} in user tokens`
              : pending?.kind === "status"
                ? `${pending.to === "disabled" ? "Disable" : "Enable"} ${pending.user.email}?`
                : pending?.kind === "password_reset"
                  ? `${pending.user.has_password ? "Reset the password of" : "Give a password to"} ${pending.user.email}?`
                  : pending?.kind === "sso_disconnect"
                    ? `Disconnect ${pending.user.email} from the identity provider?`
                    : pending?.kind === "mfa_reset"
                      ? `Reset two-factor authentication for ${pending.user.email}?`
                      : ""
        }
        confirmLabel={
          pending?.kind === "roles"
            ? "Save roles"
            : pending?.kind === "subject"
              ? "Save subject"
              : pending?.kind === "password_reset" || pending?.kind === "mfa_reset"
                ? "Reset"
                : pending?.kind === "sso_disconnect"
                  ? "Disconnect"
                  : pending?.kind === "status" && pending.to === "disabled"
                    ? "Disable"
                    : "Enable"
        }
        variant={
          pending?.kind === "roles" || pending?.kind === "subject" || (pending?.kind === "status" && pending.to === "active")
            ? "primary"
            : "danger"
        }
        onConfirm={perform}
        onClose={() => setPending(null)}
      >
        {pending?.kind === "roles" && <RolePicker value={roles} onChange={setRoles} />}
        {pending?.kind === "subject" && <TokenSubject value={subject} onChange={setSubject} />}
        {pending?.kind === "status" && pending.to === "disabled" && "The user is signed out and cannot sign in until re-enabled."}
        {pending?.kind === "password_reset" && (
          <div className="flex flex-col gap-3">
            <p>
              For a forgotten password. The user is signed out, a lockout ends, and a second factor stays on. Confirm who is asking
              before you reset. Security analysts see an event.
            </p>
            <TemporaryPassword value={password} onChange={setPassword} />
          </div>
        )}
        {pending?.kind === "sso_disconnect" &&
          `The user is signed out. Whoever has this address at the provider next is connected with this account, if the provider vouches for the address${pending.user.has_password ? ", or the user connects it again" : ""}. Disable the account first if its user has left.`}
        {pending?.kind === "mfa_reset" &&
          "For a lost device. The user is signed out, signs in next time with their password alone and, if the tenant requires it, sets up a new second factor. Confirm who is asking before you reset: anyone who knows the password can then sign in. Security analysts see an event."}
      </ConfirmDialog>
    </>
  );
}
