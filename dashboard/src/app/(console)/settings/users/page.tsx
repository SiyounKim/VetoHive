"use client";

import { useState, type FormEvent } from "react";
import { useAuth } from "@/components/auth";
import { StateBadge, StatusBadge } from "@/components/badges";
import { ConfirmDialog } from "@/components/dialog";
import { Button, Card, Chips, ErrorBanner, Field, Input, Loading, Notice, PageHeader, Refetch, Table, Td } from "@/components/ui";
import { api, apiPath } from "@/lib/api";
import { useApi } from "@/lib/use-api";
import { fmtRelative, humanize } from "@/lib/format";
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

function CreateUser({ onCreated }: { onCreated: (u: User) => void }) {
  const [email, setEmail] = useState("");
  const [name, setName] = useState("");
  const [password, setPassword] = useState("");
  const [roles, setRoles] = useState<string[]>(["viewer"]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const user = await api.post<User>("/v1/admin/users", { email, display_name: name, password, roles });
      setEmail("");
      setName("");
      setPassword("");
      setRoles(["viewer"]);
      onCreated(user);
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
        <Field label="Initial password" hint="At least 12 characters; common and weak passwords are refused. Share it out of band.">
          <Input type="password" required minLength={12} maxLength={1024} value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" />
        </Field>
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
  | { kind: "status"; user: User; to: "active" | "disabled" }
  | { kind: "mfa_reset"; user: User };

export default function UsersPage() {
  const { user: me } = useAuth();
  const { data, error, loading, reload } = useApi<{ users: User[] }>("/v1/admin/users");
  const [pending, setPending] = useState<Pending | null>(null);
  const [roles, setRoles] = useState<string[]>([]);
  const [notice, setNotice] = useState<string | null>(null);

  async function perform() {
    if (!pending) return;
    if (pending.kind === "roles") {
      await api.patch(apiPath`/v1/admin/users/${pending.user.id}`, { roles });
      setNotice(`Roles updated for ${pending.user.email}.`);
    } else if (pending.kind === "status") {
      await api.patch(apiPath`/v1/admin/users/${pending.user.id}`, { status: pending.to });
      setNotice(`${pending.user.email} is ${pending.to}.`);
    } else {
      await api.post(apiPath`/v1/admin/users/${pending.user.id}/mfa/reset`);
      setNotice(`${pending.user.email} has no second factor now and was signed out.`);
    }
    reload();
  }

  return (
    <>
      <PageHeader
        title="Users"
        description="People who can sign in to this console. Roles separate duties: approvers cannot change policy, policy authors cannot activate it."
      />
      {notice && <Notice tone="success">{notice}</Notice>}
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
                      </Td>
                      <Td>
                        <Chips items={u.roles} />
                      </Td>
                      <Td>
                        <span className="flex flex-wrap gap-1">
                          <StateBadge state={u.status} />
                          {u.locked && <StateBadge state="suspended" label="Locked out" />}
                        </span>
                      </Td>
                      <Td className="whitespace-nowrap">
                        {u.mfa_enabled ? <StatusBadge tone="good" label="On" /> : <span className="text-ink-2">Off</span>}
                      </Td>
                      <Td className="whitespace-nowrap text-ink-2">{fmtRelative(u.last_login_at)}</Td>
                      <Td>
                        {u.id !== me.user_id && (
                          <span className="flex flex-wrap gap-1 whitespace-nowrap">
                            <Button
                              size="sm"
                              onClick={() => {
                                setRoles(u.roles);
                                setPending({ kind: "roles", user: u });
                              }}
                            >
                              Roles…
                            </Button>
                            <Button
                              size="sm"
                              variant={u.status === "active" ? "danger" : "secondary"}
                              onClick={() => setPending({ kind: "status", user: u, to: u.status === "active" ? "disabled" : "active" })}
                            >
                              {u.status === "active" ? "Disable…" : "Enable…"}
                            </Button>
                            {u.mfa_enabled && (
                              <Button size="sm" onClick={() => setPending({ kind: "mfa_reset", user: u })}>
                                Reset two-factor…
                              </Button>
                            )}
                          </span>
                        )}
                      </Td>
                    </tr>
                  ))}
                </Table>
              </div>
            </Refetch>
          )}
        </div>
        <CreateUser
          onCreated={(u) => {
            setNotice(`${u.email} can now sign in.`);
            reload();
          }}
        />
      </div>
      <ConfirmDialog
        open={pending !== null}
        title={
          pending?.kind === "roles"
            ? `Roles for ${pending.user.email}`
            : pending?.kind === "status"
              ? `${pending.to === "disabled" ? "Disable" : "Enable"} ${pending.user.email}?`
              : pending?.kind === "mfa_reset"
                ? `Reset two-factor authentication for ${pending.user.email}?`
                : ""
        }
        confirmLabel={
          pending?.kind === "roles"
            ? "Save roles"
            : pending?.kind === "mfa_reset"
              ? "Reset"
              : pending?.kind === "status" && pending.to === "disabled"
                ? "Disable"
                : "Enable"
        }
        variant={(pending?.kind === "status" && pending.to === "disabled") || pending?.kind === "mfa_reset" ? "danger" : "primary"}
        onConfirm={perform}
        onClose={() => setPending(null)}
      >
        {pending?.kind === "roles" && <RolePicker value={roles} onChange={setRoles} />}
        {pending?.kind === "status" && pending.to === "disabled" && "The user is signed out and cannot sign in until re-enabled."}
        {pending?.kind === "mfa_reset" &&
          "For a lost device. The user is signed out, signs in next time with their password alone and, if the tenant requires it, sets up a new second factor. Confirm who is asking before you reset: anyone who knows the password can then sign in. Security analysts see an event."}
      </ConfirmDialog>
    </>
  );
}
