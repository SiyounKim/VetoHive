"use client";

import { useState, type FormEvent } from "react";
import { useAuth } from "@/components/auth";
import { StatusBadge } from "@/components/badges";
import { Button, Card, ErrorBanner, Field, Input, KeyValues, Mono, Notice, PageHeader } from "@/components/ui";
import { api } from "@/lib/api";
import { formatSecret, isCompleteCode, normalizeCode } from "@/lib/mfa";
import type { MfaEnrolment } from "@/lib/types";

function CodeField({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  return (
    <Field label="Code from the app" hint="Six digits. A code works once, within about 30 seconds.">
      <Input
        inputMode="numeric"
        autoComplete="one-time-code"
        required
        maxLength={9}
        value={value}
        onChange={(e) => onChange(e.target.value)}
      />
    </Field>
  );
}

function PasswordField({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  return (
    <Field label="Your password">
      <Input type="password" autoComplete="current-password" required maxLength={1024} value={value} onChange={(e) => onChange(e.target.value)} />
    </Field>
  );
}

/** Set-up: a new secret as a QR code and as text, then the password and a code turn it on. */
function TurnOn({ onDone }: { onDone: (message: string) => void }) {
  const { refresh } = useAuth();
  const [enrolment, setEnrolment] = useState<MfaEnrolment | null>(null);
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  async function start() {
    setBusy(true);
    setError(null);
    try {
      setEnrolment(await api.post<MfaEnrolment>("/v1/auth/mfa/setup"));
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  async function enable(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const result = await api.post<{ enabled: boolean; sessions_revoked: number }>("/v1/auth/mfa/enable", {
        password,
        code: normalizeCode(code),
      });
      setEnrolment(null);
      await refresh();
      const others = result.sessions_revoked;
      onDone(
        `Two-factor authentication is on.${others ? ` ${others} other session${others === 1 ? " was" : "s were"} signed out.` : ""}`,
      );
    } catch (err) {
      setError(err);
    } finally {
      setPassword("");
      setCode("");
      setBusy(false);
    }
  }

  if (!enrolment) {
    return (
      <>
        <ErrorBanner error={error} title="Could not start the set-up" />
        <p className="mb-3 text-sm text-ink-2">
          Sign-in will ask for a six-digit code from an authenticator app on your phone as well as your password. Any app that
          supports time-based one-time passwords (RFC 6238) works.
        </p>
        <Button variant="primary" onClick={() => void start()} disabled={busy}>
          {busy ? "Starting…" : "Set up two-factor authentication"}
        </Button>
      </>
    );
  }

  return (
    <form onSubmit={enable} className="flex flex-col gap-4">
      <ol className="list-decimal space-y-1 pl-5 text-sm text-ink-2">
        <li>Scan the QR code with your authenticator app, or type the key into it.</li>
        <li>Enter your password and the code the app shows.</li>
      </ol>
      <div className="flex flex-wrap items-start gap-4">
        {/* eslint-disable-next-line @next/next/no-img-element -- a data: URI made by the API */}
        <img
          src={enrolment.qr_svg}
          alt="QR code with the key for your authenticator app"
          width={180}
          height={180}
          className="rounded-md border border-line bg-white p-1"
        />
        <div className="min-w-0 text-sm">
          <div className="mb-1 font-medium text-ink">Key</div>
          <Mono>{formatSecret(enrolment.secret)}</Mono>
          <p className="mt-2 text-xs text-ink-2">Shown once. Keep it in your authenticator app only: nobody else needs it.</p>
        </div>
      </div>
      <PasswordField value={password} onChange={setPassword} />
      <CodeField value={code} onChange={setCode} />
      <ErrorBanner error={error} title="Not turned on" />
      <div className="flex gap-2">
        <Button type="submit" variant="primary" disabled={busy || !isCompleteCode(code) || !password}>
          {busy ? "Checking…" : "Turn on"}
        </Button>
        <Button type="button" onClick={() => setEnrolment(null)} disabled={busy}>
          Cancel
        </Button>
      </div>
    </form>
  );
}

function TurnOff({ onDone }: { onDone: (message: string) => void }) {
  const { refresh } = useAuth();
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  async function disable(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.post("/v1/auth/mfa/disable", { password, code: normalizeCode(code) });
      await refresh();
      onDone("Two-factor authentication is off. Sign-in asks for your password only.");
    } catch (err) {
      setError(err);
    } finally {
      setPassword("");
      setCode("");
      setBusy(false);
    }
  }

  return (
    <form onSubmit={disable} className="flex flex-col gap-4">
      <p className="text-sm text-ink-2">
        To turn it off, confirm with your password and a current code. Security analysts see an event when a second factor is
        turned off.
      </p>
      <PasswordField value={password} onChange={setPassword} />
      <CodeField value={code} onChange={setCode} />
      <ErrorBanner error={error} title="Not turned off" />
      <div>
        <Button type="submit" variant="danger" disabled={busy || !isCompleteCode(code) || !password}>
          {busy ? "Checking…" : "Turn off two-factor authentication"}
        </Button>
      </div>
    </form>
  );
}

export default function AccountPage() {
  const { user } = useAuth();
  const [notice, setNotice] = useState<string | null>(null);
  const { enabled, required } = user.mfa;

  return (
    <>
      <PageHeader title="Account security" description="How you sign in to this console." />
      {notice && <Notice tone="success">{notice}</Notice>}
      <div className="grid gap-4 xl:grid-cols-2">
        <Card
          title="Two-factor authentication"
          actions={
            enabled ? <StatusBadge tone="good" label="On" /> : <StatusBadge tone={required ? "warning" : "neutral"} label="Off" />
          }
        >
          {required && !enabled && (
            <p className="mb-3 text-sm font-medium text-ink">Your organization requires a second factor. Set it up to use the console.</p>
          )}
          {!enabled && <TurnOn onDone={setNotice} />}
          {enabled && !required && <TurnOff onDone={setNotice} />}
          {enabled && required && (
            <p className="text-sm text-ink-2">
              Your organization requires two-factor authentication, so it cannot be turned off here. If you lose the device, an
              administrator can reset it from Users.
            </p>
          )}
        </Card>
        <Card title="Signed in as">
          <KeyValues
            items={[
              ["Name", user.display_name],
              ["Email", user.email],
              ["Roles", user.roles.join(", ") || "–"],
            ]}
          />
        </Card>
      </div>
    </>
  );
}
