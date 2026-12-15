"use client";

import { useEffect, useState, type FormEvent } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense } from "react";
import { api, ApiError, setCsrfToken } from "@/lib/api";
import { safeNextPath } from "@/lib/nav";
import type { Session } from "@/lib/types";
import { Button, Field, Input } from "@/components/ui";

function LoginForm() {
  const router = useRouter();
  const params = useSearchParams();
  const [tenant, setTenant] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    document.title = "Sign in · Honeybee Security";
    try {
      const saved = window.localStorage.getItem("hb-tenant");
      // eslint-disable-next-line react-hooks/set-state-in-effect
      if (saved) setTenant(saved);
    } catch {
      /* ignore */
    }
  }, []);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const session = await api.post<Session>("/v1/auth/login", {
        tenant: tenant.trim().toLowerCase(),
        email: email.trim(),
        password,
      });
      setCsrfToken(session.csrf_token);
      try {
        window.localStorage.setItem("hb-tenant", tenant.trim().toLowerCase());
      } catch {
        /* ignore */
      }
      setPassword("");
      router.replace(safeNextPath(params.get("next")));
    } catch (err) {
      if (err instanceof ApiError && err.status === 429) setError("Too many sign-in attempts. Wait a minute and try again.");
      else if (err instanceof ApiError && (err.status === 401 || err.status === 422)) setError("Invalid credentials, or the account is temporarily locked.");
      else setError("The sign-in service is unavailable.");
      setPassword("");
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} className="flex flex-col gap-4" aria-describedby={error ? "login-error" : undefined}>
      <Field label="Organization" hint="Your tenant identifier, for example acme-corp.">
        <Input
          name="tenant"
          autoComplete="organization"
          required
          pattern="[a-z0-9][a-z0-9\-]{1,62}"
          value={tenant}
          onChange={(e) => setTenant(e.target.value)}
        />
      </Field>
      <Field label="Email">
        <Input name="email" type="email" autoComplete="username" required value={email} onChange={(e) => setEmail(e.target.value)} />
      </Field>
      <Field label="Password">
        <Input
          name="password"
          type="password"
          autoComplete="current-password"
          required
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
      </Field>
      {error && (
        <p id="login-error" role="alert" className="text-sm text-danger">
          {error}
        </p>
      )}
      <Button type="submit" variant="primary" disabled={busy}>
        {busy ? "Signing in…" : "Sign in"}
      </Button>
    </form>
  );
}

export default function LoginPage() {
  return (
    <main className="flex min-h-screen items-center justify-center px-4">
      <div className="w-full max-w-sm rounded-lg border border-line bg-surface p-6">
        <div className="mb-6 flex items-center gap-2">
          {/* eslint-disable-next-line @next/next/no-img-element */}
          <img src="/icon.svg" alt="" className="h-7 w-7" />
          <div>
            <h1 className="text-base font-semibold text-ink">Honeybee Security</h1>
            <p className="text-xs text-ink-2">Operator console sign-in</p>
          </div>
        </div>
        <Suspense fallback={null}>
          <LoginForm />
        </Suspense>
      </div>
    </main>
  );
}
