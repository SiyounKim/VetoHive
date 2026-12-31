"use client";

import { useEffect, useState, type FormEvent } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense } from "react";
import { api, ApiError, setCsrfToken } from "@/lib/api";
import { isCodeChallenge, isCompleteCode, normalizeCode } from "@/lib/mfa";
import { safeNextPath } from "@/lib/nav";
import { codeStillNeeded, goTo, ssoProblem } from "@/lib/sso";
import type { LoginResponse, Session } from "@/lib/types";
import { Button, Field, Input } from "@/components/ui";

function LoginForm() {
  const router = useRouter();
  const params = useSearchParams();
  const [tenant, setTenant] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  // The password was right, or the identity provider has signed the user in: a code is still needed.
  const [challenge, setChallenge] = useState<{ value: string; next: string; provider: boolean } | null>(null);
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(() => ssoProblem(params.get("sso")));
  const organization = tenant.trim().toLowerCase();

  useEffect(() => {
    document.title = "Sign in · Honeybee Security";
    const waiting = codeStillNeeded(window.location.hash);
    if (waiting) {
      // Not to be left in the address, where it would be bookmarked or shared.
      window.history.replaceState(null, "", window.location.pathname);
      // eslint-disable-next-line react-hooks/set-state-in-effect
      setTenant(waiting.tenant);
      setChallenge({ value: waiting.challenge, next: waiting.next, provider: true });
      return;
    }
    try {
      const saved = window.localStorage.getItem("hb-tenant");
      if (saved) setTenant(saved);
    } catch {
      /* ignore */
    }
  }, []);

  useEffect(() => {
    // Back from the identity provider with the browser's "back" button: the page is as it was left.
    const shownAgain = (event: PageTransitionEvent) => {
      if (event.persisted) setBusy(false);
    };
    window.addEventListener("pageshow", shownAgain);
    return () => window.removeEventListener("pageshow", shownAgain);
  }, []);

  function remember() {
    try {
      window.localStorage.setItem("hb-tenant", organization);
    } catch {
      /* ignore */
    }
  }

  function signedIn(session: Session, next: string) {
    setCsrfToken(session.csrf_token);
    remember();
    router.replace(next);
  }

  async function startSso() {
    if (!/^[a-z0-9][a-z0-9-]{1,62}$/.test(organization)) {
      setError("Enter your organization first.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const { url } = await api.post<{ url: string }>("/v1/auth/sso/start", {
        tenant: organization,
        next: safeNextPath(params.get("next")),
      });
      remember();
      goTo(url); // and the page stays busy until it is gone
    } catch (err) {
      setBusy(false);
      if (err instanceof ApiError && err.status === 404) setError("Single sign-on is not set up for this organization.");
      else if (err instanceof ApiError && err.status === 429) setError("Too many sign-in attempts. Wait a minute and try again.");
      else setError("The sign-in service is unavailable.");
    }
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const response = await api.post<LoginResponse>("/v1/auth/login", {
        tenant: organization,
        email: email.trim(),
        password,
      });
      setPassword("");
      const next = safeNextPath(params.get("next"));
      if (isCodeChallenge(response)) {
        setCode("");
        setChallenge({ value: response.challenge, next, provider: false });
      } else signedIn(response, next);
    } catch (err) {
      if (err instanceof ApiError && err.status === 429) setError("Too many sign-in attempts. Wait a minute and try again.");
      else if (err instanceof ApiError && err.code === "password_expired") setError("This temporary password has expired. Ask an administrator for a new one.");
      else if (err instanceof ApiError && (err.status === 401 || err.status === 422)) setError("Invalid credentials, or the account is temporarily locked.");
      else setError("The sign-in service is unavailable.");
      setPassword("");
    } finally {
      setBusy(false);
    }
  }

  async function submitCode(event: FormEvent) {
    event.preventDefault();
    if (!challenge) return;
    setBusy(true);
    setError(null);
    try {
      const session = await api.post<Session>("/v1/auth/login/code", {
        tenant: organization,
        challenge: challenge.value,
        code: normalizeCode(code),
      });
      setChallenge(null);
      signedIn(session, challenge.next);
    } catch (err) {
      setCode("");
      if (err instanceof ApiError && err.code === "challenge_invalid") {
        setChallenge(null);
        setError(challenge.provider ? "That sign-in has expired. Start again." : "That sign-in has expired. Enter your password again.");
      } else if (err instanceof ApiError && err.status === 429) setError("Too many attempts. Wait a minute and try again.");
      else if (err instanceof ApiError && (err.status === 401 || err.status === 422)) setError("Invalid code, or the account is temporarily locked.");
      else setError("The sign-in service is unavailable.");
    } finally {
      setBusy(false);
    }
  }

  // Each form has a key, so that none takes over a button of the other. Otherwise "Sign in" turns into "Use a different
  // account" while the pointer or the focus is still on it, and is hard to read until its colours have changed.
  if (challenge) {
    return (
      <form key="code" onSubmit={submitCode} className="flex flex-col gap-4" aria-describedby={error ? "login-error" : undefined}>
        <p className="text-sm text-ink-2">
          Enter the six-digit code from the authenticator app for{" "}
          <span className="font-medium text-ink">{challenge.provider ? "your account here" : email.trim()}</span>.
        </p>
        <Field label="Authentication code">
          <Input
            name="code"
            inputMode="numeric"
            autoComplete="one-time-code"
            required
            autoFocus
            maxLength={9}
            pattern="[0-9 \-]{6,9}"
            value={code}
            onChange={(e) => setCode(e.target.value)}
          />
        </Field>
        {error && (
          <p id="login-error" role="alert" className="text-sm text-danger">
            {error}
          </p>
        )}
        <Button type="submit" variant="primary" disabled={busy || !isCompleteCode(code)}>
          {busy ? "Verifying…" : "Verify"}
        </Button>
        <Button
          type="button"
          onClick={() => {
            setChallenge(null);
            setCode("");
            setError(null);
          }}
        >
          Use a different account
        </Button>
      </form>
    );
  }

  return (
    <form key="password" onSubmit={submit} className="flex flex-col gap-4" aria-describedby={error ? "login-error" : undefined}>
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
      <Button onClick={() => void startSso()} disabled={busy}>
        Use single sign-on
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
