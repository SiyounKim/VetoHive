"use client";

import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { useRouter } from "next/navigation";
import { api, ApiError, onHeldBack, onUnauthorized, setCsrfToken } from "@/lib/api";
import { can } from "@/lib/perms";
import type { Me, Session } from "@/lib/types";
import { Button } from "./ui";

interface AuthValue {
  user: Me;
  can: (permission: string) => boolean;
  logout: () => Promise<void>;
  /** Reload the user, for example after their password or second factor changed. */
  refresh: () => Promise<void>;
}

const AuthContext = createContext<AuthValue | null>(null);

export function useAuth(): AuthValue {
  const value = useContext(AuthContext);
  if (!value) throw new Error("useAuth outside AuthProvider");
  return value;
}

function loginUrl(): string {
  const here = `${window.location.pathname}${window.location.search}`;
  return here === "/" ? "/login" : `/login?next=${encodeURIComponent(here)}`;
}

/** Resolves the dashboard session (cookie) into the signed-in user and the CSRF token. */
export function AuthProvider({ children }: { children: ReactNode }) {
  const router = useRouter();
  const [user, setUser] = useState<Me | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    let alive = true;
    api.get<Session>("/v1/auth/me").then(
      (session) => {
        if (!alive) return;
        setCsrfToken(session.csrf_token);
        setUser(session.user);
        setError(null);
      },
      (err: unknown) => {
        if (!alive) return;
        if (err instanceof ApiError && err.status === 401) router.replace(loginUrl());
        else setError(err instanceof ApiError ? err : new ApiError(0, "client_error", "Unexpected error"));
      },
    );
    return () => {
      alive = false;
    };
  }, [router, attempt]);

  useEffect(
    () =>
      onUnauthorized(() => {
        setCsrfToken(null);
        router.replace(loginUrl());
      }),
    [router],
  );

  const refresh = useCallback(async () => {
    const session = await api.get<Session>("/v1/auth/me");
    setCsrfToken(session.csrf_token);
    setUser(session.user);
  }, []);

  // For example, an administrator has just required a second factor: the reloaded user says so, and
  // the shell opens the account page. Several requests can be refused at once; one reload will do.
  useEffect(() => {
    let reloading = false;
    return onHeldBack(() => {
      if (reloading) return;
      reloading = true;
      void refresh()
        .catch(() => {})
        .finally(() => {
          reloading = false;
        });
    });
  }, [refresh]);

  const logout = useCallback(async () => {
    try {
      await api.post("/v1/auth/logout");
    } finally {
      setCsrfToken(null);
      setUser(null);
      router.replace("/login");
    }
  }, [router]);

  const value = useMemo<AuthValue | null>(
    () => (user ? { user, can: (permission) => can(user.permissions, permission), logout, refresh } : null),
    [user, logout, refresh],
  );

  if (error) {
    return (
      <div className="mx-auto mt-24 max-w-md rounded-lg border border-line bg-surface p-6 text-sm" role="alert">
        <p className="mb-3 font-semibold text-ink">The dashboard could not load your session.</p>
        <p className="mb-4 text-ink-2">{error.message}</p>
        <Button onClick={() => setAttempt((a) => a + 1)}>Try again</Button>
      </div>
    );
  }
  if (!value) {
    return (
      <p className="mt-24 text-center text-sm text-ink-2" role="status" aria-live="polite">
        Checking your session…
      </p>
    );
  }
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
