"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { createContext, useContext, useEffect, useMemo, type ReactNode } from "react";
import { useApi } from "@/lib/use-api";
import type { Approval, Tenant } from "@/lib/types";
import { fmtDateTime } from "@/lib/format";
import { ACCOUNT_PATH, heldBackFrom, requiredStep, type RequiredStep } from "@/lib/account";
import { useAuth } from "./auth";
import { Icon, StatusGlyph } from "./icons";
import { DisplaySettings } from "./theme";
import { Button, cx } from "./ui";

interface NavItem {
  href: string;
  label: string;
  icon: ReactNode;
  /** Any of these will do. null: every signed-in user (their own account). */
  permission: string | readonly string[] | null;
}

const NAV: { section: string; items: NavItem[] }[] = [
  {
    section: "Monitor",
    items: [
      { href: "/", label: "Overview", icon: Icon.overview, permission: "metrics:read" },
      { href: "/approvals", label: "Approvals", icon: Icon.approvals, permission: "approvals:read" },
      { href: "/events", label: "Security events", icon: Icon.events, permission: "events:read" },
      { href: "/incidents", label: "Incidents", icon: Icon.incidents, permission: "incidents:read" },
      { href: "/tool-calls", label: "Tool calls", icon: Icon.calls, permission: "tool_calls:read" },
    ],
  },
  {
    section: "Govern",
    items: [
      { href: "/agents", label: "Agents", icon: Icon.agents, permission: "agents:read" },
      { href: "/policies", label: "Policies", icon: Icon.policies, permission: "policies:read" },
      { href: "/integrations", label: "Integrations", icon: Icon.integrations, permission: "tools:read" },
      { href: "/audit", label: "Audit log", icon: Icon.audit, permission: "audit:read" },
    ],
  },
  {
    section: "Analyze",
    items: [
      { href: "/usage", label: "Usage and cost", icon: Icon.usage, permission: "metrics:read" },
      { href: "/detection", label: "Detection", icon: Icon.detection, permission: "metrics:read" },
      { href: "/shadow", label: "Shadow evaluation", icon: Icon.shadow, permission: "shadow:read" },
    ],
  },
  {
    section: "Administer",
    items: [
      { href: "/settings/users", label: "Users", icon: Icon.users, permission: "users:manage" },
      { href: "/settings/tenant", label: "Tenant", icon: Icon.tenant, permission: ["metrics:read", "tenant:manage"] },
      { href: ACCOUNT_PATH, label: "Account security", icon: Icon.account, permission: null },
    ],
  },
];

const STEP_BANNER: Record<RequiredStep, { title: string; text: string }> = {
  password: {
    title: "Choose your own password",
    text: "whoever set up your account knows the current one. Change it to use the console.",
  },
  second_factor: {
    title: "Two-factor authentication required",
    text: "your organization requires it. Set it up to use the console.",
  },
};

// Lets pages refresh what the shell shows (the kill-switch banner, the pending-approvals count)
// right after an action, instead of waiting for the next poll.
const ShellContext = createContext<{ refreshTenant: () => void; refreshApprovals: () => void }>({
  refreshTenant: () => {},
  refreshApprovals: () => {},
});

export function useShell() {
  return useContext(ShellContext);
}

// Where people land who may not see the overview. Whoever only evaluates begins there, not in the audit log.
const LANDING = ["Monitor", "Analyze", "Govern", "Administer"];

const opens = (item: NavItem, can: (p: string) => boolean) => item.permission === null || [item.permission].flat().some(can);

export function firstAllowedPath(can: (p: string) => boolean): string | null {
  const items = LANDING.flatMap((name) => NAV.find((group) => group.section === name)?.items ?? []);
  return items.find((item) => item.permission !== null && opens(item, can))?.href ?? null;
}

function isActive(pathname: string, href: string): boolean {
  return href === "/" ? pathname === "/" : pathname === href || pathname.startsWith(`${href}/`);
}

export function Shell({ children }: { children: ReactNode }) {
  const { user, can, logout } = useAuth();
  const pathname = usePathname();
  const router = useRouter();
  const step = requiredStep(user); // while there is one, only the account page works
  const heldBack = heldBackFrom(pathname, step);
  useEffect(() => {
    if (heldBack) router.replace(ACCOUNT_PATH);
  }, [heldBack, router]);
  const visible = (item: NavItem) => item.permission === null || (!step && opens(item, can));
  const tenant = useApi<Tenant>(!step && can("metrics:read") ? "/v1/admin/tenant" : null, undefined, { refreshMs: 30_000 });
  const pending = useApi<{ approvals: Approval[] }>(
    !step && can("approvals:read") ? "/v1/admin/approvals" : null,
    { status: "pending", limit: 200 },
    { refreshMs: 20_000 },
  );
  const pendingCount = pending.data?.approvals.length ?? 0;
  const shell = useMemo(
    () => ({ refreshTenant: tenant.reload, refreshApprovals: pending.reload }),
    [tenant.reload, pending.reload],
  );

  return (
    <ShellContext.Provider value={shell}>
    <div className="min-h-screen md:grid md:grid-cols-[15rem_minmax(0,1fr)]">
      <a
        href="#main"
        className="sr-only focus:not-sr-only focus:fixed focus:left-2 focus:top-2 focus:z-50 focus:rounded focus:bg-surface focus:px-3 focus:py-2 focus:text-sm"
      >
        Skip to content
      </a>
      <aside className="border-b border-line bg-surface md:sticky md:top-0 md:h-screen md:overflow-y-auto md:border-b-0 md:border-r">
        <div className="flex items-center gap-2 px-4 py-4">
          {/* eslint-disable-next-line @next/next/no-img-element */}
          <img src="/icon.svg" alt="" className="h-6 w-6" />
          <div className="leading-tight">
            <div className="text-sm font-semibold text-ink">Honeybee Security</div>
            <div className="text-xs text-ink-2">{tenant.data?.name ?? "Operator console"}</div>
          </div>
        </div>
        <nav aria-label="Main" className="flex gap-4 overflow-x-auto px-2 pb-3 md:block md:space-y-4 md:overflow-visible">
          {NAV.map((group) => {
            const items = group.items.filter(visible);
            if (!items.length) return null;
            return (
              <div key={group.section} className="shrink-0">
                <div className="px-2 pb-1 text-[11px] font-semibold uppercase tracking-wide text-ink-2">{group.section}</div>
                <ul className="flex gap-1 md:block md:space-y-0.5">
                  {items.map((item) => {
                    const active = isActive(pathname, item.href);
                    return (
                      <li key={item.href}>
                        <Link
                          href={item.href}
                          aria-current={active ? "page" : undefined}
                          className={cx(
                            "flex items-center gap-2 whitespace-nowrap rounded-md px-2 py-1.5 text-sm",
                            active ? "bg-hover font-semibold text-ink" : "text-ink-2 hover:bg-hover hover:text-ink",
                          )}
                        >
                          {item.icon}
                          <span className="flex-1">{item.label}</span>
                          {item.href === "/approvals" && pendingCount > 0 && (
                            <span className="rounded-full bg-ink px-1.5 text-[11px] font-semibold text-page" aria-label={`${pendingCount} pending`}>
                              {pendingCount}
                            </span>
                          )}
                        </Link>
                      </li>
                    );
                  })}
                </ul>
              </div>
            );
          })}
        </nav>
      </aside>
      <div className="min-w-0">
        {tenant.data?.kill_switch && (
          <div role="region" aria-label="Kill switch" className="flex flex-wrap items-center gap-2 border-b border-line bg-danger-wash px-6 py-2 text-sm text-ink">
            <StatusGlyph tone="critical" className="h-4 w-4" />
            <strong className="font-semibold">Kill switch engaged:</strong>
            <span>every agent tool call and LLM request for this tenant is denied.</span>
            {tenant.data.kill_switch_reason && <span className="text-ink-2">Reason: {tenant.data.kill_switch_reason}</span>}
            <span className="text-ink-2">Since {fmtDateTime(tenant.data.kill_switch_changed_at)}</span>
            <Link href="/settings/tenant" className="ml-auto text-link underline decoration-1 underline-offset-2 hover:decoration-2">
              Manage
            </Link>
          </div>
        )}
        {user.evaluation_only && (
          <div role="region" aria-label="Evaluation only" className="flex flex-wrap items-center gap-2 border-b border-line bg-raised px-6 py-2 text-sm text-ink">
            <StatusGlyph tone="info" className="h-4 w-4" />
            <strong className="font-semibold">Evaluation only:</strong>
            <span>this organization has no agents and no connected systems. Nothing here can carry out an operation.</span>
          </div>
        )}
        <header className="flex flex-wrap items-center justify-end gap-4 border-b border-line bg-surface px-6 py-2">
          <DisplaySettings />
          <div className="text-right text-xs leading-tight">
            <div className="font-medium text-ink">{user.display_name}</div>
            <div className="text-ink-2">{user.roles.join(", ")}</div>
          </div>
          <Button size="sm" onClick={() => void logout()}>
            Sign out
          </Button>
        </header>
        {step && (
          <div role="region" aria-label={STEP_BANNER[step].title} className="flex flex-wrap items-center gap-2 border-b border-line bg-raised px-6 py-2 text-sm text-ink">
            <StatusGlyph tone="warning" className="h-4 w-4" />
            <strong className="font-semibold">{STEP_BANNER[step].title}:</strong>
            <span>{STEP_BANNER[step].text}</span>
          </div>
        )}
        <main id="main" tabIndex={-1} className="mx-auto max-w-[1400px] px-6 py-6 outline-none">
          {heldBack ? (
            <p className="mt-12 text-center text-sm text-ink-2" role="status" aria-live="polite">
              Opening account security…
            </p>
          ) : (
            children
          )}
        </main>
      </div>
    </div>
    </ShellContext.Provider>
  );
}
