// Single sign-on (ADR-0023). The API sends the browser back to a page of the console, and says in its address
// what came of it: one of a few words after "?sso=", or, if the user's own second factor is still missing,
// what is needed to go on, behind the "#".
import { safeNextPath } from "./nav";
import { ROLES, type SsoProvider } from "./types";

const SAID: Record<string, string> = {
  expired: "That sign-in has expired, or it was begun in another browser. Start again.",
  refused: "Your identity provider did not sign you in. Try again, or ask whoever runs it.",
  rejected: "What your identity provider answered could not be verified. Try again. If it happens again, tell an administrator.",
  unavailable: "Your identity provider does not answer at the moment. Try again in a few minutes.",
  no_account: "You have no account here. Ask an administrator to add you.",
  no_role: "Your groups at the identity provider give you no role here. Ask an administrator.",
  account_exists:
    "An account with your address exists, and is not connected with this identity. Sign in with your password and connect it under Account security, or ask an administrator.",
  disabled: "Your account is disabled. Ask an administrator.",
  second_factor: "Your organization requires a second factor, and your identity provider did not say that it asked for one. Ask an administrator.",
  last_admin:
    "You are the last administrator here, and your groups at the identity provider do not say that you are one. Nothing was changed: correct them, or how they are mapped to roles.",
  too_many: "Too many sign-in attempts. Wait a minute and try again.",
};
const ON_THE_ACCOUNT_PAGE: Record<string, string> = {
  account_exists: "That identity belongs to another account here. An administrator can disconnect it there.",
  expired: "That took too long, or you were signed out meanwhile. Start again.",
};

/** What to tell the person. Whatever else is in the address is never shown. */
export function ssoProblem(code: string | null, onAccountPage = false): string | null {
  if (code === null || code === "connected") return null;
  if (onAccountPage && Object.hasOwn(ON_THE_ACCOUNT_PAGE, code)) return ON_THE_ACCOUNT_PAGE[code]!;
  return Object.hasOwn(SAID, code) ? SAID[code]! : "That did not work. Start again.";
}

export interface CodeStillNeeded {
  tenant: string;
  challenge: string;
  next: string;
}

/** The provider has signed the user in, and their own second factor is still missing. */
export function codeStillNeeded(hash: string): CodeStillNeeded | null {
  const said = new URLSearchParams(hash.replace(/^#/, ""));
  const tenant = said.get("tenant") ?? "";
  const challenge = said.get("challenge") ?? "";
  if (!/^[a-z0-9][a-z0-9-]{1,62}$/.test(tenant) || !/^[A-Za-z0-9_.-]{16,200}$/.test(challenge)) return null;
  return { tenant, challenge, next: safeNextPath(said.get("next")) };
}

/** The API has checked the address already. This only makes sure that it is a page and nothing else. */
export function goTo(url: string): void {
  const { protocol } = new URL(url);
  if (protocol !== "https:" && protocol !== "http:") throw new Error("Not a web address");
  window.location.assign(url);
}

// --- What an administrator types in -----------------------------------------------------------

/** "example.com, example.org" or one on each line. */
export function words(text: string): string[] {
  return [...new Set(text.split(/[\s,]+/).filter(Boolean))];
}

export class LineError extends Error {}

/** One on each line: "name = value". Of several "=", the first one or the last one is meant. */
function pairs(text: string, which: "first" | "last"): [string, string][] {
  return text
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => {
      const at = which === "first" ? line.indexOf("=") : line.lastIndexOf("=");
      const [name, value] = at < 0 ? [line, ""] : [line.slice(0, at).trim(), line.slice(at + 1).trim()];
      if (!name || !value) throw new LineError(`Write it as "name = value": ${line}`);
      return [name, value];
    });
}

function once(all: [string, unknown][]): void {
  const seen = new Set<string>();
  for (const [name] of all) {
    if (seen.has(name)) throw new LineError(`Named twice: ${name}`);
    seen.add(name);
  }
}

export function parseClaims(text: string): Record<string, string> {
  const found = pairs(text, "first");
  once(found);
  return Object.fromEntries(found);
}

/** "secops = security_analyst, approver", one group on each line. A group can be named "CN=IT,OU=Groups". */
export function parseRoles(text: string): Record<string, string[]> {
  const found = pairs(text, "last").map(([group, roles]): [string, string[]] => [group, words(roles)]);
  once(found);
  for (const [, roles] of found) {
    const unknown = roles.filter((role) => !(ROLES as readonly string[]).includes(role));
    if (unknown.length) throw new LineError(`No such role: ${unknown.join(", ")}. There are ${ROLES.join(", ")}.`);
  }
  return Object.fromEntries(found);
}

export function asLines(entries: Record<string, string | string[]>): string {
  return Object.entries(entries)
    .map(([name, value]) => `${name} = ${typeof value === "string" ? value : value.join(", ")}`)
    .join("\n");
}

/** Where a set-up lets people in on somebody's word that an administrator should think about. */
export function advice(provider: Pick<SsoProvider, "role_claim" | "roles" | "email_domains" | "asks_second_factor">): string[] {
  const said: string[] = [];
  const admins = Object.entries(provider.roles).filter(([, roles]) => roles.includes("admin"));
  if (admins.length) {
    said.push(`Whoever can add people to ${admins.map(([group]) => `"${group}"`).join(" or ")} at the provider can make them administrators here.`);
  }
  if (provider.role_claim === null && !provider.email_domains.length) {
    said.push("No account is connected by its address: every user connects their own, under Account security.");
  }
  if (provider.asks_second_factor) {
    said.push("The second factor is not checked here: you said that the provider asks everybody for one.");
  }
  return said;
}
