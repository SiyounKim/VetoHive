// Second factor (TOTP) helpers for the sign-in and account pages. The server checks every code;
// these only tidy what a person types and decide where the console may go.
import type { CodeChallenge, LoginResponse } from "./types";

export const ACCOUNT_PATH = "/settings/account";

/** The password step answered with a challenge: a code from the authenticator app is needed. */
export function isCodeChallenge(response: LoginResponse): response is CodeChallenge {
  return "code_required" in response && response.code_required === true;
}

/** Authenticator apps show "123 456", and people paste codes with spaces or dashes. */
export function normalizeCode(input: string): string {
  return input.replace(/[\s-]/g, "");
}

export function isCompleteCode(input: string): boolean {
  return /^[0-9]{6}$/.test(normalizeCode(input));
}

/** The secret in groups of four, for typing it into an app by hand. */
export function formatSecret(secret: string): string {
  return secret.replace(/(.{4})(?=.)/g, "$1 ");
}

/**
 * The tenant requires a second factor and this session has not passed one: the API answers 403
 * everywhere except the auth routes, so the console sends the user to the account page.
 */
export function heldBackFrom(pathname: string, setupRequired: boolean): boolean {
  return setupRequired && pathname !== ACCOUNT_PATH;
}
