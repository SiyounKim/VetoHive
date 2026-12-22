// Second factor (TOTP) helpers for the sign-in and account pages. The server checks every code;
// these only tidy what a person types.
import type { CodeChallenge, LoginResponse } from "./types";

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
