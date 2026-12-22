// What a signed-in user has to put right before the API lets them work. The API enforces it (403
// everywhere except the auth routes); the console only sends the user to the page where they can.
import type { Me } from "./types";

export const ACCOUNT_PATH = "/settings/account";

export type RequiredStep = "password" | "second_factor";

/** Whoever set up the account knows the password, so that comes first, then the tenant's second factor. */
export function requiredStep(user: Pick<Me, "password_change_required" | "mfa">): RequiredStep | null {
  if (user.password_change_required) return "password";
  return user.mfa.setup_required ? "second_factor" : null;
}

export function heldBackFrom(pathname: string, step: RequiredStep | null): boolean {
  return step !== null && pathname !== ACCOUNT_PATH;
}
