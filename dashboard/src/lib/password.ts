// Temporary passwords: an administrator hands one over, and its user replaces it at the first sign-in.
import { fmtRelative } from "./format";
import type { User } from "./types";

/** No i, l, o, 0 or 1, so that it can be read out or copied from paper. */
const ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789";

/** Four groups of five random characters (99 bits). */
export function generatePassword(): string {
  const limit = 256 - (256 % ALPHABET.length); // higher bytes would favour the first characters
  let chars = "";
  while (chars.length < 20) {
    for (const byte of crypto.getRandomValues(new Uint8Array(32))) {
      if (byte < limit && chars.length < 20) chars += ALPHABET[byte % ALPHABET.length];
    }
  }
  return chars.replace(/(.{5})(?=.)/g, "$1-");
}

/** What the Users page says about a password that its user has not chosen. */
export function passwordNote(
  user: Pick<User, "password_change_required" | "password_expires_at">,
  now: number = Date.now(),
): string | null {
  if (!user.password_change_required) return null;
  const expires = user.password_expires_at;
  if (expires === null) return "Has to choose a new password at the next sign-in";
  return `Temporary password ${Date.parse(expires) <= now ? "expired" : "expires"} ${fmtRelative(expires, now)}`;
}
