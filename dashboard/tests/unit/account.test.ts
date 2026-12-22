import { afterEach, describe, expect, it, vi } from "vitest";
import { ACCOUNT_PATH, heldBackFrom, requiredStep } from "@/lib/account";
import { api, onHeldBack } from "@/lib/api";
import { generatePassword, passwordNote } from "@/lib/password";

const mfa = { enabled: false, verified: false, required: false, setup_required: false };
const mfaMissing = { ...mfa, required: true, setup_required: true };

describe("requiredStep", () => {
  it("asks for the password first, then for the second factor", () => {
    expect(requiredStep({ password_change_required: true, mfa: mfaMissing })).toBe("password");
    expect(requiredStep({ password_change_required: true, mfa })).toBe("password");
    expect(requiredStep({ password_change_required: false, mfa: mfaMissing })).toBe("second_factor");
    expect(requiredStep({ password_change_required: false, mfa })).toBeNull();
  });
  it("sends a held-back session to the account page only", () => {
    expect(heldBackFrom("/", "password")).toBe(true);
    expect(heldBackFrom("/settings/tenant", "second_factor")).toBe(true);
    expect(heldBackFrom(ACCOUNT_PATH, "password")).toBe(false);
    expect(heldBackFrom("/", null)).toBe(false);
  });
});

describe("a session that the API starts to hold back", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it.each([
    ["password_change_required", 1],
    ["mfa_required", 1],
    ["forbidden", 0],
    ["csrf_failed", 0],
  ])("%s tells the console %i times", async (code, times) => {
    const listener = vi.fn();
    const stop = onHeldBack(listener);
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ error: { code, message: "no" } }), { status: 403 })));
    try {
      await expect(api.get("/v1/admin/events")).rejects.toMatchObject({ status: 403, code });
      expect(listener).toHaveBeenCalledTimes(times);
    } finally {
      stop();
    }
  });
});

describe("generatePassword", () => {
  it("makes 20 random characters that can be read out, in groups", () => {
    const passwords = Array.from({ length: 200 }, generatePassword);
    for (const p of passwords) expect(p).toMatch(/^([a-hjkmnp-z2-9]{5}-){3}[a-hjkmnp-z2-9]{5}$/);
    expect(new Set(passwords).size).toBe(200);
  });
  it("skips the bytes that would favour some characters", () => {
    // 256 is not a multiple of 31: bytes from 248 on would give a, b, c… a ninth chance.
    const bytes = vi.spyOn(crypto, "getRandomValues").mockImplementation((array) => {
      (array as Uint8Array).forEach((_, i, all) => (all[i] = i % 2 ? 255 : 30));
      return array;
    });
    try {
      expect(generatePassword()).toBe("99999-99999-99999-99999");
    } finally {
      bytes.mockRestore();
    }
  });
});

describe("passwordNote", () => {
  const now = Date.parse("2026-12-22T12:00:00Z");
  it.each([
    [false, null, null],
    [true, null, "Has to choose a new password at the next sign-in"],
    [true, "2026-12-29T12:00:00Z", "Temporary password expires in 7 days"],
    [true, "2026-12-22T12:00:00Z", "Temporary password expired just now"],
    [true, "2026-12-20T12:00:00Z", "Temporary password expired 2 days ago"],
  ])("required %s, expires %s: %s", (password_change_required, password_expires_at, note) => {
    expect(passwordNote({ password_change_required, password_expires_at }, now)).toBe(note);
  });
});
