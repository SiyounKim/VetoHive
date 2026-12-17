import { afterEach, describe, expect, it, vi } from "vitest";
import { api, onUnauthorized } from "@/lib/api";
import { ACCOUNT_PATH, formatSecret, heldBackFrom, isCodeChallenge, isCompleteCode, normalizeCode } from "@/lib/mfa";
import type { LoginResponse } from "@/lib/types";

describe("sign-in responses", () => {
  it("tells a code challenge from a session", () => {
    const challenge: LoginResponse = { code_required: true, factor: "totp", challenge: "c".repeat(43), expires_in: 300 };
    const session = {
      csrf_token: "t",
      user: {
        user_id: "u",
        tenant_id: "t",
        email: "a@b.example",
        display_name: "A",
        roles: [],
        permissions: [],
        mfa: { enabled: false, verified: false, required: false, setup_required: false },
      },
    } satisfies LoginResponse;
    expect(isCodeChallenge(challenge)).toBe(true);
    expect(isCodeChallenge(session)).toBe(false);
  });
});

describe("codes as people type them", () => {
  it.each([
    ["123456", "123456", true],
    ["123 456", "123456", true],
    [" 123-456 ", "123456", true],
    ["12345", "12345", false],
    ["1234567", "1234567", false],
    ["12345a", "12345a", false],
    ["１２３４５６", "１２３４５６", false], // full-width digits are not ASCII digits
  ])("%j becomes %j (complete: %s)", (input, normalized, complete) => {
    expect(normalizeCode(input)).toBe(normalized);
    expect(isCompleteCode(input)).toBe(complete);
  });
});

describe("formatSecret", () => {
  it("groups the key in fours for typing by hand", () => {
    expect(formatSecret("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP")).toBe("JBSW Y3DP EHPK 3PXP JBSW Y3DP EHPK 3PXP");
    expect(formatSecret("ABCDEF")).toBe("ABCD EF");
  });
});

describe("heldBackFrom (tenant requires a second factor)", () => {
  it("sends a held-back session to the account page only", () => {
    expect(heldBackFrom("/", true)).toBe(true);
    expect(heldBackFrom("/settings/tenant", true)).toBe(true);
    expect(heldBackFrom(ACCOUNT_PATH, true)).toBe(false);
    expect(heldBackFrom("/", false)).toBe(false);
  });
});

describe("401 on the sign-in steps", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  function respond(status: number, body: unknown) {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(body), { status })));
  }

  it("a wrong password or code does not sign the console out; a lost session does", async () => {
    const listener = vi.fn();
    const stop = onUnauthorized(listener);
    const envelope = { error: { code: "invalid_credentials", message: "Invalid code" } };
    try {
      respond(401, envelope);
      await expect(api.post("/v1/auth/login", {})).rejects.toMatchObject({ status: 401 });
      await expect(api.post("/v1/auth/login/code", {})).rejects.toMatchObject({ code: "invalid_credentials" });
      expect(listener).not.toHaveBeenCalled();
      respond(401, { error: { code: "unauthorized", message: "Login required" } });
      await expect(api.get("/v1/auth/me")).rejects.toMatchObject({ status: 401 });
      expect(listener).toHaveBeenCalledTimes(1);
    } finally {
      stop();
    }
  });
});
