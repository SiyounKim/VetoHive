import { describe, expect, it } from "vitest";
import { advice, asLines, codeStillNeeded, LineError, parseClaims, parseRoles, ssoProblem, words } from "@/lib/sso";

describe("what the page says after the identity provider", () => {
  it("has a text for each outcome, and never shows what else is in the address", () => {
    for (const code of ["expired", "refused", "rejected", "unavailable", "no_account", "no_role", "account_exists", "disabled", "second_factor", "last_admin", "too_many"]) {
      expect(ssoProblem(code), code).toMatch(/\.$/);
    }
    for (const made of ["<b>call this number</b>", "constructor", "__proto__", "toString", ""]) {
      expect(ssoProblem(made)).toBe("That did not work. Start again.");
    }
    expect(ssoProblem(null)).toBeNull();
    expect(ssoProblem("connected")).toBeNull();
  });

  it("speaks of the account on the account page", () => {
    expect(ssoProblem("account_exists", true)).toContain("belongs to another account");
    expect(ssoProblem("refused", true)).toBe(ssoProblem("refused"));
  });
});

describe("codeStillNeeded", () => {
  const challenge = "Zk3_-aB".repeat(6);

  it("reads what is behind the #", () => {
    const hash = `#${new URLSearchParams({ tenant: "acme", challenge, next: "/approvals?id=1" })}`;
    expect(codeStillNeeded(hash)).toEqual({ tenant: "acme", challenge, next: "/approvals?id=1" });
  });

  it("goes on only to a page of the console", () => {
    for (const next of ["https://evil.example/", "//evil.example", "/\\evil.example", "javascript:alert(1)"]) {
      expect(codeStillNeeded(`#${new URLSearchParams({ tenant: "acme", challenge, next })}`)?.next).toBe("/");
    }
  });

  it("ignores anything else", () => {
    for (const hash of ["", "#", "#main", `#tenant=acme`, `#challenge=${challenge}`, `#tenant=Acme%20Corp&challenge=${challenge}`, "#tenant=acme&challenge=short"]) {
      expect(codeStillNeeded(hash), hash).toBeNull();
    }
  });
});

describe("what an administrator types in", () => {
  it("takes words apart", () => {
    expect(words(" example.com, example.org\nexample.com ")).toEqual(["example.com", "example.org"]);
    expect(words("  ")).toEqual([]);
  });

  it("reads one mapping on each line, and writes it the same way", () => {
    const roles = parseRoles("secops = security_analyst, approver\n\n CN=Admins,OU=IT = admin ");
    expect(roles).toEqual({ secops: ["security_analyst", "approver"], "CN=Admins,OU=IT": ["admin"] });
    expect(parseRoles(asLines(roles))).toEqual(roles);
  });

  it("says which line is wrong", () => {
    expect(() => parseRoles("secops")).toThrow("secops");
    expect(() => parseRoles("secops = root")).toThrow("No such role: root");
    expect(() => parseRoles("a = admin\na = viewer")).toThrow("Named twice: a");
    expect(() => parseClaims("hd =")).toThrow(LineError);
    expect(parseClaims("hd = example.com\nhint = a=b")).toEqual({ hd: "example.com", hint: "a=b" });
    expect(parseClaims("")).toEqual({});
  });

  it("points out what an administrator should think about", () => {
    const provider = { role_claim: "groups", roles: { it: ["admin"], all: ["viewer"] }, email_domains: ["example.com"], asks_second_factor: true };
    expect(advice(provider)).toHaveLength(2);
    expect(advice(provider)[0]).toContain('"it"');
    expect(advice({ role_claim: null, roles: {}, email_domains: [], asks_second_factor: false })).toEqual([expect.stringContaining("connects their own")]);
    expect(advice({ role_claim: "groups", roles: { all: ["viewer"] }, email_domains: [], asks_second_factor: false })).toEqual([]);
  });
});
