import { describe, expect, it } from "vitest";
import { countInvisible, prettyJson, revealInvisible, truncate } from "@/lib/text";

describe("revealInvisible", () => {
  it("makes bidi overrides visible (Trojan Source)", () => {
    const attack = "approve refund\u202E0001$ ot\u202C";
    expect(revealInvisible(attack)).toBe("approve refund⟨U+202E⟩0001$ ot⟨U+202C⟩");
    expect(countInvisible(attack)).toBe(2);
  });

  it("makes zero-width characters, isolates and the BOM visible", () => {
    expect(revealInvisible("ig\u200Bnore pre\u200Dvious\u2066x\u2069\uFEFF")).toBe(
      "ig⟨U+200B⟩nore pre⟨U+200D⟩vious⟨U+2066⟩x⟨U+2069⟩⟨U+FEFF⟩",
    );
  });

  it("reveals tag characters and supplementary variation selectors (smuggled bytes)", () => {
    const tagged = "ok" + String.fromCodePoint(0xe0041, 0xe0042) + "😀" + String.fromCodePoint(0xe0100);
    expect(revealInvisible(tagged)).toBe("ok⟨U+E0041⟩⟨U+E0042⟩😀⟨U+E0100⟩");
    expect(countInvisible(tagged)).toBe(3);
  });

  it("reveals controls but keeps tab and newline", () => {
    expect(revealInvisible("a\tb\nc\u0000d\u001Be\u0085")).toBe("a\tb\nc⟨U+0000⟩d⟨U+001B⟩e⟨U+0085⟩");
  });

  it("leaves visible text, including other scripts and emoji, untouched", () => {
    const text = "환불 요청드립니다 — مرحبا — 👩\u200D💻".replace("\u200D", "");
    expect(revealInvisible(text)).toBe(text);
    expect(countInvisible(text)).toBe(0);
  });

  it("does not interpret markup", () => {
    const html = '<img src=x onerror="alert(1)">';
    expect(revealInvisible(html)).toBe(html); // React renders it as text; nothing to strip
  });

  it("is stateless across calls (global regex lastIndex)", () => {
    for (let i = 0; i < 3; i++) expect(countInvisible("a\u200Bb")).toBe(1);
  });
});

describe("truncate and prettyJson", () => {
  it("truncates with an ellipsis", () => {
    expect(truncate("abcdef", 4)).toBe("abc…");
    expect(truncate("abc", 4)).toBe("abc");
  });
  it("pretty-prints and survives cycles", () => {
    expect(prettyJson({ a: 1 })).toBe('{\n  "a": 1\n}');
    const cyclic: Record<string, unknown> = {};
    cyclic.self = cyclic;
    expect(prettyJson(cyclic)).toBe("[object Object]");
    expect(prettyJson(undefined)).toBe("null");
  });
});
