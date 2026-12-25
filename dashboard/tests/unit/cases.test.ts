import { describe, expect, it } from "vitest";
import { exampleCase, MAX_CASES, parseCases } from "@/lib/cases";

describe("a file with past cases", () => {
  const two = [{ id: "a" }, { id: "b" }];

  it.each([
    ["a list", JSON.stringify(two)],
    ["an object with items", JSON.stringify({ items: two })],
    ["one case per line", '{"id": "a"}\n\n{"id": "b"}\n'],
    ["a byte order mark in front", "\uFEFF" + JSON.stringify(two)],
    ["Windows line ends", '{"id": "a"}\r\n{"id": "b"}\r\n'],
  ])("reads %s", (_, text) => {
    expect(parseCases(text)).toEqual({ items: two });
  });

  it("takes a single object for a single case", () => {
    expect(parseCases('{"id": "a"}')).toEqual({ items: [{ id: "a" }] });
  });

  it.each([
    ["", "It is empty."],
    ["[]", "There is no case in it."],
    ["42", "It holds no list of cases."],
    ['[{"id": "a"}, 7]', "Case 2 is not a JSON object."],
    ['{"id": "a"}\n{"id": ', "Line 2 is not valid JSON."],
    ['id,amount\na,5\n', "Line 1 is not valid JSON."],
  ])("says what is wrong with %j", (text, problem) => {
    expect(parseCases(text)).toEqual({ problem });
  });

  it("looks like the example, which has the tool's own arguments and systems", () => {
    const definition = {
      input_schema: { type: "object", properties: { payment_id: { type: "string" }, amount: { type: "integer" } } },
      facts: { records: { payment: { provider: "stripe", id: "payment_id" } } },
    };
    const example = exampleCase(definition);
    expect(example).toMatchObject({ arguments: { payment_id: "…", amount: 4900 }, outcome: "approved" });
    expect(Object.keys(example.records as object)).toEqual(["payment"]);
    expect(parseCases(JSON.stringify([example]))).toEqual({ items: [example] });
    expect(exampleCase()).toMatchObject({ arguments: {}, records: {} });
  });

  it("takes as many as the API does, and not more", () => {
    const cases = (n: number) => JSON.stringify(Array.from({ length: n }, (_, id) => ({ id: `c${id}` })));
    expect(parseCases(cases(MAX_CASES)).items).toHaveLength(MAX_CASES);
    expect(parseCases(cases(MAX_CASES + 1)).problem).toContain("at most 200");
  });
});
