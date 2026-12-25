import { describe, expect, it } from "vitest";
import { complaint, fieldsOf, lines, resolveSchema, startValues, variantOf, withValue, type Schema } from "@/lib/schema";

// The forms are made of what Pydantic writes for the providers' settings; these are its ways of saying things.
const DEFS = {
  Request: {
    type: "object",
    title: "RequestAttribute",
    properties: { attribute: { type: "string", title: "Attribute" }, refund: { type: "array", items: { type: "string" } } },
    required: ["attribute", "refund"],
  },
  Through: { type: "object", title: "Through Stripe", properties: { provider: { const: "stripe" }, secret: { type: "string" } }, required: ["provider", "secret"] },
  Own: { type: "object", title: "Your own", properties: { connector: { type: "object", additionalProperties: true } }, required: ["connector"] },
} satisfies Record<string, Schema>;

const SETTINGS: Schema = {
  type: "object",
  required: ["provider", "id", "request"],
  properties: {
    provider: { const: "intercom", type: "string" },
    id: { type: "string", title: "Argument", description: "Which one." },
    age: { type: "integer", default: 300, minimum: 1, maximum: 3600 },
    timeout: { type: "number", default: 5 },
    mode: { type: "string", enum: ["test", "live"] },
    bots: { type: "boolean", default: false },
    request: { $ref: "#/$defs/Request", title: "What the customer wants" },
    approval: { anyOf: [{ $ref: "#/$defs/Request" }, { type: "null" }], default: null },
    note: { anyOf: [{ type: "string", maxLength: 9 }, { type: "null" }], default: null },
    execution: { anyOf: [{ $ref: "#/$defs/Through" }, { $ref: "#/$defs/Own" }, { type: "null" }], default: null },
    fields: { type: "object", additionalProperties: { type: "string" } },
    pairs: { type: "array", items: { type: "object" } },
  },
};

describe("a form made of a JSON Schema", () => {
  const fields = Object.fromEntries(fieldsOf(SETTINGS, DEFS).map((f) => [f.name, f]));

  it("gives every field a control, and leaves out what has one possible value", () => {
    expect(Object.fromEntries(Object.values(fields).map((f) => [f.name, f.control]))).toEqual({
      id: "text", age: "whole", timeout: "number", mode: "choice", bots: "boolean", request: "fields",
      approval: "fields", note: "text", execution: "variants", fields: "json", pairs: "json",
    });
  });

  it("keeps the order, the titles, the hints and what is required", () => {
    expect(Object.keys(fields)[0]).toBe("id");
    expect(fields.id).toMatchObject({ title: "Argument", hint: "Which one.", required: true, nullable: false });
    expect(fields.age).toMatchObject({ title: "age", required: false, fallback: 300 });
  });

  it("follows a reference, with the title that stands beside it", () => {
    expect(fields.request).toMatchObject({ title: "What the customer wants", required: true, nullable: false });
    expect(fieldsOf(fields.request!.schema, DEFS).map((f) => [f.name, f.control])).toEqual([["attribute", "text"], ["refund", "list"]]);
    expect(resolveSchema({ $ref: "#/$defs/Unknown", title: "T" }, DEFS)).toEqual({ title: "T" });
  });

  it("tells an optional object from a choice of several", () => {
    expect(fields.approval).toMatchObject({ nullable: true, variants: [] });
    expect(fields.note).toMatchObject({ nullable: true, control: "text", schema: { maxLength: 9 } });
    expect(fields.execution!.variants.map((v) => v.title)).toEqual(["Through Stripe", "Your own"]);
  });

  it("finds out which kind of object a value is", () => {
    const { variants } = fields.execution!;
    expect(variantOf(variants, { provider: "stripe", secret: "x" })).toBe(0);
    expect(variantOf(variants, { provider: "stripe" })).toBe(0);
    expect(variantOf(variants, { connector: {} })).toBe(1);
    expect(variantOf(variants, startValues(variants[1]!))).toBe(1);
    expect(variantOf(variants, { provider: "another", secret: "x" })).toBe(-1);
    expect(variantOf(variants, undefined)).toBe(-1);
  });

  it("starts an object with nothing but its constants", () => {
    expect(startValues(SETTINGS)).toEqual({ provider: "intercom" });
    expect(startValues(DEFS.Request)).toEqual({});
  });

  it("leaves an empty field out, and keeps zero and false", () => {
    expect(withValue({ a: 1, b: 2 }, "a", "")).toEqual({ b: 2 });
    expect(withValue({ a: 1 }, "a", undefined)).toEqual({});
    expect(withValue({}, "a", 0)).toEqual({ a: 0 });
    expect(withValue({}, "a", false)).toEqual({ a: false });
  });

  it("says at once what the API would refuse, in the words of the hint", () => {
    const name: Schema = { pattern: "^[a-z0-9][a-z0-9_.-]{0,62}$" };
    expect(complaint(name, "stripe-read", "The name.")).toBe("");
    expect(complaint(name, "rk_test_51AbC", "The name.")).toBe("This cannot be right. The name.");
    expect(complaint(name, "No")).toContain(name.pattern);
    expect(complaint(name, "")).toBe("");
    expect(complaint({ pattern: "(?P<python>x)" }, "y")).toBe(""); // the API judges it
    expect(complaint({}, "anything")).toBe("");
  });

  it("reads one entry per line", () => {
    expect(lines(" a \n\n b\r\n")).toEqual(["a", "b"]);
  });
});
