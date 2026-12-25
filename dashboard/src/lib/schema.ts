// The settings of a provider and of a workflow arrive as JSON Schema (GET /v1/admin/integrations/templates).
// The console makes its form of that, so a new provider needs no change here. What a schema says in some
// other way than the ones below is edited as JSON, and the API judges every value either way.

export interface Schema {
  $ref?: string;
  $defs?: Record<string, Schema>;
  type?: string;
  title?: string;
  description?: string;
  default?: unknown;
  const?: unknown;
  enum?: string[];
  anyOf?: Schema[];
  items?: Schema;
  properties?: Record<string, Schema>;
  required?: string[];
  additionalProperties?: boolean | Schema;
  minimum?: number;
  exclusiveMinimum?: number;
  maximum?: number;
  maxLength?: number;
  pattern?: string;
}

export type Defs = Record<string, Schema>;
export type Values = Record<string, unknown>;

export type Control = "text" | "whole" | "number" | "boolean" | "choice" | "list" | "fields" | "variants" | "json";

export interface FieldSpec {
  name: string;
  title: string;
  hint: string | undefined;
  required: boolean;
  /** Empty is a value of its own ("none"), not a mistake. */
  nullable: boolean;
  fallback: unknown;
  control: Control;
  /** What the control needs: the choices, the limits, the fields of an object. */
  schema: Schema;
  /** control "variants": the kinds of object to choose from. */
  variants: Schema[];
}

function isObject(value: unknown): value is Values {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/** Follows a reference. What stands beside it (a title of its own) goes first. */
export function resolveSchema(schema: Schema, defs: Defs): Schema {
  if (!schema.$ref) return schema;
  const { $ref, ...own } = schema;
  return { ...(defs[$ref.replace("#/$defs/", "")] ?? {}), ...own };
}

function controlOf(schema: Schema): Control {
  if (schema.enum) return "choice";
  if (schema.type === "boolean") return "boolean";
  if (schema.type === "integer") return "whole";
  if (schema.type === "number") return "number";
  if (schema.type === "string") return "text";
  if (schema.type === "array") return schema.items?.type === "string" ? "list" : "json";
  if (schema.type === "object" && schema.properties) return "fields";
  return "json";
}

/** The fields of an object, in the order of its schema. A constant (the provider's name) is none. */
export function fieldsOf(object: Schema, defs: Defs): FieldSpec[] {
  const required = new Set(object.required ?? []);
  const fields: FieldSpec[] = [];
  for (const [name, given] of Object.entries(object.properties ?? {})) {
    if (given.const !== undefined) continue;
    const outer = resolveSchema(given, defs);
    const kinds = (outer.anyOf ?? []).map((s) => resolveSchema(s, defs));
    const variants = kinds.filter((s) => s.type !== "null");
    const schema = variants.length === 1 ? variants[0]! : outer;
    fields.push({
      name,
      title: outer.title ?? name,
      hint: outer.description,
      required: required.has(name),
      nullable: kinds.length > variants.length,
      fallback: outer.default,
      control: variants.length > 1 ? "variants" : controlOf(schema),
      schema,
      variants: variants.length > 1 ? variants : [],
    });
  }
  return fields;
}

/** An object that somebody has just switched on: only what has one possible value. */
export function startValues(object: Schema): Values {
  const constant = Object.entries(object.properties ?? {}).filter(([, s]) => s.const !== undefined);
  return Object.fromEntries(constant.map(([name, s]) => [name, s.const]));
}

/** Which of several kinds of object a value is, -1 for none. */
export function variantOf(variants: Schema[], value: unknown): number {
  if (!isObject(value)) return -1;
  return variants.findIndex((v) => {
    const known = v.properties ?? {};
    const sameConstants = Object.entries(known).every(([name, s]) => s.const === undefined || s.const === value[name]);
    return sameConstants && Object.keys(value).every((name) => name in known);
  });
}

/** An empty field is left out, so that the default holds, or the API says that something is missing. */
export function withValue(values: Values, name: string, value: unknown): Values {
  const next = { ...values };
  if (value === undefined || value === "" || value === null) delete next[name];
  else next[name] = value;
  return next;
}

/**
 * What a form says at once about a text that the API would refuse. "" for nothing: also for an empty text
 * (that is what "required" is for), and for a pattern that means nothing in a browser.
 */
export function complaint(schema: Schema, text: string, hint?: string): string {
  if (!schema.pattern || !text) return "";
  try {
    if (new RegExp(schema.pattern, "u").test(text)) return "";
  } catch {
    return "";
  }
  return hint ? `This cannot be right. ${hint}` : `This cannot be right. It has to look like ${schema.pattern}`;
}

/** One entry per line. */
export function lines(text: string): string[] {
  return text
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean);
}
