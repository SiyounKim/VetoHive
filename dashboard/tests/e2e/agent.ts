import { createHmac, randomUUID } from "node:crypto";
import type { APIRequestContext } from "@playwright/test";
import { configured } from "./env";

// Plays the parts outside the dashboard: Acme's backend (mints the user-context token) and the
// finance agent (calls the gateway directly; the gateway is not reachable through the dashboard).

function b64url(data: string | Buffer): string {
  return Buffer.from(data).toString("base64url");
}

/** With `session`, the token also names the session: what the agent did in others does not count there. */
export function userContextToken(agentId: string, subject: string, roles: string[], session?: string): string {
  const env = configured();
  const now = Math.floor(Date.now() / 1000);
  const header = b64url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const claims = b64url(
    JSON.stringify({ sub: subject, roles, agt: agentId, aud: "honeybee", iat: now, exp: now + 300, jti: randomUUID(), sid: session }),
  );
  const signature = createHmac("sha256", env.delegationSecret).update(`${header}.${claims}`).digest("base64url");
  return `${header}.${claims}.${signature}`;
}

/** A payment call by the finance agent for a finance manager; returns the id of the approval it waits for. */
async function requestApproval(
  request: APIRequestContext,
  tool: string,
  args: Record<string, unknown>,
  justification: string,
): Promise<string> {
  const env = configured();
  const agent = env.agents["finance-bot"];
  if (!agent) throw new Error("finance-bot missing from the demo credentials");
  const response = await request.post(`${env.apiUrl}/v1/gateway/tool-calls`, {
    headers: {
      Authorization: `Bearer ${agent.key}`,
      "X-Honeybee-User-Context": userContextToken(agent.id, "fm-1", ["finance_manager"]),
      "Idempotency-Key": randomUUID(), // the payment tools take no call without one
    },
    data: { tool, arguments: args, justification },
  });
  const body = (await response.json()) as { approval?: { id: string } };
  if (response.status() !== 202 || !body.approval) {
    throw new Error(`expected 202 require_approval, got ${response.status()}: ${JSON.stringify(body)}`);
  }
  return body.approval.id;
}

/** A refund that the customer has requested (p-2001, up to 40) and finance has not approved yet. */
export async function requestRefundApproval(
  request: APIRequestContext,
  { justification }: { justification: string },
): Promise<{ id: string; amount: number }> {
  const amount = (100 + Math.floor(Math.random() * 3800)) / 100; // a random amount keeps each request a distinct operation
  const id = await requestApproval(request, "payments.refund", { payment_id: "p-2001", amount }, justification);
  return { id, amount };
}

/** An order of the web shop. Its customer and finance want the refund, and the amount takes a person all the same. */
export const SHOP_ORDER = { payment_id: "pi_synthetic000005", ticket_id: "7005", amount: 95_000 };

export function requestShopRefundApproval(request: APIRequestContext): Promise<string> {
  return requestApproval(request, "shop.refund", SHOP_ORDER, "The customer sent the order back");
}

/** Closing an account whose customer has confirmed it (a-3003, which the demo run leaves alone): takes two people. */
export function requestClosureApproval(request: APIRequestContext): Promise<string> {
  return requestApproval(request, "payments.delete_account", { account_id: "a-3003" }, "The customer is leaving");
}

/** Sends a mail that the demo's mail service sends and then answers with an error; returns the call's id. */
export async function sendMailWithoutAnswer(request: APIRequestContext): Promise<string> {
  const env = configured();
  const agent = env.agents["support-bot"];
  if (!agent) throw new Error("support-bot missing from the demo credentials");
  const response = await request.post(`${env.apiUrl}/v1/gateway/tool-calls`, {
    headers: {
      Authorization: `Bearer ${agent.key}`,
      "X-Honeybee-User-Context": userContextToken(agent.id, "rep-7", ["support_rep"], `e2e-${randomUUID()}`),
    },
    data: {
      tool: "email.send",
      arguments: { to: "fails-after-sending@example.org", subject: `Order ${randomUUID().slice(0, 8)}`, body: "On its way." },
    },
  });
  const body = (await response.json()) as { status?: string; tool_call_id: string };
  if (response.status() !== 502 || body.status !== "unknown") {
    throw new Error(`expected 502 unknown, got ${response.status()}: ${JSON.stringify(body)}`);
  }
  return body.tool_call_id;
}
