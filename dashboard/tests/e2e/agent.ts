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

/** Asks for a refund large enough to need approval; returns the approval id. */
export async function requestRefundApproval(
  request: APIRequestContext,
  { amount, justification }: { amount: number; justification: string },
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
    data: {
      tool: "payments.refund",
      // The tool schema allows p-NNNN; a random id keeps each request a distinct operation.
      arguments: { payment_id: `p-9${String(Math.floor(Math.random() * 1000)).padStart(3, "0")}`, amount },
      justification,
    },
  });
  const body = (await response.json()) as { approval?: { id: string } };
  if (response.status() !== 202 || !body.approval) {
    throw new Error(`expected 202 require_approval, got ${response.status()}: ${JSON.stringify(body)}`);
  }
  return body.approval.id;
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
