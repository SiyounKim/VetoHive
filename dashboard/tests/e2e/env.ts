import { readFileSync } from "node:fs";

// The suite needs a seeded demo tenant (python -m honeybee_demo seed writes credentials.json).
// Secrets are read from files so they never appear in process listings or CI logs.
export const STATE_FILE = ".auth/admin.json";

interface AgentCredentials {
  id: string;
  slug: string;
  key: string;
}

function load() {
  const tenant = process.env.E2E_TENANT;
  const email = process.env.E2E_ADMIN_EMAIL;
  const passwordFile = process.env.E2E_ADMIN_PASSWORD_FILE;
  const credentialsFile = process.env.E2E_CREDENTIALS_FILE;
  if (!tenant || !email || !passwordFile || !credentialsFile) {
    return { configured: false as const };
  }
  const credentials = JSON.parse(readFileSync(credentialsFile, "utf8")) as {
    delegation_secret: string;
    agents: Record<string, AgentCredentials>;
    approver_email: string;
    approver_password: string;
  };
  return {
    configured: true as const,
    tenant,
    email,
    password: readFileSync(passwordFile, "utf8").trim(),
    // The gateway serves HTTPS only; Node must trust its CA (NODE_EXTRA_CA_CERTS, docs/dashboard.md).
    apiUrl: process.env.E2E_API_URL ?? "https://127.0.0.1:8000",
    delegationSecret: credentials.delegation_secret,
    agents: credentials.agents,
    /** A second person, for what one may not approve alone. */
    approver: { email: credentials.approver_email, password: credentials.approver_password },
  };
}

export const E2E = load();
export const NOT_CONFIGURED =
  "Set E2E_TENANT, E2E_ADMIN_EMAIL, E2E_ADMIN_PASSWORD_FILE and E2E_CREDENTIALS_FILE (see docs/dashboard.md)";

export function configured() {
  if (!E2E.configured) throw new Error(NOT_CONFIGURED);
  return E2E;
}
