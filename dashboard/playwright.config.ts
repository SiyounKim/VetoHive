import { defineConfig, devices } from "@playwright/test";

// End-to-end tests run against a running stack (API + seeded demo tenant + this dashboard);
// see docs/dashboard.md. Nothing here starts servers or touches anything but that stack.
export default defineConfig({
  testDir: "tests/e2e",
  outputDir: "test-results",
  fullyParallel: false,
  workers: 1, // the flows change shared tenant state (approvals, agent status, kill switch)
  forbidOnly: !!process.env.CI,
  retries: 0,
  timeout: 60_000,
  reporter: [["list"]],
  use: {
    baseURL: process.env.E2E_BASE_URL ?? "http://127.0.0.1:3000",
    trace: "off",
    screenshot: "only-on-failure",
  },
  projects: [
    { name: "setup", testMatch: /auth\.setup\.ts/ },
    {
      name: "console",
      dependencies: ["setup"],
      testIgnore: /auth\.setup\.ts/,
      use: { ...devices["Desktop Chrome"], storageState: ".auth/admin.json" },
    },
  ],
});
