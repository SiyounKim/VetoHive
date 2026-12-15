import AxeBuilder from "@axe-core/playwright";
import { test as base, expect, type Page } from "@playwright/test";

interface Guard {
  cspViolations: string[];
  pageErrors: string[];
  consoleErrors: string[];
}

/**
 * Every test fails if the page reports a Content-Security-Policy violation, throws, or logs an
 * error (React hydration mismatches included). Failed HTTP responses the test provokes on purpose
 * (401, 403, 409...) are logged by the browser as "Failed to load resource" and are allowed.
 */
export const test = base.extend<{ guard: Guard }>({
  guard: [
    async ({ page }, use) => {
      const guard: Guard = { cspViolations: [], pageErrors: [], consoleErrors: [] };
      await page.addInitScript(() => {
        document.addEventListener("securitypolicyviolation", (e) => {
          console.error(`[csp-violation] ${e.violatedDirective} blocked ${e.blockedURI || "inline"}`);
        });
      });
      page.on("console", (msg) => {
        const text = msg.text();
        if (text.includes("[csp-violation]") || /Content Security Policy/i.test(text)) guard.cspViolations.push(text);
        else if (msg.type() === "error" && !text.startsWith("Failed to load resource")) guard.consoleErrors.push(text);
      });
      page.on("pageerror", (err) => guard.pageErrors.push(err.message));
      await use(guard);
      expect(guard.cspViolations, "CSP violations").toEqual([]);
      expect(guard.pageErrors, "uncaught page errors").toEqual([]);
      expect(guard.consoleErrors, "console errors").toEqual([]);
    },
    { auto: true },
  ],
});

export { expect };

/** WCAG 2.2 A/AA rules; serious and critical findings fail the test. */
export async function expectAccessible(page: Page, where: string): Promise<void> {
  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
    .analyze();
  const blocking = results.violations
    .filter((v) => v.impact === "serious" || v.impact === "critical")
    .map((v) => `${v.id} (${v.impact}): ${v.help} -> ${v.nodes.slice(0, 3).map((n) => n.target.join(" ")).join(" | ")}`);
  expect(blocking, `axe findings on ${where}`).toEqual([]);
}

/** Waits until the page's main heading is rendered and its data has loaded. */
export async function settled(page: Page, heading: string | RegExp): Promise<void> {
  await expect(page.getByRole("heading", { level: 1, name: heading })).toBeVisible();
  await expect(page.getByText("Loading…")).toHaveCount(0);
}
