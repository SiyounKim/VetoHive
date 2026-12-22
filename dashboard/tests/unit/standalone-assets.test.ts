import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import reviewed from "../../scripts/shipped-packages.json";

const SCRIPT = path.resolve(__dirname, "../../scripts/standalone-assets.mjs");
const POLYFILLS = "node_modules/next/dist/build/polyfills/polyfill-nomodule.js";
const CORE_JS = 'push({version:"9.9.9",mode:"global",copyright:"© Example Author",license:"https://example.com/LICENSE"})';

let project: string;

function write(file: string, content: string) {
  const full = path.join(project, file);
  mkdirSync(path.dirname(full), { recursive: true });
  writeFileSync(full, content);
}

/** A package in the server's output, and the full package with its licence text. */
function ship(name: string, license: string, text: string | null = `Licence text of ${name}`) {
  const manifest = JSON.stringify({ name, version: "1.0.0", license });
  write(`.next/standalone/node_modules/${name}/package.json`, manifest);
  write(`node_modules/${name}/package.json`, manifest);
  if (text !== null) write(`node_modules/${name}/LICENSE`, text);
}

function finishBuild() {
  const run = spawnSync(process.execPath, [SCRIPT], { cwd: project, encoding: "utf8" });
  const notices = path.join(project, ".next/standalone/THIRD-PARTY-NOTICES.txt");
  return { status: run.status, stderr: run.stderr, notices: existsSync(notices) ? readFileSync(notices, "utf8") : null };
}

beforeEach(() => {
  project = mkdtempSync(path.join(tmpdir(), "standalone-"));
  write(".next/standalone/server.js", "");
  write(".next/static/chunks/a.js", "a");
  write("public/icon.svg", "<svg/>");
  // As in the real packages, client-only ships no licence text.
  for (const [name, license] of Object.entries(reviewed)) ship(name, license, name === "client-only" ? null : undefined);
  write(".next/standalone/node_modules/next/dist/compiled/cookie/index.js", "");
  write("node_modules/next/dist/compiled/cookie/LICENSE", "Licence text of cookie");
  write(POLYFILLS, CORE_JS);
  write("node_modules/tailwindcss/LICENSE", "Licence text of tailwindcss");
});

afterEach(() => rmSync(project, { recursive: true, force: true }));

describe("finishing the standalone build", () => {
  it("copies the static assets and writes the licence texts of what ships", () => {
    const { status, stderr, notices } = finishBuild();
    expect(stderr).toBe("");
    expect(status).toBe(0);
    expect(readFileSync(path.join(project, ".next/standalone/.next/static/chunks/a.js"), "utf8")).toBe("a");
    expect(existsSync(path.join(project, ".next/standalone/public/icon.svg"))).toBe(true);
    for (const name of [...Object.keys(reviewed).filter((n) => n !== "client-only"), "cookie", "tailwindcss"]) {
      expect(notices).toContain(`Licence text of ${name}`);
    }
    expect(notices).toContain("client-only: MIT.");
    expect(notices).toContain("core-js 9.9.9: MIT. Copyright © Example Author (https://example.com/LICENSE)");
  });

  it("stops on a package nobody has reviewed, nested ones included", () => {
    ship("sharp", "Apache-2.0");
    ship("next/node_modules/hidden", "MIT");
    const { status, stderr, notices } = finishBuild();
    expect(status).toBe(1);
    expect(stderr).toContain("sharp 1.0.0 (Apache-2.0)");
    expect(stderr).toContain("hidden 1.0.0 (MIT)");
    expect(notices).toBeNull();
  });

  it("stops when a reviewed package changes its licence", () => {
    ship("styled-jsx", "BUSL-1.1");
    const { status, stderr } = finishBuild();
    expect(status).toBe(1);
    expect(stderr).toContain("styled-jsx 1.0.0 (BUSL-1.1)");
  });

  it("stops when shipped code has no licence text and no entry of its own", () => {
    write(".next/standalone/node_modules/next/dist/compiled/@scope/new/index.js", "");
    const { status, stderr } = finishBuild();
    expect(status).toBe(1);
    expect(stderr).toContain("No licence text for: @scope/new.");
  });

  it("stops when the core-js notice cannot be found", () => {
    write(POLYFILLS, "something else");
    const { status, stderr } = finishBuild();
    expect(status).toBe(1);
    expect(stderr).toContain("No core-js notice");
  });
});
