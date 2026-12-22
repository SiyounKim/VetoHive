// Finishes the standalone build, which is what the dashboard image ships:
//
// 1. Copies the static assets next to the server. `output: "standalone"` leaves them out
//    (https://nextjs.org/docs/app/api-reference/config/next-config-js/output).
// 2. Stops if the server holds an npm package, or a licence, that shipped-packages.json does not
//    list. docs/dependencies.md documents the same list, so a new package gets its review first.
// 3. Writes THIRD-PARTY-NOTICES.txt. The licences of the shipped code ask for their texts to travel
//    with it, and Next copies only the files the server loads.
import { cpSync, existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";

const SERVER = ".next/standalone";
const NEXT_COMPILED = "next/dist/compiled";
const POLYFILLS = "node_modules/next/dist/build/polyfills/polyfill-nomodule.js";
const LICENCE_FILE = /^(licen[sc]e|notice|copying)/i;

// Shipped code that comes without a licence text, and what is known about it. The npm packages
// declare MIT in package.json.
const WITHOUT_TEXT = {
  "client-only": "MIT. The package names no copyright holder; it points to the React project.",
  "@edge-runtime/cookies": "MIT. Copyright (c) 2024 Vercel, Inc. (https://github.com/vercel/edge-runtime)",
  "image-detector": "Part of image-size, whose licence is below.",
  "next-server": "Part of Next.js, whose licence is below.",
};

const MIT = `Permission is hereby granted, free of charge, to any person obtaining a copy of this software and
associated documentation files (the "Software"), to deal in the Software without restriction,
including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense,
and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so,
subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial
portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT
LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN
NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY,
WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.`;

function fail(message) {
  console.error(message);
  process.exit(1);
}

/** Names in a directory of packages, with `@scope/name` for scoped ones. */
function packageNames(dir) {
  return readdirSync(dir)
    .filter((name) => !name.startsWith("."))
    .flatMap((name) => (name.startsWith("@") ? readdirSync(path.join(dir, name)).map((n) => `${name}/${n}`) : name));
}

/** Every package below a node_modules directory, including packages nested in other packages. */
function packages(modules) {
  return packageNames(modules).flatMap((name) => {
    const dir = path.join(modules, name);
    const { version, license } = JSON.parse(readFileSync(path.join(dir, "package.json"), "utf8"));
    const nested = path.join(dir, "node_modules");
    return [{ name, version, license }, ...(existsSync(nested) ? packages(nested) : [])];
  });
}

/** Licence files anywhere in a package, except those of packages nested in its node_modules. */
function licenceFiles(dir) {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const file = path.join(dir, entry.name);
    if (entry.isDirectory()) return entry.name === "node_modules" ? [] : licenceFiles(file);
    return LICENCE_FILE.test(entry.name) ? [file] : [];
  });
}

function checkPackages(shipped) {
  const reviewed = JSON.parse(readFileSync(new URL("shipped-packages.json", import.meta.url), "utf8"));
  const unreviewed = shipped.filter(({ name, license }) => reviewed[name] !== license);
  if (unreviewed.length > 0) {
    const list = unreviewed.map(({ name, version, license }) => `  ${name} ${version} (${license})`).join("\n");
    fail(
      `The server holds npm packages or licences that nobody has reviewed:\n${list}\n` +
        "Keep them out (outputFileTracingExcludes in next.config.ts), or add them to " +
        "scripts/shipped-packages.json and docs/dependencies.md.",
    );
  }
}

/** The notice core-js carries in the polyfills Next serves to older browsers. */
function coreJsNotice() {
  const found = /version:"([\d.]+)",mode:"\w+",copyright:"([^"]+)",license:"([^"]+)"/.exec(readFileSync(POLYFILLS, "utf8"));
  if (!found) fail(`No core-js notice in ${POLYFILLS}: check which polyfills Next ships now.`);
  return `core-js ${found[1]}: MIT. Copyright ${found[2]} (${found[3]})`;
}

function notices(shipped) {
  // Every package compiled into Next, not only the ones in the server: the browser bundles hold
  // some too, and nothing in the build output records which.
  const sources = [...shipped.map(({ name }) => name), "tailwindcss"];
  const holders = new Map();
  const covered = new Set();
  for (const source of sources) {
    for (const file of licenceFiles(path.join("node_modules", source)).sort()) {
      const holder = path.dirname(path.relative("node_modules", file)).replace(`${NEXT_COMPILED}/`, "");
      const text = readFileSync(file, "utf8").trim();
      holders.set(text, [...(holders.get(text) ?? []), holder]);
      covered.add(holder);
    }
  }
  const compiled = packageNames(path.join(SERVER, "node_modules", NEXT_COMPILED));
  const bare = [...shipped.map(({ name }) => name), ...compiled].filter(
    (name) => ![...covered].some((holder) => holder === name || holder.startsWith(`${name}/`)),
  );
  const unknown = bare.filter((name) => !(name in WITHOUT_TEXT));
  if (unknown.length > 0) {
    fail(`No licence text for: ${unknown.join(", ")}. Find it, then add it to WITHOUT_TEXT in ${process.argv[1]}.`);
  }
  const rule = "-".repeat(100);
  return [
    "Third-party notices for the Honeybee Security dashboard\n",
    "The dashboard's server and its browser bundles contain code from these npm packages:\n",
    ...shipped.map(({ name, version, license }) => `  ${name} ${version} (${license})`),
    "\nNext.js compiles further packages into its own. The licences of all of them are below, although",
    "the image holds only some. The style sheet contains parts of Tailwind CSS. The Node.js runtime",
    "comes with the base image, which has its own licence files.\n",
    "Code that comes without a licence text of its own:\n",
    ...bare.map((name) => `  ${name}: ${WITHOUT_TEXT[name]}`),
    `  ${coreJsNotice()}`,
    `\nThe MIT licence:\n\n${MIT}`,
    ...[...holders].map(([text, names]) => `\n${rule}\n${names.join(", ")}\n${rule}\n\n${text}`),
    "",
  ].join("\n");
}

if (!existsSync(path.join(SERVER, "server.js"))) fail("No standalone build found; run `next build` first.");
cpSync("public", path.join(SERVER, "public"), { recursive: true });
cpSync(".next/static", path.join(SERVER, ".next/static"), { recursive: true });
const shipped = packages(path.join(SERVER, "node_modules"));
checkPackages(shipped);
writeFileSync(path.join(SERVER, "THIRD-PARTY-NOTICES.txt"), notices(shipped));
console.log(`Copied the static assets; wrote the notices for ${shipped.length} npm packages.`);
