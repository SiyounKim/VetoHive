// `output: "standalone"` leaves static assets out of .next/standalone; the self-contained server
// needs them next to it (https://nextjs.org/docs/app/api-reference/config/next-config-js/output).
import { cpSync, existsSync } from "node:fs";

if (!existsSync(".next/standalone/server.js")) {
  console.error("No standalone build found; run `next build` first.");
  process.exit(1);
}
cpSync("public", ".next/standalone/public", { recursive: true });
cpSync(".next/static", ".next/standalone/.next/static", { recursive: true });
console.log("Copied public/ and .next/static/ into .next/standalone/");
