// Post-login redirect target. Only same-origin paths are accepted, so a crafted
// /login?next=https://evil.example (or //evil.example, /\evil.example) cannot send a freshly
// authenticated operator to another site.
export function safeNextPath(raw: string | null | undefined): string {
  if (!raw || raw.length > 2048) return "/";
  if (!raw.startsWith("/") || raw.startsWith("//") || raw.includes("\\")) return "/";
  if (/[\u0000-\u001f\u007f]/.test(raw)) return "/";
  let url: URL;
  try {
    url = new URL(raw, "https://dashboard.invalid");
  } catch {
    return "/";
  }
  if (url.origin !== "https://dashboard.invalid") return "/";
  if (url.pathname === "/login" || url.pathname.startsWith("/v1/")) return "/";
  return `${url.pathname}${url.search}${url.hash}`;
}
