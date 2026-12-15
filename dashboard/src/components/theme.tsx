"use client";

import { useEffect, useState } from "react";

type Theme = "system" | "light" | "dark";

function read(key: string): string | null {
  try {
    return window.localStorage.getItem(key);
  } catch {
    return null;
  }
}

function write(key: string, value: string | null): void {
  try {
    if (value === null) window.localStorage.removeItem(key);
    else window.localStorage.setItem(key, value);
  } catch {
    /* storage unavailable: the choice lasts for this page only */
  }
}

/** Theme (system/light/dark) and the texture accessibility setting, applied to <html>. */
export function DisplaySettings() {
  const [theme, setTheme] = useState<Theme>("system");
  const [texture, setTexture] = useState(false);

  useEffect(() => {
    const saved = read("hb-theme");
    // Reflect what public/theme-init.js already applied before paint.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    setTheme(saved === "light" || saved === "dark" ? saved : "system");
    setTexture(read("hb-texture") === "on");
  }, []);

  function applyTheme(next: Theme) {
    setTheme(next);
    const root = document.documentElement;
    if (next === "system") root.removeAttribute("data-theme");
    else root.setAttribute("data-theme", next);
    write("hb-theme", next === "system" ? null : next);
  }

  function applyTexture(on: boolean) {
    setTexture(on);
    if (on) document.documentElement.setAttribute("data-texture", "on");
    else document.documentElement.removeAttribute("data-texture");
    write("hb-texture", on ? "on" : null);
  }

  return (
    <div className="flex items-center gap-3 text-xs text-ink-2">
      <label className="flex items-center gap-1.5">
        <span>Theme</span>
        <select
          value={theme}
          onChange={(e) => applyTheme(e.target.value as Theme)}
          className="rounded border border-line bg-surface px-1.5 py-1 text-xs text-ink"
        >
          <option value="system">System</option>
          <option value="light">Light</option>
          <option value="dark">Dark</option>
        </select>
      </label>
      <label className="flex items-center gap-1.5" title="Adds hatch patterns to chart colors (color-vision deficiency, print)">
        <input type="checkbox" checked={texture} onChange={(e) => applyTexture(e.target.checked)} />
        <span>Chart patterns</span>
      </label>
    </div>
  );
}
