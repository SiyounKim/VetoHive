// Small inline icons (decorative: always next to a text label, so aria-hidden).
import type { ReactNode } from "react";

function Svg({ children, className = "h-4 w-4" }: { children: ReactNode; className?: string }) {
  return (
    <svg viewBox="0 0 16 16" className={className} aria-hidden="true" focusable="false">
      {children}
    </svg>
  );
}

/** Status glyphs: each shape differs, so state never depends on color alone. */
export function StatusGlyph({ tone, className }: { tone: Tone; className?: string }) {
  const cls = `${className ?? "h-3.5 w-3.5"} shrink-0`;
  switch (tone) {
    case "critical":
      return (
        <Svg className={cls}>
          <path className="viz-st-critical" d="M5 1h6l4 4v6l-4 4H5l-4-4V5z" />
          <path d="M7 4h2v5H7zM7 10.5h2v2H7z" fill="#fff" />
        </Svg>
      );
    case "serious":
      return (
        <Svg className={cls}>
          <path className="viz-st-serious" d="M8 1 15 14H1z" />
          <path d="M7.1 5.5h1.8v4.5H7.1zM7.1 11h1.8v1.8H7.1z" fill="#fff" />
        </Svg>
      );
    case "warning":
      return (
        <Svg className={cls}>
          <path className="viz-st-warning" d="M8 1 15 8 8 15 1 8z" />
          <path d="M7.1 4.5h1.8v4.5H7.1zM7.1 10h1.8v1.8H7.1z" fill="#0b0b0b" />
        </Svg>
      );
    case "good":
      return (
        <Svg className={cls}>
          <circle className="viz-st-good" cx="8" cy="8" r="7" />
          <path d="m4.6 8.2 2.2 2.2 4.6-4.8" stroke="#fff" strokeWidth="1.8" fill="none" strokeLinecap="round" strokeLinejoin="round" />
        </Svg>
      );
    case "low":
      return (
        <Svg className={cls}>
          <circle className="viz-st-low" cx="8" cy="8" r="5" />
        </Svg>
      );
    case "info":
    case "neutral":
    default:
      return (
        <Svg className={cls}>
          <circle cx="8" cy="8" r="5" fill="none" stroke="currentColor" strokeWidth="1.5" />
        </Svg>
      );
  }
}

export type Tone = "critical" | "serious" | "warning" | "good" | "low" | "info" | "neutral";

export const Icon = {
  overview: (
    <Svg>
      <path d="M1.5 1.5h5v6h-5zM9.5 1.5h5v3h-5zM9.5 7.5h5v7h-5zM1.5 10.5h5v4h-5z" fill="none" stroke="currentColor" strokeWidth="1.3" />
    </Svg>
  ),
  approvals: (
    <Svg>
      <path d="M2 8.5 6 12.5 14 3.5" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
    </Svg>
  ),
  events: (
    <Svg>
      <path d="M8 1.5 14.5 13.5h-13z" fill="none" stroke="currentColor" strokeWidth="1.3" strokeLinejoin="round" />
      <path d="M8 6v3.5M8 11.2v.3" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
    </Svg>
  ),
  incidents: (
    <Svg>
      <path d="M3 14.5V2M3 2.5h9l-2 3 2 3H3" fill="none" stroke="currentColor" strokeWidth="1.3" strokeLinejoin="round" />
    </Svg>
  ),
  calls: (
    <Svg>
      <path d="M1.5 4h9M7.5 1l3 3-3 3M14.5 12h-9M8.5 9l-3 3 3 3" fill="none" stroke="currentColor" strokeWidth="1.3" strokeLinecap="round" strokeLinejoin="round" />
    </Svg>
  ),
  agents: (
    <Svg>
      <rect x="2.5" y="4.5" width="11" height="8" rx="2" fill="none" stroke="currentColor" strokeWidth="1.3" />
      <path d="M8 1.5v3M5.5 8.5h.01M10.5 8.5h.01" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" />
    </Svg>
  ),
  policies: (
    <Svg>
      <path d="M8 1.5 13.5 3.5v4c0 3.5-2.5 5.8-5.5 7-3-1.2-5.5-3.5-5.5-7v-4z" fill="none" stroke="currentColor" strokeWidth="1.3" strokeLinejoin="round" />
    </Svg>
  ),
  integrations: (
    <Svg>
      <path d="M5.5 1.5v3M10.5 1.5v3M3.5 4.5h9v3a4.5 4.5 0 0 1-9 0zM8 12v2.5" fill="none" stroke="currentColor" strokeWidth="1.3" strokeLinecap="round" strokeLinejoin="round" />
    </Svg>
  ),
  audit: (
    <Svg>
      <path d="M3.5 1.5h6l3 3v10h-9z M5.5 7.5h5M5.5 10h5M5.5 12.5h3" fill="none" stroke="currentColor" strokeWidth="1.3" strokeLinejoin="round" />
    </Svg>
  ),
  usage: (
    <Svg>
      <path d="M2 14.5h12.5M3.5 12V8M7 12V4M10.5 12V6.5M14 12V2.5" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
    </Svg>
  ),
  detection: (
    <Svg>
      <circle cx="7" cy="7" r="4.8" fill="none" stroke="currentColor" strokeWidth="1.3" />
      <path d="m10.5 10.5 4 4" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
    </Svg>
  ),
  shadow: (
    <Svg>
      <path d="M5.5 1.5h9v9h-3M1.5 5.5h9v9h-9z" fill="none" stroke="currentColor" strokeWidth="1.3" strokeLinejoin="round" />
      <path d="M3.5 12V9.5M6 12V7.5M8.5 12V9" fill="none" stroke="currentColor" strokeWidth="1.3" strokeLinecap="round" />
    </Svg>
  ),
  users: (
    <Svg>
      <circle cx="6" cy="5" r="2.6" fill="none" stroke="currentColor" strokeWidth="1.3" />
      <path d="M1.5 14c.5-3 2.3-4.5 4.5-4.5s4 1.5 4.5 4.5M11 3.2a2.4 2.4 0 0 1 0 4.4M12.5 9.8c1.2.6 1.8 2 2 4.2" fill="none" stroke="currentColor" strokeWidth="1.3" strokeLinecap="round" />
    </Svg>
  ),
  tenant: (
    <Svg>
      <path d="M2.5 14.5v-10l5.5-3 5.5 3v10zM6 14.5v-4h4v4" fill="none" stroke="currentColor" strokeWidth="1.3" strokeLinejoin="round" />
    </Svg>
  ),
  account: (
    <Svg>
      <rect x="3" y="7" width="10" height="7.5" rx="1.5" fill="none" stroke="currentColor" strokeWidth="1.3" />
      <path d="M5.5 7V5a2.5 2.5 0 0 1 5 0v2M8 10v1.5" fill="none" stroke="currentColor" strokeWidth="1.3" strokeLinecap="round" />
    </Svg>
  ),
};
