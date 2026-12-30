"use client";

import { useId, useState, type KeyboardEvent } from "react";
import { fmtInt, fmtPct } from "@/lib/format";
import { cx } from "../ui";
import type { ColumnSeries } from "./stacked-columns";
import { useWidth } from "./use-width";

export interface StackedBarRow<K extends string> {
  key: string;
  label: string;
  values: Record<K, number>;
}

const BAR = 20;
const ROW = 58; // the label, the bar and the space below it
const LABEL = 18;
const GAP = 2; // surface gap between segments
const RADIUS = 4;
const ROOM_FOR_A_NUMBER = 34;

/** Square on the left, rounded where the data ends. */
function endRoundedBar(x: number, y: number, w: number): string {
  const r = Math.max(0, Math.min(RADIUS, w));
  return [`M${x},${y}`, `H${x + w - r}`, `Q${x + w},${y} ${x + w},${y + r}`, `V${y + BAR - r}`, `Q${x + w},${y + BAR} ${x + w - r},${y + BAR}`, `H${x}`, "Z"].join(" ");
}

/**
 * The same whole, split in several ways: one bar for each, all of one length. Hover or the arrow keys show
 * every part of a bar. Numbers stand above the segments that have room for them.
 */
export function StackedBars<K extends string>({ rows, series, ariaLabel }: { rows: StackedBarRow<K>[]; series: ColumnSeries<K>[]; ariaLabel: string }) {
  const [ref, width] = useWidth<HTMLDivElement>();
  const [active, setActive] = useState<number | null>(null);
  const descId = useId();
  const height = rows.length * ROW;
  const total = (row: StackedBarRow<K>) => series.reduce((sum, s) => sum + row.values[s.key], 0);

  function onKeyDown(e: KeyboardEvent<SVGSVGElement>) {
    const current = active ?? 0;
    const next = e.key === "ArrowDown" ? Math.min(rows.length - 1, current + 1) : e.key === "ArrowUp" ? Math.max(0, current - 1) : null;
    if (next !== null) {
      e.preventDefault();
      setActive(next);
    } else if (e.key === "Escape") setActive(null);
  }

  const shown = active === null ? undefined : rows[active];
  return (
    <div ref={ref} className="relative w-full">
      {width === 0 ? (
        <svg width="100%" height={height} aria-hidden="true" className="block" />
      ) : (
        <svg
          width={width}
          height={height}
          role="group"
          aria-label={`${ariaLabel}. Use up and down arrow keys to read each bar; the table view lists every value.`}
          aria-describedby={descId}
          tabIndex={0}
          onKeyDown={onKeyDown}
          onFocus={() => setActive((a) => a ?? 0)}
          onBlur={() => setActive(null)}
          onPointerLeave={() => setActive(null)}
          className={cx("block select-none", active !== null && "viz-dim")}
        >
          {rows.map((row, i) => {
            const top = i * ROW + LABEL + 14;
            const all = total(row) || 1;
            const present = series.filter((s) => row.values[s.key] > 0);
            const room = width - GAP * Math.max(0, present.length - 1);
            const spans = present.map((s, n) => {
              const before = present.slice(0, n).reduce((sum, p) => sum + (row.values[p.key] / all) * room + GAP, 0);
              return { series: s, x: before, w: (row.values[s.key] / all) * room, value: row.values[s.key] };
            });
            return (
              <g key={row.key}>
                <text className="viz-label" x={0} y={i * ROW + 12}>
                  {row.label}
                </text>
                <g className={cx("viz-mark", active === i && "viz-active")}>
                  {spans.map(({ series: s, x, w }, n) =>
                    n === spans.length - 1 ? (
                      <path key={s.key} className={s.markClass} d={endRoundedBar(x, top, w)} />
                    ) : (
                      <rect key={s.key} className={s.markClass} x={x} y={top} width={w} height={BAR} />
                    ),
                  )}
                </g>
                {spans.map(({ series: s, x, w, value }) =>
                  w >= ROOM_FOR_A_NUMBER ? (
                    <text key={s.key} className="viz-tick" x={x} y={top - 4}>
                      {fmtInt(value)}
                    </text>
                  ) : null,
                )}
                <rect x={0} y={i * ROW} width={width} height={ROW} fill="transparent" onPointerEnter={() => setActive(i)} onPointerMove={() => setActive(i)} />
              </g>
            );
          })}
        </svg>
      )}
      {shown && active !== null && (
        <div
          aria-hidden="true"
          className="pointer-events-none absolute right-0 z-10 min-w-48 rounded-md border border-line bg-raised px-3 py-2 text-xs shadow-lg"
          style={{ top: active * ROW + ROW - 4 }}
        >
          <div className="mb-1 text-ink-2">{shown.label}</div>
          {series.map((s) => (
            <div key={s.key} className="flex items-center gap-2">
              <span className={cx("inline-block h-0.5 w-3", s.keyClass)} />
              <strong className="num-col font-semibold text-ink">{fmtInt(shown.values[s.key])}</strong>
              <span className="text-ink-2">
                {s.label} · {fmtPct(shown.values[s.key] / (total(shown) || 1))}
              </span>
            </div>
          ))}
        </div>
      )}
      <p id={descId} className="sr-only" aria-live="polite">
        {shown ? `${shown.label}: ${series.map((s) => `${s.label} ${fmtInt(shown.values[s.key])}`).join(", ")}.` : ""}
      </p>
    </div>
  );
}
