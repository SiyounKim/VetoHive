"use client";

import { useId, useState, type KeyboardEvent } from "react";
import type { Bucketed } from "@/lib/series";
import { niceTicks } from "@/lib/scale";
import { fmtCompact, fmtInt } from "@/lib/format";
import { cx } from "../ui";
import { useWidth } from "./use-width";

export interface ColumnSeries<K extends string> {
  key: K;
  label: string;
  /** Mark fill class (viz-s1..s3, viz-st-*), assigned per entity, never by rank. */
  markClass: string;
  /** Matching key class for legend and tooltip (key-s1..s3, key-st-*). */
  keyClass: string;
}

const MARGIN = { top: 8, right: 8, bottom: 24 };
const GAP = 2; // surface gap between stacked segments
const RADIUS = 4; // rounded data end; the baseline end stays square

/** Path for a bar whose top corners are rounded and bottom corners square. */
function topRoundedBar(x: number, y: number, w: number, h: number): string {
  const r = Math.max(0, Math.min(RADIUS, w / 2, h));
  return [
    `M${x},${y + h}`,
    `V${y + r}`,
    `Q${x},${y} ${x + r},${y}`,
    `H${x + w - r}`,
    `Q${x + w},${y} ${x + w},${y + r}`,
    `V${y + h}`,
    "Z",
  ].join(" ");
}

/**
 * Stacked columns over time (part-to-whole across several wholes). Hover or keyboard focus
 * shows one tooltip listing every series in the bucket; the whole column band is the hit target.
 */
export function StackedColumns<K extends string>({
  data,
  series,
  formatX,
  formatTooltipX,
  ariaLabel,
  height = 200,
  emptyLabel = "No data in this window",
}: {
  data: Bucketed<K>[];
  series: ColumnSeries<K>[];
  formatX: (t: number) => string;
  formatTooltipX?: (t: number) => string;
  ariaLabel: string;
  height?: number;
  emptyLabel?: string;
}) {
  const [ref, width] = useWidth<HTMLDivElement>();
  const [active, setActive] = useState<number | null>(null);
  const descId = useId();

  const maxTotal = Math.max(0, ...data.map((d) => d.total));
  const ticks = niceTicks(maxTotal || 1, 4);
  const yMax = ticks[ticks.length - 1] ?? 1;
  const left = Math.max(28, fmtCompact(yMax).length * 7 + 10);
  const plotH = height;
  const innerW = Math.max(0, width - left - MARGIN.right);
  const n = data.length;
  const band = n ? innerW / n : 0;
  const barW = Math.max(2, Math.min(24, band * 0.62));
  const y = (v: number) => MARGIN.top + plotH - (v / yMax) * plotH;
  const svgH = MARGIN.top + plotH + MARGIN.bottom;
  const labelEvery = Math.max(1, Math.ceil(n / Math.max(1, Math.floor(innerW / 64))));
  const tipX = formatTooltipX ?? formatX;

  function onKeyDown(e: KeyboardEvent<SVGSVGElement>) {
    if (!n) return;
    const current = active ?? n - 1;
    const next =
      e.key === "ArrowRight" ? Math.min(n - 1, current + 1)
        : e.key === "ArrowLeft" ? Math.max(0, current - 1)
          : e.key === "Home" ? 0
            : e.key === "End" ? n - 1
              : null;
    if (next !== null) {
      e.preventDefault();
      setActive(next);
    } else if (e.key === "Escape") {
      setActive(null);
    }
  }

  const activeBucket = active !== null ? data[active] : undefined;
  const announcement = activeBucket
    ? `${tipX(activeBucket.t)}: ${series.map((s) => `${s.label} ${fmtInt(activeBucket.values[s.key])}`).join(", ")}. Total ${fmtInt(activeBucket.total)}.`
    : "";

  return (
    <div ref={ref} className="relative w-full">
      {width === 0 ? (
        <svg width="100%" height={svgH} aria-hidden="true" className="block" />
      ) : (
        <>
          <svg
            width={width}
            height={svgH}
            role="group"
            aria-label={`${ariaLabel}. Use left and right arrow keys to read each bucket; the table view lists every value.`}
            aria-describedby={descId}
            tabIndex={0}
            onKeyDown={onKeyDown}
            onFocus={() => setActive((a) => a ?? (n ? n - 1 : null))}
            onBlur={() => setActive(null)}
            onPointerLeave={() => setActive(null)}
            className={cx("block select-none", active !== null && "viz-dim")}
          >
            {ticks.map((t) => (
              <g key={t}>
                {t > 0 && <line className="viz-grid" x1={left} x2={left + innerW} y1={Math.round(y(t)) + 0.5} y2={Math.round(y(t)) + 0.5} />}
                <text className="viz-tick" x={left - 6} y={y(t)} dy="0.32em" textAnchor="end">
                  {fmtCompact(t)}
                </text>
              </g>
            ))}
            {data.map((d, i) => {
              const x = left + i * band + (band - barW) / 2;
              let cumulative = 0;
              let drewBelow = false;
              const topKey = [...series].reverse().find((s) => d.values[s.key] > 0)?.key;
              return (
                <g key={d.t}>
                  <g className={cx("viz-mark", active === i && "viz-active")}>
                    {series.map((s) => {
                      const v = d.values[s.key];
                      if (v <= 0) return null;
                      const y0 = y(cumulative);
                      cumulative += v;
                      const y1 = y(cumulative);
                      const bottom = drewBelow ? y0 - GAP : y0;
                      const h = bottom - y1;
                      drewBelow = true;
                      if (h < 0.5) return null;
                      return s.key === topKey ? (
                        <path key={s.key} className={s.markClass} d={topRoundedBar(x, y1, barW, h)} />
                      ) : (
                        <rect key={s.key} className={s.markClass} x={x} y={y1} width={barW} height={h} />
                      );
                    })}
                  </g>
                  {(n - 1 - i) % labelEvery === 0 && (
                    <text
                      className="viz-tick"
                      x={Math.min(Math.max(x + barW / 2, left + 14), left + innerW - 14)}
                      y={MARGIN.top + plotH + 16}
                      textAnchor="middle"
                    >
                      {formatX(d.t)}
                    </text>
                  )}
                  <rect
                    x={left + i * band}
                    y={MARGIN.top}
                    width={band}
                    height={plotH + MARGIN.bottom}
                    fill="transparent"
                    onPointerEnter={() => setActive(i)}
                    onPointerMove={() => setActive(i)}
                  />
                </g>
              );
            })}
            <line className="viz-baseline" x1={left} x2={left + innerW} y1={y(0) + 0.5} y2={y(0) + 0.5} />
            {maxTotal === 0 && (
              <text className="viz-tick" x={left + innerW / 2} y={MARGIN.top + plotH / 2} textAnchor="middle">
                {emptyLabel}
              </text>
            )}
          </svg>
          {activeBucket && active !== null && (
            <Tooltip
              x={left + active * band + band / 2}
              width={width}
              title={tipX(activeBucket.t)}
              rows={series.map((s) => ({ label: s.label, value: fmtInt(activeBucket.values[s.key]), keyClass: s.keyClass }))}
              total={fmtInt(activeBucket.total)}
            />
          )}
        </>
      )}
      <p id={descId} className="sr-only" aria-live="polite">
        {announcement}
      </p>
    </div>
  );
}

function Tooltip({
  x,
  width,
  title,
  rows,
  total,
}: {
  x: number;
  width: number;
  title: string;
  rows: { label: string; value: string; keyClass: string }[];
  total: string;
}) {
  const flip = x > width * 0.6;
  return (
    <div
      aria-hidden="true"
      className="pointer-events-none absolute top-0 z-10 min-w-40 rounded-md border border-line bg-raised px-3 py-2 text-xs shadow-lg"
      style={flip ? { right: width - x + 12 } : { left: x + 12 }}
    >
      <div className="mb-1 text-ink-2">{title}</div>
      <table className="w-full">
        <tbody>
          {rows.map((r) => (
            <tr key={r.label}>
              <td className="pr-2 align-middle">
                <span className={cx("inline-block h-0.5 w-3", r.keyClass)} />
              </td>
              <td className="num-col pr-2 text-right font-semibold text-ink">{r.value}</td>
              <td className="text-ink-2">{r.label}</td>
            </tr>
          ))}
          <tr className="border-t border-line">
            <td />
            <td className="num-col pr-2 pt-1 text-right font-semibold text-ink">{total}</td>
            <td className="pt-1 text-ink-2">Total</td>
          </tr>
        </tbody>
      </table>
    </div>
  );
}
