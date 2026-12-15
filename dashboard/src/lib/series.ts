// Turns the API's sparse (bucket, key, count) rows into dense, zero-filled buckets so a chart
// shows quiet hours as zero instead of silently skipping them.

export interface Bucketed<K extends string> {
  t: number; // bucket start, epoch ms (UTC)
  values: Record<K, number>;
  total: number;
}

const HOUR = 3_600_000;
const DAY = 86_400_000;

export function bucketStart(t: number, unit: "hour" | "day"): number {
  return unit === "hour" ? Math.floor(t / HOUR) * HOUR : Math.floor(t / DAY) * DAY;
}

export function denseBuckets<R extends { t: string; count: number }, K extends string>(
  rows: readonly R[],
  keyOf: (row: R) => string,
  keys: readonly K[],
  opts: { unit: "hour" | "day"; windowHours: number; end: number },
): Bucketed<K>[] {
  const step = opts.unit === "hour" ? HOUR : DAY;
  const last = bucketStart(opts.end, opts.unit);
  const first = bucketStart(opts.end - opts.windowHours * HOUR, opts.unit);
  const zero = () => Object.fromEntries(keys.map((k) => [k, 0])) as Record<K, number>;
  const byTime = new Map<number, Record<K, number>>();
  for (let t = first; t <= last; t += step) byTime.set(t, zero());
  const known = new Set<string>(keys);
  for (const row of rows) {
    const t = bucketStart(Date.parse(row.t), opts.unit);
    const key = keyOf(row);
    if (Number.isNaN(t) || !known.has(key)) continue;
    const slot = byTime.get(t) ?? zero();
    slot[key as K] += row.count;
    byTime.set(t, slot);
  }
  return [...byTime.entries()]
    .sort(([a], [b]) => a - b)
    .map(([t, values]) => ({ t, values, total: keys.reduce((sum, k) => sum + values[k], 0) }));
}
