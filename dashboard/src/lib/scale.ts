/** "Nice" axis ticks from zero: steps of 1, 2 or 5 x 10^k, at most `count` intervals. */
export function niceTicks(max: number, count = 4): number[] {
  if (!Number.isFinite(max) || max <= 0) return [0, 1];
  const rough = max / count;
  const magnitude = 10 ** Math.floor(Math.log10(rough));
  const residual = rough / magnitude;
  const step = (residual > 5 ? 10 : residual > 2 ? 5 : residual > 1 ? 2 : 1) * magnitude;
  const top = Math.ceil(max / step) * step;
  const ticks: number[] = [];
  for (let v = 0; v <= top + step / 2; v += step) ticks.push(Number(v.toPrecision(12)));
  return ticks;
}

export function linear(domainMax: number, rangeMax: number): (v: number) => number {
  const d = domainMax > 0 ? domainMax : 1;
  return (v) => (Math.max(0, v) / d) * rangeMax;
}
