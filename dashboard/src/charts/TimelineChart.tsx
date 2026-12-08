import { bisector, max } from "d3-array";
import { scaleLinear, scaleTime } from "d3-scale";
import { area, curveMonotoneX, line } from "d3-shape";
import { useMemo, useRef, useState, type KeyboardEvent, type PointerEvent } from "react";
import { formatNumber } from "../lib/format";
import { useWidth } from "../lib/useSize";
import { axisNumber, ChartTooltip, LegendItem, TooltipRow } from "./common";

export interface Series<T> {
  key: keyof T & string;
  label: string;
  color: string;
}

interface Props<T extends { t: number }> {
  points: T[];
  bucket: number;
  series: Series<T>[];
  height?: number;
}

const MARGIN = { top: 12, right: 120, bottom: 28, left: 44 };

function tickLabel(date: Date, span: number): string {
  if (span <= 2 * 86400) {
    return date.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" });
  }
  return date.toLocaleDateString("en-GB", { day: "numeric", month: "short" });
}

function bucketLabel(t: number, bucket: number): string {
  const start = new Date(t * 1000);
  const day = start.toLocaleDateString("en-GB", { weekday: "short", day: "numeric", month: "short" });
  if (bucket >= 86400) return day;
  const end = new Date((t + bucket) * 1000);
  const hm = (d: Date) => d.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" });
  return `${day}, ${hm(start)}–${hm(end)}`;
}

/**
 * Areas over time with a snapping crosshair. One y axis for every series (all are counts of
 * events), a legend, and end labels where they do not collide.
 */
export function TimelineChart<T extends { t: number }>({ points, bucket, series, height = 260 }: Props<T>) {
  const [ref, width] = useWidth<HTMLDivElement>();
  const svgRef = useRef<SVGSVGElement>(null);
  const [hover, setHover] = useState<number | null>(null);

  const innerW = Math.max(10, width - MARGIN.left - MARGIN.right);
  const innerH = height - MARGIN.top - MARGIN.bottom;
  const value = (p: T, key: keyof T) => Number(p[key]) || 0;

  const { x, y, span } = useMemo(() => {
    const first = points[0]?.t ?? 0;
    const last = points[points.length - 1]?.t ?? 1;
    const top = max(points, (p) => max(series, (s) => value(p, s.key))) || 1;
    return {
      x: scaleTime().domain([first * 1000, last * 1000]).range([0, innerW]),
      y: scaleLinear().domain([0, top]).nice(4).range([innerH, 0]),
      span: last - first,
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [points, series, innerW, innerH]);

  const paths = useMemo(() => series.map((s) => {
    const xOf = (p: T) => x(p.t * 1000);
    const yOf = (p: T) => y(value(p, s.key));
    return {
      ...s,
      area: area<T>().x(xOf).y0(innerH).y1(yOf).curve(curveMonotoneX)(points) ?? "",
      line: line<T>().x(xOf).y(yOf).curve(curveMonotoneX)(points) ?? "",
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }), [points, series, x, y, innerH]);

  // End labels: one per series at its last value, dropped when it would collide.
  const endLabels = useMemo(() => {
    const last = points[points.length - 1];
    if (!last) return [];
    const placed: { label: string; value: number; y: number }[] = [];
    const candidates = series
      .map((s) => ({ label: s.label, value: value(last, s.key), y: y(value(last, s.key)) }))
      .sort((a, b) => b.value - a.value);
    for (const c of candidates) {
      if (placed.every((p) => Math.abs(p.y - c.y) >= 15)) placed.push(c);
    }
    return placed;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [points, series, y]);

  const findIndex = (clientX: number) => {
    const rect = svgRef.current?.getBoundingClientRect();
    if (!rect || points.length === 0) return null;
    const px = clientX - rect.left - MARGIN.left;
    const t = x.invert(Math.max(0, Math.min(innerW, px))).getTime() / 1000;
    const i = bisector((p: T) => p.t).center(points, t);
    return Math.max(0, Math.min(points.length - 1, i));
  };

  const onPointerMove = (e: PointerEvent) => setHover(findIndex(e.clientX));
  const onKeyDown = (e: KeyboardEvent) => {
    if (e.key === "ArrowRight") setHover((h) => Math.min(points.length - 1, (h ?? -1) + 1));
    else if (e.key === "ArrowLeft") setHover((h) => Math.max(0, (h ?? points.length) - 1));
    else if (e.key === "Escape") setHover(null);
    else return;
    e.preventDefault();
  };

  const hovered = hover != null ? points[hover] : null;
  const hx = hovered ? x(hovered.t * 1000) : 0;
  const xTicks = x.ticks(Math.max(2, Math.floor(innerW / 110)));

  return (
    <div>
      <div className="mb-3 flex flex-wrap gap-4">
        {series.map((s) => (
          <LegendItem key={s.key} color={s.color} label={s.label} />
        ))}
      </div>
      <div ref={ref} className="relative">
        <svg
          ref={svgRef}
          width={width}
          height={height}
          role="img"
          aria-label={`Timeline of ${series.map((s) => s.label).join(", ")}. Use arrow keys to read values.`}
          tabIndex={0}
          onKeyDown={onKeyDown}
          onBlur={() => setHover(null)}
          className="block touch-none select-none outline-none"
        >
          <g transform={`translate(${MARGIN.left},${MARGIN.top})`}>
            {y.ticks(4).map((tick) => (
              <g key={tick} transform={`translate(0,${y(tick)})`}>
                <line x2={innerW} stroke={tick === 0 ? "var(--color-axis)" : "var(--color-grid)"} strokeWidth={1} />
                <text x={-8} dy="0.32em" textAnchor="end" className="num fill-ink-3 text-[11px]">
                  {axisNumber(tick)}
                </text>
              </g>
            ))}
            {xTicks.map((tick) => (
              <text
                key={tick.getTime()}
                x={x(tick)}
                y={innerH + 18}
                textAnchor="middle"
                className="num fill-ink-3 text-[11px]"
              >
                {tickLabel(tick, span)}
              </text>
            ))}
            {paths.map((p) => (
              <path key={`a-${p.key}`} d={p.area} fill={p.color} fillOpacity={0.1} />
            ))}
            {paths.map((p) => (
              <path key={`l-${p.key}`} d={p.line} fill="none" stroke={p.color} strokeWidth={2} strokeLinejoin="round" strokeLinecap="round" />
            ))}
            {endLabels.map((l) => (
              <text key={l.label} x={innerW + 10} y={l.y} dy="0.32em" className="fill-ink-2 text-[11px]">
                <tspan className="num fill-ink font-semibold">{axisNumber(l.value)}</tspan> {l.label}
              </text>
            ))}
            {hovered && (
              <g>
                <line x1={hx} x2={hx} y2={innerH} stroke="var(--color-ink-3)" strokeWidth={1} />
                {series.map((s) => (
                  <circle
                    key={s.key}
                    cx={hx}
                    cy={y(value(hovered, s.key))}
                    r={4}
                    fill={s.color}
                    stroke="var(--color-surface)"
                    strokeWidth={2}
                  />
                ))}
              </g>
            )}
            <rect
              width={innerW}
              height={innerH}
              fill="transparent"
              onPointerMove={onPointerMove}
              onPointerDown={onPointerMove}
              onPointerLeave={() => setHover(null)}
            />
          </g>
        </svg>
        {hovered && (
          <ChartTooltip x={MARGIN.left + hx} y={MARGIN.top + innerH / 2} flip={hx > innerW * 0.6}>
            <div className="mb-1 text-ink-3">{bucketLabel(hovered.t, bucket)}</div>
            {series.map((s) => (
              <TooltipRow key={s.key} color={s.color} value={formatNumber(value(hovered, s.key))} label={s.label} />
            ))}
          </ChartTooltip>
        )}
      </div>
    </div>
  );
}

export { bucketLabel };
