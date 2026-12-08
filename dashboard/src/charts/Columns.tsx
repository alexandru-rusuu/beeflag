import { scaleLinear } from "d3-scale";
import { useState } from "react";
import { formatNumber } from "../lib/format";
import { useWidth } from "../lib/useSize";
import { axisNumber, ChartTooltip } from "./common";

export interface Column {
  key: string;
  /** axis label; only every n-th one is printed */
  label: string;
  /** tooltip title */
  title: string;
  value: number;
}

const MARGIN = { top: 10, right: 8, bottom: 24, left: 40 };

/** Path for a column: rounded data end (top), square at the baseline. */
function column(x: number, y: number, w: number, h: number) {
  const r = Math.min(4, w / 2, h);
  return `M${x},${y + h}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h}Z`;
}

/** Single-series column chart with a per-column hover tooltip. */
export function Columns({ data, unit, height = 180, color = "var(--color-series-1)" }: {
  data: Column[];
  unit: string;
  height?: number;
  color?: string;
}) {
  const [ref, width] = useWidth<HTMLDivElement>();
  const [hover, setHover] = useState<number | null>(null);
  const innerW = Math.max(10, width - MARGIN.left - MARGIN.right);
  const innerH = height - MARGIN.top - MARGIN.bottom;
  const y = scaleLinear().domain([0, Math.max(1, ...data.map((d) => d.value))]).nice(4).range([innerH, 0]);
  const band = innerW / Math.max(1, data.length);
  const barW = Math.max(2, Math.min(24, band - 2));
  const labelEvery = Math.max(1, Math.ceil(data.length / Math.max(1, Math.floor(innerW / 48))));
  const hovered = hover != null ? data[hover] : null;

  return (
    <div ref={ref} className="relative">
      <svg width={width} height={height} role="img" aria-label={`Column chart of ${unit}`} className="block">
        <g transform={`translate(${MARGIN.left},${MARGIN.top})`}>
          {y.ticks(4).map((tick) => (
            <g key={tick} transform={`translate(0,${y(tick)})`}>
              <line x2={innerW} stroke={tick === 0 ? "var(--color-axis)" : "var(--color-grid)"} />
              <text x={-8} dy="0.32em" textAnchor="end" className="num fill-ink-3 text-[11px]">{axisNumber(tick)}</text>
            </g>
          ))}
          {data.map((d, i) => {
            const x = i * band + (band - barW) / 2;
            const h = innerH - y(d.value);
            return (
              <g key={d.key}>
                {h > 0 && (
                  <path d={column(x, y(d.value), barW, h)} fill={color} opacity={hover == null || hover === i ? 1 : 0.55} />
                )}
                {i % labelEvery === 0 && (
                  <text x={x + barW / 2} y={innerH + 16} textAnchor="middle" className="num fill-ink-3 text-[11px]">{d.label}</text>
                )}
                <rect
                  x={i * band}
                  width={band}
                  height={innerH}
                  fill="transparent"
                  tabIndex={0}
                  aria-label={`${d.title}: ${formatNumber(d.value)} ${unit}`}
                  onPointerEnter={() => setHover(i)}
                  onFocus={() => setHover(i)}
                  onPointerLeave={() => setHover(null)}
                  onBlur={() => setHover(null)}
                  className="outline-none"
                />
              </g>
            );
          })}
        </g>
      </svg>
      {hovered && hover != null && (
        <ChartTooltip x={MARGIN.left + hover * band + band / 2} y={MARGIN.top + y(hovered.value)} flip={hover > data.length / 2}>
          <div className="num text-sm font-semibold text-ink">{formatNumber(hovered.value)}</div>
          <div className="text-ink-2">{unit} · {hovered.title}</div>
        </ChartTooltip>
      )}
    </div>
  );
}
