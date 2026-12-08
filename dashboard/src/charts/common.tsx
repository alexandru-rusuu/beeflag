import clsx from "clsx";
import { scaleLinear } from "d3-scale";
import { BarChart3, Table2 } from "lucide-react";
import type { ReactNode } from "react";
import { formatCompact } from "../lib/format";

/** Dark-mode sequential blue, from near the surface (low) to light (high). */
export const SEQUENTIAL = [
  "#0f4a96", "#1757ac", "#1b64be", "#2370cd", "#257de0", "#338ced", "#519ced", "#6aabf1",
  "#84b9f3", "#9dc8f7",
];
export const NO_DATA = "#24211e";

export function sequentialColor(t: number): string {
  const scale = scaleLinear<string>()
    .domain(SEQUENTIAL.map((_, i) => i / (SEQUENTIAL.length - 1)))
    .range(SEQUENTIAL)
    .clamp(true);
  return scale(t);
}

export function axisNumber(n: number): string {
  return formatCompact(n);
}

/** Floating tooltip. Values lead, labels follow; keys are short strokes, not boxes. */
export function ChartTooltip({ x, y, flip, children }: {
  x: number;
  y: number;
  flip: boolean;
  children: ReactNode;
}) {
  return (
    <div
      role="status"
      className="pointer-events-none absolute z-20 min-w-40 rounded-lg border border-line-strong bg-[#24211e]/95 px-3 py-2 text-xs shadow-xl backdrop-blur-sm"
      style={{ left: x, top: y, transform: `translate(${flip ? "calc(-100% - 14px)" : "14px"}, -50%)` }}
    >
      {children}
    </div>
  );
}

export function TooltipRow({ color, value, label }: { color?: string; value: ReactNode; label: ReactNode }) {
  return (
    <div className="flex items-center gap-2 py-0.5">
      {color && <span className="h-0.5 w-3 shrink-0 rounded-full" style={{ background: color }} />}
      <span className="num font-semibold text-ink">{value}</span>
      <span className="text-ink-2">{label}</span>
    </div>
  );
}

export function LegendItem({ color, label, kind = "rect" }: { color: string; label: ReactNode; kind?: "rect" | "line" }) {
  return (
    <span className="inline-flex items-center gap-1.5 text-xs text-ink-2">
      {kind === "rect" ? (
        <span className="size-2.5 rounded-[3px]" style={{ background: color }} />
      ) : (
        <span className="h-0.5 w-3.5 rounded-full" style={{ background: color }} />
      )}
      {label}
    </span>
  );
}

/** "Chart | Table" switch: every chart has a table twin. */
export function ViewToggle({ value, onChange }: { value: "chart" | "table"; onChange: (v: "chart" | "table") => void }) {
  return (
    <div className="inline-flex rounded-md border border-line p-0.5" role="radiogroup" aria-label="View">
      {(["chart", "table"] as const).map((v) => (
        <button
          key={v}
          role="radio"
          aria-checked={value === v}
          aria-label={v === "chart" ? "Chart view" : "Table view"}
          title={v === "chart" ? "Chart view" : "Table view"}
          onClick={() => onChange(v)}
          className={clsx("rounded p-1", value === v ? "bg-surface-3 text-ink" : "text-ink-3 hover:text-ink")}
        >
          {v === "chart" ? <BarChart3 className="size-3.5" /> : <Table2 className="size-3.5" />}
        </button>
      ))}
    </div>
  );
}

export function DataTable({ columns, rows, maxHeight = 320 }: {
  columns: { label: string; numeric?: boolean }[];
  rows: ReactNode[][];
  maxHeight?: number;
}) {
  return (
    <div className="overflow-auto rounded-lg border border-line" style={{ maxHeight }}>
      <table className="w-full border-collapse text-left text-xs">
        <thead>
          <tr>
            {columns.map((c) => (
              <th key={c.label} className={clsx("sticky top-0 border-b border-line bg-surface-2 px-3 py-2 font-medium text-ink-3", c.numeric && "text-right")}>
                {c.label}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row, i) => (
            <tr key={i} className="border-b border-line last:border-0">
              {row.map((cell, j) => (
                <td key={j} className={clsx("px-3 py-1.5 text-ink-2", columns[j]?.numeric && "num text-right")}>
                  {cell}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
