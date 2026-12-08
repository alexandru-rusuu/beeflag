import { useState } from "react";
import { formatNumber } from "../lib/format";
import type { HeatCell } from "../lib/types";
import { ChartTooltip, DataTable, NO_DATA, sequentialColor } from "./common";

const DAYS = [
  { label: "Mon", index: 1 }, { label: "Tue", index: 2 }, { label: "Wed", index: 3 },
  { label: "Thu", index: 4 }, { label: "Fri", index: 5 }, { label: "Sat", index: 6 },
  { label: "Sun", index: 0 },
];
const HOURS = Array.from({ length: 24 }, (_, h) => h);
const hh = (h: number) => String(h).padStart(2, "0");

/** Attacks by weekday and hour (UTC), one sequential hue. */
export function Heatmap({ cells, view }: { cells: HeatCell[]; view: "chart" | "table" }) {
  const [hover, setHover] = useState<{ day: number; hour: number; x: number; y: number } | null>(null);
  const counts = new Map(cells.map((c) => [`${c.weekday}-${c.hour}`, c.count]));
  const get = (day: number, hour: number) => counts.get(`${day}-${hour}`) ?? 0;
  const top = Math.max(1, ...cells.map((c) => c.count));

  if (view === "table") {
    return (
      <DataTable
        columns={[{ label: "Hour (UTC)" }, ...DAYS.map((d) => ({ label: d.label, numeric: true }))]}
        rows={HOURS.map((h) => [`${hh(h)}:00`, ...DAYS.map((d) => formatNumber(get(d.index, h)))])}
      />
    );
  }

  const hovered = hover ? get(hover.day, hover.hour) : 0;
  const dayLabel = hover ? DAYS.find((d) => d.index === hover.day)?.label : "";

  return (
    <div className="relative" onPointerLeave={() => setHover(null)}>
      <div className="grid gap-[2px]" style={{ gridTemplateColumns: "32px repeat(24, minmax(0, 1fr))" }}>
        {DAYS.map((d) => (
          <div key={d.index} className="contents">
            <div className="pr-2 text-right text-[11px] leading-[22px] text-ink-3">{d.label}</div>
            {HOURS.map((h) => {
              const count = get(d.index, h);
              const active = hover?.day === d.index && hover?.hour === h;
              return (
                <div
                  key={h}
                  className="h-[22px] rounded-[3px] transition-[filter]"
                  style={{
                    background: count ? sequentialColor(count / top) : NO_DATA,
                    filter: active ? "brightness(1.35)" : undefined,
                    outline: active ? "1px solid var(--color-ink-2)" : undefined,
                  }}
                  onPointerEnter={(e) => {
                    const box = (e.currentTarget.offsetParent as HTMLElement | null)?.getBoundingClientRect();
                    const r = e.currentTarget.getBoundingClientRect();
                    setHover({ day: d.index, hour: h, x: r.left - (box?.left ?? 0) + r.width / 2, y: r.top - (box?.top ?? 0) + r.height / 2 });
                  }}
                />
              );
            })}
          </div>
        ))}
        <div />
        {HOURS.map((h) => (
          <div key={h} className="num pt-1 text-center text-[10px] text-ink-3">
            {h % 3 === 0 ? hh(h) : ""}
          </div>
        ))}
      </div>
      <div className="mt-3 flex items-center justify-end gap-2 text-[11px] text-ink-3">
        <span>Fewer</span>
        <span
          className="h-2 w-28 rounded-full"
          style={{ background: `linear-gradient(90deg, ${[0, 0.25, 0.5, 0.75, 1].map((t) => sequentialColor(t)).join(",")})` }}
        />
        <span>More</span>
        <span className="num ml-1">(max {formatNumber(top)})</span>
      </div>
      {hover && (
        <ChartTooltip x={hover.x} y={hover.y} flip={hover.hour > 15}>
          <TooltipContent value={hovered} label={`${dayLabel} ${hh(hover.hour)}:00–${hh((hover.hour + 1) % 24)}:00 UTC`} />
        </ChartTooltip>
      )}
    </div>
  );
}

function TooltipContent({ value, label }: { value: number; label: string }) {
  return (
    <>
      <div className="num text-sm font-semibold text-ink">{formatNumber(value)}</div>
      <div className="text-ink-2">events · {label}</div>
    </>
  );
}
