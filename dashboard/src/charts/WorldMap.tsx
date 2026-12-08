import { geoEqualEarth, geoPath } from "d3-geo";
import type { Feature, FeatureCollection, Geometry } from "geojson";
import countries from "i18n-iso-countries";
import { useMemo, useState } from "react";
import { useNavigate } from "react-router";
import { feature } from "topojson-client";
import type { GeometryCollection, Topology } from "topojson-specification";
import world from "world-atlas/countries-110m.json";
import { Flag } from "../components/ui";
import { countryName, formatNumber, formatPercent } from "../lib/format";
import type { CountryStat } from "../lib/types";
import { useWidth } from "../lib/useSize";
import { ChartTooltip, NO_DATA, sequentialColor } from "./common";

const topology = world as unknown as Topology<{ countries: GeometryCollection }>;
const LAND = (feature(topology, topology.objects.countries) as FeatureCollection<Geometry>).features
  .filter((f) => f.id !== "010"); // Antarctica

/** Choropleth of attack events per country, on a log scale so small sources stay visible. */
export function WorldMap({ data }: { data: CountryStat[] }) {
  const [ref, width] = useWidth<HTMLDivElement>(800);
  const [hover, setHover] = useState<{ stat: CountryStat | null; name: string; x: number; y: number } | null>(null);
  const navigate = useNavigate();
  const height = Math.round(width * 0.46);

  const byNumeric = useMemo(() => {
    const map = new Map<string, CountryStat>();
    for (const stat of data) {
      const numeric = countries.alpha2ToNumeric(stat.country_code);
      if (numeric) map.set(numeric, stat);
    }
    return map;
  }, [data]);

  const total = data.reduce((sum, c) => sum + c.events, 0);
  const top = Math.max(1, ...data.map((c) => c.events));
  const shade = (events: number) => sequentialColor(Math.log1p(events) / Math.log1p(top));

  const path = useMemo(() => {
    const projection = geoEqualEarth().fitExtent([[0, 4], [width, height - 4]], {
      type: "FeatureCollection",
      features: LAND,
    } as FeatureCollection);
    return geoPath(projection);
  }, [width, height]);

  return (
    <div ref={ref} className="relative">
      <svg width={width} height={height} role="img" aria-label="World map of attack sources" className="block">
        {LAND.map((f: Feature<Geometry>) => {
          const stat = byNumeric.get(String(f.id)) ?? null;
          const d = path(f) ?? "";
          const name = (f.properties as { name?: string } | null)?.name ?? "Unknown";
          const active = hover?.name === name;
          return (
            <path
              key={String(f.id ?? name)}
              d={d}
              fill={stat ? shade(stat.events) : NO_DATA}
              stroke={active ? "var(--color-ink)" : "var(--color-surface)"}
              strokeWidth={active ? 1.2 : 0.6}
              className={stat ? "cursor-pointer" : undefined}
              onPointerMove={(e) => {
                const box = e.currentTarget.ownerSVGElement?.getBoundingClientRect();
                setHover({ stat, name, x: e.clientX - (box?.left ?? 0), y: e.clientY - (box?.top ?? 0) });
              }}
              onPointerLeave={() => setHover(null)}
              onClick={() => stat && navigate(`/attackers?country=${stat.country_code}`)}
            />
          );
        })}
      </svg>
      <div className="mt-2 flex items-center justify-between gap-3 text-[11px] text-ink-3">
        <span>Click a country to see its attackers</span>
        <span className="flex items-center gap-2">
          <span className="num">1</span>
          <span
            className="h-2 w-28 rounded-full"
            style={{ background: `linear-gradient(90deg, ${[0, 0.25, 0.5, 0.75, 1].map((t) => sequentialColor(t)).join(",")})` }}
          />
          <span className="num">{formatNumber(top)}</span>
          <span>events (log scale)</span>
        </span>
      </div>
      {hover && (
        <ChartTooltip x={hover.x} y={hover.y} flip={hover.x > width * 0.6}>
          <div className="mb-1 flex items-center gap-2 font-medium text-ink">
            {hover.stat && <Flag code={hover.stat.country_code} />}
            {hover.stat ? countryName(hover.stat.country_code, hover.stat.country) : hover.name}
          </div>
          {hover.stat ? (
            <>
              <div className="num"><span className="font-semibold text-ink">{formatNumber(hover.stat.events)}</span> <span className="text-ink-2">events ({formatPercent(hover.stat.events, total)})</span></div>
              <div className="num"><span className="font-semibold text-ink">{formatNumber(hover.stat.ips)}</span> <span className="text-ink-2">attacking IPs</span></div>
            </>
          ) : (
            <div className="text-ink-3">No attacks in this period</div>
          )}
        </ChartTooltip>
      )}
    </div>
  );
}
