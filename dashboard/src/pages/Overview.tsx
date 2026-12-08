import {
  Bug, Crosshair, Earth, Globe, KeyRound, LogIn, SquareTerminal, TerminalSquare,
} from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { BarList } from "../charts/BarList";
import { DataTable, ViewToggle } from "../charts/common";
import { Heatmap } from "../charts/Heatmap";
import { bucketLabel, TimelineChart, type Series } from "../charts/TimelineChart";
import { WorldMap } from "../charts/WorldMap";
import { Tag } from "../components/bits";
import { EventLine } from "../components/EventLine";
import { RangeControl, useRangeLabel } from "../components/Layout";
import { Card, Empty, ErrorNote, Flag, Loading, PageHeader, StatTile } from "../components/ui";
import { useApi } from "../lib/api";
import { countryName, formatNumber } from "../lib/format";
import { useRange } from "../lib/range";
import { useStream } from "../lib/stream";
import type {
  AsnStat, CommandStats, Credentials, EventPage, GeoData, HeatCell, HttpStats, Overview, Timeline,
  TimelinePoint,
} from "../lib/types";

const SERIES: Series<TimelinePoint>[] = [
  { key: "ssh_logins", label: "SSH logins", color: "var(--color-series-1)" },
  { key: "ssh_commands", label: "Commands", color: "var(--color-series-2)" },
  { key: "http_requests", label: "HTTP requests", color: "var(--color-series-3)" },
];

function Hero({ data }: { data: Overview }) {
  const { current, previous } = data;
  const change = previous && previous.events ? ((current.events - previous.events) / previous.events) * 100 : null;
  return (
    <div className="hex-bg relative flex h-full flex-col justify-between overflow-hidden rounded-xl border border-honey/25 bg-surface p-5">
      <div className="text-sm font-medium text-ink-2">Attack events</div>
      <div>
        <div className="text-6xl font-semibold tracking-tight text-ink">{formatNumber(current.events)}</div>
        <div className="mt-2 text-sm text-ink-2">
          from <span className="font-semibold text-ink">{formatNumber(current.unique_ips)}</span> IPs in{" "}
          <span className="font-semibold text-ink">{formatNumber(current.countries)}</span> countries
        </div>
        {change != null && (
          <div className="mt-1 text-xs text-ink-3">
            <span className="num text-ink-2">{change >= 0 ? "▲" : "▼"} {Math.abs(change).toFixed(1)}%</span> vs the previous period
          </div>
        )}
      </div>
    </div>
  );
}

export function OverviewPage() {
  const [range] = useRange();
  const rangeLabel = useRangeLabel();
  const refresh = 20_000;
  const overview = useApi<Overview>("/api/overview", { range }, refresh);
  const timeline = useApi<Timeline>("/api/timeline", { range }, refresh);
  const geo = useApi<GeoData>("/api/geo", { range }, 60_000);
  const creds = useApi<Credentials>("/api/credentials", { range, limit: 8 }, 60_000);
  const commands = useApi<CommandStats>("/api/commands", { range, limit: 8 }, 60_000);
  const http = useApi<HttpStats>("/api/http/stats", { range, limit: 8 }, 60_000);
  const asns = useApi<AsnStat[]>("/api/asns", { range, limit: 8 }, 60_000);
  const heat = useApi<HeatCell[]>("/api/heatmap", { range: range === "1h" || range === "24h" ? "7d" : range }, 60_000);
  const { events: streamed } = useStream();
  const recent = useApi<EventPage>("/api/events", { limit: 9 });
  const newestKnown = recent.data?.items[0]?.id ?? 0;
  const events = [...streamed.filter((e) => e.id > newestKnown), ...(recent.data?.items ?? [])];
  const [timelineView, setTimelineView] = useState<"chart" | "table">("chart");
  const [heatView, setHeatView] = useState<"chart" | "table">("chart");

  if (overview.error) return <ErrorNote error={overview.error} />;
  const o = overview.data;
  const c = o?.current;
  const p = o?.previous;

  return (
    <>
      <PageHeader
        title="Overview"
        subtitle={`Everything that hit the honeypot in the ${rangeLabel}.`}
        actions={<RangeControl />}
      />

      {!o ? (
        <Loading />
      ) : (
        <div className="grid grid-cols-2 gap-4 md:grid-cols-4 xl:grid-cols-6">
          <div className="col-span-2 row-span-2">
            <Hero data={o} />
          </div>
          <StatTile label="Login attempts" value={c?.login_attempts} previous={p?.login_attempts} icon={<KeyRound className="size-4" />} to="/credentials" />
          <StatTile label="Successful logins" value={c?.successful_logins} previous={p?.successful_logins} icon={<LogIn className="size-4" />} to="/sessions" />
          <StatTile label="Commands run" value={c?.commands} previous={p?.commands} icon={<TerminalSquare className="size-4" />} to="/commands" />
          <StatTile label="HTTP requests" value={c?.http_requests} previous={p?.http_requests} icon={<Globe className="size-4" />} to="/http" />
          <StatTile label="Unique attackers" value={c?.unique_ips} previous={p?.unique_ips} icon={<Crosshair className="size-4" />} to="/attackers" />
          <StatTile label="Countries" value={c?.countries} previous={p?.countries} icon={<Earth className="size-4" />} />
          <StatTile label="SSH sessions" value={c?.ssh_sessions} previous={p?.ssh_sessions} icon={<SquareTerminal className="size-4" />} to="/sessions" />
          <StatTile label="Malware URLs" value={c?.malware_urls} previous={p?.malware_urls} icon={<Bug className="size-4" />} to="/commands" />
        </div>
      )}

      <div className="mt-4 grid grid-cols-1 gap-4 xl:grid-cols-6">
        <Card
          className="xl:col-span-6"
          title="Attacks over time"
          subtitle={`Events per ${timeline.data && timeline.data.bucket >= 86400 ? "day" : timeline.data && timeline.data.bucket >= 3600 ? `${timeline.data.bucket / 3600} h` : "minute"}, local time`}
          actions={<ViewToggle value={timelineView} onChange={setTimelineView} />}
          dim={timeline.isFetching && timeline.isPlaceholderData}
        >
          {!timeline.data ? <Loading /> : timelineView === "chart" ? (
            <TimelineChart points={timeline.data.points} bucket={timeline.data.bucket} series={SERIES} />
          ) : (
            <DataTable
              columns={[{ label: "Period" }, ...SERIES.map((s) => ({ label: s.label, numeric: true }))]}
              rows={[...timeline.data.points].reverse().map((pt) => [
                bucketLabel(pt.t, timeline.data!.bucket),
                ...SERIES.map((s) => formatNumber(pt[s.key])),
              ])}
            />
          )}
        </Card>

        <Card className="xl:col-span-4" title="Where attacks come from" subtitle="Attack events per country" dim={geo.isFetching && geo.isPlaceholderData}>
          {!geo.data ? <Loading /> : geo.data.countries.length ? <WorldMap data={geo.data.countries} /> : <Empty>No located attackers yet. GeoIP data is downloaded on the first API start.</Empty>}
        </Card>
        <Card className="xl:col-span-2" title="Top countries" subtitle="Events · attacking IPs">
          {!geo.data ? <Loading /> : (
            <BarList
              items={geo.data.countries.slice(0, 10).map((cs) => ({
                key: cs.country_code,
                label: <span className="inline-flex items-center gap-2"><Flag code={cs.country_code} />{countryName(cs.country_code, cs.country)}</span>,
                value: cs.events,
                extra: `· ${formatNumber(cs.ips)} IPs`,
                href: `/attackers?country=${cs.country_code}`,
              }))}
            />
          )}
        </Card>

        <Card className="xl:col-span-2" title="Top passwords" subtitle="Tried on SSH" actions={<Link to="/credentials" className="text-xs text-honey-ink hover:underline">All</Link>}>
          {!creds.data ? <Loading /> : <BarList mono items={creds.data.passwords.map((v) => ({ key: v.value, label: v.value || "(empty)", value: v.count }))} />}
        </Card>
        <Card className="xl:col-span-2" title="Top usernames" subtitle="Tried on SSH">
          {!creds.data ? <Loading /> : <BarList mono items={creds.data.usernames.map((v) => ({ key: v.value, label: v.value || "(empty)", value: v.count }))} />}
        </Card>
        <Card className="xl:col-span-2" title="Top networks" subtitle="Autonomous systems the attacks come from">
          {!asns.data ? <Loading /> : (
            <BarList
              items={asns.data.map((a) => ({
                key: String(a.asn),
                label: <span><span className="text-ink-3">AS{a.asn}</span> {a.as_org}</span>,
                value: a.events,
                extra: `· ${formatNumber(a.ips)} IPs`,
              }))}
            />
          )}
        </Card>

        <Card
          className="xl:col-span-4"
          title="When they attack"
          subtitle={`Events by weekday and hour (UTC), ${range === "1h" || range === "24h" ? "last 7 days" : rangeLabel}`}
          actions={<ViewToggle value={heatView} onChange={setHeatView} />}
        >
          {!heat.data ? <Loading /> : <Heatmap cells={heat.data} view={heatView} />}
        </Card>
        <Card
          className="xl:col-span-2"
          title="Live activity"
          subtitle="Latest events; new ones slide in as they arrive"
          actions={<Link to="/live" className="text-xs text-honey-ink hover:underline">Open logs</Link>}
          bodyClassName="p-0 pb-2"
        >
          {events.length === 0 ? (
            <div className="p-5"><Empty>{recent.data ? "Waiting for the first attack…" : "Loading…"}</Empty></div>
          ) : (
            <div className="max-h-[260px] overflow-hidden">
              {events.slice(0, 9).map((e, i) => (
                <EventLine key={e.id} event={e} compact fresh={i === 0 && e.id > newestKnown} />
              ))}
            </div>
          )}
        </Card>

        <Card className="xl:col-span-3" title="Top commands" subtitle="Run after a successful login" actions={<Link to="/commands" className="text-xs text-honey-ink hover:underline">All</Link>}>
          {!commands.data ? <Loading /> : (
            <BarList mono color="var(--color-series-2)" items={commands.data.top.map((v) => ({ key: v.value, label: v.value, value: v.count, title: v.value }))} />
          )}
        </Card>
        <Card className="xl:col-span-3" title="What they are after" subtitle="Behaviour tags on commands and HTTP requests">
          {!commands.data || !http.data ? <Loading /> : (
            <BarList
              items={[...commands.data.tags, ...http.data.tags]
                .reduce<{ value: string; count: number }[]>((acc, t) => {
                  const found = acc.find((a) => a.value === t.value);
                  if (found) found.count += t.count;
                  else acc.push({ ...t });
                  return acc;
                }, [])
                .sort((a, b) => b.count - a.count)
                .slice(0, 9)
                .map((t) => ({ key: t.value, label: <Tag tag={t.value} />, value: t.count }))}
            />
          )}
        </Card>
      </div>
    </>
  );
}
