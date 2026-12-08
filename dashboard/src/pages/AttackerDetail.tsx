import { ArrowLeft, Check, ShieldAlert, X } from "lucide-react";
import { useMemo, useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { BarList } from "../charts/BarList";
import { Columns } from "../charts/Columns";
import { DataTable, ViewToggle } from "../charts/common";
import { Mono, SessionLink, StatusCode, Tag, Tags } from "../components/bits";
import { Lookups } from "../components/Lookups";
import {
  Badge, Card, CopyButton, Empty, ErrorNote, Flag, KeyValue, Loading, PageHeader, StatTile, table,
} from "../components/ui";
import { useApi } from "../lib/api";
import {
  countryName, formatDateTime, formatDuration, formatNumber, formatShortDateTime, timeAgo,
} from "../lib/format";
import { EVENT_TYPES } from "../lib/labels";
import type { IpDetail } from "../lib/types";

const DAY = 86400;

function dayLabel(t: number) {
  return new Date(t * 1000).toLocaleDateString("en-GB", { day: "numeric", month: "short" });
}

export function AttackerDetailPage() {
  const { ip = "" } = useParams();
  const navigate = useNavigate();
  const { data: d, error } = useApi<IpDetail>(`/api/ips/${encodeURIComponent(ip)}`, {}, 30_000);
  const [activityView, setActivityView] = useState<"chart" | "table">("chart");

  // One column per day between the first and last active day, zeros included.
  const days = useMemo(() => {
    if (!d?.activity.length) return [];
    const byDay = new Map(d.activity.map((a) => [a.t, a.count]));
    const first = d.activity[0].t;
    const last = d.activity[d.activity.length - 1].t;
    const out = [];
    for (let t = Math.max(first, last - 89 * DAY); t <= last; t += DAY) {
      out.push({ key: String(t), label: dayLabel(t), title: dayLabel(t), value: byDay.get(t) ?? 0 });
    }
    return out;
  }, [d]);

  // What this IP was up to: tags from its commands and HTTP requests together.
  const behaviour = useMemo(() => {
    const counts = new Map<string, number>();
    for (const row of [...(d?.commands ?? []), ...(d?.http_requests ?? [])]) {
      for (const t of row.tags) counts.set(t, (counts.get(t) ?? 0) + 1);
    }
    return [...counts.entries()].sort((a, b) => b[1] - a[1]);
  }, [d]);

  if (error) {
    return (
      <>
        <Link to="/attackers" className="mb-4 inline-flex items-center gap-1.5 text-sm text-ink-2 hover:text-ink">
          <ArrowLeft className="size-4" /> Attackers
        </Link>
        <ErrorNote error={error} />
      </>
    );
  }
  if (!d) return <Loading />;

  const typeCount = (type: string) => d.event_types.find((e) => e.value === type)?.count ?? 0;
  const logins = typeCount("ssh.auth");

  return (
    <>
      <Link to="/attackers" className="mb-4 inline-flex items-center gap-1.5 text-sm text-ink-2 hover:text-ink">
        <ArrowLeft className="size-4" /> Attackers
      </Link>
      <PageHeader
        title={
          <span className="inline-flex flex-wrap items-center gap-3">
            <Flag code={d.country_code} className="text-xl" />
            <span className="font-mono">{d.ip}</span>
            <CopyButton text={d.ip} label="Copy IP" />
          </span>
        }
        subtitle={
          <>
            {d.city ? `${d.city}, ` : ""}{countryName(d.country_code, d.country)}
            {d.asn ? ` · AS${d.asn} ${d.as_org ?? ""}` : ""}
            {` · first seen ${formatShortDateTime(d.first_seen)} · last seen ${timeAgo(d.last_seen)}`}
          </>
        }
        actions={<Lookups ip={d.ip} />}
      />

      {behaviour.length > 0 && (
        <div className="mb-4 flex flex-wrap items-center gap-1.5">
          <span className="mr-1 text-xs text-ink-3" title="Tags on its latest 100 commands and HTTP requests">Behaviour</span>
          {behaviour.map(([tag, n]) => (
            <span key={tag} className="inline-flex items-center gap-1">
              <Tag tag={tag} />
              <span className="num text-[11px] text-ink-3">×{n}</span>
            </span>
          ))}
        </div>
      )}

      <div className="grid grid-cols-2 gap-4 md:grid-cols-4">
        <StatTile label="Events" value={d.events} hint={<span className="text-ink-2">since {formatShortDateTime(d.first_seen)}</span>} />
        <StatTile
          label="SSH sessions"
          value={d.ssh_sessions}
          hint={<span className="text-ink-2">{d.logged_in_sessions ? `${formatNumber(d.logged_in_sessions)} logged in` : "never logged in"}</span>}
        />
        <StatTile label="Login attempts" value={logins} hint={<span className="text-ink-2">{d.credentials.length} distinct pairs</span>} />
        <StatTile
          label="Commands · HTTP"
          value={typeCount("ssh.command") + typeCount("http.request")}
          hint={<span className="text-ink-2">{formatNumber(typeCount("ssh.command"))} commands · {formatNumber(typeCount("http.request"))} requests</span>}
        />
      </div>

      <div className="mt-4 grid grid-cols-1 gap-4 lg:grid-cols-3">
        <Card
          className="lg:col-span-2"
          title="Activity"
          subtitle="Events per day (UTC)"
          actions={<ViewToggle value={activityView} onChange={setActivityView} />}
        >
          {activityView === "chart" ? (
            <Columns data={days} unit="events" height={200} />
          ) : (
            <DataTable
              columns={[{ label: "Day" }, { label: "Events", numeric: true }]}
              rows={days.filter((x) => x.value).map((x) => [x.title, formatNumber(x.value)])}
            />
          )}
        </Card>
        <Card title="What it did" subtitle="Events by type">
          <BarList
            items={d.event_types.map((e) => ({
              key: e.value, label: EVENT_TYPES[e.value]?.label ?? e.value, value: e.count, title: e.value,
            }))}
          />
        </Card>

        <Card className="lg:col-span-2" title="Profile">
          <KeyValue
            items={[
              ["IP address", <Mono key="ip">{d.ip}</Mono>],
              ["Location", <span key="l" className="inline-flex items-center gap-2"><Flag code={d.country_code} />{d.city ? `${d.city}, ` : ""}{countryName(d.country_code, d.country)}</span>],
              ["Network", d.asn ? `AS${d.asn} ${d.as_org ?? ""}` : "Unknown"],
              ["Coordinates", d.lat != null && d.lon != null ? `${d.lat.toFixed(2)}, ${d.lon.toFixed(2)} (approximate)` : "–"],
              ["First seen", formatDateTime(d.first_seen)],
              ["Last seen", formatDateTime(d.last_seen)],
            ]}
          />
        </Card>
        <Card title="Passwords tried" subtitle="Most frequent first" bodyClassName="p-0">
          {d.credentials.length === 0 ? (
            <div className="p-5"><Empty>No SSH logins from this IP.</Empty></div>
          ) : (
            <ul className="max-h-72 overflow-y-auto">
              {d.credentials.map((c) => (
                <li key={`${c.username}\u0000${c.password}`} className="flex items-center gap-3 border-b border-line px-5 py-2 last:border-0">
                  <span className="min-w-0 flex-1 truncate font-mono text-[12.5px]">
                    {c.username} <span className="text-ink-3">/</span> {c.password}
                  </span>
                  <span className="num text-xs text-ink-2">×{c.count}</span>
                  {c.success ? <Badge tone="good" icon={<Check className="size-3" />}>OK</Badge> : <X className="size-3.5 text-ink-3" aria-label="Rejected" />}
                </li>
              ))}
            </ul>
          )}
        </Card>

        {d.downloads.length > 0 && (
          <Card
            className="lg:col-span-3"
            title={<span className="inline-flex items-center gap-2"><ShieldAlert className="size-4 text-critical-ink" />Malware and script URLs</span>}
            subtitle="Never fetched by BeeFlag"
            bodyClassName="p-0"
          >
            <ul>
              {d.downloads.map((dl) => (
                <li key={dl.url} className="flex items-center gap-3 border-b border-line px-5 py-2 last:border-0">
                  <Mono className="min-w-0 flex-1 break-all text-critical-ink">{dl.url.replace(/^http/, "hxxp")}</Mono>
                  <CopyButton text={dl.url} label="Copy URL" />
                  <span className="num text-xs text-ink-2">×{dl.count}</span>
                  <span className="text-xs whitespace-nowrap text-ink-3">{timeAgo(dl.last_seen)}</span>
                </li>
              ))}
            </ul>
          </Card>
        )}

        {d.sessions.length > 0 && (
          <Card className="lg:col-span-3" title="SSH sessions" subtitle={`Latest ${d.sessions.length}`} bodyClassName="p-0">
            <div className={`${table.wrap} max-h-96`}>
              <table className={table.table}>
                <thead>
                  <tr>
                    <th className={table.th}>Started</th>
                    <th className={table.th}>SSH client</th>
                    <th className={`${table.th} text-right`}>Attempts</th>
                    <th className={table.th}>Login</th>
                    <th className={`${table.th} text-right`}>Commands</th>
                    <th className={`${table.th} text-right`}>Duration</th>
                  </tr>
                </thead>
                <tbody>
                  {d.sessions.map((s) => (
                    <tr key={s.id} className={table.clickable} onClick={() => navigate(`/sessions/${s.id}`)}>
                      <td className={`${table.td} whitespace-nowrap text-ink-2`}>{formatShortDateTime(s.started_at)}</td>
                      <td className={`${table.td} max-w-56 truncate`}><Mono className="text-ink-2">{s.client_version?.replace("SSH-2.0-", "") ?? "–"}</Mono></td>
                      <td className={`${table.td} num text-right`}>{s.auth_attempts}</td>
                      <td className={table.td}>
                        {s.login_success ? (
                          <Badge tone="good" icon={<Check className="size-3" />}><Mono>{s.username} / {s.password}</Mono></Badge>
                        ) : (
                          <span className="text-ink-3">{s.auth_attempts ? "Rejected" : "No login"}</span>
                        )}
                      </td>
                      <td className={`${table.td} num text-right ${s.commands ? "font-semibold text-honey-ink" : "text-ink-3"}`}>{s.commands}</td>
                      <td className={`${table.td} num text-right text-ink-2`}>{s.ended_at ? formatDuration(s.ended_at - s.started_at) : "open"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
        )}

        {d.commands.length > 0 && (
          <Card className="lg:col-span-3" title="Commands" subtitle={`Latest ${d.commands.length}, newest first`} bodyClassName="p-0">
            <div className={`${table.wrap} max-h-96`}>
              <table className={table.table}>
                <thead>
                  <tr>
                    <th className={table.th}>Time</th>
                    <th className={table.th}>Command</th>
                    <th className={table.th}>Tags</th>
                    <th className={table.th}>Session</th>
                  </tr>
                </thead>
                <tbody>
                  {d.commands.map((c) => (
                    <tr key={c.id} className={table.row}>
                      <td className={`${table.td} whitespace-nowrap text-ink-2`}>{formatShortDateTime(c.ts)}</td>
                      <td className={`${table.td} max-w-xl`}><Mono className="break-all text-ink">{c.command}</Mono></td>
                      <td className={table.td}><Tags tags={c.tags} /></td>
                      <td className={`${table.td} whitespace-nowrap`}><SessionLink id={c.session_id}>Open →</SessionLink></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
        )}

        {d.http_requests.length > 0 && (
          <Card className="lg:col-span-3" title="HTTP requests" subtitle={`Latest ${d.http_requests.length}, newest first`} bodyClassName="p-0">
            <div className={`${table.wrap} max-h-96`}>
              <table className={table.table}>
                <thead>
                  <tr>
                    <th className={table.th}>Time</th>
                    <th className={table.th}>Request</th>
                    <th className={`${table.th} text-right`}>Status</th>
                    <th className={table.th}>Tags</th>
                    <th className={table.th}>User agent</th>
                  </tr>
                </thead>
                <tbody>
                  {d.http_requests.map((r) => (
                    <tr key={r.id} className={table.row}>
                      <td className={`${table.td} whitespace-nowrap text-ink-2`}>{formatShortDateTime(r.ts)}</td>
                      <td className={`${table.td} max-w-md`}>
                        <span className="flex min-w-0 items-baseline gap-2">
                          <span className="w-10 shrink-0 font-mono text-[11px] font-semibold text-ink-2">{r.method}</span>
                          <Mono className="truncate text-ink">{r.path}{r.query ? <span className="text-ink-3">?{r.query}</span> : null}</Mono>
                        </span>
                      </td>
                      <td className={`${table.td} text-right`}><StatusCode status={r.status} /></td>
                      <td className={table.td}><Tags tags={r.tags} max={3} /></td>
                      <td className={`${table.td} max-w-64 truncate font-mono text-[12px] text-ink-3`} title={r.user_agent ?? ""}>{r.user_agent ?? "(none)"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
        )}
      </div>
    </>
  );
}
