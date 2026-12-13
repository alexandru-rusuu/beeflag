import { ArrowLeft, Check, X } from "lucide-react";
import { Link, useParams } from "react-router";
import { EventBadge, Mono, Tags } from "../components/bits";
import { Lookups } from "../components/Lookups";
import { Terminal } from "../components/Terminal";
import {
  Badge, Card, CopyButton, Empty, ErrorNote, Flag, IpLink, KeyValue, Loading, PageHeader, table,
} from "../components/ui";
import { useApi } from "../lib/api";
import { countryName, formatDateTime, formatDuration } from "../lib/format";
import type { SessionDetail } from "../lib/types";

const offset = (ts: number, start: number) => `+${(ts - start).toFixed(1)}s`;

export function SessionDetailPage() {
  const { id = "" } = useParams();
  const { data: s, error } = useApi<SessionDetail>(`/api/sessions/${encodeURIComponent(id)}`);

  if (error) return <ErrorNote error={error} />;
  if (!s) return <Loading />;

  const other = s.events.filter((e) => e.type === "ssh.tunnel" || e.type === "ssh.download" || e.type === "ssh.upload");
  const duration = s.ended_at ? s.ended_at - s.started_at : null;

  return (
    <>
      <Link to="/sessions" className="mb-4 inline-flex items-center gap-1.5 text-sm text-ink-2 hover:text-ink">
        <ArrowLeft className="size-4" /> SSH sessions
      </Link>
      <PageHeader
        title={
          <span className="inline-flex flex-wrap items-center gap-3">
            <Flag code={s.country_code} className="text-xl" />
            SSH session from <span className="font-mono">{s.src_ip}</span>
          </span>
        }
        subtitle={`${formatDateTime(s.started_at)} · ${duration != null ? formatDuration(duration) : "still open"} · ${s.auth_attempts} login attempt${s.auth_attempts === 1 ? "" : "s"} · ${s.commands.length} command${s.commands.length === 1 ? "" : "s"}`}
        actions={
          s.login_success ? (
            <Badge tone="good" icon={<Check className="size-3" />}>Logged in as {s.username}</Badge>
          ) : (
            <Badge icon={<X className="size-3" />}>Never logged in</Badge>
          )
        }
      />

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        <div className="space-y-4 xl:col-span-2">
          {s.commands.length ? (
            <Terminal commands={s.commands} username={s.username ?? "root"} />
          ) : (
            <Card title="Terminal">
              <Empty>
                {s.login_success ? "Logged in, but ran no commands." : "The attacker never got a shell: every login was rejected."}
              </Empty>
            </Card>
          )}

          {s.commands.length > 0 && (
            <Card title="Commands" subtitle="With what each one is probably trying to do" bodyClassName="p-0">
              <div className={table.wrap}>
                <table className={table.table}>
                  <thead>
                    <tr>
                      <th className={table.th}>Time</th>
                      <th className={table.th}>Command</th>
                      <th className={table.th}>Tags</th>
                    </tr>
                  </thead>
                  <tbody>
                    {s.commands.map((c) => (
                      <tr key={c.id} className={table.row}>
                        <td className={`${table.td} num whitespace-nowrap text-ink-3`}>{offset(c.ts, s.started_at)}</td>
                        <td className={`${table.td} max-w-xl`}><Mono className="break-all text-ink">{c.command}</Mono></td>
                        <td className={table.td}><Tags tags={c.tags} /></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Card>
          )}
        </div>

        <div className="space-y-4">
          <Card title="Attacker">
            <div className="space-y-4">
              <KeyValue
                items={[
                  ["IP", <span key="ip" className="inline-flex items-center gap-1"><IpLink ip={s.src_ip} /><CopyButton text={s.src_ip} label="Copy IP" /></span>],
                  ["Location", <span key="l" className="inline-flex items-center gap-2"><Flag code={s.country_code} />{s.city ? `${s.city}, ` : ""}{countryName(s.country_code, s.country)}</span>],
                  ["Network", s.asn ? `AS${s.asn} ${s.as_org ?? ""}` : "Unknown"],
                  ["Source port", s.src_port ?? "–"],
                ]}
              />
              <Link to={`/attackers/${encodeURIComponent(s.src_ip)}`} className="block text-sm text-honey-ink hover:underline">
                Everything from this IP →
              </Link>
              <Lookups ip={s.src_ip} />
            </div>
          </Card>

          <Card title="Session">
            <KeyValue
              items={[
                ["SSH client", <Mono key="c" className="break-all">{s.client_version ?? "–"}</Mono>],
                ["Started", formatDateTime(s.started_at)],
                ["Ended", formatDateTime(s.ended_at)],
                ["Duration", formatDuration(duration)],
                ["Sensor", s.sensor],
                ["Session ID", <Mono key="id" className="break-all text-ink-2">{s.id}</Mono>],
              ]}
            />
          </Card>

          <Card title="Login attempts" bodyClassName="p-0">
            {s.auth.length === 0 ? (
              <div className="p-5"><Empty>No login attempt: a version probe.</Empty></div>
            ) : (
              <ul>
                {s.auth.map((a) => (
                  <li key={a.id} className="flex items-center gap-3 border-b border-line px-5 py-2 text-sm last:border-0">
                    <span className="num w-12 shrink-0 text-xs text-ink-3">{offset(a.ts, s.started_at)}</span>
                    <span className="min-w-0 flex-1 truncate font-mono text-[12.5px]">
                      {a.method === "password" ? (
                        <>{a.username} <span className="text-ink-3">/</span> {a.password}</>
                      ) : (
                        <span title={a.key_fingerprint ?? ""}>{a.username} <span className="text-ink-3">key</span> {a.key_type}</span>
                      )}
                    </span>
                    {a.success ? (
                      <Badge tone="good" icon={<Check className="size-3" />}>Accepted</Badge>
                    ) : (
                      <Badge icon={<X className="size-3" />}>Rejected</Badge>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </Card>

          {other.length > 0 && (
            <Card title="Tunnels and downloads" bodyClassName="p-0">
              <ul>
                {other.map((e) => (
                  <li key={e.id} className="flex items-center gap-3 border-b border-line px-5 py-2 last:border-0">
                    <EventBadge event={e} />
                    <span className="min-w-0 truncate font-mono text-[12.5px] text-ink-2" title={e.message}>{e.message}</span>
                  </li>
                ))}
              </ul>
            </Card>
          )}
        </div>
      </div>
    </>
  );
}
