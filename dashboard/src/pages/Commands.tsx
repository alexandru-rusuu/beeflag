import { ShieldAlert } from "lucide-react";
import { Link } from "react-router";
import { BarList } from "../charts/BarList";
import { Mono, Tag } from "../components/bits";
import { RangeControl, useRangeLabel } from "../components/Layout";
import { Card, CopyButton, Empty, ErrorNote, Loading, PageHeader, table } from "../components/ui";
import { useApi } from "../lib/api";
import { formatNumber, formatShortDateTime, timeAgo } from "../lib/format";
import { TAG_INFO } from "../lib/labels";
import { useRange } from "../lib/range";
import type { CommandStats } from "../lib/types";

export function CommandsPage() {
  const [range] = useRange();
  const rangeLabel = useRangeLabel();
  const stats = useApi<CommandStats>("/api/commands", { range, limit: 25 }, 30_000);

  if (stats.error) return <ErrorNote error={stats.error} />;
  const d = stats.data;

  return (
    <>
      <PageHeader
        title="Commands"
        subtitle={`What attackers ran after getting in, in the ${rangeLabel}. Every command answered by a fake shell; nothing was executed.`}
        actions={<RangeControl />}
      />
      {!d ? (
        <Loading />
      ) : (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
          <Card className="lg:col-span-2" title="Most common commands" subtitle="Count · distinct IPs">
            <BarList
              mono
              color="var(--color-series-2)"
              items={d.top.map((c) => ({
                key: c.value,
                label: c.value,
                value: c.count,
                extra: `· ${formatNumber(c.ips ?? 0)} IPs`,
                title: c.value,
              }))}
            />
          </Card>
          <Card title="Behaviour" subtitle="What the commands are trying to do">
            <BarList
              color="var(--color-series-2)"
              items={d.tags.map((t) => ({
                key: t.value,
                label: <Tag tag={t.value} />,
                title: TAG_INFO[t.value],
                value: t.count,
              }))}
            />
          </Card>

          <Card
            className="lg:col-span-3"
            title={<span className="inline-flex items-center gap-2"><ShieldAlert className="size-4 text-critical-ink" />Malware and script URLs</span>}
            subtitle="Files attackers tried to download. BeeFlag never fetches them: check them on a sandbox, never on your own machine."
            bodyClassName="p-0"
          >
            {d.downloads.length === 0 ? (
              <div className="p-5"><Empty>No download attempts in this period.</Empty></div>
            ) : (
              <div className={table.wrap}>
                <table className={table.table}>
                  <thead>
                    <tr>
                      <th className={table.th}>URL</th>
                      <th className={`${table.th} text-right`}>Attempts</th>
                      <th className={`${table.th} text-right`}>IPs</th>
                      <th className={table.th}>First seen</th>
                      <th className={table.th}>Last seen</th>
                      <th className={table.th}>Look up</th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.downloads.map((dl) => (
                      <tr key={dl.url} className={table.row}>
                        <td className={`${table.td} max-w-xl`}>
                          <span className="inline-flex items-center gap-1">
                            <Mono className="break-all text-critical-ink">{dl.url.replace(/^http/, "hxxp")}</Mono>
                            <CopyButton text={dl.url} label="Copy URL" />
                          </span>
                        </td>
                        <td className={`${table.td} num text-right`}>{formatNumber(dl.count)}</td>
                        <td className={`${table.td} num text-right`}>{formatNumber(dl.ips)}</td>
                        <td className={`${table.td} whitespace-nowrap text-ink-2`}>{formatShortDateTime(dl.first_seen)}</td>
                        <td className={`${table.td} whitespace-nowrap text-ink-2`}>{timeAgo(dl.last_seen)}</td>
                        <td className={table.td}>
                          <a
                            className="text-xs text-honey-ink hover:underline"
                            href={`https://urlhaus.abuse.ch/browse.php?search=${encodeURIComponent(dl.url)}`}
                            target="_blank"
                            rel="noreferrer noopener"
                          >
                            URLhaus
                          </a>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
          <p className="text-xs text-ink-3 lg:col-span-3">
            URLs are shown as <code className="font-mono">hxxp://</code> so they are not clickable by accident. See
            them in context in the <Link to="/sessions?success=1" className="text-honey-ink hover:underline">sessions</Link>.
          </p>
        </div>
      )}
    </>
  );
}
