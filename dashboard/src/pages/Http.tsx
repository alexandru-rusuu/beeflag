import { X } from "lucide-react";
import { useState } from "react";
import { useSearchParams } from "react-router";
import { BarList } from "../charts/BarList";
import { Mono, StatusCode, Tag, Tags } from "../components/bits";
import { RangeControl, useRangeLabel } from "../components/Layout";
import { Lookups } from "../components/Lookups";
import {
  Card, CopyButton, Drawer, Empty, ErrorNote, IpLink, KeyValue, Loading, PageHeader,
  Pagination, SearchInput, Segmented, table, useDebounced,
} from "../components/ui";
import { useApi } from "../lib/api";
import { countryName, formatDateTime, formatShortDateTime, timeAgo } from "../lib/format";
import { TAG_INFO } from "../lib/labels";
import { useRange } from "../lib/range";
import type { HttpRequestDetail, HttpRequestRow, HttpStats, Page } from "../lib/types";

const PAGE_SIZE = 40;
const METHODS = ["all", "GET", "POST", "HEAD"] as const;
type MethodFilter = (typeof METHODS)[number];

function RequestDrawer({ id, onClose }: { id: number | null; onClose: () => void }) {
  const { data: r, error } = useApi<HttpRequestDetail>(id == null ? null : `/api/http/requests/${id}`);
  const target = r ? `${r.path}${r.query ? `?${r.query}` : ""}` : "";
  return (
    <Drawer
      open={id != null}
      onClose={onClose}
      title={r ? <span className="font-mono">{r.method} {r.path}</span> : "HTTP request"}
    >
      {error ? (
        <ErrorNote error={error} />
      ) : !r || r.id !== id ? (
        <Loading />
      ) : (
        <div className="space-y-6">
          <section>
            <h3 className="mb-2 text-xs font-medium text-ink-3">Request line</h3>
            <div className="flex items-start gap-1 rounded-lg border border-line bg-terminal p-3">
              <Mono className="min-w-0 flex-1 break-all text-ink">
                {r.method} {target} {r.version ?? ""}
              </Mono>
              <CopyButton text={`${r.method} ${target}`} label="Copy request line" />
            </div>
            <div className="mt-2"><Tags tags={r.tags} max={10} /></div>
          </section>

          <KeyValue
            items={[
              ["Time", formatDateTime(r.ts)],
              ["Attacker", <IpLink key="ip" ip={r.src_ip} code={r.country_code} />],
              ["Location", `${r.city ? `${r.city}, ` : ""}${countryName(r.country_code, r.country)}`],
              ["Network", r.asn ? `AS${r.asn} ${r.as_org ?? ""}` : "Unknown"],
              ["Host header", <Mono key="h" className="break-all">{r.host ?? "–"}</Mono>],
              ["Answered with", <StatusCode key="s" status={r.status} />],
              ["Sensor", r.sensor],
            ]}
          />

          <section>
            <h3 className="mb-2 text-xs font-medium text-ink-3">Headers</h3>
            {Object.keys(r.headers).length === 0 ? (
              <Empty>No headers</Empty>
            ) : (
              <div className="overflow-hidden rounded-lg border border-line">
                <table className="w-full text-left text-xs">
                  <tbody>
                    {Object.entries(r.headers).map(([k, v]) => (
                      <tr key={k} className="border-b border-line last:border-0">
                        <th className="w-40 bg-surface-2 px-3 py-1.5 align-top font-mono font-normal text-ink-2">{k}</th>
                        <td className="px-3 py-1.5 font-mono break-all text-ink">{v}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <section>
            <h3 className="mb-2 text-xs font-medium text-ink-3">Body</h3>
            {r.body ? (
              <pre className="max-h-80 overflow-auto rounded-lg border border-line bg-terminal p-3 font-mono text-[12px] whitespace-pre-wrap break-all text-ink-2">
                {r.body}
              </pre>
            ) : (
              <p className="text-sm text-ink-3">Empty</p>
            )}
          </section>

          <section>
            <h3 className="mb-2 text-xs font-medium text-ink-3">Look up {r.src_ip}</h3>
            <Lookups ip={r.src_ip} />
          </section>
        </div>
      )}
    </Drawer>
  );
}

export function HttpPage() {
  const [range] = useRange();
  const rangeLabel = useRangeLabel();
  const [params, setParams] = useSearchParams();
  const [page, setPage] = useState(1);
  const [search, setSearch] = useState(params.get("q") ?? "");
  const [method, setMethod] = useState<MethodFilter>("all");
  const [selected, setSelected] = useState<number | null>(null);
  const tag = params.get("tag");
  const q = useDebounced(search);

  const stats = useApi<HttpStats>("/api/http/stats", { range, limit: 12 }, 30_000);
  const requests = useApi<Page<HttpRequestRow>>("/api/http/requests", {
    page, page_size: PAGE_SIZE, q, tag,
    method: method === "all" ? undefined : method,
  }, 15_000);

  const setTag = (value: string | null) => {
    const next = new URLSearchParams(params);
    if (value) next.set("tag", value);
    else next.delete("tag");
    setParams(next, { replace: true });
    setPage(1);
  };

  const rows = requests.data?.items ?? [];

  return (
    <>
      <PageHeader
        title="HTTP"
        subtitle={`What scanners and bots asked the fake web server for in the ${rangeLabel}.`}
        actions={<RangeControl />}
      />

      {stats.error ? (
        <ErrorNote error={stats.error} />
      ) : !stats.data ? (
        <Loading />
      ) : (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
          <Card title="What they were after" subtitle="Click a tag to filter the requests below">
            <BarList
              items={stats.data.tags.map((t) => ({
                key: t.value,
                label: <Tag tag={t.value} />,
                title: TAG_INFO[t.value],
                value: t.count,
                onClick: () => setTag(t.value === tag ? null : t.value),
              }))}
            />
          </Card>
          <Card title="Most requested paths" subtitle="Count · distinct IPs">
            <BarList
              mono
              items={stats.data.paths.map((p) => ({
                key: p.value, label: p.value, title: p.value, value: p.count,
                extra: `· ${p.ips ?? 0} IPs`,
              }))}
            />
          </Card>
          <Card title="User agents" subtitle="Often fake, but a good fingerprint for tools">
            <BarList
              mono
              items={stats.data.user_agents.map((u) => ({
                key: u.value, label: u.value, title: u.value, value: u.count,
              }))}
            />
          </Card>
        </div>
      )}

      <div className="mt-8 mb-3 flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-ink">Requests</h2>
          <p className="text-xs text-ink-3">All time, newest first. Click a row for headers and body.</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {tag && (
            <button
              onClick={() => setTag(null)}
              className="inline-flex items-center gap-1 rounded-lg border border-honey/40 bg-honey/10 px-2 py-1 text-xs text-honey-ink"
              aria-label={`Remove tag filter ${tag}`}
            >
              tag: {tag} <X className="size-3" />
            </button>
          )}
          <Segmented
            label="HTTP method"
            value={method}
            onChange={(m) => { setMethod(m); setPage(1); }}
            options={METHODS.map((m) => ({ value: m, label: m === "all" ? "All" : m }))}
          />
          <SearchInput value={search} onChange={(v) => { setSearch(v); setPage(1); }} placeholder="Search path, user agent, IP…" />
        </div>
      </div>

      <Card bodyClassName="p-0" dim={requests.isFetching && requests.isPlaceholderData}>
        {requests.error ? (
          <div className="p-5"><ErrorNote error={requests.error} /></div>
        ) : !requests.data ? (
          <Loading />
        ) : rows.length === 0 ? (
          <div className="p-5"><Empty>No requests match.</Empty></div>
        ) : (
          <>
            <div className={table.wrap}>
              <table className={table.table}>
                <thead>
                  <tr>
                    <th className={table.th}>Time</th>
                    <th className={table.th}>Attacker</th>
                    <th className={table.th}>Request</th>
                    <th className={`${table.th} text-right`}>Status</th>
                    <th className={table.th}>Tags</th>
                    <th className={table.th}>User agent</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((r) => (
                    <tr key={r.id} className={table.clickable} onClick={() => setSelected(r.id)}>
                      <td className={`${table.td} whitespace-nowrap text-ink-2`} title={timeAgo(r.ts)}>{formatShortDateTime(r.ts)}</td>
                      <td className={`${table.td} whitespace-nowrap`}><IpLink ip={r.src_ip} code={r.country_code} /></td>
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
            <Pagination page={page} pageSize={PAGE_SIZE} total={requests.data.total} onChange={setPage} />
          </>
        )}
      </Card>
      <RequestDrawer id={selected} onClose={() => setSelected(null)} />
    </>
  );
}
