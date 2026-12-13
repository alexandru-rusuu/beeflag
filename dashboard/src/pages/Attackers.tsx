import { Download, X } from "lucide-react";
import { useState } from "react";
import { useNavigate, useSearchParams } from "react-router";
import {
  Card, Empty, ErrorNote, Flag, IpLink, Loading, PageHeader, Pagination, SearchInput, Segmented,
  table, useDebounced,
} from "../components/ui";
import { DEMO, useApi } from "../lib/api";
import { countryName, formatNumber, formatShortDateTime, timeAgo } from "../lib/format";
import type { IpRow, Page } from "../lib/types";

const PAGE_SIZE = 50;
type Sort = "last_seen" | "events" | "first_seen" | "logins";

function Count({ value, strong }: { value: number; strong?: boolean }) {
  if (!value) return <span className="text-ink-3">0</span>;
  return <span className={strong ? "font-semibold text-honey-ink" : "text-ink"}>{formatNumber(value)}</span>;
}

export function AttackersPage() {
  const [params, setParams] = useSearchParams();
  const [page, setPage] = useState(1);
  const [search, setSearch] = useState(params.get("q") ?? "");
  const [sort, setSort] = useState<Sort>("last_seen");
  const country = params.get("country");
  const q = useDebounced(search);
  const navigate = useNavigate();
  const ips = useApi<Page<IpRow>>("/api/ips", { page, page_size: PAGE_SIZE, sort, q, country }, 20_000);

  const clearCountry = () => {
    const next = new URLSearchParams(params);
    next.delete("country");
    setParams(next, { replace: true });
    setPage(1);
  };

  return (
    <>
      <PageHeader
        title="Attackers"
        subtitle="Every IP address that touched the honeypot, with what it did."
        actions={
          <a
            href={DEMO ? `${import.meta.env.BASE_URL}demo/blocklist.txt` : "/api/blocklist.txt?days=30"}
            className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-surface px-2.5 py-1.5 text-xs font-medium text-ink-2 hover:text-ink"
            title="Plain-text list of IPs seen in the last 30 days, one per line"
          >
            <Download className="size-3.5" /> Blocklist (30 days)
          </a>
        }
      />
      <div className="mb-4 flex flex-wrap items-center gap-2">
        <SearchInput value={search} onChange={(v) => { setSearch(v); setPage(1); }} placeholder="Search IP, network, city…" />
        <Segmented
          label="Sort by"
          value={sort}
          onChange={(s) => { setSort(s); setPage(1); }}
          options={[
            { value: "last_seen", label: "Latest" },
            { value: "events", label: "Most active" },
            { value: "logins", label: "Most logins" },
            { value: "first_seen", label: "Newest" },
          ]}
        />
        {country && (
          <button
            onClick={clearCountry}
            className="inline-flex items-center gap-1.5 rounded-lg border border-honey/40 bg-honey/10 px-2 py-1 text-xs text-honey-ink"
            aria-label={`Remove country filter ${countryName(country)}`}
          >
            <Flag code={country} /> {countryName(country)} <X className="size-3" />
          </button>
        )}
      </div>

      <Card bodyClassName="p-0" dim={ips.isFetching && ips.isPlaceholderData}>
        {ips.error ? (
          <div className="p-5"><ErrorNote error={ips.error} /></div>
        ) : !ips.data ? (
          <Loading />
        ) : ips.data.items.length === 0 ? (
          <div className="p-5"><Empty>No attackers match.</Empty></div>
        ) : (
          <>
            <div className={table.wrap}>
              <table className={table.table}>
                <thead>
                  <tr>
                    <th className={table.th}>IP</th>
                    <th className={table.th}>Location</th>
                    <th className={table.th}>Network</th>
                    <th className={`${table.th} text-right`}>Events</th>
                    <th className={`${table.th} text-right`}>SSH sessions</th>
                    <th className={`${table.th} text-right`}>Logins tried</th>
                    <th className={`${table.th} text-right`}>Logged in</th>
                    <th className={`${table.th} text-right`}>Commands</th>
                    <th className={`${table.th} text-right`}>HTTP</th>
                    <th className={table.th}>First seen</th>
                    <th className={table.th}>Last seen</th>
                  </tr>
                </thead>
                <tbody>
                  {ips.data.items.map((ip) => (
                    <tr key={ip.ip} className={table.clickable} onClick={() => navigate(`/attackers/${encodeURIComponent(ip.ip)}`)}>
                      <td className={`${table.td} whitespace-nowrap`}><IpLink ip={ip.ip} code={ip.country_code} /></td>
                      <td className={`${table.td} max-w-48 truncate text-ink-2`}>{ip.city ? `${ip.city}, ` : ""}{countryName(ip.country_code, ip.country)}</td>
                      <td className={`${table.td} max-w-56 truncate text-ink-2`} title={ip.as_org ?? ""}>
                        {ip.asn ? <><span className="num text-ink-3">AS{ip.asn}</span> {ip.as_org}</> : "–"}
                      </td>
                      <td className={`${table.td} num text-right`}><Count value={ip.events} /></td>
                      <td className={`${table.td} num text-right`}><Count value={ip.ssh_sessions} /></td>
                      <td className={`${table.td} num text-right`}><Count value={ip.logins} /></td>
                      <td className={`${table.td} num text-right`}><Count value={ip.successful_logins} strong /></td>
                      <td className={`${table.td} num text-right`}><Count value={ip.commands} strong /></td>
                      <td className={`${table.td} num text-right`}><Count value={ip.http_requests} /></td>
                      <td className={`${table.td} whitespace-nowrap text-ink-2`}>{formatShortDateTime(ip.first_seen)}</td>
                      <td className={`${table.td} whitespace-nowrap text-ink-2`} title={formatShortDateTime(ip.last_seen)}>{timeAgo(ip.last_seen)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Pagination page={page} pageSize={PAGE_SIZE} total={ips.data.total} onChange={setPage} />
          </>
        )}
      </Card>
    </>
  );
}
