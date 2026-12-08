import { Check } from "lucide-react";
import { useState } from "react";
import { useNavigate, useSearchParams } from "react-router";
import { Mono } from "../components/bits";
import {
  Badge, Card, Empty, ErrorNote, IpLink, Loading, PageHeader, Pagination, SearchInput, table,
  Toggle, useDebounced,
} from "../components/ui";
import { useApi } from "../lib/api";
import { countryName, formatDuration, formatNumber, formatShortDateTime, timeAgo } from "../lib/format";
import type { Page, Session } from "../lib/types";

export function SessionsPage() {
  const [params] = useSearchParams();
  const [page, setPage] = useState(1);
  const [search, setSearch] = useState(params.get("q") ?? "");
  const [loggedIn, setLoggedIn] = useState(params.get("success") === "1");
  const [withCommands, setWithCommands] = useState(false);
  const q = useDebounced(search);
  const navigate = useNavigate();
  const sessions = useApi<Page<Session>>("/api/sessions", {
    page, page_size: 40, q, success: loggedIn ? true : undefined,
    has_commands: withCommands ? true : undefined,
  }, 15_000);

  const reset = (fn: () => void) => {
    fn();
    setPage(1);
  };

  return (
    <>
      <PageHeader
        title="SSH sessions"
        subtitle="Every SSH connection: who connected, which credentials they tried and what they ran."
      />
      <div className="mb-4 flex flex-wrap items-center gap-2">
        <SearchInput value={search} onChange={(v) => reset(() => setSearch(v))} placeholder="Search IP, username, client…" />
        <Toggle checked={loggedIn} onChange={(v) => reset(() => setLoggedIn(v))}>Logged in</Toggle>
        <Toggle checked={withCommands} onChange={(v) => reset(() => setWithCommands(v))}>Ran commands</Toggle>
      </div>
      <Card bodyClassName="p-0" dim={sessions.isFetching && sessions.isPlaceholderData}>
        {sessions.error ? (
          <div className="p-5"><ErrorNote error={sessions.error} /></div>
        ) : !sessions.data ? (
          <Loading />
        ) : sessions.data.items.length === 0 ? (
          <div className="p-5"><Empty>No sessions match.</Empty></div>
        ) : (
          <>
            <div className={table.wrap}>
              <table className={table.table}>
                <thead>
                  <tr>
                    <th className={table.th}>Started</th>
                    <th className={table.th}>Attacker</th>
                    <th className={table.th}>Location</th>
                    <th className={table.th}>SSH client</th>
                    <th className={`${table.th} text-right`}>Attempts</th>
                    <th className={table.th}>Login</th>
                    <th className={`${table.th} text-right`}>Commands</th>
                    <th className={`${table.th} text-right`}>Duration</th>
                  </tr>
                </thead>
                <tbody>
                  {sessions.data.items.map((s) => (
                    <tr key={s.id} className={table.clickable} onClick={() => navigate(`/sessions/${s.id}`)}>
                      <td className={`${table.td} whitespace-nowrap text-ink-2`} title={timeAgo(s.started_at)}>{formatShortDateTime(s.started_at)}</td>
                      <td className={table.td}><IpLink ip={s.src_ip} code={s.country_code} /></td>
                      <td className={`${table.td} max-w-48 truncate text-ink-2`}>{s.city ? `${s.city}, ` : ""}{countryName(s.country_code, s.country)}</td>
                      <td className={`${table.td} max-w-56 truncate`}><Mono className="text-ink-2">{s.client_version?.replace("SSH-2.0-", "") ?? "–"}</Mono></td>
                      <td className={`${table.td} num text-right`}>{formatNumber(s.auth_attempts)}</td>
                      <td className={table.td}>
                        {s.login_success ? (
                          <Badge tone="good" icon={<Check className="size-3" />}>
                            <Mono>{s.username} / {s.password}</Mono>
                          </Badge>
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
            <Pagination page={page} pageSize={40} total={sessions.data.total} onChange={setPage} />
          </>
        )}
      </Card>
    </>
  );
}
