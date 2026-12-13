import clsx from "clsx";
import { Pause, Play } from "lucide-react";
import { useMemo, useState } from "react";
import { EventDetail, EventLine } from "../components/EventLine";
import { Drawer, Empty, ErrorNote, Loading, PageHeader, SearchInput, Segmented } from "../components/ui";
import { getJSON, useApi } from "../lib/api";
import { formatNumber } from "../lib/format";
import { EVENT_TYPES } from "../lib/labels";
import { useStream } from "../lib/stream";
import type { EventPage, EventRow } from "../lib/types";

type Protocol = "all" | "ssh" | "http";

const TYPE_FILTERS: { types: string[]; label: string }[] = [
  { types: ["ssh.auth"], label: "Logins" },
  { types: ["ssh.command"], label: "Commands" },
  { types: ["ssh.download", "ssh.upload"], label: "Files" },
  { types: ["http.request"], label: "HTTP" },
  { types: ["ssh.connect", "ssh.disconnect", "ssh.client_version"], label: "Connections" },
  { types: ["ssh.tunnel"], label: "Tunnels" },
];

export function LivePage() {
  const { events: streamed, status, rate } = useStream();
  const history = useApi<EventPage>("/api/events", { limit: 300 });
  const [older, setOlder] = useState<EventRow[]>([]);
  const [olderCursor, setOlderCursor] = useState<number | null | undefined>(undefined);
  const [loadingOlder, setLoadingOlder] = useState(false);
  const [paused, setPaused] = useState<EventRow[] | null>(null);
  const [protocol, setProtocol] = useState<Protocol>("all");
  const [hidden, setHidden] = useState<Set<string>>(new Set());
  const [search, setSearch] = useState("");
  const [selected, setSelected] = useState<EventRow | null>(null);

  const all = useMemo(() => {
    const base = history.data?.items ?? [];
    const newestKnown = base[0]?.id ?? 0;
    const live = streamed.filter((e) => e.id > newestKnown);
    return [...live, ...base, ...older];
  }, [history.data, streamed, older]);

  const shown = paused ?? all;
  const needle = search.trim().toLowerCase();
  const filtered = shown.filter((e) => {
    if (protocol !== "all" && e.protocol !== protocol) return false;
    if (hidden.has(e.type)) return false;
    if (needle && !`${e.message} ${e.src_ip} ${e.country ?? ""} ${e.as_org ?? ""}`.toLowerCase().includes(needle)) return false;
    return true;
  });
  const newestId = streamed[0]?.id;

  const toggleTypes = (types: string[]) => {
    setHidden((h) => {
      const next = new Set(h);
      const isHidden = types.every((t) => next.has(t));
      types.forEach((t) => (isHidden ? next.delete(t) : next.add(t)));
      return next;
    });
  };

  const loadOlder = async () => {
    const cursor = olderCursor === undefined ? history.data?.next_before_id : olderCursor;
    if (!cursor) return;
    setLoadingOlder(true);
    try {
      const page = await getJSON<EventPage>("/api/events", { limit: 300, before_id: cursor });
      setOlder((o) => [...o, ...page.items]);
      setOlderCursor(page.next_before_id);
    } finally {
      setLoadingOlder(false);
    }
  };
  const canLoadOlder = (olderCursor === undefined ? history.data?.next_before_id : olderCursor) != null;

  return (
    <>
      <PageHeader
        title="Live logs"
        subtitle="Every event from the sensors, streamed as it happens. Click a line for details."
        actions={
          <div className="flex items-center gap-3 text-xs text-ink-2">
            <span className="inline-flex items-center gap-2">
              <span className={clsx("size-2 rounded-full", paused ? "bg-warning" : status === "live" ? "animate-pulse-dot bg-good" : "bg-critical")} />
              {paused ? "Paused" : status === "live" ? `Live · ${rate} events/min` : "Stream offline"}
            </span>
            <button
              onClick={() => setPaused(paused ? null : all)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-surface px-3 py-1.5 text-xs font-medium text-ink hover:bg-surface-2"
            >
              {paused ? <Play className="size-3.5" /> : <Pause className="size-3.5" />}
              {paused ? `Resume (${formatNumber(all.length - paused.length)} new)` : "Pause"}
            </button>
          </div>
        }
      />

      <div className="mb-4 flex flex-wrap items-center gap-2">
        <Segmented<Protocol>
          label="Protocol"
          value={protocol}
          onChange={setProtocol}
          options={[{ value: "all", label: "All" }, { value: "ssh", label: "SSH" }, { value: "http", label: "HTTP" }]}
        />
        {TYPE_FILTERS.map((f) => {
          const on = !f.types.every((t) => hidden.has(t));
          const Icon = EVENT_TYPES[f.types[0]]?.icon;
          return (
            <button
              key={f.label}
              aria-pressed={on}
              onClick={() => toggleTypes(f.types)}
              className={clsx(
                "inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium",
                on ? "border-line-strong bg-surface-2 text-ink" : "border-line text-ink-3 line-through",
              )}
            >
              {Icon && <Icon className="size-3.5" />}
              {f.label}
            </button>
          );
        })}
        <div className="ml-auto">
          <SearchInput value={search} onChange={setSearch} placeholder="Filter by text, IP, country…" />
        </div>
      </div>

      <section className="overflow-hidden rounded-xl border border-line bg-surface">
        <div className="grid grid-cols-[72px_104px_170px_minmax(0,1fr)] gap-x-3 border-b border-line bg-surface-2 px-4 py-2 text-xs font-medium text-ink-3">
          <span>Time</span>
          <span>Event</span>
          <span>Attacker</span>
          <span>Details</span>
        </div>
        {history.error ? (
          <div className="p-5"><ErrorNote error={history.error} /></div>
        ) : !history.data ? (
          <Loading />
        ) : filtered.length === 0 ? (
          <div className="p-5"><Empty>No events match these filters.</Empty></div>
        ) : (
          <div className="max-h-[calc(100vh-290px)] min-h-[300px] overflow-y-auto">
            {filtered.slice(0, 1500).map((e) => (
              <EventLine key={e.id} event={e} fresh={!paused && e.id === newestId} onSelect={setSelected} />
            ))}
            {canLoadOlder && (
              <div className="p-3 text-center">
                <button
                  onClick={loadOlder}
                  disabled={loadingOlder}
                  className="rounded-lg border border-line px-3 py-1.5 text-xs text-ink-2 hover:bg-surface-2 hover:text-ink disabled:opacity-50"
                >
                  {loadingOlder ? "Loading…" : "Load older events"}
                </button>
              </div>
            )}
          </div>
        )}
      </section>
      <p className="mt-2 text-xs text-ink-3">
        Showing {formatNumber(Math.min(filtered.length, 1500))} of {formatNumber(shown.length)} loaded events.
      </p>

      <Drawer open={selected !== null} onClose={() => setSelected(null)} title={selected ? `Event #${selected.id}` : ""}>
        {selected && <EventDetail event={selected} />}
      </Drawer>
    </>
  );
}
