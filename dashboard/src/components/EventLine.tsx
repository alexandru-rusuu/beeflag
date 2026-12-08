import clsx from "clsx";
import { Link } from "react-router";
import { formatDateTime, formatTime } from "../lib/format";
import type { EventRow } from "../lib/types";
import { EventBadge, Mono, Tags } from "./bits";
import { CopyButton, Flag, IpLink, KeyValue } from "./ui";

export function EventLine({ event, fresh, compact, onSelect }: {
  event: EventRow;
  fresh?: boolean;
  compact?: boolean;
  onSelect?: (e: EventRow) => void;
}) {
  return (
    <div
      role={onSelect ? "button" : undefined}
      tabIndex={onSelect ? 0 : undefined}
      onClick={() => onSelect?.(event)}
      onKeyDown={(e) => e.key === "Enter" && onSelect?.(event)}
      className={clsx(
        "grid items-center gap-x-3 border-b border-line px-4 py-1.5 text-[13px]",
        compact ? "grid-cols-[64px_96px_minmax(0,1fr)]" : "grid-cols-[72px_104px_170px_minmax(0,1fr)]",
        onSelect && "cursor-pointer hover:bg-surface-2",
        fresh && "animate-row-in",
      )}
    >
      <span className="num font-mono text-xs text-ink-3" title={formatDateTime(event.ts)}>{formatTime(event.ts)}</span>
      <span><EventBadge event={event} /></span>
      {!compact && (
        <span className="min-w-0 truncate">
          <IpLink ip={event.src_ip} code={event.country_code} />
        </span>
      )}
      <span className="min-w-0 truncate font-mono text-[12.5px] text-ink-2" title={event.message}>
        {compact && <Flag code={event.country_code} className="mr-2 align-[-2px]" />}
        {event.message}
      </span>
    </div>
  );
}

export function EventDetail({ event }: { event: EventRow }) {
  const tags = Array.isArray(event.data?.tags) ? (event.data.tags as string[]) : [];
  return (
    <div className="space-y-5">
      <KeyValue
        items={[
          ["Type", <EventBadge key="t" event={event} />],
          ["Time", formatDateTime(event.ts)],
          ["Attacker", <span key="ip" className="inline-flex items-center gap-1"><IpLink ip={event.src_ip} code={event.country_code} /><CopyButton text={event.src_ip} label="Copy IP" /></span>],
          ["Location", [event.city, event.country].filter(Boolean).join(", ") || "Unknown"],
          ["Network", event.as_org ?? "Unknown"],
          ["Source port", event.src_port ?? "–"],
          ["Sensor", event.sensor],
          ...(event.session_id
            ? [["Session", <Link key="s" to={`/sessions/${event.session_id}`} className="font-mono text-xs text-honey-ink hover:underline">{event.session_id}</Link>] as [string, React.ReactNode]]
            : []),
          ...(tags.length ? [["Tags", <Tags key="tags" tags={tags} max={10} />] as [string, React.ReactNode]] : []),
        ]}
      />
      <div>
        <div className="mb-2 text-xs font-medium text-ink-3">Message</div>
        <pre className="overflow-x-auto rounded-lg bg-terminal p-3 font-mono text-xs whitespace-pre-wrap break-all text-ink">{event.message}</pre>
      </div>
      <div>
        <div className="mb-2 text-xs font-medium text-ink-3">Raw event</div>
        <pre className="overflow-x-auto rounded-lg bg-terminal p-3 font-mono text-xs text-ink-2">
          <Mono>{JSON.stringify(event, null, 2)}</Mono>
        </pre>
      </div>
    </div>
  );
}
