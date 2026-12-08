import { Link } from "react-router";
import { eventMeta, TAG_INFO, tagTone } from "../lib/labels";
import type { EventRow } from "../lib/types";
import { Badge } from "./ui";

export function Tag({ tag, onClick, active }: { tag: string; onClick?: () => void; active?: boolean }) {
  const badge = (
    <Badge tone={active === false ? "neutral" : tagTone(tag)} title={TAG_INFO[tag]}>
      {tag}
    </Badge>
  );
  return onClick ? (
    <button onClick={onClick} className="rounded-md">
      {badge}
    </button>
  ) : (
    badge
  );
}

export function Tags({ tags, max = 4 }: { tags: string[]; max?: number }) {
  if (!tags?.length) return <span className="text-ink-3">–</span>;
  return (
    <span className="flex flex-wrap gap-1">
      {tags.slice(0, max).map((t) => (
        <Tag key={t} tag={t} />
      ))}
      {tags.length > max && <Badge>+{tags.length - max}</Badge>}
    </span>
  );
}

export function EventBadge({ event }: { event: Pick<EventRow, "type" | "data"> }) {
  const meta = eventMeta(event);
  const Icon = meta.icon;
  return (
    <Badge tone={meta.tone} icon={<Icon className="size-3" aria-hidden />}>
      {meta.label}
    </Badge>
  );
}

export function StatusCode({ status }: { status: number | null }) {
  if (status == null) return <span className="text-ink-3">–</span>;
  return <span className={status < 300 ? "num text-good-ink" : status < 400 ? "num text-ink-2" : "num text-ink-3"}>{status}</span>;
}

export function SessionLink({ id, children }: { id: string; children: React.ReactNode }) {
  return (
    <Link to={`/sessions/${id}`} className="text-honey-ink hover:underline" onClick={(e) => e.stopPropagation()}>
      {children}
    </Link>
  );
}

export function Mono({ children, className = "" }: { children: React.ReactNode; className?: string }) {
  return <code className={`font-mono text-[13px] ${className}`}>{children}</code>;
}
