import clsx from "clsx";
import { Check, ChevronLeft, ChevronRight, Copy, Globe, Search, X } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { Link } from "react-router";
import { countryName, formatCompact, formatNumber } from "../lib/format";

// -- layout ------------------------------------------------------------------------------

export function Card({ title, subtitle, actions, children, className, bodyClassName, dim }: {
  title?: ReactNode;
  subtitle?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
  bodyClassName?: string;
  /** true while refetching: keep the previous render, slightly faded */
  dim?: boolean;
}) {
  return (
    <section className={clsx("rounded-xl border border-line bg-surface", className)}>
      {(title || actions) && (
        <header className="flex items-start justify-between gap-3 px-5 pt-4">
          <div className="min-w-0">
            {title && <h2 className="text-sm font-semibold text-ink">{title}</h2>}
            {subtitle && <p className="mt-0.5 text-xs text-ink-3">{subtitle}</p>}
          </div>
          {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
        </header>
      )}
      <div className={clsx("p-5 transition-opacity", dim && "opacity-60", bodyClassName)}>
        {children}
      </div>
    </section>
  );
}

export function PageHeader({ title, subtitle, actions }: {
  title: ReactNode;
  subtitle?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div className="min-w-0">
        <h1 className="text-2xl font-semibold tracking-tight text-ink">{title}</h1>
        {subtitle && <p className="mt-1 text-sm text-ink-2">{subtitle}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

// -- figures -----------------------------------------------------------------------------

function Delta({ current, previous }: { current: number; previous: number | null | undefined }) {
  if (previous == null) return null;
  if (current === previous) return <span className="text-ink-3">no change vs previous</span>;
  if (previous === 0) return <span className="text-ink-2">new this period</span>;
  const change = ((current - previous) / previous) * 100;
  const arrow = change > 0 ? "▲" : change < 0 ? "▼" : "";
  return (
    <span className="text-ink-2">
      <span className="num">{arrow} {Math.abs(change).toFixed(Math.abs(change) < 10 ? 1 : 0)}%</span>
      <span className="text-ink-3"> vs previous</span>
    </span>
  );
}

export function StatTile({ label, value, previous, hint, icon, to }: {
  label: string;
  value: number | null | undefined;
  previous?: number | null;
  hint?: ReactNode;
  icon?: ReactNode;
  to?: string;
}) {
  const body = (
    <>
      <div className="flex items-center justify-between gap-2 text-xs font-medium text-ink-2">
        <span>{label}</span>
        {icon && <span className="text-ink-3">{icon}</span>}
      </div>
      <div className="mt-2 text-2xl font-semibold text-ink" title={formatNumber(value)}>
        {formatCompact(value)}
      </div>
      <div className="mt-1 min-h-4 text-xs">
        {hint ?? (value != null && <Delta current={value} previous={previous} />)}
      </div>
    </>
  );
  const cls = "block rounded-xl border border-line bg-surface p-4";
  return to ? (
    <Link to={to} className={clsx(cls, "transition-colors hover:border-line-strong hover:bg-surface-2")}>
      {body}
    </Link>
  ) : (
    <div className={cls}>{body}</div>
  );
}

// -- small pieces ------------------------------------------------------------------------

export function Flag({ code, className }: { code: string | null | undefined; className?: string }) {
  if (!code || code.length !== 2) {
    return <Globe aria-hidden className={clsx("size-4 shrink-0 text-ink-3", className)} />;
  }
  return (
    <span
      className={clsx("fi", `fi-${code.toLowerCase()}`, className)}
      role="img"
      aria-label={countryName(code)}
      title={countryName(code)}
    />
  );
}

export function IpLink({ ip, code, className }: { ip: string; code?: string | null; className?: string }) {
  return (
    <Link
      to={`/attackers/${encodeURIComponent(ip)}`}
      className={clsx("inline-flex items-center gap-2 font-mono text-[13px] text-ink hover:text-honey-ink", className)}
      onClick={(e) => e.stopPropagation()}
    >
      {code !== undefined && <Flag code={code} />}
      {ip}
    </Link>
  );
}

export function Badge({ children, tone = "neutral", icon, title }: {
  children: ReactNode;
  tone?: "neutral" | "good" | "critical" | "serious" | "honey" | "info";
  icon?: ReactNode;
  title?: string;
}) {
  const tones = {
    neutral: "border-line bg-surface-2 text-ink-2",
    good: "border-good/30 bg-good/10 text-good-ink",
    critical: "border-critical/35 bg-critical/10 text-critical-ink",
    serious: "border-serious/30 bg-serious/10 text-serious",
    honey: "border-honey/30 bg-honey/10 text-honey-ink",
    info: "border-series-1/30 bg-series-1/10 text-[#8fc2f7]",
  };
  return (
    <span
      title={title}
      className={clsx(
        "inline-flex max-w-full items-center gap-1 rounded-md border px-1.5 py-0.5 text-[11px] font-medium leading-4 whitespace-nowrap",
        tones[tone],
      )}
    >
      {icon}
      {children}
    </span>
  );
}

export function Segmented<T extends string>({ value, options, onChange, label }: {
  value: T;
  options: { value: T; label: ReactNode }[];
  onChange: (v: T) => void;
  label: string;
}) {
  return (
    <div role="radiogroup" aria-label={label} className="inline-flex rounded-lg border border-line bg-surface p-0.5">
      {options.map((o) => (
        <button
          key={o.value}
          role="radio"
          aria-checked={o.value === value}
          onClick={() => onChange(o.value)}
          className={clsx(
            "rounded-md px-2.5 py-1 text-xs font-medium transition-colors",
            o.value === value ? "bg-surface-3 text-ink" : "text-ink-2 hover:text-ink",
          )}
        >
          {o.label}
        </button>
      ))}
    </div>
  );
}

export function Toggle({ checked, onChange, children }: {
  checked: boolean;
  onChange: (v: boolean) => void;
  children: ReactNode;
}) {
  return (
    <button
      role="switch"
      aria-checked={checked}
      onClick={() => onChange(!checked)}
      className={clsx(
        "inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition-colors",
        checked ? "border-honey/40 bg-honey/10 text-honey-ink" : "border-line bg-surface text-ink-2 hover:text-ink",
      )}
    >
      <span className={clsx("grid size-3.5 place-items-center rounded-sm border", checked ? "border-honey bg-honey text-page" : "border-ink-3")}>
        {checked && <Check className="size-3" strokeWidth={3} />}
      </span>
      {children}
    </button>
  );
}

export function SearchInput({ value, onChange, placeholder }: {
  value: string;
  onChange: (v: string) => void;
  placeholder: string;
}) {
  return (
    <label className="relative flex items-center">
      <Search aria-hidden className="pointer-events-none absolute left-2.5 size-4 text-ink-3" />
      <input
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        aria-label={placeholder}
        className="w-64 rounded-lg border border-line bg-surface py-1.5 pl-8 pr-7 text-sm text-ink placeholder:text-ink-3 focus:border-honey/50 focus:outline-none"
      />
      {value && (
        <button aria-label="Clear search" onClick={() => onChange("")} className="absolute right-2 text-ink-3 hover:text-ink">
          <X className="size-3.5" />
        </button>
      )}
    </label>
  );
}

/** Debounce a value: the search box updates instantly, the query waits for a pause. */
export function useDebounced<T>(value: T, ms = 300): T {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setDebounced(value), ms);
    return () => clearTimeout(t);
  }, [value, ms]);
  return debounced;
}

export function CopyButton({ text, label = "Copy" }: { text: string; label?: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      onClick={(e) => {
        e.stopPropagation();
        void navigator.clipboard?.writeText(text);
        setDone(true);
        setTimeout(() => setDone(false), 1200);
      }}
      aria-label={label}
      title={label}
      className="inline-flex items-center rounded-md p-1 text-ink-3 hover:bg-surface-3 hover:text-ink"
    >
      {done ? <Check className="size-3.5 text-good-ink" /> : <Copy className="size-3.5" />}
    </button>
  );
}

export function Pagination({ page, pageSize, total, onChange }: {
  page: number;
  pageSize: number;
  total: number;
  onChange: (page: number) => void;
}) {
  const pages = Math.max(1, Math.ceil(total / pageSize));
  const from = total === 0 ? 0 : (page - 1) * pageSize + 1;
  const to = Math.min(total, page * pageSize);
  return (
    <div className="flex items-center justify-between gap-3 border-t border-line px-5 py-3 text-xs text-ink-2">
      <span className="num">
        {formatNumber(from)}–{formatNumber(to)} of {formatNumber(total)}
      </span>
      <div className="flex items-center gap-1">
        <button
          disabled={page <= 1}
          onClick={() => onChange(page - 1)}
          aria-label="Previous page"
          className="rounded-md border border-line p-1 enabled:hover:bg-surface-3 disabled:opacity-40"
        >
          <ChevronLeft className="size-4" />
        </button>
        <span className="num px-2">
          {page} / {pages}
        </span>
        <button
          disabled={page >= pages}
          onClick={() => onChange(page + 1)}
          aria-label="Next page"
          className="rounded-md border border-line p-1 enabled:hover:bg-surface-3 disabled:opacity-40"
        >
          <ChevronRight className="size-4" />
        </button>
      </div>
    </div>
  );
}

export function Empty({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <div className={clsx("grid place-items-center rounded-lg border border-dashed border-line py-10 text-center text-sm text-ink-3", className)}>
      {children}
    </div>
  );
}

export function Loading({ className }: { className?: string }) {
  return (
    <div className={clsx("grid place-items-center py-10", className)} aria-busy="true" aria-label="Loading">
      <div className="size-5 animate-spin rounded-full border-2 border-surface-3 border-t-honey" />
    </div>
  );
}

export function ErrorNote({ error }: { error: unknown }) {
  return (
    <div className="rounded-lg border border-critical/30 bg-critical/10 px-4 py-3 text-sm text-critical-ink">
      Could not load data: {error instanceof Error ? error.message : String(error)}. Is the API
      running?
    </div>
  );
}

export function Drawer({ open, onClose, title, children }: {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  children: ReactNode;
}) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex justify-end" role="dialog" aria-modal="true">
      <button aria-label="Close" className="absolute inset-0 bg-black/60" onClick={onClose} />
      <aside className="relative flex h-full w-full max-w-2xl flex-col border-l border-line bg-surface shadow-2xl">
        <header className="flex items-center justify-between gap-3 border-b border-line px-5 py-4">
          <div className="min-w-0 text-sm font-semibold">{title}</div>
          <button onClick={onClose} aria-label="Close" className="rounded-md p-1 text-ink-2 hover:bg-surface-3 hover:text-ink">
            <X className="size-4" />
          </button>
        </header>
        <div className="flex-1 overflow-y-auto p-5">{children}</div>
      </aside>
    </div>
  );
}

export function KeyValue({ items }: { items: [ReactNode, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[max-content_1fr] gap-x-6 gap-y-2 text-sm">
      {items.map(([k, v], i) => (
        <div key={i} className="contents">
          <dt className="text-ink-3">{k}</dt>
          <dd className="min-w-0 break-words text-ink">{v}</dd>
        </div>
      ))}
    </dl>
  );
}

/** Shared table styles: sticky header, hairline rows, tabular numbers. */
export const table = {
  wrap: "overflow-x-auto",
  table: "w-full border-collapse text-left text-sm",
  th: "sticky top-0 bg-surface px-4 py-2.5 text-xs font-medium text-ink-3 whitespace-nowrap border-b border-line",
  td: "px-4 py-2.5 border-b border-line align-middle",
  row: "transition-colors hover:bg-surface-2",
  clickable: "cursor-pointer transition-colors hover:bg-surface-2",
};
