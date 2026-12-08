import clsx from "clsx";
import type { ReactNode } from "react";
import { Link } from "react-router";
import { formatNumber } from "../lib/format";
import { Empty } from "../components/ui";

export interface BarItem {
  key: string;
  label: ReactNode;
  value: number;
  /** shown after the value, e.g. "· 12 IPs" */
  extra?: ReactNode;
  href?: string;
  onClick?: () => void;
  title?: string;
}

/**
 * Ranked horizontal bars: one series, one color. Each row prints its label and value, so
 * the list is its own table view. Bars are thin, square at the baseline, rounded at the end.
 */
export function BarList({ items, color = "var(--color-series-1)", empty = "Nothing yet", mono }: {
  items: BarItem[];
  color?: string;
  empty?: ReactNode;
  mono?: boolean;
}) {
  if (!items.length) return <Empty>{empty}</Empty>;
  const top = Math.max(...items.map((i) => i.value), 1);
  return (
    <ul className="space-y-1">
      {items.map((item) => {
        const label = (
          <span className={clsx("min-w-0 truncate", mono ? "font-mono text-[12.5px]" : "text-[13px]")} title={item.title}>
            {item.label}
          </span>
        );
        const row = (
          <>
            <div className="flex items-baseline justify-between gap-3">
              {label}
              <span className="num shrink-0 text-xs text-ink-2">
                <span className="font-semibold text-ink">{formatNumber(item.value)}</span>
                {item.extra && <span className="text-ink-3"> {item.extra}</span>}
              </span>
            </div>
            <div className="mt-1 h-1.5">
              <div
                className="h-full rounded-r-[3px]"
                style={{ width: `max(2px, ${(item.value / top) * 100}%)`, background: color }}
              />
            </div>
          </>
        );
        const cls = "block w-full rounded-md px-2 py-1.5 text-left text-ink";
        return (
          <li key={item.key}>
            {item.href ? (
              <Link to={item.href} className={clsx(cls, "hover:bg-surface-2")}>{row}</Link>
            ) : item.onClick ? (
              <button onClick={item.onClick} className={clsx(cls, "hover:bg-surface-2")}>{row}</button>
            ) : (
              <div className={cls}>{row}</div>
            )}
          </li>
        );
      })}
    </ul>
  );
}
