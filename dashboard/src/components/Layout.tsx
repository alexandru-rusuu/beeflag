import clsx from "clsx";
import {
  Activity, Crosshair, FileCode2, Globe, KeyRound, LayoutDashboard, SquareTerminal, TerminalSquare,
  type LucideIcon,
} from "lucide-react";
import type { ReactNode } from "react";
import { NavLink } from "react-router";
import { DEMO, useApi } from "../lib/api";
import { RANGE_LABELS } from "../lib/format";
import { RANGES, useRange } from "../lib/range";
import { useStream } from "../lib/stream";
import type { Meta } from "../lib/types";
import { Segmented } from "./ui";

const NAV: { to: string; label: string; icon: LucideIcon }[] = [
  { to: "/", label: "Overview", icon: LayoutDashboard },
  { to: "/live", label: "Live logs", icon: Activity },
  { to: "/sessions", label: "SSH sessions", icon: SquareTerminal },
  { to: "/credentials", label: "Credentials", icon: KeyRound },
  { to: "/commands", label: "Commands", icon: TerminalSquare },
  { to: "/http", label: "HTTP", icon: Globe },
  { to: "/files", label: "Captured files", icon: FileCode2 },
  { to: "/attackers", label: "Attackers", icon: Crosshair },
];

function Logo() {
  return (
    <svg viewBox="0 0 64 64" className="size-8" aria-hidden>
      <defs>
        <linearGradient id="logo-honey" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor="#ffd25e" />
          <stop offset="1" stopColor="#f5a301" />
        </linearGradient>
        <clipPath id="logo-level">
          <rect x="0" y="31" width="64" height="33" />
        </clipPath>
      </defs>
      <path d="M20.11 21.6 29.11 26.8v10.4l-9 5.2-9.01-5.2V26.8z" fill="none" stroke="#f5b301" strokeWidth="3.2" strokeLinejoin="round" />
      <path d="M43.89 21.6 52.9 26.8v10.4l-9.01 5.2-9-5.2V26.8z" fill="none" stroke="#f5b301" strokeWidth="3.2" strokeLinejoin="round" />
      <path d="M43.89 24.1 50.73 28.05v7.9l-6.84 3.95-6.84-3.95v-7.9z" fill="url(#logo-honey)" clipPath="url(#logo-level)" />
    </svg>
  );
}

function StreamStatus() {
  const { status, rate } = useStream();
  const live = status === "live";
  return (
    <div className="flex items-center gap-2 rounded-lg border border-line bg-surface px-3 py-2 text-xs">
      <span className={clsx("size-2 rounded-full", live ? "animate-pulse-dot bg-good" : status === "connecting" ? "bg-warning" : "bg-critical")} />
      <span className="text-ink">{live ? "Live" : status === "connecting" ? "Connecting" : "Offline"}</span>
      {live && <span className="num ml-auto text-ink-3">{rate}/min</span>}
    </div>
  );
}

export function RangeControl() {
  const [range, setRange] = useRange();
  return (
    <Segmented
      label="Time range"
      value={range}
      onChange={setRange}
      options={RANGES.map((r) => ({ value: r, label: r === "all" ? "All" : r }))}
    />
  );
}

export function useRangeLabel() {
  const [range] = useRange();
  return RANGE_LABELS[range];
}

export function Layout({ children }: { children: ReactNode }) {
  const { data: meta } = useApi<Meta>("/api/meta", {}, 60_000);
  const simulated = meta?.sensors.includes("simulator");
  return (
    <div className="flex min-h-screen">
      <aside className="hex-bg sticky top-0 hidden h-screen w-60 shrink-0 flex-col border-r border-line bg-[#0f0e0c] px-3 py-5 lg:flex">
        <div className="mb-8 flex items-center gap-2.5 px-2">
          <Logo />
          <div>
            <div className="text-base font-semibold tracking-tight">BeeFlag</div>
            <div className="text-[11px] text-ink-3">SSH + HTTP honeypot</div>
          </div>
        </div>
        <nav className="flex flex-col gap-0.5" aria-label="Main">
          {NAV.map(({ to, label, icon: Icon }) => (
            <NavLink
              key={to}
              to={to}
              end={to === "/"}
              className={({ isActive }) =>
                clsx(
                  "flex items-center gap-3 rounded-lg px-3 py-2 text-sm transition-colors",
                  isActive ? "bg-honey/10 font-medium text-honey-ink" : "text-ink-2 hover:bg-surface hover:text-ink",
                )
              }
            >
              <Icon className="size-4" aria-hidden />
              {label}
            </NavLink>
          ))}
        </nav>
        <div className="mt-auto space-y-3">
          <StreamStatus />
          <div className="px-2 text-[11px] leading-relaxed text-ink-3">
            {meta?.sensors.filter((s) => s !== "simulator").length
              ? `Sensors: ${meta.sensors.filter((s) => s !== "simulator").join(", ")}`
              : "No real sensor data yet"}
            <br />v{meta?.version ?? "–"}
          </div>
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <nav className="flex gap-1 overflow-x-auto border-b border-line px-4 py-2 lg:hidden" aria-label="Main">
          {NAV.map(({ to, label }) => (
            <NavLink
              key={to}
              to={to}
              end={to === "/"}
              className={({ isActive }) => clsx("whitespace-nowrap rounded-md px-3 py-1.5 text-sm", isActive ? "bg-honey/10 text-honey-ink" : "text-ink-2")}
            >
              {label}
            </NavLink>
          ))}
        </nav>
        {DEMO ? (
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 border-b border-honey/20 bg-honey/5 px-6 py-2 text-xs text-honey-ink">
            <span>Demo: the real dashboard on generated attacks. No server behind it, no real addresses in it.</span>
            <a
              href="https://github.com/alexandru-rusuu/beeflag"
              className="font-medium underline hover:text-ink"
            >
              Source and install guide on GitHub
            </a>
            <a href={`${import.meta.env.BASE_URL}field-notes/`} className="font-medium underline hover:text-ink">
              What real attackers did
            </a>
          </div>
        ) : simulated && (
          <div className="border-b border-honey/20 bg-honey/5 px-6 py-2 text-xs text-honey-ink">
            Demo data: some of what you see was generated by <code className="font-mono">beeflag simulate</code>{" "}
            (documentation IP ranges, fictional providers). Remove it with{" "}
            <code className="font-mono">beeflag simulate --purge</code>.
          </div>
        )}
        <main className="mx-auto w-full max-w-[1500px] flex-1 px-4 py-6 sm:px-6 lg:px-8">{children}</main>
        <footer className="border-t border-line px-8 py-4 text-[11px] text-ink-3">
          BeeFlag · IP geolocation by{" "}
          <a href="https://db-ip.com" className="underline hover:text-ink-2" target="_blank" rel="noreferrer">
            DB-IP
          </a>{" "}
          (CC BY 4.0) · Nothing attackers send is ever executed.
        </footer>
      </div>
    </div>
  );
}
