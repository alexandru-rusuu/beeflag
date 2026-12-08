import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import type { EventRow } from "./types";

export type StreamStatus = "connecting" | "live" | "offline";

interface StreamState {
  status: StreamStatus;
  /** Newest first, at most MAX_EVENTS. */
  events: EventRow[];
  /** Events per minute over the last minute. */
  rate: number;
}

const MAX_EVENTS = 1000;
const StreamContext = createContext<StreamState>({ status: "connecting", events: [], rate: 0 });

/** One EventSource for the whole app; every page reads from it. */
export function StreamProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<StreamState>({ status: "connecting", events: [], rate: 0 });
  const buffer = useRef<EventRow[]>([]);

  useEffect(() => {
    const source = new EventSource("/api/events/stream");
    let timer: number | undefined;

    const flush = () => {
      timer = undefined;
      const incoming = buffer.current.reverse();
      buffer.current = [];
      setState((s) => {
        const events = [...incoming, ...s.events].slice(0, MAX_EVENTS);
        const minuteAgo = Date.now() / 1000 - 60;
        const rate = events.filter((e) => e.ts >= minuteAgo).length;
        return { ...s, status: "live", events, rate };
      });
    };

    source.onopen = () => setState((s) => ({ ...s, status: "live" }));
    source.onerror = () => setState((s) => ({ ...s, status: "offline" }));
    source.onmessage = (message) => {
      buffer.current.push(JSON.parse(message.data) as EventRow);
      if (timer === undefined) timer = window.setTimeout(flush, 300);
    };

    // keep the "per minute" rate honest when nothing arrives
    const tick = window.setInterval(() => {
      setState((s) => {
        const minuteAgo = Date.now() / 1000 - 60;
        const rate = s.events.filter((e) => e.ts >= minuteAgo).length;
        return rate === s.rate ? s : { ...s, rate };
      });
    }, 5000);

    return () => {
      source.close();
      window.clearTimeout(timer);
      window.clearInterval(tick);
    };
  }, []);

  return <StreamContext.Provider value={state}>{children}</StreamContext.Provider>;
}

export function useStream() {
  return useContext(StreamContext);
}
