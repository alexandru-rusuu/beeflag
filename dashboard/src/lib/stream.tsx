import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { DEMO } from "./api";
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

    const onOpen = () => setState((s) => ({ ...s, status: "live" }));
    const onEvent = (event: EventRow) => {
      buffer.current.push(event);
      if (timer === undefined) timer = window.setTimeout(flush, 300);
    };

    let close = () => {};
    if (DEMO) {
      let stopped = false;
      close = () => { stopped = true; };
      void import("./demo").then(({ demoStream }) => {
        if (!stopped) close = demoStream(onOpen, onEvent);
      });
    } else {
      const source = new EventSource("/api/events/stream");
      source.onopen = onOpen;
      source.onerror = () => setState((s) => ({ ...s, status: "offline" }));
      source.onmessage = (message) => onEvent(JSON.parse(message.data) as EventRow);
      close = () => source.close();
    }

    // keep the "per minute" rate honest when nothing arrives
    const tick = window.setInterval(() => {
      setState((s) => {
        const minuteAgo = Date.now() / 1000 - 60;
        const rate = s.events.filter((e) => e.ts >= minuteAgo).length;
        return rate === s.rate ? s : { ...s, rate };
      });
    }, 5000);

    return () => {
      close();
      window.clearTimeout(timer);
      window.clearInterval(tick);
    };
  }, []);

  return <StreamContext.Provider value={state}>{children}</StreamContext.Provider>;
}

export function useStream() {
  return useContext(StreamContext);
}
