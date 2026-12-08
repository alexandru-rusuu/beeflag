import { createContext, useContext, useState, type ReactNode } from "react";
import type { RangeKey } from "./types";

const RANGES: RangeKey[] = ["1h", "24h", "7d", "30d", "all"];
const STORAGE_KEY = "beeflag.range";

const RangeContext = createContext<[RangeKey, (r: RangeKey) => void]>(["24h", () => {}]);

export function RangeProvider({ children }: { children: ReactNode }) {
  const [range, setRangeState] = useState<RangeKey>(() => {
    const saved = localStorage.getItem(STORAGE_KEY) as RangeKey | null;
    return saved && RANGES.includes(saved) ? saved : "24h";
  });
  const setRange = (r: RangeKey) => {
    localStorage.setItem(STORAGE_KEY, r);
    setRangeState(r);
  };
  return <RangeContext.Provider value={[range, setRange]}>{children}</RangeContext.Provider>;
}

export function useRange() {
  return useContext(RangeContext);
}

export { RANGES };
