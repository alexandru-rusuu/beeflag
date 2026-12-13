import { keepPreviousData, useQuery } from "@tanstack/react-query";

/** True only in the static demo build (vite --mode demo). */
export const DEMO = import.meta.env.MODE === "demo";

export type Params = Record<string, string | number | boolean | string[] | null | undefined>;

export async function getJSON<T>(path: string, params: Params = {}): Promise<T> {
  const url = new URL(path, window.location.origin);
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === "" || value === false) continue;
    if (Array.isArray(value)) value.forEach((v) => url.searchParams.append(key, v));
    else url.searchParams.set(key, String(value));
  }
  if (DEMO) return (await import("./demo")).demoJSON(url) as Promise<T>;
  const response = await fetch(url);
  if (!response.ok) {
    throw new Error(`${response.status} ${response.statusText}`);
  }
  return response.json() as Promise<T>;
}

/** Fetch an API endpoint; while refetching, the previous data stays on screen. */
export function useApi<T>(path: string | null, params: Params = {}, refetchInterval?: number) {
  return useQuery({
    queryKey: [path, params],
    queryFn: () => getJSON<T>(path as string, params),
    enabled: path !== null,
    placeholderData: keepPreviousData,
    refetchInterval,
  });
}
