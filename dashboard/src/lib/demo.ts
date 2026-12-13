/**
 * The static demo (vite --mode demo): answers the API's URLs from files recorded by
 * scripts/build_demo.py. Never loaded in a normal build.
 */
import type {
  EventPage, EventRow, HttpRequestRow, IpRow, Page, SampleList, Session,
} from "./types";

interface Lists {
  sessions: Session[];
  ips: IpRow[];
  http: HttpRequestRow[];
  events: EventRow[];
  samples: SampleList;
}

const DAY = 86400;

/** Move every timestamp forward, so the recording always ends "now". */
function shift(value: unknown, generated: number, by: number): unknown {
  if (typeof value === "number") {
    return value > generated - 60 * DAY && value < generated + DAY ? value + by : value;
  }
  if (Array.isArray(value)) return value.map((v) => shift(v, generated, by));
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, shift(v, generated, by)]));
  }
  return value;
}

const openedAt = Date.now() / 1000;
const files = new Map<string, Promise<unknown>>();

function load<T>(name: string): Promise<T> {
  let file = files.get(name);
  if (!file) {
    file = fetch(`${import.meta.env.BASE_URL}demo/${name}.json`)
      .then((r) => {
        if (!r.ok) throw new Error(`${r.status} ${r.statusText}`);
        return r.json() as Promise<{ generated: number; data: unknown }>;
      })
      .then(({ generated, data }) => shift(data, generated, openedAt - generated));
    files.set(name, file);
    file.catch(() => files.delete(name));
  }
  return file as Promise<T>;
}

function paginate<T>(items: T[], params: URLSearchParams): Page<T> {
  const page = Number(params.get("page") ?? 1);
  const size = Number(params.get("page_size") ?? 50);
  return { items: items.slice((page - 1) * size, page * size), total: items.length, page, page_size: size };
}

function matches(q: string | null, ...fields: (string | null | undefined)[]) {
  return !q || fields.some((f) => f?.toLowerCase().includes(q.toLowerCase()));
}

export async function demoJSON(url: URL): Promise<unknown> {
  const { pathname: path, searchParams: params } = url;
  const q = params.get("q");
  const country = params.get("country")?.toUpperCase();

  if (path === "/api/events") {
    const { events } = await load<Lists>("lists");
    const before = Number(params.get("before_id") ?? Infinity);
    const limit = Number(params.get("limit") ?? 100);
    const items = events.filter((e) => e.id < before).slice(0, limit);
    const last = items[items.length - 1];
    const more = last !== undefined && last.id > events[events.length - 1].id;
    return { items, next_before_id: more ? last.id : null } satisfies EventPage;
  }
  if (path === "/api/samples") return (await load<Lists>("lists")).samples;
  if (path === "/api/sessions") {
    const { sessions } = await load<Lists>("lists");
    return paginate(sessions.filter((s) =>
      (!params.has("success") || s.login_success === 1) &&
      (!params.has("has_commands") || s.commands > 0) &&
      matches(q, s.src_ip, s.username, s.client_version)), params);
  }
  if (path === "/api/http/requests") {
    const { http } = await load<Lists>("lists");
    const tag = params.get("tag");
    const method = params.get("method");
    return paginate(http.filter((h) =>
      (!tag || h.tags.includes(tag)) && (!method || h.method === method) &&
      matches(q, h.path, h.query, h.user_agent, h.src_ip)), params);
  }
  if (path === "/api/ips") {
    const { ips } = await load<Lists>("lists");
    const sort = (params.get("sort") ?? "last_seen") as "last_seen" | "events" | "first_seen" | "logins";
    return paginate(ips
      .filter((i) => (!country || i.country_code === country) && matches(q, i.ip, i.as_org, i.country, i.city))
      .sort((a, b) => b[sort] - a[sort]), params);
  }

  const detail = path.match(/^\/api\/(sessions|ips|samples|http\/requests)\/(.+)$/);
  if (detail) {
    const id = decodeURIComponent(detail[2]);
    const file = detail[1] === "sessions" ? `sessions-${id[0]}` : detail[1].split("/")[0];
    const found = (await load<Record<string, unknown>>(`detail-${file}`))[id];
    if (!found) throw new Error("404 Not Found");
    return found;
  }

  params.sort();
  const key = params.size ? `${path}?${params}` : path;
  const stats = await load<Record<string, unknown>>("stats");
  if (!(key in stats)) throw new Error(`Not part of the demo: ${key}`);
  return stats[key];
}

/** Replay recorded events as if they were arriving now. Returns a function that stops it. */
export function demoStream(onOpen: () => void, onEvent: (event: EventRow) => void): () => void {
  let timer: number | undefined;
  let stopped = false;
  void load<Lists>("lists").then(({ events }) => {
    if (stopped) return;
    onOpen();
    const replay = events.slice(0, 600).reverse();
    let id = events[0].id;
    let n = 0;
    const next = () => {
      onEvent({ ...replay[n++ % replay.length], id: ++id, ts: Date.now() / 1000 });
      timer = window.setTimeout(next, 400 + Math.random() * 2200);
    };
    next();
  });
  return () => {
    stopped = true;
    window.clearTimeout(timer);
  };
}
