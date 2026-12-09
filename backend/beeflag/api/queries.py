"""Read-only queries behind the dashboard. Every function takes an open connection."""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Any

from ..classify import HONEYPOT_CHECK, classify_command
from ..samples import kinds as sample_kinds
from ..samples import wallet_counts as sample_wallets

RANGES = {"1h": 3600, "24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400, "all": None}
BUCKETS = {"1h": 60, "24h": 3600, "7d": 2 * 3600, "30d": 6 * 3600, "all": 86400}


class Window:
    """A time range ("24h", "7d", ...) resolved to timestamps."""

    def __init__(self, conn: sqlite3.Connection, name: str):
        if name not in RANGES:
            raise ValueError(f"unknown range {name!r}")
        self.name = name
        self.until = time.time()
        span = RANGES[name]
        if span is None:
            first = conn.execute("SELECT MIN(ts) FROM events").fetchone()[0]
            self.since = float(first) if first else self.until - 86400
        else:
            self.since = self.until - span
        self.bucket = BUCKETS[name]

    @property
    def previous(self) -> tuple[float, float] | None:
        if RANGES[self.name] is None:
            return None
        span = self.until - self.since
        return self.since - span, self.since


def _rows(cursor: sqlite3.Cursor) -> list[dict[str, Any]]:
    return [dict(r) for r in cursor.fetchall()]


def _tags(item: dict[str, Any]) -> dict[str, Any]:
    if isinstance(item.get("tags"), str):
        item["tags"] = json.loads(item["tags"] or "[]")
    return item


def _page(conn: sqlite3.Connection, sql: str, count_sql: str, params: list[Any], page: int,
          page_size: int) -> dict[str, Any]:
    page, page_size = max(page, 1), min(max(page_size, 1), 200)
    total = conn.execute(count_sql, params).fetchone()[0]
    items = _rows(conn.execute(f"{sql} LIMIT ? OFFSET ?",
                               [*params, page_size, (page - 1) * page_size]))
    return {"items": [_tags(i) for i in items], "total": total, "page": page,
            "page_size": page_size}


# -- overview --------------------------------------------------------------------------------

def _counts(conn: sqlite3.Connection, since: float, until: float) -> dict[str, int]:
    p = {"s": since, "u": until}
    row = conn.execute(
        """
        SELECT
          (SELECT COUNT(*) FROM events WHERE ts >= :s AND ts < :u) AS events,
          (SELECT COUNT(*) FROM ssh_sessions WHERE started_at >= :s AND started_at < :u)
            AS ssh_sessions,
          (SELECT COUNT(*) FROM ssh_auth WHERE ts >= :s AND ts < :u) AS login_attempts,
          (SELECT COUNT(*) FROM ssh_auth WHERE ts >= :s AND ts < :u AND success = 1)
            AS successful_logins,
          (SELECT COUNT(*) FROM ssh_commands WHERE ts >= :s AND ts < :u) AS commands,
          (SELECT COUNT(*) FROM http_requests WHERE ts >= :s AND ts < :u) AS http_requests,
          (SELECT COUNT(DISTINCT url) FROM downloads WHERE ts >= :s AND ts < :u) AS malware_urls,
          (SELECT COUNT(DISTINCT src_ip) FROM events WHERE ts >= :s AND ts < :u)
            AS unique_ips,
          (SELECT COUNT(DISTINCT i.country_code) FROM ips i
             WHERE i.country_code IS NOT NULL AND i.ip IN
               (SELECT DISTINCT src_ip FROM events WHERE ts >= :s AND ts < :u)) AS countries
        """,
        p,
    ).fetchone()
    return dict(row)


def overview(conn: sqlite3.Connection, window: Window) -> dict[str, Any]:
    current = _counts(conn, window.since, window.until + 1)
    previous = _counts(conn, *window.previous) if window.previous else None
    return {"range": window.name, "since": window.since, "until": window.until,
            "current": current, "previous": previous}


def timeline(conn: sqlite3.Connection, window: Window) -> dict[str, Any]:
    b = window.bucket
    rows = conn.execute(
        """
        SELECT CAST(ts / :b AS INTEGER) * :b AS t,
               SUM(type = 'ssh.auth') AS ssh_logins,
               SUM(type = 'ssh.command') AS ssh_commands,
               SUM(type = 'http.request') AS http_requests
        FROM events WHERE ts >= :s GROUP BY t ORDER BY t
        """,
        {"b": b, "s": window.since},
    ).fetchall()
    by_bucket = {r["t"]: dict(r) for r in rows}
    start = int(window.since // b) * b
    points = []
    for t in range(start, int(window.until) + 1, b):
        row = by_bucket.get(t, {})
        points.append({"t": t, "ssh_logins": row.get("ssh_logins", 0),
                       "ssh_commands": row.get("ssh_commands", 0),
                       "http_requests": row.get("http_requests", 0)})
    return {"bucket": b, "points": points}


def heatmap(conn: sqlite3.Connection, window: Window) -> list[dict[str, int]]:
    return _rows(conn.execute(
        """
        SELECT CAST(strftime('%w', ts, 'unixepoch') AS INTEGER) AS weekday,
               CAST(strftime('%H', ts, 'unixepoch') AS INTEGER) AS hour,
               COUNT(*) AS count
        FROM events WHERE ts >= ? AND type IN ('ssh.auth', 'http.request', 'ssh.command')
        GROUP BY weekday, hour
        """,
        (window.since,),
    ))


def countries(conn: sqlite3.Connection, window: Window, limit: int = 250) -> list[dict]:
    return _rows(conn.execute(
        """
        SELECT i.country_code, MAX(i.country) AS country, COUNT(*) AS events,
               COUNT(DISTINCT e.src_ip) AS ips
        FROM events e JOIN ips i ON i.ip = e.src_ip
        WHERE e.ts >= ? AND i.country_code IS NOT NULL
        GROUP BY i.country_code ORDER BY events DESC LIMIT ?
        """,
        (window.since, limit),
    ))


def map_points(conn: sqlite3.Connection, window: Window, limit: int = 400) -> list[dict]:
    return _rows(conn.execute(
        """
        SELECT ROUND(i.lat, 1) AS lat, ROUND(i.lon, 1) AS lon, MAX(i.city) AS city,
               MAX(i.country_code) AS country_code, COUNT(*) AS events,
               COUNT(DISTINCT e.src_ip) AS ips
        FROM events e JOIN ips i ON i.ip = e.src_ip
        WHERE e.ts >= ? AND i.lat IS NOT NULL
        GROUP BY ROUND(i.lat, 1), ROUND(i.lon, 1) ORDER BY events DESC LIMIT ?
        """,
        (window.since, limit),
    ))


def asns(conn: sqlite3.Connection, window: Window, limit: int = 10) -> list[dict]:
    return _rows(conn.execute(
        """
        SELECT i.asn, MAX(i.as_org) AS as_org, COUNT(*) AS events,
               COUNT(DISTINCT e.src_ip) AS ips
        FROM events e JOIN ips i ON i.ip = e.src_ip
        WHERE e.ts >= ? AND i.asn IS NOT NULL
        GROUP BY i.asn ORDER BY events DESC LIMIT ?
        """,
        (window.since, limit),
    ))


# -- credentials, commands, HTTP -------------------------------------------------------------

def credentials(conn: sqlite3.Connection, window: Window, limit: int = 15) -> dict[str, Any]:
    s = window.since
    pw = "method = 'password' AND ts >= ?"
    return {
        "usernames": _rows(conn.execute(
            f"SELECT username AS value, COUNT(*) AS count FROM ssh_auth WHERE {pw}"
            " GROUP BY username ORDER BY count DESC LIMIT ?", (s, limit))),
        "passwords": _rows(conn.execute(
            f"SELECT password AS value, COUNT(*) AS count FROM ssh_auth WHERE {pw}"
            " GROUP BY password ORDER BY count DESC LIMIT ?", (s, limit))),
        "pairs": _rows(conn.execute(
            f"SELECT username, password, COUNT(*) AS count, MAX(success) AS success"
            f" FROM ssh_auth WHERE {pw} GROUP BY username, password"
            " ORDER BY count DESC LIMIT ?", (s, limit))),
        "methods": _rows(conn.execute(
            "SELECT method AS value, COUNT(*) AS count FROM ssh_auth WHERE ts >= ?"
            " GROUP BY method ORDER BY count DESC", (s,))),
        "password_lengths": _rows(conn.execute(
            f"SELECT LENGTH(password) AS length, COUNT(*) AS count FROM ssh_auth WHERE {pw}"
            " GROUP BY length ORDER BY length", (s,))),
        "client_versions": _rows(conn.execute(
            "SELECT client_version AS value, COUNT(*) AS count FROM ssh_sessions"
            " WHERE started_at >= ? AND client_version IS NOT NULL"
            " GROUP BY client_version ORDER BY count DESC LIMIT ?", (s, limit))),
        "unique_passwords": conn.execute(
            f"SELECT COUNT(DISTINCT password) FROM ssh_auth WHERE {pw}", (s,)).fetchone()[0],
        "unique_usernames": conn.execute(
            f"SELECT COUNT(DISTINCT username) FROM ssh_auth WHERE {pw}", (s,)).fetchone()[0],
    }


def commands(conn: sqlite3.Connection, window: Window, limit: int = 20) -> dict[str, Any]:
    s = window.since
    return {
        "top": _rows(conn.execute(
            "SELECT command AS value, COUNT(*) AS count, COUNT(DISTINCT src_ip) AS ips"
            " FROM ssh_commands WHERE ts >= ? GROUP BY command ORDER BY count DESC LIMIT ?",
            (s, limit))),
        "tags": _rows(conn.execute(
            "SELECT j.value AS value, COUNT(*) AS count FROM ssh_commands c,"
            " json_each(c.tags) j WHERE c.ts >= ? GROUP BY j.value ORDER BY count DESC",
            (s,))),
        "downloads": _rows(conn.execute(
            "SELECT url, COUNT(*) AS count, COUNT(DISTINCT src_ip) AS ips,"
            " MIN(ts) AS first_seen, MAX(ts) AS last_seen FROM downloads WHERE ts >= ?"
            " GROUP BY url ORDER BY last_seen DESC LIMIT 100", (s,))),
        "probes": honeypot_probes(conn, window),
    }


#: what an attacker does once they trust the box; any of it after the probes means we passed
_PAYLOAD_TAGS = {"download", "persistence", "miner", "execution", "botnet", "credential-change",
                 "wallet-theft", "defense-evasion"}
RETURN_GAP = 600  # a new session this long after the probes counts as coming back
GIVE_UP_AFTER = 3600  # silent this long after probing: they probably flagged us


def honeypot_probes(conn: sqlite3.Connection, window: Window,
                    now: float | None = None) -> list[dict[str, Any]]:
    """IPs that ran honeypot-detection checks, and whether we seem to have passed.

    Commands are re-classified here, so probes recorded before the tag existed count too.
    ``verdict`` is ``fooled`` (they went on to attack or came back), ``detected`` (they
    probed, went quiet and never returned) or ``watching`` (too early to tell).
    """
    now = time.time() if now is None else now
    by_ip: dict[str, list[tuple[float, str]]] = {}
    for ip, ts, command in conn.execute(
            "SELECT src_ip, ts, command FROM ssh_commands WHERE ts >= ? ORDER BY ts",
            (window.since,)):
        by_ip.setdefault(ip, []).append((ts, command))
    result = []
    for ip, commands in by_ip.items():
        checks = [(ts, c) for ts, c in commands if HONEYPOT_CHECK.search(c)]
        if not checks:
            continue
        first, last = checks[0][0], checks[-1][0]
        attacked = any(ts > first and _PAYLOAD_TAGS & set(classify_command(c))
                       for ts, c in commands)
        returned = conn.execute(
            "SELECT COUNT(*) FROM ssh_sessions WHERE src_ip = ? AND started_at > ?",
            (ip, last + RETURN_GAP)).fetchone()[0]
        info = conn.execute("SELECT country_code, country, as_org, last_seen FROM ips"
                            " WHERE ip = ?", (ip,)).fetchone()
        last_seen = max(info["last_seen"] if info else 0, commands[-1][0])
        if attacked or returned:
            verdict = "fooled"
        elif now - last_seen > GIVE_UP_AFTER:
            verdict = "detected"
        else:
            verdict = "watching"
        result.append({
            "ip": ip, "checks": len(checks), "first_probe": first, "last_probe": last,
            "last_seen": last_seen, "attacked_after": attacked, "returned": returned,
            "verdict": verdict, "sample": checks[0][1][:200],
            "country_code": info["country_code"] if info else None,
            "country": info["country"] if info else None,
            "as_org": info["as_org"] if info else None,
        })
    return sorted(result, key=lambda r: r["last_probe"], reverse=True)


def http_stats(conn: sqlite3.Connection, window: Window, limit: int = 15) -> dict[str, Any]:
    s = window.since
    return {
        "paths": _rows(conn.execute(
            "SELECT path AS value, COUNT(*) AS count, COUNT(DISTINCT src_ip) AS ips"
            " FROM http_requests WHERE ts >= ? GROUP BY path ORDER BY count DESC LIMIT ?",
            (s, limit))),
        "user_agents": _rows(conn.execute(
            "SELECT COALESCE(user_agent, '(none)') AS value, COUNT(*) AS count"
            " FROM http_requests WHERE ts >= ? GROUP BY user_agent ORDER BY count DESC"
            " LIMIT ?", (s, limit))),
        "tags": _rows(conn.execute(
            "SELECT j.value AS value, COUNT(*) AS count FROM http_requests h,"
            " json_each(h.tags) j WHERE h.ts >= ? GROUP BY j.value ORDER BY count DESC",
            (s,))),
        "methods": _rows(conn.execute(
            "SELECT method AS value, COUNT(*) AS count FROM http_requests WHERE ts >= ?"
            " GROUP BY method ORDER BY count DESC", (s,))),
    }


# -- lists and details -----------------------------------------------------------------------

_IP_COLUMNS = "i.country_code, i.country, i.city, i.asn, i.as_org"


def sessions(conn: sqlite3.Connection, *, page: int = 1, page_size: int = 50,
             ip: str | None = None, success: bool | None = None, country: str | None = None,
             q: str | None = None, has_commands: bool | None = None) -> dict[str, Any]:
    where, params = ["1 = 1"], []
    if ip:
        where.append("s.src_ip = ?")
        params.append(ip)
    if success is not None:
        where.append("s.login_success = ?")
        params.append(int(success))
    if country:
        where.append("i.country_code = ?")
        params.append(country.upper())
    if has_commands:
        where.append("s.commands > 0")
    if q:
        where.append("(s.src_ip LIKE ? OR s.username LIKE ? OR s.client_version LIKE ?)")
        params += [f"%{q}%"] * 3
    clause = " AND ".join(where)
    base = f"FROM ssh_sessions s LEFT JOIN ips i ON i.ip = s.src_ip WHERE {clause}"
    return _page(
        conn,
        f"SELECT s.*, {_IP_COLUMNS} {base} ORDER BY s.started_at DESC",
        f"SELECT COUNT(*) {base}", params, page, page_size,
    )


def session_detail(conn: sqlite3.Connection, session_id: str) -> dict[str, Any] | None:
    row = conn.execute(
        f"SELECT s.*, {_IP_COLUMNS} FROM ssh_sessions s LEFT JOIN ips i ON i.ip = s.src_ip"
        " WHERE s.id = ?", (session_id,)).fetchone()
    if row is None:
        return None
    detail = dict(row)
    detail["auth"] = _rows(conn.execute(
        "SELECT * FROM ssh_auth WHERE session_id = ? ORDER BY ts, id", (session_id,)))
    detail["commands"] = [_tags(c) for c in _rows(conn.execute(
        "SELECT * FROM ssh_commands WHERE session_id = ? ORDER BY ts, id", (session_id,)))]
    detail["events"] = [_event(e) for e in _rows(conn.execute(
        "SELECT * FROM events WHERE session_id = ? ORDER BY id", (session_id,)))]
    return detail


def http_requests(conn: sqlite3.Connection, *, page: int = 1, page_size: int = 50,
                  ip: str | None = None, tag: str | None = None, method: str | None = None,
                  q: str | None = None) -> dict[str, Any]:
    where, params = ["1 = 1"], []
    if ip:
        where.append("h.src_ip = ?")
        params.append(ip)
    if tag:
        where.append("EXISTS (SELECT 1 FROM json_each(h.tags) WHERE value = ?)")
        params.append(tag)
    if method:
        where.append("h.method = ?")
        params.append(method.upper())
    if q:
        where.append("(h.path LIKE ? OR h.query LIKE ? OR h.user_agent LIKE ?"
                     " OR h.src_ip LIKE ?)")
        params += [f"%{q}%"] * 4
    clause = " AND ".join(where)
    base = f"FROM http_requests h LEFT JOIN ips i ON i.ip = h.src_ip WHERE {clause}"
    return _page(
        conn,
        f"SELECT h.id, h.ts, h.sensor, h.src_ip, h.method, h.path, h.query, h.user_agent,"
        f" h.status, h.tags, {_IP_COLUMNS} {base} ORDER BY h.ts DESC",
        f"SELECT COUNT(*) {base}", params, page, page_size,
    )


def http_request_detail(conn: sqlite3.Connection, request_id: int) -> dict[str, Any] | None:
    row = conn.execute(
        f"SELECT h.*, {_IP_COLUMNS} FROM http_requests h LEFT JOIN ips i ON i.ip = h.src_ip"
        " WHERE h.id = ?", (request_id,)).fetchone()
    if row is None:
        return None
    detail = _tags(dict(row))
    detail["headers"] = json.loads(detail["headers"] or "{}")
    return detail


_IP_SORTS = {
    "events": "i.events DESC", "last_seen": "i.last_seen DESC",
    "first_seen": "i.first_seen DESC", "logins": "logins DESC",
}


def ips(conn: sqlite3.Connection, *, page: int = 1, page_size: int = 50,
        sort: str = "last_seen", q: str | None = None,
        country: str | None = None) -> dict[str, Any]:
    where, params = ["1 = 1"], []
    if q:
        where.append("(i.ip LIKE ? OR i.as_org LIKE ? OR i.country LIKE ? OR i.city LIKE ?)")
        params += [f"%{q}%"] * 4
    if country:
        where.append("i.country_code = ?")
        params.append(country.upper())
    clause = " AND ".join(where)
    order = _IP_SORTS.get(sort, _IP_SORTS["last_seen"])
    return _page(
        conn,
        f"""
        SELECT i.*,
          (SELECT COUNT(*) FROM ssh_sessions s WHERE s.src_ip = i.ip) AS ssh_sessions,
          (SELECT COUNT(*) FROM ssh_auth a WHERE a.src_ip = i.ip) AS logins,
          (SELECT COUNT(*) FROM ssh_auth a WHERE a.src_ip = i.ip AND a.success = 1)
            AS successful_logins,
          (SELECT COUNT(*) FROM ssh_commands c WHERE c.src_ip = i.ip) AS commands,
          (SELECT COUNT(*) FROM http_requests h WHERE h.src_ip = i.ip) AS http_requests
        FROM ips i WHERE {clause} ORDER BY {order}
        """,
        f"SELECT COUNT(*) FROM ips i WHERE {clause}", params, page, page_size,
    )


def ip_detail(conn: sqlite3.Connection, ip: str) -> dict[str, Any] | None:
    row = conn.execute("SELECT * FROM ips WHERE ip = ?", (ip,)).fetchone()
    if row is None:
        return None
    detail = dict(row)
    detail["activity"] = _rows(conn.execute(
        "SELECT CAST(ts / 86400 AS INTEGER) * 86400 AS t, COUNT(*) AS count FROM events"
        " WHERE src_ip = ? GROUP BY t ORDER BY t", (ip,)))
    detail["event_types"] = _rows(conn.execute(
        "SELECT type AS value, COUNT(*) AS count FROM events WHERE src_ip = ?"
        " GROUP BY type ORDER BY count DESC", (ip,)))
    totals = conn.execute(
        "SELECT COUNT(*) AS n, COALESCE(SUM(login_success), 0) AS ok FROM ssh_sessions"
        " WHERE src_ip = ?", (ip,)).fetchone()
    detail["ssh_sessions"] = totals["n"]
    detail["logged_in_sessions"] = totals["ok"]
    detail["sessions"] = _rows(conn.execute(
        "SELECT * FROM ssh_sessions WHERE src_ip = ? ORDER BY started_at DESC LIMIT 100",
        (ip,)))
    detail["credentials"] = _rows(conn.execute(
        "SELECT username, password, COUNT(*) AS count, MAX(success) AS success"
        " FROM ssh_auth WHERE src_ip = ? AND method = 'password'"
        " GROUP BY username, password ORDER BY count DESC LIMIT 50", (ip,)))
    detail["commands"] = [_tags(c) for c in _rows(conn.execute(
        "SELECT id, session_id, ts, command, tags FROM ssh_commands WHERE src_ip = ?"
        " ORDER BY ts DESC LIMIT 100", (ip,)))]
    detail["http_requests"] = [_tags(h) for h in _rows(conn.execute(
        "SELECT id, ts, method, path, query, status, user_agent, tags FROM http_requests"
        " WHERE src_ip = ? ORDER BY ts DESC LIMIT 100", (ip,)))]
    detail["downloads"] = _rows(conn.execute(
        "SELECT url, COUNT(*) AS count, MAX(ts) AS last_seen FROM downloads WHERE src_ip = ?"
        " GROUP BY url ORDER BY last_seen DESC", (ip,)))
    return detail


# -- raw events ------------------------------------------------------------------------------

def _event(item: dict[str, Any]) -> dict[str, Any]:
    if isinstance(item.get("data"), str):
        item["data"] = json.loads(item["data"] or "{}")
    return item


_EVENT_SELECT = (
    "SELECT e.*, i.country_code, i.country, i.city, i.as_org"
    " FROM events e LEFT JOIN ips i ON i.ip = e.src_ip"
)


def events(conn: sqlite3.Connection, *, limit: int = 100, before_id: int | None = None,
           types: list[str] | None = None, protocol: str | None = None,
           ip: str | None = None, q: str | None = None) -> dict[str, Any]:
    where, params = ["1 = 1"], []
    if before_id:
        where.append("e.id < ?")
        params.append(before_id)
    if types:
        where.append(f"e.type IN ({','.join('?' * len(types))})")
        params += types
    if protocol:
        where.append("e.protocol = ?")
        params.append(protocol)
    if ip:
        where.append("e.src_ip = ?")
        params.append(ip)
    if q:
        where.append("(e.message LIKE ? OR e.src_ip LIKE ?)")
        params += [f"%{q}%"] * 2
    limit = min(max(limit, 1), 500)
    items = _rows(conn.execute(
        f"{_EVENT_SELECT} WHERE {' AND '.join(where)} ORDER BY e.id DESC LIMIT ?",
        [*params, limit]))
    return {"items": [_event(i) for i in items],
            "next_before_id": items[-1]["id"] if len(items) == limit else None}


def events_after(conn: sqlite3.Connection, after_id: int, limit: int = 200) -> list[dict]:
    return [_event(i) for i in _rows(conn.execute(
        f"{_EVENT_SELECT} WHERE e.id > ? ORDER BY e.id LIMIT ?", (after_id, limit)))]


def last_event_id(conn: sqlite3.Connection) -> int:
    return conn.execute("SELECT COALESCE(MAX(id), 0) FROM events").fetchone()[0]


def blocklist(conn: sqlite3.Connection, days: int = 30, min_events: int = 1) -> list[str]:
    since = time.time() - days * 86400
    return [r["ip"] for r in conn.execute(
        "SELECT ip FROM ips WHERE last_seen >= ? AND events >= ? ORDER BY events DESC",
        (since, min_events))]


def meta(conn: sqlite3.Connection) -> dict[str, Any]:
    row = conn.execute(
        "SELECT MIN(ts) AS first_event, MAX(ts) AS last_event, COUNT(*) AS events FROM events"
    ).fetchone()
    sensors = [r[0] for r in conn.execute("SELECT DISTINCT sensor FROM events")]
    return {**dict(row), "sensors": sensors}


def samples(conn: sqlite3.Connection, data_dir: Path, limit: int = 200) -> dict[str, Any]:
    """Files pushed to the sensor, newest upload first, one row per (sample, session)."""
    items = [_event(i) for i in _rows(conn.execute(
        f"{_EVENT_SELECT} WHERE e.type = 'ssh.upload' ORDER BY e.id DESC LIMIT ?",
        (min(max(limit, 1), 1000),)))]
    rows = [{
        "id": i["id"], "ts": i["ts"], "src_ip": i["src_ip"], "session_id": i["session_id"],
        "country_code": i.get("country_code"), "as_org": i.get("as_org"),
        "path": i["data"].get("path"), "size": i["data"].get("size"),
        "sha256": i["data"].get("sha256"), "method": i["data"].get("method"),
    } for i in items]
    found = sample_kinds(data_dir, sorted({r["sha256"] for r in rows if r["sha256"]}))
    wallets = sample_wallets(data_dir, list(found))
    for row in rows:
        row["kind"] = found.get(row["sha256"] or "", "missing")
        row["wallets"] = wallets.get(row["sha256"] or "", 0)
    return {"items": rows, "unique": len(found)}
