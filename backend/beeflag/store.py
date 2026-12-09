"""SQLite storage.

The sensors write through :class:`Store`; the API reads the same file. Every write also
appends a row to ``events``, the raw log the dashboard streams, and bumps the attacker's
row in ``ips``.
"""

from __future__ import annotations

import asyncio
import json
import logging
import sqlite3
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

log = logging.getLogger("beeflag.store")

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          REAL    NOT NULL,
    sensor      TEXT    NOT NULL,
    protocol    TEXT    NOT NULL,              -- ssh | http
    type        TEXT    NOT NULL,              -- ssh.auth, ssh.command, http.request, ...
    session_id  TEXT,
    src_ip      TEXT    NOT NULL,
    src_port    INTEGER,
    message     TEXT    NOT NULL,              -- one human-readable line
    data        TEXT    NOT NULL DEFAULT '{}'  -- JSON details
);
CREATE INDEX IF NOT EXISTS idx_events_ts   ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_ip   ON events(src_ip);
CREATE INDEX IF NOT EXISTS idx_events_type ON events(type);

CREATE TABLE IF NOT EXISTS ips (
    ip            TEXT PRIMARY KEY,
    first_seen    REAL    NOT NULL,
    last_seen     REAL    NOT NULL,
    events        INTEGER NOT NULL DEFAULT 0,
    country_code  TEXT,
    country       TEXT,
    city          TEXT,
    lat           REAL,
    lon           REAL,
    asn           INTEGER,
    as_org        TEXT,
    enriched_at   REAL
);

CREATE TABLE IF NOT EXISTS ssh_sessions (
    id              TEXT PRIMARY KEY,
    sensor          TEXT    NOT NULL,
    src_ip          TEXT    NOT NULL,
    src_port        INTEGER,
    started_at      REAL    NOT NULL,
    ended_at        REAL,
    client_version  TEXT,
    auth_attempts   INTEGER NOT NULL DEFAULT 0,
    login_success   INTEGER NOT NULL DEFAULT 0,
    username        TEXT,
    password        TEXT,
    commands        INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_ssh_sessions_started ON ssh_sessions(started_at);
CREATE INDEX IF NOT EXISTS idx_ssh_sessions_ip      ON ssh_sessions(src_ip);

CREATE TABLE IF NOT EXISTS ssh_auth (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id       TEXT    NOT NULL,
    ts               REAL    NOT NULL,
    src_ip           TEXT    NOT NULL,
    method           TEXT    NOT NULL,         -- password | publickey
    username         TEXT    NOT NULL,
    password         TEXT,
    key_type         TEXT,
    key_fingerprint  TEXT,
    success          INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_ssh_auth_ts      ON ssh_auth(ts);
CREATE INDEX IF NOT EXISTS idx_ssh_auth_session ON ssh_auth(session_id);
CREATE INDEX IF NOT EXISTS idx_ssh_auth_ip      ON ssh_auth(src_ip);

CREATE TABLE IF NOT EXISTS ssh_commands (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id  TEXT    NOT NULL,
    ts          REAL    NOT NULL,
    src_ip      TEXT    NOT NULL,
    command     TEXT    NOT NULL,
    output      TEXT    NOT NULL DEFAULT '',
    mode        TEXT    NOT NULL DEFAULT 'shell',  -- shell | exec
    tags        TEXT    NOT NULL DEFAULT '[]'      -- JSON array
);
CREATE INDEX IF NOT EXISTS idx_ssh_commands_ts      ON ssh_commands(ts);
CREATE INDEX IF NOT EXISTS idx_ssh_commands_session ON ssh_commands(session_id);
CREATE INDEX IF NOT EXISTS idx_ssh_commands_ip      ON ssh_commands(src_ip);

CREATE TABLE IF NOT EXISTS downloads (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          REAL    NOT NULL,
    session_id  TEXT,
    src_ip      TEXT    NOT NULL,
    url         TEXT    NOT NULL,
    command     TEXT
);
CREATE INDEX IF NOT EXISTS idx_downloads_ts ON downloads(ts);
CREATE INDEX IF NOT EXISTS idx_downloads_ip ON downloads(src_ip);

CREATE TABLE IF NOT EXISTS http_requests (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          REAL    NOT NULL,
    sensor      TEXT    NOT NULL,
    src_ip      TEXT    NOT NULL,
    src_port    INTEGER,
    method      TEXT    NOT NULL,
    path        TEXT    NOT NULL,
    query       TEXT    NOT NULL DEFAULT '',
    version     TEXT,
    host        TEXT,
    user_agent  TEXT,
    headers     TEXT    NOT NULL DEFAULT '{}',  -- JSON object
    body        TEXT    NOT NULL DEFAULT '',
    status      INTEGER,
    tags        TEXT    NOT NULL DEFAULT '[]'   -- JSON array
);
CREATE INDEX IF NOT EXISTS idx_http_ts ON http_requests(ts);
CREATE INDEX IF NOT EXISTS idx_http_ip ON http_requests(src_ip);
"""

_IP_UPSERT = """
INSERT INTO ips (ip, first_seen, last_seen, events) VALUES (?, ?, ?, 1)
ON CONFLICT(ip) DO UPDATE SET
    first_seen = MIN(first_seen, excluded.first_seen),
    last_seen  = MAX(last_seen, excluded.last_seen),
    events     = events + 1
"""


def _ts(ts: float | None) -> float:
    return time.time() if ts is None else ts


def _short(text: str | None, limit: int = 120) -> str:
    text = (text or "").replace("\n", "\\n").replace("\r", "\\r")
    return text if len(text) <= limit else text[: limit - 1] + "…"


def connect(path: str | Path) -> sqlite3.Connection:
    """Open the database with the settings both the sensors and the API use."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), check_same_thread=False, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA busy_timeout=10000")
    conn.executescript(SCHEMA)
    return conn


class Store:
    """Writes honeypot activity to SQLite. Safe to share between threads."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.conn = connect(self.path)
        self._lock = threading.RLock()

    def close(self) -> None:
        with self._lock:
            self.conn.close()

    # -- helpers ---------------------------------------------------------------------------

    def _event(
        self,
        cur: sqlite3.Cursor,
        *,
        ts: float,
        sensor: str,
        protocol: str,
        type_: str,
        src_ip: str,
        src_port: int | None,
        session_id: str | None,
        message: str,
        data: dict[str, Any],
    ) -> int:
        cur.execute(
            "INSERT INTO events (ts, sensor, protocol, type, session_id, src_ip, src_port,"
            " message, data) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                ts,
                sensor,
                protocol,
                type_,
                session_id,
                src_ip,
                src_port,
                message,
                json.dumps(data, ensure_ascii=False),
            ),
        )
        cur.execute(_IP_UPSERT, (src_ip, ts, ts))
        return int(cur.lastrowid or 0)

    # -- SSH -------------------------------------------------------------------------------

    def record_ssh_connect(
        self, session_id: str, sensor: str, src_ip: str, src_port: int | None,
        ts: float | None = None,
    ) -> None:
        ts = _ts(ts)
        with self._lock, self.conn:
            cur = self.conn.cursor()
            cur.execute(
                "INSERT OR IGNORE INTO ssh_sessions (id, sensor, src_ip, src_port, started_at)"
                " VALUES (?, ?, ?, ?, ?)",
                (session_id, sensor, src_ip, src_port, ts),
            )
            self._event(
                cur, ts=ts, sensor=sensor, protocol="ssh", type_="ssh.connect", src_ip=src_ip,
                src_port=src_port, session_id=session_id,
                message=f"new SSH connection from {src_ip}:{src_port}", data={},
            )

    def record_ssh_client_version(
        self, session_id: str, sensor: str, src_ip: str, src_port: int | None,
        version: str, ts: float | None = None,
    ) -> None:
        ts = _ts(ts)
        with self._lock, self.conn:
            cur = self.conn.cursor()
            cur.execute(
                "UPDATE ssh_sessions SET client_version = ? WHERE id = ?", (version, session_id)
            )
            self._event(
                cur, ts=ts, sensor=sensor, protocol="ssh", type_="ssh.client_version",
                src_ip=src_ip, src_port=src_port, session_id=session_id,
                message=f"client version {_short(version)}", data={"version": version},
            )

    def record_ssh_auth(
        self,
        session_id: str,
        sensor: str,
        src_ip: str,
        src_port: int | None,
        *,
        method: str,
        username: str,
        password: str | None = None,
        key_type: str | None = None,
        key_fingerprint: str | None = None,
        success: bool = False,
        ts: float | None = None,
    ) -> None:
        ts = _ts(ts)
        with self._lock, self.conn:
            cur = self.conn.cursor()
            cur.execute(
                "INSERT INTO ssh_auth (session_id, ts, src_ip, method, username, password,"
                " key_type, key_fingerprint, success) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (session_id, ts, src_ip, method, username, password, key_type,
                 key_fingerprint, int(success)),
            )
            cur.execute(
                "UPDATE ssh_sessions SET auth_attempts = auth_attempts + 1 WHERE id = ?",
                (session_id,),
            )
            if success:
                cur.execute(
                    "UPDATE ssh_sessions SET login_success = 1, username = ?, password = ?"
                    " WHERE id = ?",
                    (username, password, session_id),
                )
            outcome = "accepted" if success else "rejected"
            if method == "password":
                message = f"login {_short(username, 40)} / {_short(password, 40)} → {outcome}"
            else:
                message = f"public key login {_short(username, 40)} ({key_type}) → {outcome}"
            self._event(
                cur, ts=ts, sensor=sensor, protocol="ssh", type_="ssh.auth", src_ip=src_ip,
                src_port=src_port, session_id=session_id, message=message,
                data={
                    "method": method, "username": username, "password": password,
                    "key_type": key_type, "key_fingerprint": key_fingerprint,
                    "success": success,
                },
            )

    def record_ssh_command(
        self,
        session_id: str,
        sensor: str,
        src_ip: str,
        src_port: int | None,
        *,
        command: str,
        output: str = "",
        mode: str = "shell",
        tags: list[str] | None = None,
        urls: list[str] | None = None,
        ts: float | None = None,
    ) -> None:
        ts = _ts(ts)
        tags = tags or []
        urls = urls or []
        with self._lock, self.conn:
            cur = self.conn.cursor()
            cur.execute(
                "INSERT INTO ssh_commands (session_id, ts, src_ip, command, output, mode, tags)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                (session_id, ts, src_ip, command, output[:8000], mode, json.dumps(tags)),
            )
            cur.execute(
                "UPDATE ssh_sessions SET commands = commands + 1 WHERE id = ?", (session_id,)
            )
            self._event(
                cur, ts=ts, sensor=sensor, protocol="ssh", type_="ssh.command", src_ip=src_ip,
                src_port=src_port, session_id=session_id, message=f"$ {_short(command)}",
                data={"command": command, "mode": mode, "tags": tags},
            )
            for url in urls:
                cur.execute(
                    "INSERT INTO downloads (ts, session_id, src_ip, url, command)"
                    " VALUES (?, ?, ?, ?, ?)",
                    (ts, session_id, src_ip, url, command),
                )
                self._event(
                    cur, ts=ts, sensor=sensor, protocol="ssh", type_="ssh.download",
                    src_ip=src_ip, src_port=src_port, session_id=session_id,
                    message=f"download attempt {_short(url)}", data={"url": url},
                )

    def record_ssh_upload(
        self, session_id: str, sensor: str, src_ip: str, src_port: int | None,
        *, path: str, size: int, sha256: str, method: str, command: str,
        ts: float | None = None,
    ) -> None:
        """A file the attacker pushed to us (scp, or piped into the session)."""
        ts = _ts(ts)
        url = f"upload://{path}#sha256={sha256}"
        with self._lock, self.conn:
            cur = self.conn.cursor()
            cur.execute(
                "INSERT INTO downloads (ts, session_id, src_ip, url, command)"
                " VALUES (?, ?, ?, ?, ?)",
                (ts, session_id, src_ip, url, command),
            )
            self._event(
                cur, ts=ts, sensor=sensor, protocol="ssh", type_="ssh.upload",
                src_ip=src_ip, src_port=src_port, session_id=session_id,
                message=f"{method} upload {_short(path)} ({size} bytes, sha256 {sha256[:16]}…)",
                data={"path": path, "size": size, "sha256": sha256, "method": method},
            )

    def record_ssh_note(
        self, session_id: str, sensor: str, src_ip: str, src_port: int | None,
        *, type_: str, message: str, data: dict, ts: float | None = None,
    ) -> None:
        """Something worth seeing in the timeline that is not a command (env, limits...)."""
        ts = _ts(ts)
        with self._lock, self.conn:
            self._event(
                self.conn.cursor(), ts=ts, sensor=sensor, protocol="ssh", type_=type_,
                src_ip=src_ip, src_port=src_port, session_id=session_id,
                message=_short(message, 200), data=data,
            )

    def record_ssh_tunnel(
        self, session_id: str, sensor: str, src_ip: str, src_port: int | None,
        *, dest_host: str, dest_port: int, ts: float | None = None,
    ) -> None:
        ts = _ts(ts)
        with self._lock, self.conn:
            self._event(
                self.conn.cursor(), ts=ts, sensor=sensor, protocol="ssh", type_="ssh.tunnel",
                src_ip=src_ip, src_port=src_port, session_id=session_id,
                message=f"tunnel request to {_short(dest_host, 80)}:{dest_port} → denied",
                data={"dest_host": dest_host, "dest_port": dest_port},
            )

    def record_ssh_disconnect(
        self, session_id: str, sensor: str, src_ip: str, src_port: int | None,
        ts: float | None = None,
    ) -> None:
        ts = _ts(ts)
        with self._lock, self.conn:
            cur = self.conn.cursor()
            row = cur.execute(
                "SELECT started_at FROM ssh_sessions WHERE id = ?", (session_id,)
            ).fetchone()
            duration = ts - row["started_at"] if row else 0.0
            cur.execute("UPDATE ssh_sessions SET ended_at = ? WHERE id = ?", (ts, session_id))
            self._event(
                cur, ts=ts, sensor=sensor, protocol="ssh", type_="ssh.disconnect",
                src_ip=src_ip, src_port=src_port, session_id=session_id,
                message=f"connection closed after {duration:.1f}s",
                data={"duration": round(duration, 3)},
            )

    def record_ssh_tarpit(
        self, sensor: str, src_ip: str, src_port: int | None,
        *, duration: float, lines: int, ts: float | None = None,
    ) -> None:
        ts = _ts(ts)
        minutes = duration / 60
        held = f"{minutes / 60:.1f} h" if minutes >= 60 else f"{minutes:.1f} min"
        with self._lock, self.conn:
            self._event(
                self.conn.cursor(), ts=ts, sensor=sensor, protocol="ssh", type_="ssh.tarpit",
                src_ip=src_ip, src_port=src_port, session_id=None,
                message=f"stuck in the tarpit for {held} ({lines} fake banner lines)",
                data={"duration": round(duration, 1), "lines": lines},
            )

    # -- HTTP ------------------------------------------------------------------------------

    def record_http_request(
        self,
        sensor: str,
        src_ip: str,
        src_port: int | None,
        *,
        method: str,
        path: str,
        query: str = "",
        version: str | None = None,
        host: str | None = None,
        user_agent: str | None = None,
        headers: dict[str, str] | None = None,
        body: str = "",
        status: int | None = None,
        tags: list[str] | None = None,
        ts: float | None = None,
    ) -> int:
        ts = _ts(ts)
        tags = tags or []
        with self._lock, self.conn:
            cur = self.conn.cursor()
            cur.execute(
                "INSERT INTO http_requests (ts, sensor, src_ip, src_port, method, path, query,"
                " version, host, user_agent, headers, body, status, tags)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (ts, sensor, src_ip, src_port, method, path, query, version, host, user_agent,
                 json.dumps(headers or {}, ensure_ascii=False), body, status,
                 json.dumps(tags)),
            )
            request_id = int(cur.lastrowid or 0)
            target = path + (f"?{query}" if query else "")
            suffix = f" [{', '.join(tags)}]" if tags else ""
            self._event(
                cur, ts=ts, sensor=sensor, protocol="http", type_="http.request",
                src_ip=src_ip, src_port=src_port, session_id=None,
                message=f"{method} {_short(target, 100)} → {status}{suffix}",
                data={"request_id": request_id, "method": method, "path": path,
                      "query": query, "status": status, "user_agent": user_agent,
                      "tags": tags},
            )
            return request_id

    # -- enrichment ------------------------------------------------------------------------

    def set_ip_geo(
        self,
        ip: str,
        *,
        country_code: str | None,
        country: str | None,
        city: str | None,
        lat: float | None,
        lon: float | None,
        asn: int | None,
        as_org: str | None,
    ) -> None:
        with self._lock, self.conn:
            self.conn.execute(
                "UPDATE ips SET country_code = ?, country = ?, city = ?, lat = ?, lon = ?,"
                " asn = ?, as_org = ?, enriched_at = ? WHERE ip = ?",
                (country_code, country, city, lat, lon, asn, as_org, time.time(), ip),
            )


class Recorder:
    """Runs Store writes on one background thread so the sensors' event loop never blocks.

    One worker keeps the writes in order: a session's login is always stored after its
    connection.
    """

    def __init__(self, store: Store):
        self.store = store
        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="beeflag-db")

    def submit(self, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> None:
        def run() -> None:
            try:
                fn(*args, **kwargs)
            except Exception:  # a broken write must never take a sensor down
                log.exception("failed to record %s", getattr(fn, "__name__", fn))

        self._executor.submit(run)

    async def drain(self) -> None:
        """Wait until every write submitted so far is stored."""
        await asyncio.get_running_loop().run_in_executor(self._executor, lambda: None)

    def close(self) -> None:
        self._executor.shutdown(wait=True)
