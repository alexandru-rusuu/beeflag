"""The BeeFlag API: REST endpoints and a live event stream for the dashboard."""

from __future__ import annotations

import asyncio
import base64
import binascii
import contextlib
import json
import logging
import secrets
import sqlite3
import threading
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Literal

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
    PlainTextResponse,
    Response,
    StreamingResponse,
)
from fastapi.staticfiles import StaticFiles

from .. import __version__
from ..config import Settings
from ..geoip import GeoIP, download, enrich_pending, needs_update
from ..samples import inspect as inspect_sample
from ..store import connect
from . import queries as q

log = logging.getLogger("beeflag.api")

Range = Annotated[Literal["1h", "24h", "7d", "30d", "all"], Query(alias="range")]
Page = Annotated[int, Query(ge=1)]
PageSize = Annotated[int, Query(ge=1, le=200)]


class Database:
    """One SQLite connection per worker thread."""

    def __init__(self, path: Path):
        self.path = path
        self._local = threading.local()

    def conn(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = connect(self.path)
            self._local.conn = conn
        return conn


async def _enrichment_loop(settings: Settings, state: dict) -> None:
    """Keep GeoIP data fresh and fill in location/ASN for new attacker IPs."""
    geo = GeoIP(settings.geoip_dir)
    state["geo"] = geo
    conn = connect(settings.db_path)
    last_check = 0.0
    try:
        while True:
            done = 0
            try:
                if settings.geoip_auto_update and time.time() - last_check > 6 * 3600:
                    last_check = time.time()
                    if await asyncio.to_thread(needs_update, settings.geoip_dir):
                        await asyncio.to_thread(download, settings.geoip_dir)
                        geo.reload()
                done = await asyncio.to_thread(enrich_pending, conn, geo)
                if done:
                    log.info("enriched %d IPs", done)
            except Exception:
                log.exception("GeoIP enrichment failed")
            await asyncio.sleep(2 if done else 20)
    finally:
        conn.close()


def _check_auth(settings: Settings, header: str) -> bool:
    if not header.lower().startswith("basic "):
        return False
    try:
        user, _, password = base64.b64decode(header[6:]).decode().partition(":")
    except (binascii.Error, UnicodeDecodeError):
        return False
    return secrets.compare_digest(user.encode(), settings.dashboard_user.encode()) & \
        secrets.compare_digest(password.encode(), (settings.dashboard_password or "").encode())


def create_app(settings: Settings, *, enrich: bool = True) -> FastAPI:
    db = Database(settings.db_path)
    state: dict = {}

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        task = asyncio.create_task(_enrichment_loop(settings, state)) if enrich else None
        yield
        if task:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

    app = FastAPI(title="BeeFlag API", version=__version__, lifespan=lifespan,
                  docs_url="/api/docs", openapi_url="/api/openapi.json", redoc_url=None)

    @app.middleware("http")
    async def basic_auth(request: Request, call_next):
        if settings.dashboard_password and request.url.path != "/api/health" and \
                not _check_auth(settings, request.headers.get("authorization", "")):
            return Response(status_code=401,
                            headers={"WWW-Authenticate": 'Basic realm="BeeFlag"'})
        return await call_next(request)

    # -- status ----------------------------------------------------------------------------

    @app.get("/api/health")
    def health() -> dict:
        return {"status": "ok", "version": __version__}

    @app.get("/api/meta")
    def meta() -> dict:
        geo = state.get("geo")
        return {**q.meta(db.conn()), "version": __version__,
                "geoip": bool(geo and geo.available)}

    # -- statistics ------------------------------------------------------------------------

    @app.get("/api/overview")
    def overview(range_: Range = "24h") -> dict:
        conn = db.conn()
        return q.overview(conn, q.Window(conn, range_))

    @app.get("/api/timeline")
    def timeline(range_: Range = "24h") -> dict:
        conn = db.conn()
        return q.timeline(conn, q.Window(conn, range_))

    @app.get("/api/heatmap")
    def heatmap(range_: Range = "7d") -> list[dict]:
        conn = db.conn()
        return q.heatmap(conn, q.Window(conn, range_))

    @app.get("/api/geo")
    def geo(range_: Range = "24h") -> dict:
        conn = db.conn()
        window = q.Window(conn, range_)
        return {"countries": q.countries(conn, window), "points": q.map_points(conn, window)}

    @app.get("/api/asns")
    def asns(range_: Range = "24h", limit: Annotated[int, Query(le=100)] = 10) -> list[dict]:
        conn = db.conn()
        return q.asns(conn, q.Window(conn, range_), limit)

    @app.get("/api/credentials")
    def credentials(range_: Range = "24h",
                    limit: Annotated[int, Query(le=100)] = 15) -> dict:
        conn = db.conn()
        return q.credentials(conn, q.Window(conn, range_), limit)

    @app.get("/api/commands")
    def commands(range_: Range = "24h", limit: Annotated[int, Query(le=100)] = 20) -> dict:
        conn = db.conn()
        return q.commands(conn, q.Window(conn, range_), limit)

    @app.get("/api/http/stats")
    def http_stats(range_: Range = "24h", limit: Annotated[int, Query(le=100)] = 15) -> dict:
        conn = db.conn()
        return q.http_stats(conn, q.Window(conn, range_), limit)

    # -- records ---------------------------------------------------------------------------

    @app.get("/api/sessions")
    def sessions(page: Page = 1, page_size: PageSize = 50, ip: str | None = None,
                 success: bool | None = None, country: str | None = None,
                 q_: Annotated[str | None, Query(alias="q")] = None,
                 has_commands: bool | None = None) -> dict:
        return q.sessions(db.conn(), page=page, page_size=page_size, ip=ip, success=success,
                          country=country, q=q_, has_commands=has_commands)

    @app.get("/api/sessions/{session_id}")
    def session(session_id: str) -> dict:
        detail = q.session_detail(db.conn(), session_id)
        if detail is None:
            raise HTTPException(404, "session not found")
        return detail

    @app.get("/api/http/requests")
    def http_requests(page: Page = 1, page_size: PageSize = 50, ip: str | None = None,
                      tag: str | None = None, method: str | None = None,
                      q_: Annotated[str | None, Query(alias="q")] = None) -> dict:
        return q.http_requests(db.conn(), page=page, page_size=page_size, ip=ip, tag=tag,
                               method=method, q=q_)

    @app.get("/api/http/requests/{request_id}")
    def http_request(request_id: int) -> dict:
        detail = q.http_request_detail(db.conn(), request_id)
        if detail is None:
            raise HTTPException(404, "request not found")
        return detail

    @app.get("/api/ips")
    def ips(page: Page = 1, page_size: PageSize = 50,
            sort: Literal["events", "last_seen", "first_seen", "logins"] = "last_seen",
            q_: Annotated[str | None, Query(alias="q")] = None,
            country: str | None = None) -> dict:
        return q.ips(db.conn(), page=page, page_size=page_size, sort=sort, q=q_,
                     country=country)

    @app.get("/api/ips/{ip}")
    def ip_detail(ip: str) -> dict:
        detail = q.ip_detail(db.conn(), ip)
        if detail is None:
            raise HTTPException(404, "IP not seen")
        return detail

    @app.get("/api/samples")
    def samples(limit: Annotated[int, Query(ge=1, le=1000)] = 200) -> dict:
        return q.samples(db.conn(), settings.data_dir, limit)

    @app.get("/api/samples/{sha256}")
    def sample(sha256: str) -> dict:
        detail = inspect_sample(settings.data_dir, sha256)
        if detail is None:
            raise HTTPException(404, "sample not found")
        return detail

    @app.get("/api/events")
    def events(limit: Annotated[int, Query(ge=1, le=500)] = 100, before_id: int | None = None,
               type_: Annotated[list[str] | None, Query(alias="type")] = None,
               protocol: Literal["ssh", "http"] | None = None, ip: str | None = None,
               q_: Annotated[str | None, Query(alias="q")] = None) -> dict:
        return q.events(db.conn(), limit=limit, before_id=before_id, types=type_,
                        protocol=protocol, ip=ip, q=q_)

    @app.get("/api/events/stream")
    async def stream(request: Request, after_id: int | None = None) -> StreamingResponse:
        last_header = request.headers.get("last-event-id", "")
        if after_id is None and last_header.isdigit():
            after_id = int(last_header)

        async def generate() -> AsyncIterator[str]:
            conn = connect(settings.db_path)
            try:
                last = after_id if after_id is not None else \
                    await asyncio.to_thread(q.last_event_id, conn)
                yield "retry: 3000\n\n"
                idle = 0
                while not await request.is_disconnected():
                    rows = await asyncio.to_thread(q.events_after, conn, last)
                    if rows:
                        last = rows[-1]["id"]
                        for row in rows:
                            yield f"id: {row['id']}\ndata: {json.dumps(row)}\n\n"
                        idle = 0
                        continue
                    idle += 1
                    if idle % 15 == 0:
                        yield ": keep-alive\n\n"
                    await asyncio.sleep(1)
            finally:
                conn.close()

        return StreamingResponse(generate(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache",
                                          "X-Accel-Buffering": "no"})

    @app.get("/api/blocklist.txt", response_class=PlainTextResponse)
    def blocklist(days: Annotated[int, Query(ge=1, le=365)] = 30,
                  min_events: Annotated[int, Query(ge=1)] = 1) -> str:
        addresses = q.blocklist(db.conn(), days, min_events)
        generated = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())
        header = (f"# BeeFlag blocklist: {len(addresses)} IPs seen attacking the honeypot in "
                  f"the last {days} days\n# generated {generated}\n")
        return header + "".join(f"{a}\n" for a in addresses)

    # -- dashboard -------------------------------------------------------------------------

    dist = settings.dashboard_dir.resolve()
    if (dist / "index.html").exists():
        if (dist / "assets").is_dir():
            app.mount("/assets", StaticFiles(directory=dist / "assets"), name="assets")

        @app.get("/{path:path}", include_in_schema=False)
        def spa(path: str) -> FileResponse:
            if path.startswith("api/"):
                raise HTTPException(404)
            file = (dist / path).resolve()
            if path and file.is_file() and dist in file.parents:
                return FileResponse(file)
            return FileResponse(dist / "index.html")
    else:
        @app.get("/", include_in_schema=False)
        def no_dashboard() -> HTMLResponse:
            return HTMLResponse(
                "<h1>BeeFlag API is running</h1><p>The dashboard is not built yet: run "
                "<code>npm run build</code> in <code>dashboard/</code>, or start the Vite dev "
                "server with <code>npm run dev</code>.</p><p>API docs: "
                "<a href='/api/docs'>/api/docs</a></p>")

    return app
