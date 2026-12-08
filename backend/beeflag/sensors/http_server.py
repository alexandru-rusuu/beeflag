"""The HTTP honeypot: one catch-all handler that serves bait pages and records everything."""

from __future__ import annotations

import logging
import re

from aiohttp import web

from ..classify import classify_http
from ..config import Settings
from ..store import Recorder

log = logging.getLogger("beeflag.http")

MAX_BODY = 64 * 1024  # bytes stored per request
MAX_HEADER = 2048  # characters stored per header value

_PAGE = """<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>{title}</title>
<style>body{{font-family:sans-serif;max-width:640px;margin:60px auto;color:#333}}
input{{display:block;margin:8px 0 16px;padding:6px;width:260px}}</style></head>
<body>{body}</body></html>
"""

_INDEX = _PAGE.format(
    title="It works!",
    body="<h1>It works!</h1><p>This is the default web page for this server.</p>"
    "<p>The web server software is running but no content has been added yet.</p>",
)

_LOGIN = _PAGE.format(
    title="Log In",
    body='<h2>Log In</h2><form method="post"><label>Username<input name="log"></label>'
    '<label>Password<input type="password" name="pwd"></label>'
    '<button type="submit">Log In</button></form>',
)

_PMA = _PAGE.format(
    title="phpMyAdmin",
    body='<h2>Welcome to phpMyAdmin</h2><form method="post">'
    '<label>Username<input name="pma_username"></label>'
    '<label>Password<input type="password" name="pma_password"></label>'
    '<button type="submit">Go</button></form>',
)

_NOT_FOUND = _PAGE.format(
    title="404 Not Found",
    body="<h1>Not Found</h1><p>The requested URL was not found on this server.</p>",
)

# Clearly fake values: they exist only to see what scanners do with "leaked" secrets.
_FAKE_ENV = """APP_NAME=Laravel
APP_ENV=production
APP_KEY=base64:YmVlZmxhZy1ob25leXBvdC1ub3QtYS1yZWFsLWtleQ==
APP_DEBUG=false
APP_URL=http://localhost

DB_CONNECTION=mysql
DB_HOST=127.0.0.1
DB_PORT=3306
DB_DATABASE=app_prod
DB_USERNAME=app
DB_PASSWORD=Pr0d-db-2024!

MAIL_MAILER=smtp
MAIL_HOST=smtp.mailgun.org
MAIL_USERNAME=postmaster@mg.example.com
MAIL_PASSWORD=0e3c9f1b2a7d4e5f6a7b8c9d0e1f2a3b

AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
AWS_DEFAULT_REGION=us-east-1
"""

_FAKE_GIT_CONFIG = """[core]
\trepositoryformatversion = 0
\tfilemode = true
\tbare = false
\tlogallrefupdates = true
[remote "origin"]
\turl = https://git.example.com/web/site.git
\tfetch = +refs/heads/*:refs/remotes/origin/*
[branch "main"]
\tremote = origin
\tmerge = refs/heads/main
"""


def bait(method: str, path: str) -> tuple[int, str, str, dict[str, str]]:
    """Pick the response for a request: (status, content type, body, extra headers)."""
    lower = path.lower()
    html = "text/html"
    if lower in {"/", "/index.html", "/index.php"}:
        return 200, html, _INDEX, {}
    if lower == "/robots.txt":
        return 200, "text/plain", "User-agent: *\nDisallow: /admin/\nDisallow: /backup/\n", {}
    if re.search(r"/\.env(\.[\w-]+)?$", lower):
        return 200, "text/plain", _FAKE_ENV, {}
    if lower.endswith("/.git/config"):
        return 200, "text/plain", _FAKE_GIT_CONFIG, {}
    if lower.endswith("/.git/head"):
        return 200, "text/plain", "ref: refs/heads/main\n", {}
    if lower.endswith("/wp-login.php"):
        if method == "POST":
            return 200, html, _LOGIN.replace("<h2>Log In</h2>",
                                             "<h2>Log In</h2><p><b>Error:</b> The password you "
                                             "entered is incorrect.</p>"), {}
        return 200, html, _LOGIN, {}
    if "/wp-admin" in lower:
        return 302, html, "", {"Location": "/wp-login.php"}
    if lower.endswith("/xmlrpc.php"):
        if method == "POST":
            return 200, "text/xml", ("<?xml version=\"1.0\"?><methodResponse><fault><value>"
                                     "<struct><member><name>faultCode</name><value><int>403"
                                     "</int></value></member></struct></value></fault>"
                                     "</methodResponse>"), {}
        return 405, "text/plain", "XML-RPC server accepts POST requests only.", {}
    if re.search(r"phpmyadmin|/pma/|/myadmin", lower):
        return 200, html, _PMA, {}
    if re.fullmatch(r"/(admin|administrator|login|user/login)/?", lower):
        return 200, html, _LOGIN, {}
    if lower.startswith("/server-status"):
        return 403, html, _PAGE.format(title="403 Forbidden", body="<h1>Forbidden</h1>"), {}
    return 404, html, _NOT_FOUND, {}


def _headers(request: web.Request) -> dict[str, str]:
    headers: dict[str, str] = {}
    for key, value in request.headers.items():
        value = value[:MAX_HEADER]
        headers[key] = f"{headers[key]}, {value}" if key in headers else value
    return headers


def make_app(settings: Settings, recorder: Recorder) -> web.Application:
    store = recorder.store

    async def handle(request: web.Request) -> web.StreamResponse:
        peer = request.transport.get_extra_info("peername") if request.transport else None
        src_ip = (peer[0] if peer else request.remote) or "0.0.0.0"
        src_ip = src_ip[7:] if src_ip.startswith("::ffff:") else src_ip
        src_port = peer[1] if peer else None

        try:
            raw = await request.content.read(MAX_BODY)
        except Exception:
            raw = b""
        body = raw.decode("utf-8", errors="replace")
        raw_target = request.raw_path
        path, _, query = raw_target.partition("?")
        headers = _headers(request)
        user_agent = request.headers.get("User-Agent")
        absolute = bool(request.message.url.is_absolute())

        status, content_type, text, extra = bait(request.method, path)
        tags = classify_http(request.method, path, query, body, user_agent, headers, absolute)
        recorder.submit(
            store.record_http_request, settings.sensor_name, src_ip, src_port,
            method=request.method[:16], path=path[:2048], query=query[:4096],
            version=f"HTTP/{request.version.major}.{request.version.minor}",
            host=request.headers.get("Host"), user_agent=user_agent, headers=headers,
            body=body, status=status, tags=tags,
        )
        log.info("HTTP %s %s from %s -> %s %s", request.method, raw_target[:120], src_ip,
                 status, tags)
        response = web.Response(status=status, text=text, content_type=content_type)
        response.headers.update(extra)
        response.headers["Server"] = settings.http_server_header
        return response

    app = web.Application(client_max_size=MAX_BODY * 16)
    app.router.add_route("*", "/{tail:.*}", handle)
    return app


async def start_http_server(settings: Settings, recorder: Recorder,
                            port: int | None = None) -> web.AppRunner:
    runner = web.AppRunner(make_app(settings, recorder), access_log=None,
                           handle_signals=False)
    await runner.setup()
    site = web.TCPSite(runner, settings.http_host,
                       settings.http_port if port is None else port)
    await site.start()
    return runner
