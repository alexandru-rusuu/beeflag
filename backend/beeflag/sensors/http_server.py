"""The HTTP honeypot: one catch-all handler that serves bait pages and records everything."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import random
import re

from aiohttp import web

from ..classify import classify_http
from ..config import Settings
from ..honeytokens import Honeytokens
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

_WORDS = [
    "backup", "invoice", "report", "payroll", "archive", "export", "customer", "client",
    "staging", "legacy", "migration", "internal", "finance", "private", "secret", "config",
    "dump", "old", "new", "final",
]
_WP_MENU = ["Dashboard", "Posts", "Media", "Pages", "Comments", "Appearance", "Plugins",
            "Users", "Tools", "Settings"]


def _seeded(path: str) -> random.Random:
    return random.Random(hashlib.sha256(path.encode()).digest())


def wp_admin_page(path: str) -> str:
    """A fake WordPress admin that never ends: every page links to more pages."""
    rng = _seeded(path)
    menu = "".join(f'<li><a href="/wp-admin/{m.lower()}.php">{m}</a></li>' for m in _WP_MENU)
    rows = "".join(
        f'<tr><td><a href="/wp-admin/post.php?post={rng.randint(100, 99999)}&action=edit">'
        f'{rng.choice(_WORDS).title()} {rng.choice(_WORDS)} {rng.randint(2019, 2026)}</a></td>'
        f'<td>admin</td><td><a href="/wp-admin/{rng.choice(_WP_MENU).lower()}.php?paged='
        f'{rng.randint(2, 400)}">Edit</a></td></tr>'
        for _ in range(20)
    )
    upload = ('<h2>Upload Plugin</h2><form method="post" enctype="multipart/form-data" '
              'action="/wp-admin/update.php?action=upload-plugin"><input type="file" '
              'name="pluginzip"><button>Install Now</button></form>')
    return _PAGE.format(
        title="Dashboard ‹ Site — WordPress",
        body=f"<ul>{menu}</ul><h1>{path.rsplit('/', 1)[-1] or 'Dashboard'}</h1>"
        f"{upload if 'plugin' in path else ''}<table>{rows}</table>",
    )


def trap_page(path: str) -> str:
    """Crawler trap: each page links to ten more pages that do not exist anywhere."""
    rng = _seeded(path)
    links = "".join(
        f'<li><a href="/archive/{rng.getrandbits(48):012x}/">{rng.choice(_WORDS)}_'
        f'{rng.choice(_WORDS)}_{rng.randint(1, 9999)}.zip</a></li>' for _ in range(10)
    )
    return _PAGE.format(title="Index of /archive", body=f"<h1>Index of {path}</h1><ul>{links}</ul>")


def bait(method: str, path: str, tokens: Honeytokens | None = None,
         troll: bool = False) -> tuple[int, str, str, dict[str, str]]:
    """Pick the response for a request: (status, content type, body, extra headers)."""
    tokens = tokens or Honeytokens("AKIAEXAMPLE", "example", "https://git.example.com/x.git",
                                   False)
    lower = path.lower()
    html = "text/html"
    if lower in {"/", "/index.html", "/index.php"}:
        if troll:  # a link only bots follow
            return 200, html, _INDEX.replace(
                "</body>", '<a href="/archive/" style="display:none">archive</a></body>'), {}
        return 200, html, _INDEX, {}
    if lower == "/robots.txt":
        rules = "User-agent: *\nDisallow: /admin/\nDisallow: /backup/\n"
        if troll:  # the crawler traps only exist in troll mode
            rules += "Disallow: /archive/\nDisallow: /wp-admin/\n"
        return 200, "text/plain", rules, {}
    if re.search(r"/\.env(\.[\w-]+)?$", lower):
        return 200, "text/plain", tokens.env_file(), {}
    if lower.endswith("/.git/config"):
        return 200, "text/plain", tokens.git_config(), {}
    if lower.endswith("/.aws/credentials"):
        return 200, "text/plain", tokens.aws_credentials(), {}
    if lower.endswith("/.git/head"):
        return 200, "text/plain", "ref: refs/heads/main\n", {}
    if troll and lower.startswith("/archive"):
        return 200, html, trap_page(path), {}
    if lower.endswith("/wp-login.php"):
        if method == "POST" and troll:  # any password works
            return 302, html, "", {"Location": "/wp-admin/",
                                   "Set-Cookie": "wordpress_logged_in_1=admin%7C1; Path=/"}
        if method == "POST":
            return 200, html, _LOGIN.replace("<h2>Log In</h2>",
                                             "<h2>Log In</h2><p><b>Error:</b> The password you "
                                             "entered is incorrect.</p>"), {}
        return 200, html, _LOGIN, {}
    if "/wp-admin" in lower:
        if not troll:
            return 302, html, "", {"Location": "/wp-login.php"}
        if method == "POST" and "update.php" in lower:
            return 200, html, _PAGE.format(
                title="Installing Plugin", body="<p>Unpacking the package…</p><p>Installing the "
                "plugin…</p><p>Plugin installed successfully.</p><a href=\"/wp-admin/plugins.php"
                "?activate=true\">Activate Plugin</a>"), {}
        return 200, html, wp_admin_page(path), {}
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
    tokens = Honeytokens.from_settings(settings)
    trickle = asyncio.Semaphore(256)  # slow crawler-trap responses in flight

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

        status, content_type, text, extra = bait(request.method, path, tokens, settings.troll)
        tags = classify_http(request.method, path, query, body, user_agent, headers, absolute)
        if tokens.contains(text) and "honeytoken" not in tags:
            tags = [*tags, "honeytoken"]
        recorder.submit(
            store.record_http_request, settings.sensor_name, src_ip, src_port,
            method=request.method[:16], path=path[:2048], query=query[:4096],
            version=f"HTTP/{request.version.major}.{request.version.minor}",
            host=request.headers.get("Host"), user_agent=user_agent, headers=headers,
            body=body, status=status, tags=tags,
        )
        log.info("HTTP %s %s from %s -> %s %s", request.method, raw_target[:120], src_ip,
                 status, tags)
        trap = settings.troll and path.lower().startswith("/archive") and not trickle.locked()
        if trap:  # drip the page out a few bytes at a time
            async with trickle:
                response = web.StreamResponse(status=status, headers=extra)
                response.content_type = content_type
                response.headers["Server"] = settings.http_server_header
                await response.prepare(request)
                data = text.encode()
                try:
                    for i in range(0, len(data), 64):
                        await response.write(data[i:i + 64])
                        await asyncio.sleep(0.5)
                    await response.write_eof()
                except (ConnectionError, OSError):
                    pass
                return response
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
