"""Make the static demo findable: page titles, readable articles and a sitemap.

    python scripts/build_pages.py dashboard/dist-demo

Run it after ``npm run build:demo``. The dashboard draws itself in the browser, so a search
engine sees an empty page. This gives each dashboard page its own file, title and description,
and turns two documents from ``docs/`` into plain HTML articles.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
from html import escape
from pathlib import Path

from markdown_it import MarkdownIt

ROOT = Path(__file__).resolve().parent.parent
SITE = "https://alexandrusu.me/beeflag/"
REPO = "https://github.com/alexandru-rusuu/beeflag"
AUTHOR = {"@type": "Person", "name": "Alexandru Rusu", "url": "https://alexandrusu.me/"}

HOME = ("BeeFlag: SSH and HTTP honeypot with a live dashboard",
        "Open-source, self-hosted SSH and HTTP honeypot. Try the live demo: attack map, tried "
        "passwords, replay of attacker sessions and captured files. Runs with Docker.")

DASHBOARD = {  # path -> title, description
    "live": ("Live honeypot log", "Every SSH login, command and HTTP exploit, as it happens."),
    "sessions": ("SSH honeypot sessions", "Who connected over SSH, what they tried and ran."),
    "credentials": ("Passwords bots try on SSH", "The usernames and passwords tried most."),
    "commands": ("Commands attackers run after login", "What bots type once they are in."),
    "http": ("HTTP honeypot requests", "Web exploits and scanners, recognised and tagged."),
    "files": ("Files captured by the honeypot", "Uploaded scripts and binaries, by SHA-256."),
    "attackers": ("Attacker profiles", "Every address that touched the honeypot."),
}

ARTICLES = {  # path -> source, title, description
    "field-notes": ("docs/FIELD-NOTES.md", "What attacked my SSH honeypot in its first days",
                    "A bot that checks for honeypots before attacking, a Monero mining crew and "
                    "the first captured binary: notes from a real SSH and HTTP honeypot."),
    "deploy": ("docs/DEPLOY.md", "How to run an SSH honeypot on a free cloud server",
               "Step by step: a free Oracle, Azure or Google Cloud VM, your own SSH moved to "
               "another port, an SSH and HTTP honeypot in Docker, and outbound traffic blocked."),
}

STYLE = """
:root{color-scheme:dark}*{box-sizing:border-box}
body{margin:0;background:#0c0b0a;color:#dcd7cc;font:17px/1.65 system-ui,sans-serif}
header,main,footer{max-width:760px;margin:0 auto;padding:0 20px}
header{display:flex;flex-wrap:wrap;gap:8px 20px;align-items:center;padding-top:20px}
header img{width:34px;vertical-align:middle;margin-right:8px}header a:first-child{font-weight:700;
color:#f4f1ea;margin-right:auto;text-decoration:none}
a{color:#f5b301}h1,h2,h3{color:#f4f1ea;line-height:1.25}h1{font-size:2.1rem;margin:40px 0 20px}
h2{margin-top:44px}pre{background:#171512;border:1px solid #3a3120;border-radius:8px;padding:14px;
overflow-x:auto;line-height:1.5}code{font:.87em ui-monospace,Consolas,monospace;
overflow-wrap:anywhere}pre code{overflow-wrap:normal}
.table{overflow-x:auto}table{border-collapse:collapse;min-width:100%;font-size:.93em}
th,td{border-bottom:1px solid #2b2720;padding:8px 12px 8px 0;text-align:left;vertical-align:top}
blockquote{margin:0;padding:2px 18px;border-left:3px solid #f5b301;background:#171512}
footer{margin-top:60px;padding-top:20px;padding-bottom:40px;border-top:1px solid #2b2720}
"""


def head(path: str, title: str, description: str, data: dict) -> str:
    """The tags search engines and link previews read."""
    url = SITE + (f"{path}/" if path else "")
    data = {"@context": "https://schema.org", "url": url, "description": description,
            "author": AUTHOR, "image": f"{SITE}social-preview.png"} | data
    kind = "article" if path in ARTICLES else "website"
    ld = json.dumps(data).replace("<", "\\u003c")
    return f"""<title>{escape(title)}</title>
    <meta name="description" content="{escape(description)}" />
    <link rel="canonical" href="{url}" />
    <meta property="og:type" content="{kind}" />
    <meta property="og:site_name" content="BeeFlag" />
    <meta property="og:title" content="{escape(title)}" />
    <meta property="og:description" content="{escape(description)}" />
    <meta property="og:url" content="{url}" />
    <meta property="og:image" content="{SITE}social-preview.png" />
    <meta name="twitter:card" content="summary_large_image" />
    <script type="application/ld+json">{ld}</script>"""


def changed(source: str) -> str:
    """The day a document last changed in git (needs the full history)."""
    return subprocess.run(["git", "log", "-1", "--format=%cs", "--", source], cwd=ROOT,
                          capture_output=True, text=True, check=True).stdout.strip()


def article(path: str, source: str, title: str, description: str) -> str:
    text = (ROOT / source).read_text(encoding="utf-8")
    text = re.sub(r"\A# .*\n", "", text)
    body = MarkdownIt("commonmark").enable("table").render(text)
    body = body.replace("<table>", '<div class="table"><table>').replace(
        "</table>", "</table></div>")
    date = changed(source)
    data = {"@type": "TechArticle", "headline": title} | (
        {"dateModified": date} if date else {})
    other, (_, other_title, _) = next((k, v) for k, v in ARTICLES.items() if k != path)
    return f"""<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <link rel="icon" type="image/svg+xml" href="/beeflag/logo.svg" />
    {head(path, title, description, data)}
    <style>{STYLE}</style>
  </head>
  <body>
    <header><a href="/beeflag/"><img src="/beeflag/logo.svg" alt="" />BeeFlag</a>
      <a href="/beeflag/">Live demo</a><a href="{REPO}">GitHub</a></header>
    <main><h1>{escape(title)}</h1>
{body}
    </main>
    <footer><p>BeeFlag is an open-source SSH and HTTP honeypot with a live dashboard.
      <a href="/beeflag/">Try the demo</a> or <a href="{REPO}">get it on GitHub</a>.</p>
      <p>Read next: <a href="/beeflag/{other}/">{escape(other_title)}</a></p></footer>
  </body>
</html>
"""


def build(out: Path) -> None:
    shell = (out / "index.html").read_text(encoding="utf-8")
    title_tag = re.compile(r"<title>.*?</title>")
    if len(title_tag.findall(shell)) != 1 or 'rel="canonical"' in shell:
        raise SystemExit(f"{out / 'index.html'} is not a fresh demo build")

    def write(path: str, html: str) -> None:
        file = out / path / "index.html"
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(html, encoding="utf-8")

    # GitHub Pages serves 404.html for addresses without a file, such as one session.
    (out / "404.html").write_text(shell, encoding="utf-8")
    app = {"@type": "SoftwareApplication", "name": "BeeFlag", "sameAs": REPO,
           "applicationCategory": "SecurityApplication", "operatingSystem": "Linux, Docker",
           "license": "https://opensource.org/license/mit",
           "offers": {"@type": "Offer", "price": "0", "priceCurrency": "USD"}}
    about = (f"<noscript><h1>{escape(HOME[0])}</h1><p>{escape(HOME[1])}</p>"
             + "".join(f'<p><a href="/beeflag/{p}/">{escape(t)}</a></p>'
                       for p, (_, t, _) in ARTICLES.items())
             + f'<p><a href="{REPO}">Source on GitHub</a></p></noscript>')
    home = title_tag.sub(lambda _: head("", *HOME, app), shell)
    write("", home.replace('<div id="root">', f'{about}\n    <div id="root">'))
    for path, (title, description) in DASHBOARD.items():
        tags = head(path, f"{title} · BeeFlag demo", f"{description} Demo on generated data.",
                    {"@type": "WebPage", "name": title})
        write(path, title_tag.sub(lambda _, tags=tags: tags, shell))
    for path, fields in ARTICLES.items():
        write(path, article(path, *fields))

    shutil.copy(ROOT / "docs" / "social-preview.png", out)
    entries = "".join(
        f"<url><loc>{SITE}{path}</loc>{f'<lastmod>{day}</lastmod>' if day else ''}</url>\n"
        for path, day in [("", "")] + [(f"{p}/", changed(a[0])) for p, a in ARTICLES.items()])
    (out / "sitemap.xml").write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n{entries}</urlset>\n',
        encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("out", type=Path)
    build(parser.parse_args().out)
