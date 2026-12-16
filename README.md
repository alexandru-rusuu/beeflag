<p align="center">
  <img src="docs/logo.svg" width="96" alt="BeeFlag logo">
</p>

<h1 align="center">BeeFlag</h1>

<p align="center">
  An SSH + HTTP honeypot with a live dashboard: every login attempt, every command
  and every exploit request, with who sent it and where from.
</p>

<p align="center">
  <a href="https://github.com/alexandru-rusuu/beeflag/actions/workflows/ci.yml"><img src="https://github.com/alexandru-rusuu/beeflag/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/python-3.11%2B-3776ab" alt="Python 3.11+">
  <img src="https://img.shields.io/badge/license-MIT-f5b301" alt="MIT license">
  <img src="https://img.shields.io/github/last-commit/alexandru-rusuu/beeflag?color=f5b301" alt="Last commit">
</p>

<p align="center">
  <b><a href="https://alexandrusu.me/beeflag/">Open the live demo</a></b>
  (generated attacks, nothing to install) ·
  <a href="docs/FIELD-NOTES.md">What real attackers did</a> ·
  <a href="#quick-start">Quick start</a>
</p>

[![BeeFlag overview](docs/screenshots/overview.png)](https://alexandrusu.me/beeflag/)

## Tested by a bot that hunts honeypots

Some bots check whether they are talking to a honeypot before they attack. One of them
visited a BeeFlag server three times while I was fixing what it had tested:

| Check | First visit | Third visit |
|---|---|---|
| `for d in …; do …; done` | `for: command not found` | correct |
| `nproc` | `128`, on a small VPS | `4` |
| file kept between sessions | no | yes |
| **What the bot did** | **left** | **sent its malware dropper** |

The whole story, with a mining crew, the first captured binary and what bots look for in
2026, is in **[Field notes](docs/FIELD-NOTES.md)**.

The shell is a real parser and interpreter working on a fake machine, not a list of canned
answers. The test suite runs the same scripts in BeeFlag and in real `bash` and `dash`, and
the output has to match. This is BeeFlag answering:

```console
$ while IFS=: read -r k v; do case $k in Pid|NSpid) echo $k $v;; esac; done < /proc/self/status; echo $$
Pid 40386
NSpid 40386
40386
$ v=outer; (v=inner; echo $v); echo $v
inner
outer
$ f() { g "$@"; }; g() { echo "$# args, last: ${!#}"; }; f a 'b c'
2 args, last: b c
```

## What it does

- **SSH honeypot.** Looks like a stock Ubuntu OpenSSH server. Records every username,
  password and public key, lets common weak logins "succeed", then answers with a fake
  shell and records every command. Files sent over scp or SFTP are kept by hash and
  analysed statically: miner wallets, pools, ELF details. Nothing is ever executed.
- **HTTP honeypot.** Serves bait pages (`/.env`, `/.git/config`, `/wp-login.php`,
  `/phpmyadmin/`, router admin pages, …) and tags the exploit or scanner behind each
  request: Log4Shell, Shellshock, path traversal, PHP RCE, IoT exploits and more.
- **Dashboard.** Attack map, timelines, weekly heatmap, top credentials and commands,
  terminal replay of each SSH session, attacker profiles and a live log stream.
- **Threat data.** Location and network for every IP (DB-IP Lite, no account needed),
  malware URLs pulled out of commands, and a plain-text IP blocklist.

### How it compares

[Cowrie](https://github.com/cowrie/cowrie) and [T-Pot](https://github.com/telekom-security/tpotce)
are older and much bigger projects. BeeFlag does less, in a smaller package:

| | BeeFlag | Cowrie | T-Pot |
|---|---|---|---|
| Protocols | SSH, HTTP | SSH, Telnet | 20+ honeypots, Cowrie included |
| Shell | emulated, a shell interpreter on a fake machine | emulated, a proxy to a real system, or an LLM (experimental) | depends on the honeypot |
| Dashboard | built in | send the logs to ELK, Splunk or another tool | Kibana, built in |
| Files from `wget` / `curl` | never fetched, only the URL is kept | downloaded for inspection | depends on the honeypot |
| Memory | about 200 MB for both containers, on a 1 GB VM | one Python process | 8 to 16 GB RAM, 128 GB disk |

Pick Cowrie if you need Telnet, a proxy to a real machine or logs sent to your SIEM.
Pick T-Pot if you want many protocols and have the hardware for it. Pick BeeFlag if you
want SSH and HTTP with a dashboard on a free 1 GB cloud server. To see the dashboard
before exposing anything, `beeflag simulate --days 14` fills it with two weeks of demo traffic.

### What it does not do (yet)

- No Telnet or other protocols; Telnet is on the [roadmap](docs/PLAN.md).
- One server per install: SQLite, no central collector for many sensors.
- No export to a SIEM. The API is JSON and there is a plain-text IP blocklist.
- A careful attacker can still tell it apart from a real server. Every difference you find
  is a bug: please [report it](https://github.com/alexandru-rusuu/beeflag/issues/new/choose).
- It is young: first release in December 2026.

| | |
|---|---|
| ![Live logs](docs/screenshots/live.png) | ![Session replay](docs/screenshots/session.png) |
| ![Attacker profile](docs/screenshots/attacker.png) | ![HTTP requests](docs/screenshots/http.png) |

> The screenshots show demo data from the built-in simulator: documentation IP ranges and
> fictional network names, never real addresses.

## Quick start

**With Docker** (x86-64 or ARM):

```bash
mkdir beeflag && cd beeflag
curl -O https://raw.githubusercontent.com/alexandru-rusuu/beeflag/main/docker-compose.yml
docker compose up -d
docker compose exec api beeflag simulate --days 14   # optional: two weeks of demo attacks
```

Open <http://localhost:8000>. The honeypots listen on ports 2222 (SSH) and 8080 (HTTP):
try `ssh -p 2222 root@localhost` with the password `123456`, then run a few commands and
watch them appear in *Live logs*.

**From source** (Python 3.11+ and Node 22+):

```bash
git clone https://github.com/alexandru-rusuu/beeflag.git && cd beeflag
python -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -e "backend[api,dev]"
(cd dashboard && npm ci && npm run build)

beeflag simulate --days 14           # optional demo data
beeflag api                          # dashboard on http://127.0.0.1:8000
beeflag sensor                       # in a second terminal: SSH :2222, HTTP :8080
```

Remove the demo data at any time with `beeflag simulate --purge`; real data is kept.

**Working on the dashboard:** keep `beeflag api` running and start Vite with
`cd dashboard && npm run dev` (<http://localhost:5173>, API calls are proxied).

## Collecting real attacks

Put BeeFlag on a free cloud VM (Oracle Cloud Always Free, Azure for Students or the
Google Cloud free tier). [docs/DEPLOY.md](docs/DEPLOY.md) walks through it step by step:
moving your own SSH to another port, starting the containers on ports 22 and 80, blocking
outbound traffic from the sensor, and opening the dashboard through an SSH tunnel.

## Configuration

Everything is set with environment variables (or `.env` with Docker Compose).

| Variable | Default | Meaning |
|---|---|---|
| `BEEFLAG_DATA_DIR` | `./data` | Database, SSH host keys and GeoIP files |
| `BEEFLAG_SENSOR_NAME` | `beeflag-01` | Stored with every event |
| `BEEFLAG_SSH_PORT` / `BEEFLAG_HTTP_PORT` | `2222` / `8080` | Honeypot ports |
| `BEEFLAG_SSH_HOSTNAME` | `srv-prod-01` | Hostname in the fake shell |
| `BEEFLAG_SSH_VERSION` | `OpenSSH_8.9p1 Ubuntu-3ubuntu0.10` | SSH banner |
| `BEEFLAG_SSH_LOGIN_POLICY` | `weak` | `weak`: common weak passwords get in · `all` · `none` |
| `BEEFLAG_HTTP_SERVER_HEADER` | `Apache/2.4.52 (Ubuntu)` | `Server` header of the HTTP honeypot |
| `BEEFLAG_API_HOST` / `BEEFLAG_API_PORT` | `127.0.0.1` / `8000` | API and dashboard |
| `BEEFLAG_DASHBOARD_USER` / `BEEFLAG_DASHBOARD_PASSWORD` | `admin` / empty | Optional basic auth for the dashboard |
| `BEEFLAG_GEOIP_AUTO_UPDATE` | `1` | Download and refresh the DB-IP Lite databases |

## How it works

```
attacker ─► SSH :22 / HTTP :80 ─► sensors ─► SQLite (WAL) ◄─ GeoIP enrichment
                                                  │
                                  FastAPI (REST + live stream) ─► dashboard
```

Python (3.12 in Docker; asyncssh, aiohttp, FastAPI), SQLite, React + TypeScript + Tailwind CSS, d3.
The data model, the API and the safety design are in
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md); the roadmap is in [docs/PLAN.md](docs/PLAN.md).

```
backend/    Python package: sensors, storage, classification, GeoIP, API, simulator, tests
dashboard/  React app (served by the API once built)
docs/       field notes, plan, architecture, deployment guide, screenshots
```

## Safety

BeeFlag is a **low-interaction** honeypot: the shell and the web pages are simulations.
Commands are never executed, URLs are never fetched, and in Docker the sensor runs as a
non-root user in a read-only container with no capabilities and (with the firewall rule
from the deployment guide) no way to connect out. Run it only on infrastructure you own,
and never open the malware URLs it collects on your own machine.

## Credits

IP geolocation by [DB-IP](https://db-ip.com), licensed under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Flags from
[flag-icons](https://github.com/lipis/flag-icons), world map from
[world-atlas](https://github.com/topojson/world-atlas) (Natural Earth).

## If this is useful to you

Give the repo a star, so other people find it. Issues and PRs with new bait paths, exploit
signatures or translations are welcome. The most useful report is a command that BeeFlag
answers differently from a real Ubuntu server; [CONTRIBUTING.md](CONTRIBUTING.md) shows
where everything is. The roadmap is in [docs/PLAN.md](docs/PLAN.md).

## License

[MIT](LICENSE) © Alexandru Rusu
