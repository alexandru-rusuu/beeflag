# BeeFlag architecture

BeeFlag has three parts that share one SQLite database:

| Part | Code | Runs as | Talks to the internet |
|---|---|---|---|
| Sensors (SSH + HTTP honeypots) | `backend/beeflag/sensors/` | `beeflag sensor` | inbound only |
| API + GeoIP enrichment | `backend/beeflag/api/`, `backend/beeflag/geoip.py` | `beeflag api` | outbound, to download DB-IP once a month |
| Dashboard | `dashboard/` (React) | static files served by the API | no |

```
attacker ──► SSH :22 ──► asyncssh server ──► fake shell (in-memory filesystem)
         └─► HTTP :80 ─► aiohttp app ──────► bait pages
                               │
                               ▼
                    Recorder (one writer thread)
                               │
                               ▼
                       SQLite, WAL mode  ◄── GeoIP loop (fills country, city, ASN)
                               │
                               ▼
              FastAPI: /api/* (JSON) + /api/events/stream (SSE) + dashboard
                               │
                               ▼
                    browser, through an SSH tunnel
```

## Sensors

### SSH (`sensors/ssh_server.py`)

- Built on [asyncssh](https://asyncssh.readthedocs.io/). The banner, key exchange and
  cipher lists match a stock Ubuntu 22.04 OpenSSH 8.9p1, plus a few legacy algorithms so
  old IoT bots can still connect.
- Host keys (ed25519 + RSA) are generated once and kept in `data/keys/`, so the server's
  fingerprint does not change between restarts.
- **Login policy** (`BEEFLAG_SSH_LOGIN_POLICY`): `weak` lets a list of common
  username/password pairs in (that is how you see what bots do next), `all` accepts
  everything, `none` rejects everything. Public keys are always rejected. After 6 failed
  attempts the connection is closed, like OpenSSH's `MaxAuthTries`.
- **Fake shell** (`sensors/fake_shell.py`): parses `;`, `&&`, `||`, pipes, redirects,
  `$(...)`, backticks and variables, and answers about 60 common commands from an
  in-memory Ubuntu filesystem (`sensors/fake_fs.py`). `wget`/`curl` print a believable
  transcript and create an empty file: **nothing is downloaded and nothing is executed.**
- Limits: 15 minutes per session, 3 minutes idle, 300 commands, 8 KiB per line.
- Port-forwarding requests are recorded and refused.

### HTTP (`sensors/http_server.py`)

- An [aiohttp](https://docs.aiohttp.org/) app that answers like Apache 2.4 on Ubuntu.
- Bait responses for what scanners look for: a fake `.env` and `.git/config`,
  `wp-login.php`, `phpMyAdmin`, router admin pages and so on. The secrets in them are fake.
- Every request is stored with its headers (up to 2 KiB each) and body (up to 64 KiB).

### Classification (`classify.py`)

Rules, not machine learning: each command and HTTP request gets zero or more tags.

| Commands | HTTP requests |
|---|---|
| `recon`, `download`, `execution`, `persistence`, `miner`, `botnet`, `credential-change`, `cleanup`, `defense-evasion` | `env-file`, `git-exposure`, `config-leak`, `wordpress`, `phpmyadmin`, `admin-panel`, `router-exploit`, `cgi-bin`, `php-rce`, `log4shell`, `shellshock`, `path-traversal`, `sql-injection`, `command-injection`, `xss`, `proxy-probe`, `scanner`, `no-user-agent` |

URLs found in commands (`wget http://…/x.sh`) are stored in the `downloads` table and
shown as malware URLs. They are never fetched.

## Storage (`store.py`)

SQLite in WAL mode, so the sensors can write while the API reads. All writes go through
one `Recorder` thread; every record call writes the specific row **and** an `events` row
in the same transaction, so the live log and the detail tables never disagree.

| Table | One row per |
|---|---|
| `events` | anything that happened: the source of the live log and the timelines |
| `ips` | attacking IP: first/last seen, event count, and GeoIP fields |
| `ssh_sessions` | SSH connection: client version, attempts, accepted credentials, command count |
| `ssh_auth` | login attempt (password or public key) |
| `ssh_commands` | command typed or sent with `exec`, with the fake output and tags |
| `downloads` | URL seen in a command |
| `http_requests` | HTTP request, with headers, body and tags |

## GeoIP (`geoip.py`)

[DB-IP Lite](https://db-ip.com/db/lite.php) City and ASN databases, MMDB format, licensed
CC BY 4.0. They need no account; BeeFlag downloads them into `data/geoip/` on first start
and checks for the new monthly release every 6 hours. A background loop in the API fills
in country, city, coordinates and network for new IPs.

## API (`api/app.py`, `api/queries.py`)

FastAPI. Interactive docs at `/api/docs`. Most endpoints take `range=1h|24h|7d|30d|all`.

| Endpoint | Returns |
|---|---|
| `GET /api/overview` | headline counts for the range and the previous range |
| `GET /api/timeline` | SSH logins, commands and HTTP requests per time bucket |
| `GET /api/heatmap` | events by weekday and hour (UTC) |
| `GET /api/geo`, `/api/asns` | events and IPs per country / per network |
| `GET /api/credentials` | top usernames, passwords, pairs, password lengths, SSH clients |
| `GET /api/commands` | top commands, behaviour tags, malware URLs |
| `GET /api/http/stats` | top paths, user agents, tags, methods |
| `GET /api/sessions`, `/api/sessions/{id}` | SSH sessions; one session with logins, commands and events |
| `GET /api/http/requests`, `/api/http/requests/{id}` | HTTP requests; one request with headers and body |
| `GET /api/ips`, `/api/ips/{ip}` | attackers; one attacker's full profile |
| `GET /api/events` | raw events, newest first, paged with `before_id` |
| `GET /api/events/stream` | live events as Server-Sent Events (resumes with `Last-Event-ID`) |
| `GET /api/blocklist.txt` | plain-text list of attacking IPs (`days`, `min_events`) |
| `GET /api/meta`, `/api/health` | database summary, liveness |

If `BEEFLAG_DASHBOARD_PASSWORD` is set, everything (API and dashboard) needs HTTP basic
auth. The API should still only listen on `127.0.0.1`.

## Dashboard (`dashboard/`)

React 19 + TypeScript + Vite + Tailwind CSS. Charts are drawn with d3 (scales, shapes and
the world map projection) into SVG, so there is no chart library to fight. Data comes from
the API with TanStack Query; the live log uses a single `EventSource`.

| Page | What it shows |
|---|---|
| Overview | headline numbers, attacks over time, world map, top passwords/usernames/networks, weekly heatmap, live activity |
| Live logs | every event as it arrives, with filters, search, pause and a detail panel |
| SSH sessions | every connection; a session page replays the attacker's terminal |
| Credentials | usernames, passwords, pairs, password lengths, SSH client fingerprints |
| Commands | most common commands, behaviour tags, malware URLs |
| HTTP | what scanners were after, top paths and user agents, every request with headers and body |
| Attackers | every IP; an attacker page has its activity, credentials, commands and requests |

## Demo data (`simulate.py`)

`beeflag simulate` writes realistic fake attacks so the dashboard can be shown without a
public server. It only uses documentation IP ranges (RFC 5737), documentation AS numbers
(RFC 5398) and fictional company names, and marks every row with `sensor = "simulator"`.
`beeflag simulate --purge` removes all of it and leaves real data alone.
