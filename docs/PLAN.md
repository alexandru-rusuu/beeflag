# BeeFlag: project plan

BeeFlag is a self-hosted SSH + HTTP honeypot with a dashboard. It records every attack
attempt that reaches a public server (who, from where, which credentials, which commands,
which exploit requests), shows it in a live interface, and turns it into data that others
can use (an IP blocklist and a final write-up).

## Goals

1. **Collect real data.** Run the sensors on a free cloud VM for at least 30 days.
2. **Show the data well.** One dashboard with every attempt, every session and every log line.
3. **Give something back.** A public blocklist, AbuseIPDB reports, and a "30 days of
   BeeFlag" write-up.
4. **Stay safe.** Low-interaction sensors: nothing an attacker sends is ever executed, and
   the sensor cannot open outbound connections.

## Architecture

```
                 internet (bots, scanners)
                    │ :22            │ :80
          ┌─────────▼──────┐ ┌───────▼────────┐
          │  SSH sensor    │ │  HTTP sensor   │   container "sensor"
          │  (asyncssh)    │ │  (aiohttp)     │   non-root, read-only, no egress
          └───────┬────────┘ └───────┬────────┘
                  └──────┬───────────┘
                         ▼
                  SQLite (WAL)  ◄──── GeoIP enrichment (DB-IP Lite, no account)
                         │
                  ┌──────▼───────┐
                  │  FastAPI     │   container "api": REST + live stream (SSE)
                  │  + dashboard │   bound to 127.0.0.1, reached through an SSH tunnel
                  └──────────────┘
```

See [ARCHITECTURE.md](ARCHITECTURE.md) for the data model and the API.

## Stack

| Part | Choice | Why |
|---|---|---|
| SSH sensor | Python, `asyncssh` | Full SSH server in pure Python, easy to fake a shell |
| HTTP sensor | Python, `aiohttp` | Async, one catch-all handler |
| Storage | SQLite in WAL mode | Zero setup, one file, fast enough for millions of rows |
| Enrichment | DB-IP Lite `.mmdb` | Free country/city/ASN data, no account needed |
| API | FastAPI | Typed, fast, automatic docs at `/api/docs` |
| Dashboard | React, TypeScript, Vite, Tailwind, Recharts, d3-geo | Modern stack, good for a portfolio |
| Packaging | Docker Compose | One command to run everything |
| CI | GitHub Actions | Lint, tests and dashboard build on every PR |

## Roadmap

Each phase is one branch and one pull request.

### Phase 0: setup, `main`
- [x] Repository, license, README, this plan

### Phase 1: sensors, `feat/sensors`
- [x] SSH server that answers with a stock Ubuntu OpenSSH banner and a persistent host key
- [x] Record every password and public-key login attempt, and the client's SSH version
- [x] Configurable login policy: weak credentials "succeed", the rest fail
- [x] Fake shell: about 40 commands, a fake filesystem, `cd`, pipes and `;` / `&&` chains
- [x] Record `exec` requests, tunnel (`direct-tcpip`) attempts and downloaded URLs
- [x] HTTP server with bait pages: `/.env`, `/.git/config`, `/wp-login.php`, `/phpmyadmin/`, …
- [x] Tag requests and commands (recon, download, persistence, miner, log4shell, …)
- [x] SQLite store and unit tests, plus an end-to-end SSH test

### Phase 2: API and data, `feat/api`
- [ ] FastAPI REST API: overview, timeline, map, credentials, commands, HTTP, sessions, IPs, logs
- [ ] Live event stream with Server-Sent Events
- [ ] GeoIP and ASN enrichment with DB-IP Lite, downloaded automatically every month
- [ ] Attack simulator that fills the database with realistic demo data (TEST-NET IPs only)
- [ ] Plain-text blocklist export

### Phase 3: dashboard, `feat/dashboard`
- [ ] Overview: KPIs, attack timeline, world map, top countries, credentials, weekly heatmap
- [ ] Live logs: streaming log with filters, pause, and a detail drawer for each event
- [ ] SSH sessions: list, plus a detail page with a terminal replay of the session
- [ ] Credentials, commands, HTTP requests and downloaded URLs
- [ ] Attackers: every IP, with a profile page (geo, ASN, sessions, requests, timeline)

### Phase 4: packaging and CI, `chore/docker-ci`
- [ ] Dockerfile and Compose file; hardened sensor container (non-root, read-only, no capabilities)
- [ ] GitHub Actions: ruff, pytest, dashboard type-check and build
- [ ] Free deployment guide: [DEPLOY.md](DEPLOY.md)

### Phase 5: go live
- [ ] Create a free VM (Oracle Cloud Always Free, or Azure for Students)
- [ ] Move the real SSH to a high port, key-only; firewall outbound traffic from the sensor
- [ ] Run BeeFlag for at least 30 days; back up the database weekly

### Phase 6: threat intelligence, `feat/threat-intel`
- [ ] GitHub Action that publishes a daily `blocklist.txt` to the repository
- [ ] Report attacking IPs to AbuseIPDB (free API key)
- [ ] Discord or Telegram alert when a login "succeeds" or a new malware URL shows up
- [ ] Look up captured URLs and file hashes on VirusTotal

### Phase 7: more sensors, `feat/telnet`
- [ ] Telnet on port 23 (Mirai and its variants still scan it constantly)
- [ ] Optional: fake Redis or MySQL banner

### Phase 8: analysis and write-up
- [ ] "30 days of BeeFlag" report: numbers, charts, botnet families, notable CVEs
- [ ] Public read-only demo of the dashboard on GitHub Pages, built from a data snapshot
- [ ] Screenshots and a short demo GIF in the README

## Free hosting

A honeypot needs a machine with a public IP that accepts raw TCP on ports 22 and 80, so
serverless platforms (Vercel, Netlify, Render's free tier) cannot host the sensors.
These options cost nothing:

| Option | Cost | Notes |
|---|---|---|
| **Oracle Cloud Always Free** | Free, no time limit | Best option. Needs a card for identity checks; nothing is charged on Always Free resources |
| **Azure for Students** | $100 credit per year, no card | Needs a university e-mail. A B1s VM fits easily in the credit |
| **Google Cloud free tier** | Free e2-micro in some US regions | Needs a card |
| Local only (Docker) | Free | For development, with the attack simulator. No real attacks |

Running it on a home PC or a Raspberry Pi with port forwarding is possible but **not
recommended**: it exposes your home network and your ISP may complain.

The dashboard needs no extra hosting: it runs next to the sensors and is reached through an
SSH tunnel. A public demo can later live on GitHub Pages for free (phase 8).

## Conventions

- Branches: `feat/…`, `fix/…`, `chore/…`, `docs/…`
- Commits: [Conventional Commits](https://www.conventionalcommits.org/), for example
  `feat(ssh): record public-key login attempts`
- One pull request per feature; CI must pass before merging

## Safety rules

1. Nothing an attacker sends is ever executed. The shell is a simulation.
2. Downloads are never fetched: only the URL is recorded.
3. The sensor container runs as a non-root user, read-only, with no Linux capabilities,
   and the host firewall drops its outbound traffic.
4. The real SSH server listens on a high port and accepts keys only.
5. Only observe. Never attack back.
