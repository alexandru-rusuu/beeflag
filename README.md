<p align="center">
  <img src="docs/logo.svg" width="96" alt="BeeFlag logo">
</p>

<h1 align="center">BeeFlag</h1>

<p align="center">
  An SSH + HTTP honeypot with a live dashboard: every login attempt, every command
  and every exploit request, with who sent it and where from.
</p>

---

> 🚧 **Work in progress.** See the [project plan](docs/PLAN.md) for the roadmap.

## What it does

- **SSH honeypot**: looks like a stock Ubuntu OpenSSH server, records every username and
  password, lets weak logins "succeed", and runs a fake shell that records each command.
- **HTTP honeypot**: serves bait pages (`/.env`, `/wp-login.php`, `/phpmyadmin/`, …) and
  tags the exploit or scanner behind each request.
- **Dashboard**: an attack map, timelines, top credentials and commands, session replay,
  attacker profiles and a live log stream.

## License

[MIT](LICENSE)
