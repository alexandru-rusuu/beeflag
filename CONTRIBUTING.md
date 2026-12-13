# Contributing

The most useful thing you can send is **a command that BeeFlag answers differently from a
real Ubuntu server**. That is how bots recognise honeypots, and there is an issue template
for it. New bait paths and exploit signatures are just as welcome.

## Setup

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e "backend[api,dev]"
cd backend && pytest -q && ruff check .
cd ../dashboard && npm ci && npm run build
```

`beeflag simulate --days 14` fills the dashboard with demo attacks.

## Where things are

| To change | Look at |
|---|---|
| A command's output | `backend/beeflag/sensors/fake_shell.py`, `fake_userland.py` |
| Shell syntax | `shell_parse.py`, `shell_eval.py` (same folder) |
| Web bait pages | `backend/beeflag/sensors/http_server.py` |
| Tags for exploits and commands | `backend/beeflag/classify.py` |
| The dashboard | `dashboard/src/` |

For shell syntax, add your script to `backend/tests/shell_snippets.txt`. The tests run it in
real `bash` and `dash` too, and the output has to match.

## Two rules that don't bend

1. Nothing an attacker sends is ever executed, and no URL they send is ever fetched.
2. No real attacker data, malware or live links in the repo. Use the documentation ranges
   (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) in examples and tests.
