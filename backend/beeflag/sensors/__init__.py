"""The honeypot sensors: SSH and HTTP."""

from __future__ import annotations

import asyncio
import logging

from ..config import Settings
from ..store import Recorder, Store
from .http_server import start_http_server
from .ssh_server import start_ssh_server

log = logging.getLogger("beeflag")


async def run_sensors(settings: Settings) -> None:
    """Start both sensors and serve until cancelled."""
    store = Store(settings.db_path)
    recorder = Recorder(store)
    ssh = await start_ssh_server(settings, recorder)
    http = await start_http_server(settings, recorder)
    log.info("SSH honeypot listening on %s:%s", settings.ssh_host, settings.ssh_port)
    log.info("HTTP honeypot listening on %s:%s", settings.http_host, settings.http_port)
    log.info("writing to %s", settings.db_path)
    try:
        await asyncio.Event().wait()
    finally:
        ssh.close()
        await http.cleanup()
        recorder.close()
        store.close()
