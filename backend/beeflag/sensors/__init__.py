"""The honeypot sensors: SSH, HTTP and the SSH tarpit."""

from __future__ import annotations

import asyncio
import logging

from ..config import Settings
from ..store import Recorder, Store
from .http_server import start_http_server
from .ssh_server import start_ssh_server
from .tarpit import start_tarpit

log = logging.getLogger("beeflag")


async def run_sensors(settings: Settings) -> None:
    """Start the sensors and serve until cancelled."""
    store = Store(settings.db_path)
    recorder = Recorder(store)
    ssh = await start_ssh_server(settings, recorder)
    http = await start_http_server(settings, recorder)
    tarpit = (await start_tarpit(settings, recorder)
              if settings.tarpit_port and settings.troll else None)
    log.info("SSH honeypot listening on %s:%s", settings.ssh_host, settings.ssh_port)
    log.info("HTTP honeypot listening on %s:%s", settings.http_host, settings.http_port)
    if tarpit:
        log.info("SSH tarpit listening on %s:%s", settings.tarpit_host, settings.tarpit_port)
    log.info("troll mode %s; writing to %s", "on" if settings.troll else "off",
             settings.db_path)
    try:
        await asyncio.Event().wait()
    finally:
        ssh.close()
        if tarpit:
            tarpit.close()
        await http.cleanup()
        recorder.close()
        store.close()
