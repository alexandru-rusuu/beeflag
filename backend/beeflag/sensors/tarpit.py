"""An endlessh-style SSH tarpit.

SSH lets a server send any number of text lines before its version banner. The tarpit
never sends the banner: it drips one random line every few seconds, so a scanner's
connection hangs for minutes or hours. Each trapped connection costs us one idle socket.
"""

from __future__ import annotations

import asyncio
import logging
import random
import string
import time

from ..config import Settings
from ..store import Recorder

log = logging.getLogger("beeflag.tarpit")

LINE_DELAY = 10.0  # seconds between lines
MAX_CLIENTS = 1024
MAX_HOLD = 24 * 3600


def _line() -> bytes:
    text = "".join(random.choices(string.ascii_letters + string.digits, k=random.randint(8, 32)))
    return (text + "\r\n").encode()  # never starts with "SSH-"


async def start_tarpit(settings: Settings, recorder: Recorder,
                       port: int | None = None, delay: float = LINE_DELAY) -> asyncio.Server:
    clients = 0
    store = recorder.store

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        nonlocal clients
        peer = writer.get_extra_info("peername") or ("0.0.0.0", None)
        src_ip = peer[0][7:] if peer[0].startswith("::ffff:") else peer[0]
        if clients >= MAX_CLIENTS:
            writer.close()
            return
        clients += 1
        started, lines = time.time(), 0
        try:
            while time.time() - started < MAX_HOLD:
                await asyncio.sleep(delay)
                writer.write(_line())
                await writer.drain()
                lines += 1
        except (ConnectionError, OSError):
            pass
        finally:
            clients -= 1
            writer.close()
            recorder.submit(store.record_ssh_tarpit, settings.sensor_name, src_ip, peer[1],
                            duration=time.time() - started, lines=lines)

    return await asyncio.start_server(handle, settings.tarpit_host,
                                      settings.tarpit_port if port is None else port)
