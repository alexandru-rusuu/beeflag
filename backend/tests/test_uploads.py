"""Files pushed to the honeypot over scp or stdin are kept as samples."""

from __future__ import annotations

import asyncio
import hashlib
import os
import stat

import asyncssh
import pytest

from beeflag.sensors.ssh_server import start_ssh_server
from beeflag.sensors.uploads import scp_sink_target
from beeflag.store import Recorder

PAYLOAD = b"\x7fELF\x02\x01\x01\x00" + bytes(range(256)) * 40


@pytest.fixture
async def recorder(store):
    rec = Recorder(store)
    yield rec
    rec.close()


async def _connect(port: int):
    return await asyncssh.connect(
        "127.0.0.1", port, username="root", password="123456", known_hosts=None,
        client_keys=None, preferred_auth="password",
    )


def test_scp_sink_target():
    assert scp_sink_target('scp -qt "/var/tmp/dqdOacPo"') == "/var/tmp/dqdOacPo"
    assert scp_sink_target("scp -t /tmp") == "/tmp"
    assert scp_sink_target("scp -f /etc/passwd") is None
    assert scp_sink_target("ls -t /tmp") is None


async def test_scp_upload_is_kept(settings, store, recorder, tmp_path):
    server = await start_ssh_server(settings, recorder, port=0)
    port = server.sockets[0].getsockname()[1]
    try:
        async with await _connect(port) as conn:
            async with conn.create_process('scp -qt "/var/tmp/dqdOacPo"',
                                           encoding=None) as proc:
                assert await proc.stdout.readexactly(1) == b"\0"
                proc.stdin.write(f"C0755 {len(PAYLOAD)} dqdOacPo\n".encode())
                assert await proc.stdout.readexactly(1) == b"\0"
                proc.stdin.write(PAYLOAD + b"\0")
                assert await proc.stdout.readexactly(1) == b"\0"
                proc.stdin.write_eof()
                await asyncio.wait_for(proc.wait(), 5)
            ls = await conn.run("ls -l /var/tmp/dqdOacPo; uname -m")
            assert str(len(PAYLOAD)) in ls.stdout

            result = await conn.run("cat > /tmp/.x; chmod +x /tmp/.x; md5sum /tmp/.x",
                                    input=b"#!/bin/sh\necho pwned\n", encoding=None)
            assert hashlib.md5(b"#!/bin/sh\necho pwned\n").hexdigest().encode() \
                in result.stdout
    finally:
        server.close()
        await server.wait_closed()

    await asyncio.sleep(0.3)
    await recorder.drain()
    sha = hashlib.sha256(PAYLOAD).hexdigest()
    sample = tmp_path / "samples" / sha
    assert sample.read_bytes() == PAYLOAD
    if os.name == "posix":
        assert stat.S_IMODE(sample.stat().st_mode) == 0o400
    urls = [r["url"] for r in store.conn.execute("SELECT url FROM downloads ORDER BY id")]
    assert urls[0] == f"upload:///var/tmp/dqdOacPo#sha256={sha}"
    assert urls[1].startswith("upload:///tmp/.x#sha256=")
    events = [r["type"] for r in store.conn.execute("SELECT type FROM events")]
    assert events.count("ssh.upload") == 2
