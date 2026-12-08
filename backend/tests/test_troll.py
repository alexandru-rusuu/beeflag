import asyncio
import dataclasses

from aiohttp.test_utils import TestClient, TestServer

from beeflag.honeytokens import Honeytokens
from beeflag.sensors.fake_shell import FakeShell
from beeflag.sensors.http_server import bait, make_app
from beeflag.sensors.tarpit import start_tarpit
from beeflag.store import Recorder, Store


def test_rm_rf_root_changes_nothing():
    shell = FakeShell("srv", "root", "1.2.3.4", troll=True)
    before = dict(shell.fs.files)
    shell.run("rm -rf --no-preserve-root /")
    assert shell.fs.files == before
    assert shell.pending_delay > 0


def test_dream_machine_and_miner():
    shell = FakeShell("srv", "root", "1.2.3.4", troll=True)
    assert shell.run("nproc")[0].strip() == "128"
    out, _ = shell.run("./xmrig -o pool.minexmr.com:443")
    assert "H/s" in out


def test_honeytokens_in_bait():
    tokens = Honeytokens.from_settings(type("S", (), {
        "honeytoken_aws_key_id": "AKIATEST1234", "honeytoken_aws_secret": "s",
        "honeytoken_url": "", "sensor_name": "t"})())
    _, _, body, _ = bait("GET", "/.env", tokens, True)
    assert "AKIATEST1234" in body
    status, _, _, headers = bait("POST", "/wp-login.php", tokens, True)
    assert status == 302 and headers["Location"] == "/wp-admin/"
    _, _, page, _ = bait("GET", "/archive/abc/", tokens, True)
    assert page.count('href="/archive/') == 10


def test_tarpit_drips_lines(settings):
    async def go():
        store = Store(settings.db_path)
        recorder = Recorder(store)
        server = await start_tarpit(settings, recorder, port=0, delay=0.01)
        port = server.sockets[0].getsockname()[1]
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        line = await asyncio.wait_for(reader.readline(), 2)
        writer.close()
        server.close()
        await asyncio.sleep(0.1)
        recorder.close()
        store.close()
        return line

    line = asyncio.run(go())
    assert line.endswith(b"\r\n") and not line.startswith(b"SSH-")


def test_http_wp_admin_troll(settings):
    settings = dataclasses.replace(settings, troll=True)

    async def go():
        store = Store(settings.db_path)
        recorder = Recorder(store)
        async with TestClient(TestServer(make_app(settings, recorder))) as client:
            r = await client.post("/wp-login.php", data={"log": "admin", "pwd": "x"},
                                  allow_redirects=False)
            assert r.status == 302
            r = await client.get("/wp-admin/")
            assert "Plugins" in await r.text()
        recorder.close()
        store.close()

    asyncio.run(go())
