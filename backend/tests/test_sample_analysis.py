"""Static analysis of captured samples: miner wallets, pools, ELF headers, UPX.

Every sample here is synthetic (hand-built ELF headers and a fake xmrig config).
"""

import hashlib
import struct

import pytest

from beeflag import samples
from beeflag.samples import elf_info, entropy, inspect, miner_iocs, wallet_counts

#: the Monero project's public donation addresses: valid checksums, nobody's secret
WALLET = ("44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7"
          "f2wfn3RVGQBEP3A")
SUBADDRESS = ("888tNkZrPN6JsEgekjMnABU4TBzc2Dt29EPAvkRxbANsAnjyPbb3iQ1YBRk1UXcdRsiKc9dhwMVgN5S9"
              "cQUiyoogDavup3H")

CONFIG = (b'{"autosave":true,"donate-level":1,"cpu":{"enabled":true},"pools":[{"url":'
          b'"gulf.moneroocean.stream:10128","user":"' + WALLET.encode()
          + b'","pass":"x","rig-id":null,"tls":false}]}')


def _elf(*, interp: bool = True, symtab: bool = True, machine: int = 0x3E,
         extra: bytes = b"") -> bytes:
    """A minimal 64-bit little-endian ELF: one program header, a few named sections."""
    names = [b"", b".text", b".shstrtab"] + ([b".symtab"] if symtab else [])
    strtab = b"\0".join(names) + b"\0"
    offsets, pos = [], 0
    for name in names:
        offsets.append(pos)
        pos += len(name) + 1
    phoff = 64
    body_off = phoff + 56
    strtab_off = body_off + len(extra)
    shoff = strtab_off + len(strtab)
    header = (b"\x7fELF" + bytes([2, 1, 1]) + b"\0" * 9
              + struct.pack("<HHIQQQIHHHHHH", 2, machine, 1, 0x401000, phoff, shoff, 0,
                            64, 56, 1, 64, len(names), 2))
    phdr = struct.pack("<IIQQQQQQ", 3 if interp else 1, 4, 0, 0, 0, 0, 0, 1)
    sections = b""
    for i, off in enumerate(offsets):
        sec_off, size = (strtab_off, len(strtab)) if names[i] == b".shstrtab" else (0, 0)
        sections += struct.pack("<IIQQQQIIQQ", off, 1, 0, 0, sec_off, size, 0, 0, 1, 0)
    return header + phdr + extra + strtab + sections


def _store(tmp_path, data: bytes) -> str:
    sha = hashlib.sha256(data).hexdigest()
    (tmp_path / "samples").mkdir(exist_ok=True)
    (tmp_path / "samples" / sha).write_bytes(data)
    return sha


@pytest.fixture(autouse=True)
def _fresh_cache():
    samples._analyse.cache_clear()
    yield
    samples._analyse.cache_clear()


def test_wallet_pool_and_xmrig_config():
    m = miner_iocs(b"\0junk\0" + CONFIG + b"\0" + SUBADDRESS.encode() + b"\0")
    assert m["wallets"] == [WALLET, SUBADDRESS]
    assert "gulf.moneroocean.stream:10128" in m["pools"]
    assert {"key": "user", "value": WALLET} in m["config"]
    assert {"key": "donate-level", "value": "1"} in m["config"]
    assert m["xmrig"] is True


def test_command_line_miner_and_stratum():
    script = (f"./xmr -o stratum+tcp://pool.supportxmr.com:3333 -u {WALLET} -p bot1 "
              f"--donate-level 1\n").encode()
    m = miner_iocs(script)
    assert m["wallets"] == [WALLET]
    assert "stratum+tcp://pool.supportxmr.com:3333" in m["pools"]
    assert {"key": "-u", "value": WALLET} in m["cli"]
    assert {"key": "-p", "value": "bot1"} in m["cli"]


def test_wallet_needs_a_valid_checksum():
    typo = WALLET[:-1] + "B"
    lookalike = "4AAAAAADYr2o" + "A" * 83  # seen in the string table of a real Go binary
    assert miner_iocs(f"{typo} {lookalike}".encode())["wallets"] == []


def test_go_binary_without_a_section_table():
    plain = _elf(extra=b"\0nothing special\0")
    go = _elf(extra=b"\0goroutine \0runtime: out of memory\0")
    assert not elf_info(plain)["go"] and elf_info(go)["go"]


def test_no_false_wallets_in_ordinary_text():
    noise = (b"usage: -o FILE  write output\n" + b"4" * 120 + b"\n"
             + b"/usr/lib/x86_64-linux-gnu/libc.so.6 GLIBC_2.34 10.0.0.1:22\n")
    m = miner_iocs(noise)
    assert m["wallets"] == [] and m["pools"] == [] and m["cli"] == [] and not m["xmrig"]


def test_elf_header():
    info = elf_info(_elf())
    assert info["machine"] == "x86-64" and info["bits"] == 64 and info["endian"] == "little"
    assert info["linking"] == "dynamic" and info["stripped"] is False
    assert info["packer"] is None and info["go"] is False
    info = elf_info(_elf(interp=False, symtab=False, machine=0x08,
                         extra=b"Go build ID: \"abc\"" + b"\0" * 8))
    assert info["machine"] == "MIPS" and info["linking"] == "static"
    assert info["stripped"] is True and info["go"] is True
    assert elf_info(b"#!/bin/sh\n") is None
    assert elf_info(b"\x7fELF" + b"\xff" * 60)["bits"] == 32  # garbage does not crash


def test_entropy():
    assert entropy(b"") == 0 and entropy(b"a" * 1000) == 0
    assert entropy(bytes(range(256)) * 16) == 8.0


def test_inspect_binary_finds_the_wallet(tmp_path):
    sha = _store(tmp_path, _elf(extra=CONFIG))
    d = inspect(tmp_path, sha)
    assert d["kind"] == "elf" and d["elf"]["machine"] == "x86-64"
    assert d["miner"]["wallets"] == [WALLET]
    assert "unpacked" not in d
    assert wallet_counts(tmp_path, [sha]) == {sha: 1}


def test_inspect_script_finds_the_wallet(tmp_path):
    sha = _store(tmp_path, f"#!/bin/sh\nnohup ./x -o 1.2.3.4:4444 -u {WALLET} &\n".encode())
    d = inspect(tmp_path, sha)
    assert d["kind"] == "script" and d["miner"]["wallets"] == [WALLET]
    assert "1.2.3.4:4444" in d["miner"]["pools"]


def test_upx_packed_sample_is_unpacked_and_scanned(tmp_path, monkeypatch):
    packed = _elf(interp=False, symtab=False, extra=b"UPX!" + b"\x93\x11" * 400)
    inner = _elf(extra=CONFIG)
    calls = []
    monkeypatch.setattr(samples, "unpack_upx", lambda data: calls.append(data) or inner)
    d = inspect(tmp_path, _store(tmp_path, packed))
    assert calls == [packed]
    assert d["elf"]["packer"] == "UPX"
    assert d["unpacked"]["ok"] and d["unpacked"]["sha256"] == hashlib.sha256(inner).hexdigest()
    assert d["miner"]["wallets"] == [WALLET]  # only visible after unpacking


def test_upx_failure_is_reported(tmp_path, monkeypatch):
    monkeypatch.setattr(samples, "unpack_upx", lambda data: None)
    d = inspect(tmp_path, _store(tmp_path, _elf(extra=b"UPX!")))
    assert d["unpacked"]["ok"] is False and d["miner"]["wallets"] == []


def test_unpack_upx_without_tool_or_too_big(monkeypatch):
    monkeypatch.setattr(samples.shutil, "which", lambda name: None)
    assert samples.unpack_upx(b"\x7fELF") is None
    monkeypatch.setattr(samples.shutil, "which", lambda name: "/usr/bin/upx")
    assert samples.unpack_upx(b"x" * (samples.UPX_MAX_IN + 1)) is None


def test_unpack_upx_runs_decompress_only(monkeypatch):
    seen = {}

    def fake_run(cmd, **kwargs):
        seen["cmd"] = cmd
        out = cmd[cmd.index("-o") + 1]
        with open(out, "wb") as f:
            f.write(b"unpacked")

    monkeypatch.setattr(samples.shutil, "which", lambda name: "/usr/bin/upx")
    monkeypatch.setattr(samples.subprocess, "run", fake_run)
    assert samples.unpack_upx(b"packed") == b"unpacked"
    assert seen["cmd"][:3] == ["/usr/bin/upx", "-d", "-q"]
