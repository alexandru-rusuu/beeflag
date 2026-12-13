"""Read-only views of the files attackers pushed to the sensor (``<data>/samples/<sha256>``).

Samples are only ever read as bytes here: never executed, imported or served raw. Scripts
are shown as text; binaries as a hex dump of their head and the printable strings inside
them. On top of that we pull out what a miner gives away: Monero wallets, pool addresses
and xmrig config fields, plus what the ELF header says (CPU, static or not, Go, UPX).

A UPX-packed binary hides all of that, so when the ``upx`` tool is installed we run
``upx -d`` on a copy in a temporary directory. That only decompresses the file, the way
unzip would; the sample itself is never run.
"""

from __future__ import annotations

import hashlib
import math
import re
import shutil
import struct
import subprocess
import tempfile
from functools import lru_cache
from pathlib import Path
from typing import Any

from .monero import is_address

SHA256 = re.compile(r"[0-9a-f]{64}")
MAX_TEXT = 256 * 1024  # characters of a script shown
MAX_STRINGS = 400
MAX_IOCS = 50
HEAD = 512  # bytes in the hex dump
UPX_MAX_IN = 12 * 1024 * 1024  # packed files bigger than this are not unpacked
UPX_MAX_OUT = 40 * 1024 * 1024
UPX_TIMEOUT = 30

_STRINGS = re.compile(rb"[\x20-\x7e\t]{6,}")
_INTERESTING = re.compile(
    r"(?:\d{1,3}\.){3}\d{1,3}|https?://|stratum|pool|wallet|xmr|monero|/bin/sh|/tmp/|"
    r"/dev/shm|crontab|authorized_keys|\.onion", re.I)

_B58 = rb"1-9A-HJ-NP-Za-km-z"
#: standard (4...) and sub (8...) Monero addresses are 95 base58 chars, integrated ones 106
_XMR = re.compile(rb"(?<![" + _B58 + rb"])[48][0-9AB][" + _B58 + rb"]{93}(?:[" + _B58
                  + rb"]{11})?(?![" + _B58 + rb"])")
_STRATUM = re.compile(rb"stratum\+(?:tcp|ssl|tls)://[\w.\-]+(?::\d{2,5})?", re.I)
_POOLS = (rb"moneroocean\.stream|supportxmr\.com|c3pool\.(?:com|org)|nanopool\.org|"
          rb"hashvault\.pro|2miners\.com|herominers\.com|minexmr\.com|xmrpool\.eu|"
          rb"unmineable\.com|f2pool\.com|nicehash\.com|kryptex\.network|monerohash\.com|"
          rb"xmrfast\.com|p2pool\.io")
_POOL_HOST = re.compile(rb"(?<![\w-])(?:[\w-]+\.)*(?:" + _POOLS + rb")(?::\d{2,5})?", re.I)
#: host:port on the ports mining pools use (3333, 10128, 14444...), not 80/443
_MINING_PORT = re.compile(
    rb"(?<![\w.-])(?:(?:\d{1,3}\.){3}\d{1,3}|(?:[a-z0-9-]+\.)+[a-z]{2,}):"
    rb"(?:3333|4444|5555|6666|7777|8888|9999|10128|10343|13333|14433|14444|20128|45700)"
    rb"(?!\d)", re.I)
_CONFIG = re.compile(rb'"(url|user|pass|rig-id|algo|coin|donate-level)"\s*:\s*'
                     rb'("[^"\x00\n]{0,200}"|-?\d{1,6}|true|false)')
_CLI = re.compile(rb"(?:^|[\s\x00])(-o|--url|-u|--user|-p|--pass)[ =]([^\s\x00\"']{3,200})")

_GO_MARKS = (b"goroutine ", b"GOMAXPROCS", b"runtime: ", b"GOROOT", b"go1.")

_MACHINES = {
    0x02: "SPARC", 0x03: "x86", 0x08: "MIPS", 0x14: "PowerPC", 0x15: "PowerPC64",
    0x16: "s390", 0x28: "ARM", 0x2A: "SuperH", 0x32: "IA-64", 0x3E: "x86-64",
    0xB7: "AArch64", 0xF3: "RISC-V", 0x102: "LoongArch",
}


def sample_path(data_dir: Path, sha256: str) -> Path | None:
    if not SHA256.fullmatch(sha256):
        return None
    path = data_dir / "samples" / sha256
    return path if path.is_file() else None


def kind(head: bytes) -> str:
    if head.startswith(b"\x7fELF"):
        return "elf"
    if head.startswith((b"\x1f\x8b", b"PK\x03\x04", b"BZh", b"\xfd7zXZ")):
        return "archive"
    if head.startswith(b"MZ"):
        return "windows"
    if not head:
        return "empty"
    try:
        text = head.decode("utf-8")
    except UnicodeDecodeError as exc:
        if exc.start < len(head) - 3:  # not just a character cut in half at the end
            return "binary"
        text = head[:exc.start].decode("utf-8")
    printable = sum(ch.isprintable() or ch in "\n\r\t" for ch in text)
    return "script" if printable >= 0.95 * len(text) else "binary"


def _hexdump(data: bytes) -> str:
    lines = []
    for offset in range(0, len(data), 16):
        chunk = data[offset:offset + 16]
        hexes = " ".join(f"{b:02x}" for b in chunk)
        text = "".join(chr(b) if 0x20 <= b < 0x7f else "." for b in chunk)
        lines.append(f"{offset:08x}  {hexes:<47}  |{text}|")
    return "\n".join(lines)


def entropy(data: bytes) -> float:
    """Shannon entropy in bits per byte (packed or encrypted data is close to 8)."""
    data = data[:4 * 1024 * 1024]
    if not data:
        return 0.0
    total = len(data)
    counts = (data.count(bytes((b,))) for b in range(256))
    return round(-sum(c / total * math.log2(c / total) for c in counts if c), 3)


def _unique(found: list[bytes], limit: int = MAX_IOCS) -> list[str]:
    out: list[str] = []
    for item in found:
        text = item.decode("ascii", "replace")
        if text not in out:
            out.append(text)
        if len(out) >= limit:
            break
    return out


def miner_iocs(data: bytes) -> dict[str, Any]:
    """What a cryptominer gives away: wallets, pools, xmrig config fields."""
    config = [{"key": m[1].decode(), "value": m[2].decode("ascii", "replace").strip('"')}
              for m in _CONFIG.finditer(data)][:MAX_IOCS]
    pools = _unique(_STRATUM.findall(data) + _POOL_HOST.findall(data)
                    + _MINING_PORT.findall(data))
    cli = []
    for m in _CLI.finditer(data):
        flag, value = m[1].decode(), m[2].decode("ascii", "replace")
        if flag in {"-o", "--url"} and ":" not in value:
            continue  # getopt strings and the like, not a pool address
        entry = {"key": flag, "value": value}
        if entry not in cli:
            cli.append(entry)
    lowered = data.lower()
    return {
        "wallets": [w for w in _unique(_XMR.findall(data)) if is_address(w)],
        "pools": pools,
        "config": config,
        "cli": cli[:MAX_IOCS],
        "xmrig": b"xmrig" in lowered or b"donate-level" in lowered,
    }


def elf_info(data: bytes) -> dict[str, Any] | None:
    """CPU, word size, static or dynamic, stripped, Go, UPX, from the ELF headers."""
    if not data.startswith(b"\x7fELF") or len(data) < 52:
        return None
    bits = 64 if data[4] == 2 else 32
    end = "<" if data[5] != 2 else ">"
    info: dict[str, Any] = {"bits": bits, "endian": "little" if end == "<" else "big"}
    try:
        e_type, machine = struct.unpack_from(end + "HH", data, 16)
        if bits == 64:
            phoff, shoff = struct.unpack_from(end + "QQ", data, 32)
            phentsize, phnum, shentsize, shnum, shstrndx = struct.unpack_from(
                end + "HHHHH", data, 54)
        else:
            phoff, shoff = struct.unpack_from(end + "II", data, 28)
            phentsize, phnum, shentsize, shnum, shstrndx = struct.unpack_from(
                end + "HHHHH", data, 42)
    except struct.error:
        return info
    info["machine"] = _MACHINES.get(machine, f"0x{machine:x}")
    info["type"] = {1: "relocatable", 2: "executable", 3: "shared object / PIE",
                    4: "core"}.get(e_type, str(e_type))
    info["linking"] = "static"
    for i in range(min(phnum, 64)):
        offset = phoff + i * phentsize
        if offset + 4 > len(data):
            break
        if struct.unpack_from(end + "I", data, offset)[0] == 3:  # PT_INTERP
            info["linking"] = "dynamic"
    names = _section_names(data, end, bits, shoff, shentsize, shnum, shstrndx)
    info["sections"] = len(names)
    info["stripped"] = ".symtab" not in names
    info["go"] = (".gopclntab" in names or b"Go build ID:" in data[:1 << 20]
                  or b"runtime.goexit" in data
                  # no section table (stripped on purpose): the runtime's own messages stay
                  or sum(mark in data for mark in _GO_MARKS) >= 2)
    upx = b"UPX!" in data[:4096] or b"$Info: This file is packed with the UPX" in data
    info["packer"] = "UPX" if upx else ("unknown (no section table)" if not names else None)
    return info


def _section_names(data: bytes, end: str, bits: int, shoff: int, shentsize: int,
                   shnum: int, shstrndx: int) -> set[str]:
    if not shoff or not shnum or shstrndx >= shnum or shoff + shnum * shentsize > len(data):
        return set()

    def header(index: int) -> tuple[int, int, int]:
        base = shoff + index * shentsize
        name = struct.unpack_from(end + "I", data, base)[0]
        if bits == 64:
            offset, size = struct.unpack_from(end + "QQ", data, base + 24)
        else:
            offset, size = struct.unpack_from(end + "II", data, base + 16)
        return name, offset, size

    try:
        _, str_off, str_size = header(shstrndx)
        table = data[str_off:str_off + min(str_size, 1 << 16)]
        names = set()
        for i in range(min(shnum, 512)):
            name = header(i)[0]
            if name < len(table):
                stop = table.find(b"\0", name)
                names.add(table[name:stop if stop >= 0 else None].decode("ascii", "replace"))
        return names
    except struct.error:
        return set()


def _upx_tool() -> str | None:
    return shutil.which("upx") or shutil.which("upx-ucl")


def unpack_upx(data: bytes) -> bytes | None:
    """``upx -d`` on a copy (decompression only, the sample is never run); None if it fails."""
    tool = _upx_tool()
    if tool is None or len(data) > UPX_MAX_IN:
        return None
    with tempfile.TemporaryDirectory(prefix="beeflag-upx-") as tmp:
        packed, unpacked = Path(tmp) / "packed", Path(tmp) / "unpacked"
        packed.write_bytes(data)
        try:
            subprocess.run([tool, "-d", "-q", "-o", str(unpacked), str(packed)],
                           capture_output=True, timeout=UPX_TIMEOUT, check=False,
                           stdin=subprocess.DEVNULL)
        except (OSError, subprocess.TimeoutExpired):
            return None
        if not unpacked.is_file() or unpacked.stat().st_size > UPX_MAX_OUT:
            return None
        return unpacked.read_bytes()


def _strings(data: bytes) -> tuple[list[str], list[str], int]:
    strings = [s.decode("ascii") for s in _STRINGS.findall(data)]
    interesting = [s for s in strings if _INTERESTING.search(s)]
    return strings[:MAX_STRINGS], interesting[:MAX_STRINGS], len(strings)


def _merge(a: dict[str, Any], b: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key in ("wallets", "pools"):
        out[key] = list(dict.fromkeys(a[key] + b[key]))[:MAX_IOCS]
    for key in ("config", "cli"):
        out[key] = (a[key] + [x for x in b[key] if x not in a[key]])[:MAX_IOCS]
    out["xmrig"] = a["xmrig"] or b["xmrig"]
    return out


@lru_cache(maxsize=32)
def _analyse(path: str, sha256: str) -> dict[str, Any]:
    data = Path(path).read_bytes()
    found = kind(data[:4096])
    detail: dict[str, Any] = {"sha256": sha256, "size": len(data), "kind": found}
    iocs = miner_iocs(data)
    if found == "script":
        text = data.decode("utf-8", "replace")
        detail["text"] = text[:MAX_TEXT]
        detail["truncated"] = len(text) > MAX_TEXT
    else:
        detail["hexdump"] = _hexdump(data[:HEAD])
        detail["strings"], detail["interesting"], detail["strings_total"] = _strings(data)
        detail["entropy"] = entropy(data)
        elf = elf_info(data)
        detail["elf"] = elf
        if elf and elf.get("packer") == "UPX":
            inner = unpack_upx(data)
            if inner is None:
                detail["unpacked"] = {"ok": False, "tool": _upx_tool() is not None}
            else:
                strings, interesting, total = _strings(inner)
                detail["unpacked"] = {
                    "ok": True, "size": len(inner),
                    "sha256": hashlib.sha256(inner).hexdigest(),
                    "elf": elf_info(inner), "entropy": entropy(inner),
                    "interesting": interesting, "strings": strings, "strings_total": total,
                }
                iocs = _merge(iocs, miner_iocs(inner))
    detail["miner"] = iocs
    return detail


def inspect(data_dir: Path, sha256: str) -> dict[str, Any] | None:
    path = sample_path(data_dir, sha256)
    if path is None:
        return None
    return _analyse(str(path), sha256)


def kinds(data_dir: Path, hashes: list[str]) -> dict[str, str]:
    out = {}
    for sha in hashes:
        path = sample_path(data_dir, sha)
        if path is not None:
            with path.open("rb") as f:
                out[sha] = kind(f.read(4096))
    return out


def wallet_counts(data_dir: Path, hashes: list[str]) -> dict[str, int]:
    """Wallets found per sample, for the list view (cached: samples never change)."""
    out = {}
    for sha in hashes:
        path = sample_path(data_dir, sha)
        if path is not None:
            out[sha] = len(_analyse(str(path), sha)["miner"]["wallets"])
    return out
