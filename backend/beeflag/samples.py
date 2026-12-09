"""Read-only views of the files attackers pushed to the sensor (``<data>/samples/<sha256>``).

Samples are only ever read as bytes here: never executed, imported, unpacked or served
raw. Scripts are shown as text; binaries as a hex dump of their head and the printable
strings inside them, which is usually enough to spot a C2 address or a mining pool.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

SHA256 = re.compile(r"[0-9a-f]{64}")
MAX_TEXT = 256 * 1024  # characters of a script shown
MAX_STRINGS = 400
HEAD = 512  # bytes in the hex dump

_STRINGS = re.compile(rb"[\x20-\x7e\t]{6,}")
_INTERESTING = re.compile(
    r"(?:\d{1,3}\.){3}\d{1,3}|https?://|stratum|pool|wallet|xmr|monero|/bin/sh|/tmp/|"
    r"/dev/shm|crontab|authorized_keys|\.onion", re.I)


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


def inspect(data_dir: Path, sha256: str) -> dict[str, Any] | None:
    path = sample_path(data_dir, sha256)
    if path is None:
        return None
    data = path.read_bytes()
    found = kind(data[:4096])
    detail: dict[str, Any] = {"sha256": sha256, "size": len(data), "kind": found}
    if found == "script":
        text = data.decode("utf-8", "replace")
        detail["text"] = text[:MAX_TEXT]
        detail["truncated"] = len(text) > MAX_TEXT
    else:
        detail["hexdump"] = _hexdump(data[:HEAD])
        strings = [s.decode("ascii") for s in _STRINGS.findall(data)]
        detail["strings_total"] = len(strings)
        detail["interesting"] = [s for s in strings if _INTERESTING.search(s)][:MAX_STRINGS]
        detail["strings"] = strings[:MAX_STRINGS]
    return detail


def kinds(data_dir: Path, hashes: list[str]) -> dict[str, str]:
    out = {}
    for sha in hashes:
        path = sample_path(data_dir, sha)
        if path is not None:
            with path.open("rb") as f:
                out[sha] = kind(f.read(4096))
    return out
