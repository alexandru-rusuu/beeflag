"""Files attackers push to us: ``scp`` uploads and data piped into ``ssh host 'cat > x'``.

The bytes are kept as a malware sample: written once under ``<data>/samples/<sha256>``,
read-only, never executed and never served back. The fake filesystem gets a copy so ``ls``
and ``md5sum`` look right afterwards.
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import re
import shlex
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path

import asyncssh

MAX_SAMPLE = 20 * 1024 * 1024  # bytes kept per file; the rest is read and dropped
MAX_FS_COPY = 2 * 1024 * 1024  # bigger files show up empty in the fake filesystem
MAX_FILES = 20  # files accepted in one scp session
READ_TIMEOUT = 60.0

_SCP_HEADER = re.compile(rb"C([0-7]{4}) (\d+) ([^\n/]+)\n")
_STDIN_WRITERS = re.compile(r"^\s*(?:cat\s*>{1,2}|tee\s|dd\s[^|;&]*\bof=|base64\s+-d\s*>)")


@dataclass
class Upload:
    path: str
    size: int
    data: bytes  # at most MAX_SAMPLE bytes


def scp_sink_target(command: str) -> str | None:
    """The target of ``scp -t <target>`` (the receiving end of an upload), or None."""
    try:
        words = shlex.split(command)
    except ValueError:
        return None
    if not words or words[0].rsplit("/", 1)[-1] != "scp":
        return None
    flags = [w for w in words[1:] if w.startswith("-")]
    operands = [w for w in words[1:] if not w.startswith("-")]
    if not any("t" in f for f in flags) or any("f" in f for f in flags) or not operands:
        return None
    return operands[-1]


def reads_stdin(command: str) -> bool:
    """``ssh host 'cat > file'``: the file comes in on stdin."""
    return bool(_STDIN_WRITERS.match(command))


_INTERPRETERS = {"sh", "bash", "dash", "zsh", "ksh", "ash", "python", "python2", "python3",
                 "perl", "php", "ruby", "node"}
_PREFIXES = {"sudo", "env", "exec", "nohup", "busybox", "command"}
_REDIRECT = re.compile(r"^\d*(?:[<>]|>>|&>)")
_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


def reads_script(command: str) -> bool:
    """``ssh host bash -s < script.sh``: the program to run comes in on stdin."""
    try:
        words = shlex.split(command)
    except ValueError:
        return False
    while words and (words[0] in _PREFIXES or _ASSIGNMENT.match(words[0])
                     or (words[0].startswith("-") and len(words) > 1)):
        words = words[1:]
    if not words:
        return False
    name = words[0].rsplit("/", 1)[-1]
    if name not in _INTERPRETERS and not re.fullmatch(r"python3\.\d+", name):
        return False
    args = [w for w in words[1:] if not _REDIRECT.match(w)]
    if "-c" in args or ("-e" in args and name in {"perl", "ruby", "node"}):
        return False
    if "-s" in args or "-" in args:
        return True
    return not [a for a in args if not a.startswith("-")]


def save_sample(data_dir: Path, data: bytes) -> str:
    sha256 = hashlib.sha256(data).hexdigest()
    directory = data_dir / "samples"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / sha256
    if not path.exists():
        path.write_bytes(data)
        os.chmod(path, 0o400)
    return sha256


def _binary(process: asyncssh.SSHServerProcess) -> None:
    """Switch the session to raw bytes, the way asyncssh does it for its own sftp server."""
    process.channel.set_encoding(None)
    process._encoding = None  # noqa: SLF001 - asyncssh has no public switch for this


async def _read_body(reader: asyncssh.SSHReader, size: int) -> bytes:
    kept, remaining = bytearray(), size
    while remaining > 0:
        chunk = await asyncio.wait_for(reader.read(min(65536, remaining)), READ_TIMEOUT)
        if not chunk:
            raise asyncio.IncompleteReadError(bytes(kept), size)
        remaining -= len(chunk)
        if len(kept) < MAX_SAMPLE:
            kept += chunk[: MAX_SAMPLE - len(kept)]
    return bytes(kept)


async def receive_scp(process: asyncssh.SSHServerProcess,
                      on_file: Callable[[str, int, bytes], Awaitable[None]]) -> int:
    """Speak the receiving side of the scp protocol; return the exit status."""
    _binary(process)
    reader, writer = process.stdin, process.stdout
    writer.write(b"\0")
    files = 0
    try:
        while files < MAX_FILES:
            try:
                line = await asyncio.wait_for(reader.readuntil(b"\n"), READ_TIMEOUT)
            except asyncio.IncompleteReadError as exc:
                if not exc.partial:
                    return 0
                raise
            if line[:1] in {b"T", b"D", b"E"}:  # times, directories: accept and ignore
                writer.write(b"\0")
                continue
            match = _SCP_HEADER.fullmatch(line)
            if not match:
                writer.write(b"\x01scp: protocol error: expected control record\n")
                return 1
            size, name = int(match[2]), match[3].decode("utf-8", "replace")
            writer.write(b"\0")
            data = await _read_body(reader, size)
            await asyncio.wait_for(reader.readexactly(1), READ_TIMEOUT)
            writer.write(b"\0")
            files += 1
            await on_file(name, size, data)
    except (TimeoutError, asyncio.IncompleteReadError, asyncssh.Error, ConnectionError):
        return 1
    return 0


async def read_stdin(process: asyncssh.SSHServerProcess) -> bytes:
    """Everything the client sends before closing stdin (capped, with a timeout)."""
    _binary(process)
    kept = bytearray()
    try:
        while True:
            chunk = await asyncio.wait_for(process.stdin.read(65536), READ_TIMEOUT)
            if not chunk:
                break
            if len(kept) < MAX_SAMPLE:
                kept += chunk[: MAX_SAMPLE - len(kept)]
    except (TimeoutError, asyncssh.Error, ConnectionError):
        pass
    return bytes(kept)
