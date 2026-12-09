"""An SFTP server on top of the fake filesystem.

Every Ubuntu box answers SFTP, so refusing it is a tell, and it is how tools like WinSCP
and many bots push their files. Nothing here touches the real disk: every method of
:class:`asyncssh.SFTPServer` that would is overridden, and the ones we do not model are
refused. Files the attacker writes are handed to ``on_upload`` (kept as samples), and every
action that matters is reported to ``on_command`` as an ``sftp> ...`` line.
"""

from __future__ import annotations

import posixpath
import time
from collections.abc import AsyncIterator, Callable

import asyncssh
from asyncssh import (
    SFTPAttrs,
    SFTPFailure,
    SFTPName,
    SFTPNoSuchFile,
    SFTPOpUnsupported,
    SFTPPermissionDenied,
    SFTPVFSAttrs,
)
from asyncssh.constants import (
    ACE4_APPEND_DATA,
    ACE4_WRITE_DATA,
    FILEXFER_TYPE_DIRECTORY,
    FILEXFER_TYPE_REGULAR,
    FXF_ACCESS_DISPOSITION,
    FXF_APPEND,
    FXF_CREAT,
    FXF_CREATE_NEW,
    FXF_CREATE_TRUNCATE,
    FXF_TRUNC,
    FXF_TRUNCATE_EXISTING,
    FXF_WRITE,
)

from .fake_fs import FakeFS
from .uploads import MAX_FILES, MAX_FS_COPY, MAX_SAMPLE

SYSTEM_MTIME = 1_713_960_000  # files that came with the image: April 2024
_BIN_DIRS = ("/usr/bin/", "/usr/sbin/", "/usr/local/bin/", "/usr/lib/")
_WRITABLE = ("/tmp", "/var/tmp", "/dev/shm")


class _Handle:
    def __init__(self, path: str, writable: bool, data: bytes = b""):
        self.path = path
        self.writable = writable
        self.data = bytearray(data)
        self.dirty = False


def _encode(text: str) -> bytes:
    try:
        return text.encode("latin-1")  # uploaded binaries are stored as latin-1
    except UnicodeEncodeError:
        return text.encode("utf-8")


class FakeSFTPServer(asyncssh.SFTPServer):
    def __init__(self, chan: asyncssh.SSHServerChannel, fs: FakeFS, username: str,
                 on_command: Callable[[str, str], None],
                 on_upload: Callable[[str, bytes], None]):
        super().__init__(chan)
        self.fs = fs
        self.username = username
        self.home = "/root" if username == "root" else f"/home/{username}"
        self.on_command = on_command
        self.on_upload = on_upload
        self.mtimes: dict[str, int] = {}
        self.uploads = 0

    def format_user(self, uid: int | None) -> str:
        return self.username if uid == 1000 else "root"

    def format_group(self, gid: int | None) -> str:
        return self.username if gid == 1000 else "root"

    # -- helpers ---------------------------------------------------------------------------

    def _path(self, path: bytes) -> str:
        text = path.decode("utf-8", "replace") or "."
        return FakeFS.resolve(self.home, text, self.home)

    def _may_write(self, path: str) -> bool:
        if self.username == "root":
            return True
        return path == self.home or path.startswith((self.home + "/", *_WRITABLE))

    def _attrs(self, path: str) -> SFTPAttrs:
        mine = self.username != "root" and (path == self.home or path.startswith(self.home + "/"))
        uid = 1000 if mine else 0
        owner = self.username if mine else "root"
        mtime = self.mtimes.get(path, SYSTEM_MTIME)
        if self.fs.is_dir(path):
            return SFTPAttrs(type=FILEXFER_TYPE_DIRECTORY, size=4096, uid=uid, gid=uid,
                             owner=owner, group=owner, permissions=0o40755, atime=mtime,
                             mtime=mtime, nlink=2)
        if not self.fs.is_file(path):
            raise SFTPNoSuchFile("No such file")
        executable = path.startswith(_BIN_DIRS) or path in self.fs.modes
        size = len(_encode(self.fs.read(path) or ""))
        return SFTPAttrs(type=FILEXFER_TYPE_REGULAR, size=size, uid=uid, gid=uid,
                         owner=owner, group=owner,
                         permissions=0o100755 if executable else 0o100644,
                         atime=mtime, mtime=mtime, nlink=1)

    def _open(self, path: str, write: bool, create: bool, truncate: bool,
              exclusive: bool = False) -> _Handle:
        if self.fs.is_dir(path):
            raise SFTPFailure("Is a directory")
        exists = self.fs.is_file(path)
        if not write:
            if not exists:
                raise SFTPNoSuchFile("No such file")
            self.on_command(f"get {path}", "")
            return _Handle(path, False, _encode(self.fs.read(path) or ""))
        if not self._may_write(path):
            raise SFTPPermissionDenied("Permission denied")
        if exists and exclusive:
            raise asyncssh.SFTPFileAlreadyExists("File already exists")
        if not exists and not create:
            raise SFTPNoSuchFile("No such file")
        if not self.fs.is_dir(posixpath.dirname(path)):
            raise SFTPNoSuchFile("No such file")
        if self.uploads >= MAX_FILES:
            raise SFTPFailure("Failure")
        current = b"" if truncate or not exists else _encode(self.fs.read(path) or "")
        if not exists or truncate:
            self.fs.write(path, "")
            self.mtimes[path] = int(time.time())
        return _Handle(path, True, current)

    # -- files -----------------------------------------------------------------------------

    def open(self, path: bytes, pflags: int, attrs: SFTPAttrs) -> _Handle:
        write = bool(pflags & (FXF_WRITE | FXF_APPEND))
        return self._open(self._path(path), write, bool(pflags & FXF_CREAT),
                          bool(pflags & FXF_TRUNC))

    def open56(self, path: bytes, desired_access: int, flags: int,
               attrs: SFTPAttrs) -> _Handle:
        write = bool(desired_access & (ACE4_WRITE_DATA | ACE4_APPEND_DATA))
        disposition = flags & FXF_ACCESS_DISPOSITION
        return self._open(self._path(path), write,
                          disposition in (FXF_CREATE_NEW, FXF_CREATE_TRUNCATE),
                          disposition in (FXF_CREATE_TRUNCATE, FXF_TRUNCATE_EXISTING),
                          exclusive=disposition == FXF_CREATE_NEW)

    def read(self, file_obj: _Handle, offset: int, size: int) -> bytes:
        return bytes(file_obj.data[offset:offset + size])

    def write(self, file_obj: _Handle, offset: int, data: bytes) -> int:
        if not file_obj.writable:
            raise SFTPPermissionDenied("Permission denied")
        end = offset + len(data)
        if end > MAX_SAMPLE:
            raise SFTPFailure("No space left on device")
        if end > len(file_obj.data):
            file_obj.data.extend(b"\0" * (end - len(file_obj.data)))
        file_obj.data[offset:end] = data
        file_obj.dirty = True
        return len(data)

    def close(self, file_obj: _Handle) -> None:
        if not (file_obj.writable and file_obj.dirty):
            return
        data = bytes(file_obj.data)
        self.uploads += 1
        self.fs.write(file_obj.path, data.decode("latin-1") if len(data) <= MAX_FS_COPY else "")
        self.mtimes[file_obj.path] = int(time.time())
        self.on_upload(file_obj.path, data)
        self.on_command(f"put {file_obj.path}", f"received {file_obj.path} ({len(data)} bytes)\n")

    # -- metadata --------------------------------------------------------------------------

    def realpath(self, path: bytes) -> bytes:
        return self._path(path).encode()

    def stat(self, path: bytes) -> SFTPAttrs:
        return self._attrs(self._path(path))

    def lstat(self, path: bytes) -> SFTPAttrs:
        return self._attrs(self._path(path))

    def fstat(self, file_obj: _Handle) -> SFTPAttrs:
        attrs = self._attrs(file_obj.path)
        attrs.size = len(file_obj.data)
        return attrs

    def setstat(self, path: bytes, attrs: SFTPAttrs) -> None:
        self._chmod(self._path(path), attrs)

    def lsetstat(self, path: bytes, attrs: SFTPAttrs) -> None:
        self._chmod(self._path(path), attrs)

    def fsetstat(self, file_obj: _Handle, attrs: SFTPAttrs) -> None:
        self._chmod(file_obj.path, attrs)

    def _chmod(self, path: str, attrs: SFTPAttrs) -> None:
        if not self.fs.exists(path):
            raise SFTPNoSuchFile("No such file")
        if attrs.permissions is None:
            return
        if not self._may_write(path):
            raise SFTPPermissionDenied("Permission denied")
        mode = attrs.permissions & 0o7777
        if mode & 0o111:
            self.fs.modes[path] = oct(mode)[2:]
        else:
            self.fs.modes.pop(path, None)
        self.on_command(f"chmod {oct(mode)[2:]} {path}", "")

    def statvfs(self, path: bytes) -> SFTPVFSAttrs:
        return SFTPVFSAttrs(bsize=4096, frsize=4096, blocks=11_901_642, bfree=8_237_911,
                            bavail=7_628_002, files=6_045_696, ffree=5_812_340,
                            favail=5_812_340, fsid=0, flags=0, namemax=255)

    def fstatvfs(self, file_obj: _Handle) -> SFTPVFSAttrs:
        return self.statvfs(b"/")

    def fsync(self, file_obj: _Handle) -> None:
        return None

    # -- directories -----------------------------------------------------------------------

    async def scandir(self, path: bytes) -> AsyncIterator[SFTPName]:
        directory = self._path(path)
        if not self.fs.is_dir(directory):
            raise SFTPNoSuchFile("No such file")
        self.on_command(f"ls {directory}", "")
        for name in (".", "..", *self.fs.listdir(directory)):
            full = posixpath.normpath(posixpath.join(directory, name))
            try:
                attrs = self._attrs(full)
            except SFTPNoSuchFile:
                continue
            yield SFTPName(name.encode(), attrs=attrs)

    def mkdir(self, path: bytes, attrs: SFTPAttrs) -> None:
        target = self._path(path)
        if self.fs.exists(target):
            raise SFTPFailure("File exists")
        if not self._may_write(target) or not self.fs.mkdir(target):
            raise SFTPPermissionDenied("Permission denied")
        self.on_command(f"mkdir {target}", "")

    def rmdir(self, path: bytes) -> None:
        target = self._path(path)
        if not self.fs.is_dir(target):
            raise SFTPNoSuchFile("No such file")
        if not self._may_write(target):
            raise SFTPPermissionDenied("Permission denied")
        if not self.fs.remove(target):
            raise SFTPFailure("Directory not empty")
        self.on_command(f"rmdir {target}", "")

    def remove(self, path: bytes) -> None:
        target = self._path(path)
        if not self.fs.is_file(target):
            raise SFTPNoSuchFile("No such file")
        if not self._may_write(target):
            raise SFTPPermissionDenied("Permission denied")
        self.fs.remove(target)
        self.on_command(f"rm {target}", "")

    def rename(self, oldpath: bytes, newpath: bytes) -> None:
        old, new = self._path(oldpath), self._path(newpath)
        if not self.fs.is_file(old):
            raise SFTPNoSuchFile("No such file")
        if not (self._may_write(old) and self._may_write(new)):
            raise SFTPPermissionDenied("Permission denied")
        if not self.fs.write(new, self.fs.read(old) or ""):
            raise SFTPNoSuchFile("No such file")
        self.fs.remove(old)
        if old in self.fs.modes:
            self.fs.modes[new] = self.fs.modes.pop(old)
        self.mtimes[new] = self.mtimes.pop(old, SYSTEM_MTIME)
        self.on_command(f"rename {old} {new}", "")

    def posix_rename(self, oldpath: bytes, newpath: bytes) -> None:
        self.rename(oldpath, newpath)

    # -- links and locks: not modelled, refused --------------------------------------------

    def readlink(self, path: bytes) -> bytes:
        raise SFTPNoSuchFile("No such file")

    def symlink(self, oldpath: bytes, newpath: bytes) -> None:
        self.on_command(f"ln -s {oldpath.decode('utf-8', 'replace')} {self._path(newpath)}", "")
        raise SFTPPermissionDenied("Permission denied")

    def link(self, oldpath: bytes, newpath: bytes) -> None:
        raise SFTPOpUnsupported("Operation unsupported")

    def lock(self, file_obj: _Handle, offset: int, length: int, flags: int) -> None:
        raise SFTPOpUnsupported("Operation unsupported")

    def unlock(self, file_obj: _Handle, offset: int, length: int) -> None:
        raise SFTPOpUnsupported("Operation unsupported")

    def map_path(self, path: bytes) -> bytes:  # the base class would hit the real disk
        raise SFTPPermissionDenied("Permission denied")

    def reverse_map_path(self, path: bytes) -> bytes:
        raise SFTPPermissionDenied("Permission denied")
