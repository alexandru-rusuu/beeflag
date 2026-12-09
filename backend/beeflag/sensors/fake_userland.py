"""The rest of a stock Ubuntu 22.04 userland for the fake shell.

Every program the fake filesystem lists in /usr/bin or /usr/sbin must answer the way the
real one would: a real server never says "scp: command not found". The common tools are
implemented here; :func:`generic` gives the rest a believable answer. Nothing runs.
"""

from __future__ import annotations

import base64
import hashlib
import posixpath
import random
import shlex
import string
import time
from collections.abc import Callable
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .fake_shell import FakeShell

Result = tuple[str, str, int]
Handler = Callable[["FakeShell", list[str], str], Result]

COREUTILS_VERSION = "8.32"

_COREUTILS_NAMES = """
b2sum base32 base64 basename cat chcon chgrp chmod chown cksum comm cp csplit cut date
dd df dir dircolors dirname du echo env expand expr factor false fmt fold groups head
hostid id install join link ln logname ls md5sum mkdir mkfifo mknod mktemp mv nice nl
nohup nproc numfmt od paste pathchk pinky pr printenv printf ptx pwd readlink realpath
rm rmdir runcon seq sha1sum sha224sum sha256sum sha384sum sha512sum shred shuf sleep
sort split stat stdbuf stty sum sync tac tail tee test timeout touch tr true truncate
tsort tty uname unexpand uniq unlink users vdir wc who whoami yes
"""
COREUTILS = frozenset(_COREUTILS_NAMES.split())

# programs that refuse to do anything useful unless they run as root
_ROOT_ONLY = {
    "fdisk": "fdisk: cannot open /dev/sda: Permission denied\n",
    "sfdisk": "sfdisk: cannot open /dev/sda: Permission denied\n",
    "parted": "WARNING: You are not superuser.  Watch out for permissions.\n",
    "tcpdump": "tcpdump: eth0: You don't have permission to capture on that device\n"
               "(socket: Operation not permitted)\n",
    "iptables-save": "iptables-save v1.8.7 (nf_tables): Could not fetch rule set "
                     "generation id: Permission denied (you must be root)\n",
    "ip6tables": "ip6tables v1.8.7 (nf_tables): Could not fetch rule set generation id: "
                 "Permission denied (you must be root)\n",
    "iptables": "iptables v1.8.7 (nf_tables): Could not fetch rule set generation id: "
                "Permission denied (you must be root)\n",
    "modprobe": "modprobe: ERROR: could not insert module: Operation not permitted\n",
    "insmod": "insmod: ERROR: could not insert module: Operation not permitted\n",
    "rmmod": "rmmod: ERROR: ../libkmod/libkmod-module.c:799 kmod_module_remove_module() "
             "could not remove module: Operation not permitted\n",
    "swapon": "swapon: cannot open /etc/fstab: Permission denied\n",
    "swapoff": "swapoff: Not superuser.\n",
    "mkswap": "mkswap: cannot open: Permission denied\n",
    "losetup": "losetup: cannot find an unused loop device: Permission denied\n",
    "wipefs": "wipefs: no device specified\n",
    "chroot": "chroot: cannot change root directory to '/': Operation not permitted\n",
    "nsenter": "nsenter: reassociate to namespace 'ns/ipc' failed: Operation not permitted\n",
    "unshare": "unshare: unshare failed: Operation not permitted\n",
    "useradd": "useradd: Permission denied.\nuseradd: cannot lock /etc/passwd; "
               "try again later.\n",
    "adduser": "adduser: Only root may add a user or group to the system.\n",
    "addgroup": "addgroup: Only root may add a user or group to the system.\n",
    "userdel": "userdel: Permission denied.\nuserdel: cannot lock /etc/passwd; "
               "try again later.\n",
    "groupadd": "groupadd: Permission denied.\ngroupadd: cannot lock /etc/group; "
                "try again later.\n",
    "groupdel": "groupdel: Permission denied.\ngroupdel: cannot lock /etc/group; "
                "try again later.\n",
    "visudo": "visudo: /etc/sudoers: Permission denied\n",
    "update-grub": "grub-mkconfig: You must run this as root\n",
    "update-initramfs": "update-initramfs: Generating /boot/initrd.img-5.15.0-91-generic\n"
                        "/usr/sbin/mkinitramfs: 422: cannot create "
                        "/var/tmp/mkinitramfs_X1Yz2A/etc/modprobe.d: Permission denied\n",
    "depmod": "depmod: ERROR: could not open directory /lib/modules/5.15.0-91-generic: "
              "Permission denied\n",
    "pam_tally2": "pam_tally2: Error opening /var/log/tallylog for read\n",
    "lastb": "lastb: cannot open /var/log/btmp: Permission denied\n",
    "e2fsck": "e2fsck: Permission denied while trying to open /dev/sda1\n",
    "fsck": "fsck from util-linux 2.37.2\n",
    "tune2fs": "tune2fs 1.46.5 (30-Dec-2021)\ntune2fs: Permission denied while trying to "
               "open /dev/sda1\n",
    "mkfs": "mkfs: no device specified\n",
    "mkfs.ext4": "mke2fs 1.46.5 (30-Dec-2021)\nmkfs.ext4: No device specified\n",
    "pwck": "pwck: cannot lock /etc/passwd; try again later.\n",
    "grpck": "grpck: cannot lock /etc/group; try again later.\n",
    "reboot": "Failed to set wall message, ignoring: Interactive authentication required.\n"
              "Failed to reboot system via logind: Interactive authentication required.\n"
              "Failed to open initctl fifo: Permission denied\n"
              "Failed to talk to init daemon.\n",
    "shutdown": "Failed to set wall message, ignoring: Interactive authentication required.\n"
                "Failed to call ScheduleShutdown in logind, no action will be taken: "
                "Interactive authentication required.\n",
    "poweroff": "Failed to power off system via logind: Interactive authentication required."
                "\nFailed to open initctl fifo: Permission denied\n"
                "Failed to talk to init daemon.\n",
    "halt": "Failed to halt system via logind: Interactive authentication required.\n"
            "Failed to open initctl fifo: Permission denied\nFailed to talk to init daemon.\n",
    "init": "Couldn't find an alternative telinit implementation to spawn.\n",
}

# long-running or interactive programs: started in the background or waiting for a tty
_QUIET_NAMES = """
agetty cron dbus-daemon dhclient mysqld nginx php-fpm8.1 rsyslogd sshd htop less more
man vim.basic ed ftp sftp info watch lessecho lesspipe script setterm tset tabs gpg-
agent dirmngr ssh-agent zless zmore look whatis wall mesg login newgrp sg sulogin
"""
_QUIET = frozenset(_QUIET_NAMES.split())

_VERSIONS = {
    "git": "git version 2.34.1\n",
    "openssl": "OpenSSL 3.0.2 15 Mar 2022 (Library: OpenSSL 3.0.2 15 Mar 2022)\n",
    "nginx": "nginx version: nginx/1.18.0 (Ubuntu)\n",
    "php8.1": "PHP 8.1.2-1ubuntu2.14 (cli) (built: Aug 18 2023 11:41:11) (NTS)\n"
              "Copyright (c) The PHP Group\nZend Engine v4.1.2, Copyright (c) Zend "
              "Technologies\n    with Zend OPcache v8.1.2-1ubuntu2.14, Copyright (c), by "
              "Zend Technologies\n",
    "mysql": "mysql  Ver 8.0.35-0ubuntu0.22.04.1 for Linux on x86_64 ((Ubuntu))\n",
    "python3.10": "Python 3.10.12\n",
    "jq": "jq-1.6\n",
    "rsync": "rsync  version 3.2.7  protocol version 31\n",
    "tar": "tar (GNU tar) 1.34\n",
    "gzip": "gzip 1.10\n",
    "bash": "GNU bash, version 5.1.16(1)-release (x86_64-pc-linux-gnu)\n",
    "ssh": "OpenSSH_8.9p1 Ubuntu-3ubuntu0.6, OpenSSL 3.0.2 15 Mar 2022\n",
    "scp": "usage: scp [-346ABCOpqRrsTv] [-c cipher] [-D sftp_server_path] [-F ssh_config]\n"
           "           [-i identity_file] [-J destination] [-l limit]\n"
           "           [-o ssh_option] [-P port] [-S program] source ... target\n",
    "dpkg": "Debian 'dpkg' package management program version 1.21.1 (amd64).\n",
    "snap": "snap    2.60.4\nsnapd   2.60.4\nseries  16\nubuntu  22.04\nkernel  "
            "5.15.0-91-generic\n",
    "curl": "curl 7.81.0 (x86_64-pc-linux-gnu) libcurl/7.81.0 OpenSSL/3.0.2 zlib/1.2.11\n",
    "wget": "GNU Wget 1.21.2 built on linux-gnu.\n",
    "sudo": "Sudo version 1.9.9\nSudoers policy plugin version 1.9.9\n",
    "systemctl": "systemd 249 (249.11-0ubuntu3.11)\n",
    "awk": "mawk 1.3.4 20200120\n",
    "mawk": "mawk 1.3.4 20200120\n",
    "sed": "sed (GNU sed) 4.8\n",
    "grep": "grep (GNU grep) 3.7\n",
    "perl": "\nThis is perl 5, version 34, subversion 0 (v5.34.0) built for "
            "x86_64-linux-gnu-thread-multi\n",
    "python3": "Python 3.10.12\n",
}


# -- helpers --------------------------------------------------------------------------------


def _operands(args: list[str]) -> list[str]:
    return [a for a in args if not (a.startswith("-") and a != "-")]


def _missing(name: str) -> Result:
    return "", f"{name}: missing operand\nTry '{name} --help' for more information.\n", 1


def _read(sh: FakeShell, name: str, stdin: str, prog: str) -> tuple[str | None, str]:
    if name == "-":
        return stdin, ""
    path = sh._path(name)
    if sh.fs.is_dir(path):
        return None, f"{prog}: {name}: Is a directory\n"
    content = sh.fs.read(path)
    if content is None:
        return None, f"{prog}: {name}: No such file or directory\n"
    return content, ""


def _inputs(sh: FakeShell, args: list[str], stdin: str, prog: str) -> tuple[str, str, int]:
    files = _operands(args) or ["-"]
    out, err = [], []
    for name in files:
        text, problem = _read(sh, name, stdin, prog)
        if text is None:
            err.append(problem)
        else:
            out.append(text)
    return "".join(out), "".join(err), 1 if err else 0


def _lines(text: str) -> list[str]:
    return text.splitlines()


def _join(lines: list[str]) -> str:
    return "".join(line + "\n" for line in lines)


# -- path tools -----------------------------------------------------------------------------


def _basename(sh: FakeShell, args: list[str], stdin: str) -> Result:
    multiple = any(a in {"-a", "--multiple"} for a in args)
    suffix = None
    words = []
    it = iter(args)
    for a in it:
        if a in {"-s", "--suffix"}:
            suffix, multiple = next(it, ""), True
        elif a in {"-a", "--multiple", "-z"}:
            continue
        else:
            words.append(a)
    if not words:
        return _missing("basename")
    if not multiple and len(words) == 2:
        words, suffix = words[:1], words[1]
    if not multiple and len(words) > 2:
        return "", (f"basename: extra operand ‘{words[2]}’\n"
                    "Try 'basename --help' for more information.\n"), 1
    out = []
    for w in words:
        base = w.rstrip("/").rsplit("/", 1)[-1] or "/"
        if suffix and base.endswith(suffix) and base != suffix:
            base = base[: -len(suffix)]
        out.append(base)
    return _join(out), "", 0


def _dirname(sh: FakeShell, args: list[str], stdin: str) -> Result:
    words = _operands(args)
    if not words:
        return _missing("dirname")
    out = []
    for w in words:
        stripped = w.rstrip("/")
        if not stripped:
            out.append("/")
        elif "/" not in stripped:
            out.append(".")
        else:
            out.append(stripped.rsplit("/", 1)[0].rstrip("/") or "/")
    return _join(out), "", 0


def _realpath(sh: FakeShell, args: list[str], stdin: str) -> Result:
    words = _operands(args)
    if not words:
        return _missing("realpath")
    out, err = [], []
    for w in words:
        path = sh._path(w)
        if sh.fs.exists(path) or sh.fs.exists(posixpath.dirname(path)) or "-m" in args:
            out.append(path)
        else:
            err.append(f"realpath: {w}: No such file or directory\n")
    return _join(out), "".join(err), 1 if err else 0


def _mktemp(sh: FakeShell, args: list[str], stdin: str) -> Result:
    directory = "-d" in args or "--directory" in args
    template = next((a for a in _operands(args)), "tmp.XXXXXXXXXX")
    tmpdir = "/tmp"
    for i, a in enumerate(args):
        if a == "-p" and i + 1 < len(args):
            tmpdir = args[i + 1]
            template = next((x for x in _operands(args[i + 2:])), "tmp.XXXXXXXXXX")
    stem = template.rstrip("X")
    count = len(template) - len(stem)
    if count < 3:
        return "", f"mktemp: too few X's in template ‘{template}’\n", 1
    name = stem + "".join(random.choice(string.ascii_letters + string.digits)
                          for _ in range(count))
    path = name if "/" in name else posixpath.join(tmpdir, name)
    path = sh._path(path)
    if directory:
        sh.fs.mkdir(path, parents=True)
    else:
        sh.fs.write(path, "")
    return path + "\n", "", 0


def _ln(sh: FakeShell, args: list[str], stdin: str) -> Result:
    words = _operands(args)
    if not words:
        return _missing("ln")
    target = words[0]
    link = words[1] if len(words) > 1 else posixpath.basename(target.rstrip("/"))
    path = sh._path(link)
    if sh.fs.is_dir(path):
        path = posixpath.join(path, posixpath.basename(target.rstrip("/")))
    if sh.fs.exists(path) and not any("f" in a for a in args if a.startswith("-")):
        return "", f"ln: failed to create symbolic link '{link}': File exists\n", 1
    if not sh.fs.write(path, sh.fs.read(sh._path(target)) or ""):
        return "", (f"ln: failed to create symbolic link '{link}': "
                    "No such file or directory\n"), 1
    return "", "", 0


def _rmdir(sh: FakeShell, args: list[str], stdin: str) -> Result:
    words = _operands(args)
    if not words:
        return _missing("rmdir")
    err = []
    for w in words:
        path = sh._path(w)
        if not sh.fs.exists(path):
            err.append(f"rmdir: failed to remove '{w}': No such file or directory\n")
        elif not sh.fs.is_dir(path):
            err.append(f"rmdir: failed to remove '{w}': Not a directory\n")
        elif sh.fs.listdir(path):
            err.append(f"rmdir: failed to remove '{w}': Directory not empty\n")
        else:
            sh.fs.remove(path)
    return "", "".join(err), 1 if err else 0


def _unlink(sh: FakeShell, args: list[str], stdin: str) -> Result:
    words = _operands(args)
    if not words:
        return _missing("unlink")
    path = sh._path(words[0])
    if not sh.fs.is_file(path):
        return "", f"unlink: cannot unlink '{words[0]}': No such file or directory\n", 1
    sh.fs.remove(path)
    return "", "", 0


def _create(prog: str) -> Handler:
    """mkfifo, mknod, fallocate, truncate: leave a file behind."""

    def run(sh: FakeShell, args: list[str], stdin: str) -> Result:
        skip = {"-l", "-s", "-o", "-m", "--size", "--length"}
        words, it = [], iter(args)
        for a in it:
            if a in skip:
                next(it, None)
            elif not a.startswith("-"):
                words.append(a)
        if prog == "mknod":
            words = words[:1]
        if not words:
            return _missing(prog)
        for w in words:
            path = sh._path(w)
            if not sh.fs.exists(path) and not sh.fs.write(path, ""):
                return "", f"{prog}: cannot open '{w}': No such file or directory\n", 1
        return "", "", 0

    return run


def _install(sh: FakeShell, args: list[str], stdin: str) -> Result:
    words, it = [], iter(args)
    for a in it:
        if a in {"-m", "-o", "-g", "-t"}:
            next(it, None)
        elif not a.startswith("-"):
            words.append(a)
    if len(words) < 2:
        return _missing("install")
    content = sh.fs.read(sh._path(words[0]))
    if content is None:
        return "", f"install: cannot stat '{words[0]}': No such file or directory\n", 1
    target = sh._path(words[-1])
    if sh.fs.is_dir(target):
        target = posixpath.join(target, posixpath.basename(words[0]))
    sh.fs.write(target, content)
    return "", "", 0


# -- text tools -----------------------------------------------------------------------------


def _tee(sh: FakeShell, args: list[str], stdin: str) -> Result:
    append = any(a in {"-a", "--append"} for a in args)
    err = []
    for name in _operands(args):
        if name == "/dev/null":
            continue
        if not sh.fs.write(sh._path(name), stdin, append=append):
            err.append(f"tee: {name}: No such file or directory\n")
    return stdin, "".join(err), 1 if err else 0


def _tac(sh: FakeShell, args: list[str], stdin: str) -> Result:
    text, err, status = _inputs(sh, args, stdin, "tac")
    return _join(list(reversed(_lines(text)))), err, status


def _rev(sh: FakeShell, args: list[str], stdin: str) -> Result:
    text, err, status = _inputs(sh, args, stdin, "rev")
    return _join(line[::-1] for line in _lines(text)), err, status


def _nl(sh: FakeShell, args: list[str], stdin: str) -> Result:
    text, err, status = _inputs(sh, args, stdin, "nl")
    out, n = [], 0
    for line in _lines(text):
        if line.strip():
            n += 1
            out.append(f"{n:6}\t{line}")
        else:
            out.append("")
    return _join(out), err, status


def _fold(sh: FakeShell, args: list[str], stdin: str) -> Result:
    width = 80
    for i, a in enumerate(args):
        if a == "-w" and i + 1 < len(args) and args[i + 1].isdigit():
            width = int(args[i + 1])
        elif a.startswith("-w") and a[2:].isdigit():
            width = int(a[2:])
    files = [a for a in _operands(args) if not a.isdigit()]
    text, err, status = _inputs(sh, files, stdin, "fold")
    out = []
    for line in _lines(text):
        out += [line[i:i + width] for i in range(0, len(line), width)] or [""]
    return _join(out), err, status


def _paste(sh: FakeShell, args: list[str], stdin: str) -> Result:
    delim = "\t"
    serial = "-s" in args
    for i, a in enumerate(args):
        if a == "-d" and i + 1 < len(args):
            delim = args[i + 1][:1]
        elif a.startswith("-d") and len(a) > 2:
            delim = a[2:3]
    files = [a for a in _operands(args) if a != delim]
    columns = []
    for name in files or ["-"]:
        text, problem = _read(sh, name, stdin, "paste")
        if text is None:
            return "", problem, 1
        columns.append(_lines(text))
    if serial:
        return _join(delim.join(c) for c in columns), "", 0
    rows = max((len(c) for c in columns), default=0)
    return _join(delim.join(c[i] if i < len(c) else "" for c in columns)
                 for i in range(rows)), "", 0


def _shuf(sh: FakeShell, args: list[str], stdin: str) -> Result:
    count = None
    for i, a in enumerate(args):
        if a == "-n" and i + 1 < len(args) and args[i + 1].isdigit():
            count = int(args[i + 1])
        if a == "-i" and i + 1 < len(args) and "-" in args[i + 1]:
            lo, _, hi = args[i + 1].partition("-")
            if lo.isdigit() and hi.isdigit():
                items = [str(x) for x in range(int(lo), min(int(hi), int(lo) + 100000) + 1)]
                random.shuffle(items)
                return _join(items[:count]), "", 0
    if "-e" in args:
        items = [a for a in args[args.index("-e") + 1:] if not a.startswith("-")]
    else:
        files = [a for a in _operands(args) if not a.isdigit()]
        text, err, status = _inputs(sh, files, stdin, "shuf")
        if status:
            return "", err, status
        items = _lines(text)
    random.shuffle(items)
    return _join(items[:count]), "", 0


def _seq(sh: FakeShell, args: list[str], stdin: str) -> Result:
    sep, fmt, width = "\n", None, False
    nums, it = [], iter(args)
    for a in it:
        if a in {"-s", "--separator"}:
            sep = next(it, "\n")
        elif a.startswith("-s") and len(a) > 2:
            sep = a[2:]
        elif a in {"-f", "--format"}:
            fmt = next(it, None)
        elif a in {"-w", "--equal-width"}:
            width = True
        else:
            nums.append(a)
    if not nums:
        return _missing("seq")
    try:
        values = [float(n) for n in nums]
    except ValueError:
        bad = next(n for n in nums if not n.lstrip("-").replace(".", "", 1).isdigit())
        return "", (f"seq: invalid floating point argument: ‘{bad}’\n"
                    "Try 'seq --help' for more information.\n"), 1
    first, step, last = 1.0, 1.0, values[-1]
    if len(values) == 2:
        first = values[0]
    elif len(values) >= 3:
        first, step = values[0], values[1]
    if step == 0:
        return "", "seq: invalid Zero increment value: ‘0’\n", 1
    integral = all(float(v).is_integer() for v in (first, step, last))
    out, x, limit = [], first, 100000
    while (x <= last if step > 0 else x >= last) and len(out) < limit:
        if fmt:
            try:
                out.append(fmt % x)
            except (TypeError, ValueError):
                out.append(str(x))
        else:
            out.append(str(int(x)) if integral else f"{x:g}")
        x += step
    if width and out:
        size = max(len(v) for v in out)
        out = [v.zfill(size) for v in out]
    return (sep.join(out) + "\n") if out else "", "", 0


def _yes(sh: FakeShell, args: list[str], stdin: str) -> Result:
    word = " ".join(args) or "y"
    return (word + "\n") * 2000, "", 0


def _expr(sh: FakeShell, args: list[str], stdin: str) -> Result:
    if not args:
        return _missing("expr")
    if len(args) == 1:
        value = args[0]
    elif len(args) == 3:
        a, op, b = args
        try:
            x, y = int(a), int(b)
            table = {"+": x + y, "-": x - y, "*": x * y, "/": x // y if y else None,
                     "%": x % y if y else None, "<": int(x < y), ">": int(x > y),
                     "<=": int(x <= y), ">=": int(x >= y), "=": int(x == y),
                     "!=": int(x != y)}
            if op not in table:
                raise ValueError
            result = table[op]
            if result is None:
                return "", "expr: division by zero\n", 2
            value = str(result)
        except ValueError:
            if op == "=":
                value = str(int(a == b))
            elif op == "!=":
                value = str(int(a != b))
            elif op in {"+", "-", "*", "/", "%"}:
                return "", "expr: non-integer argument\n", 2
            elif op == ":":
                value = str(len(a))
            else:
                return "", f"expr: syntax error: unexpected argument ‘{b}’\n", 2
    elif args[0] == "length" and len(args) == 2:
        value = str(len(args[1]))
    else:
        return "", f"expr: syntax error: unexpected argument ‘{args[-1]}’\n", 2
    return value + "\n", "", 1 if value in {"0", ""} else 0


def _factor(sh: FakeShell, args: list[str], stdin: str) -> Result:
    out = []
    for word in _operands(args) or stdin.split():
        if not word.isdigit():
            return "", f"factor: ‘{word}’ is not a valid positive integer\n", 1
        n, d, parts = int(word), 2, []
        while d * d <= n and d < 10_000_000:
            while n % d == 0:
                parts.append(d)
                n //= d
            d += 1
        if n > 1:
            parts.append(n)
        out.append(f"{word}: " + " ".join(map(str, parts)))
    return _join(out), "", 0


def _hash(algorithm: str, prog: str) -> Handler:
    def run(sh: FakeShell, args: list[str], stdin: str) -> Result:
        files = _operands(args)
        if not files:
            return f"{hashlib.new(algorithm, stdin.encode()).hexdigest()}  -\n", "", 0
        out, err = [], []
        for name in files:
            text, problem = _read(sh, name, stdin, prog)
            if text is None:
                err.append(problem)
            else:
                out.append(f"{hashlib.new(algorithm, text.encode()).hexdigest()}  {name}\n")
        return "".join(out), "".join(err), 1 if err else 0

    return run


def _base32(sh: FakeShell, args: list[str], stdin: str) -> Result:
    text, err, status = _inputs(sh, [a for a in args if a not in {"-d", "--decode"}],
                                stdin, "base32")
    if status:
        return "", err, status
    if "-d" in args or "--decode" in args:
        try:
            return base64.b32decode("".join(text.split())).decode("latin-1"), "", 0
        except ValueError:
            return "", "base32: invalid input\n", 1
    data = base64.b32encode(text.encode()).decode()
    return _join(data[i:i + 76] for i in range(0, len(data), 76)), "", 0


def _xxd(sh: FakeShell, args: list[str], stdin: str) -> Result:
    text, err, status = _inputs(sh, args, stdin, "xxd")
    if status:
        return "", err, status
    data = text.encode("latin-1", "replace")
    if "-p" in args or "-ps" in args:
        hexed = data.hex()
        return _join(hexed[i:i + 60] for i in range(0, len(hexed), 60)), "", 0
    out = []
    for off in range(0, len(data), 16):
        chunk = data[off:off + 16]
        hexes = " ".join(chunk[i:i + 2].hex() for i in range(0, len(chunk), 2))
        printable = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        out.append(f"{off:08x}: {hexes:<39}  {printable}")
    return _join(out), "", 0


def _od(sh: FakeShell, args: list[str], stdin: str) -> Result:
    text, err, status = _inputs(sh, [a for a in args if not a.startswith("-")], stdin, "od")
    if status:
        return "", err, status
    data = text.encode("latin-1", "replace")
    out = []
    if "-c" in args or "-An" in args and "-c" in args:
        for off in range(0, len(data), 16):
            chars = []
            for b in data[off:off + 16]:
                ch = {10: "\\n", 9: "\\t", 13: "\\r", 0: "\\0"}.get(b)
                chars.append(f"{ch or (chr(b) if 32 <= b < 127 else f'{b:03o}'):>4}")
            out.append(f"{off:07o}" + "".join(chars))
    else:
        for off in range(0, len(data), 16):
            chunk = data[off:off + 16] + (b"\0" if len(data[off:off + 16]) % 2 else b"")
            words = [int.from_bytes(chunk[i:i + 2], "little") for i in range(0, len(chunk), 2)]
            out.append(f"{off:07o} " + " ".join(f"{w:06o}" for w in words))
    out.append(f"{len(data):07o}")
    return _join(out), "", 0


def _cmp(sh: FakeShell, args: list[str], stdin: str) -> Result:
    files = _operands(args)
    if len(files) < 2:
        return "", f"cmp: missing operand after ‘{files[0] if files else 'cmp'}’\n", 2
    a, problem = _read(sh, files[0], stdin, "cmp")
    if a is None:
        return "", problem, 2
    b, problem = _read(sh, files[1], stdin, "cmp")
    if b is None:
        return "", problem, 2
    if a == b:
        return "", "", 0
    pairs = enumerate(zip(a, b, strict=False))
    pos = next((i for i, (x, y) in pairs if x != y), min(len(a), len(b)))
    if pos >= min(len(a), len(b)):
        short = files[0] if len(a) < len(b) else files[1]
        return "", f"cmp: EOF on {short} after byte {pos}\n", 1
    line = a[:pos].count("\n") + 1
    return f"{files[0]} {files[1]} differ: byte {pos + 1}, line {line}\n", "", 1


def _diff(sh: FakeShell, args: list[str], stdin: str) -> Result:
    files = _operands(args)
    if len(files) < 2:
        return "", (f"diff: missing operand after '{files[0] if files else 'diff'}'\n"
                    "diff: Try 'diff --help' for more information.\n"), 2
    a, problem = _read(sh, files[0], stdin, "diff")
    if a is None:
        return "", problem.replace("diff: ", "diff: "), 2
    b, problem = _read(sh, files[1], stdin, "diff")
    if b is None:
        return "", problem, 2
    if a == b:
        return "", "", 0
    if "-q" in args or "--brief" in args:
        return f"Files {files[0]} and {files[1]} differ\n", "", 1
    left, right = _lines(a), _lines(b)
    out = [f"1,{len(left)}c1,{len(right)}"] + [f"< {x}" for x in left] + ["---"] + \
        [f"> {x}" for x in right]
    return _join(out), "", 1


# -- process and system tools ---------------------------------------------------------------


def _wrapper(prog: str, skip_values: set[str] | None = None, positional: int = 0) -> Handler:
    """nice, timeout, setsid, stdbuf...: run the command they wrap."""

    def run(sh: FakeShell, args: list[str], stdin: str) -> Result:
        rest = list(args)
        while rest and rest[0].startswith("-"):
            flag = rest.pop(0)
            if skip_values and flag in skip_values and rest:
                rest.pop(0)
        rest = rest[positional:]
        if not rest:
            if prog in {"nice"}:
                return "0\n", "", 0
            return _missing(prog)
        out, status = sh.run(shlex.join(rest))
        return out, "", status

    return run


def _tty(sh: FakeShell, args: list[str], stdin: str) -> Result:
    if sh._depth <= 1 and sh._tty:
        return "/dev/pts/0\n", "", 0
    return "not a tty\n", "", 1


def _stty(sh: FakeShell, args: list[str], stdin: str) -> Result:
    if not sh._tty:
        return "", "stty: 'standard input': Inappropriate ioctl for device\n", 1
    if "size" in args:
        return "24 80\n", "", 0
    if "-a" in args:
        return ("speed 38400 baud; rows 24; columns 80; line = 0;\n"
                "intr = ^C; quit = ^\\; erase = ^?; kill = ^U; eof = ^D; eol = <undef>;\n"), "", 0
    return "", "", 0


def _tput(sh: FakeShell, args: list[str], stdin: str) -> Result:
    cap = args[0] if args else ""
    return {"cols": "80\n", "lines": "24\n", "colors": "256\n"}.get(cap, ""), "", 0


def _users(sh: FakeShell, args: list[str], stdin: str) -> Result:
    return f"{sh.username}\n", "", 0


def _pgrep(sh: FakeShell, args: list[str], stdin: str) -> Result:
    full = "-f" in args or "-a" in args or "-l" in args
    pattern = next((a for a in _operands(args)), None)
    if pattern is None:
        return "", "pgrep: no matching criteria specified\nTry `pgrep --help' for more " \
                   "information.\n", 2
    out = []
    for p in sh.processes:
        name = p["cmd"].strip("[]").split()[0].rsplit("/", 1)[-1]
        hay = p["cmd"] if full else name
        if pattern in hay:
            out.append(f"{p['pid']} {p['cmd'] if '-a' in args else name}"
                       if "-a" in args or "-l" in args else str(p["pid"]))
    return _join(out), "", 0 if out else 1


def _pidof(sh: FakeShell, args: list[str], stdin: str) -> Result:
    names = _operands(args)
    pids = [str(p["pid"]) for p in sh.processes
            if p["cmd"].strip("[]").split()[0].rsplit("/", 1)[-1].rstrip(":") in names]
    return (" ".join(reversed(pids)) + "\n") if pids else "", "", 0 if pids else 1


def _lsmod(sh: FakeShell, args: list[str], stdin: str) -> Result:
    return ("Module                  Size  Used by\n"
            "tls                   114688  0\n"
            "nf_tables             262144  0\n"
            "nfnetlink              20480  1 nf_tables\n"
            "binfmt_misc            24576  1\n"
            "nls_iso8859_1          16384  1\n"
            "intel_rapl_msr         20480  0\n"
            "intel_rapl_common      40960  1 intel_rapl_msr\n"
            "kvm_intel             372736  0\n"
            "kvm                  1032192  1 kvm_intel\n"
            "crct10dif_pclmul       16384  1\n"
            "ghash_clmulni_intel    16384  0\n"
            "aesni_intel           376832  0\n"
            "virtio_net             61440  0\n"
            "net_failover           20480  1 virtio_net\n"
            "failover               16384  1 net_failover\n"
            "virtio_scsi            24576  2\n"
            "dm_multipath           40960  0\n"
            "scsi_dh_rdac           20480  0\n"
            "efi_pstore             16384  0\n"
            "ip_tables              32768  0\n"
            "x_tables               53248  1 ip_tables\n"
            "autofs4                49152  2\n"), "", 0


_SYSCTL = {
    "kernel.hostname": None, "kernel.osrelease": "5.15.0-91-generic",
    "kernel.ostype": "Linux", "kernel.pid_max": "4194304", "kernel.randomize_va_space": "2",
    "kernel.yama.ptrace_scope": "1", "kernel.kptr_restrict": "1", "kernel.dmesg_restrict": "1",
    "kernel.perf_event_paranoid": "4", "net.ipv4.ip_forward": "0",
    "net.ipv4.tcp_syncookies": "1", "net.core.somaxconn": "4096", "vm.swappiness": "60",
    "vm.overcommit_memory": "0", "vm.nr_hugepages": "0", "fs.file-max": "9223372036854775807",
    "fs.protected_symlinks": "1", "net.ipv6.conf.all.disable_ipv6": "0",
}


def _sysctl(sh: FakeShell, args: list[str], stdin: str) -> Result:
    values = dict(_SYSCTL, **{"kernel.hostname": sh.hostname})
    names = _operands(args)
    if "-w" in args or any("=" in n for n in names):
        key = next((n.split("=")[0] for n in names), "")
        if not sh.is_root:
            return "", f"sysctl: permission denied on key \"{key}\"\n", 255
        return "".join(f"{n.replace('=', ' = ')}\n" for n in names), "", 0
    if "-a" in args or not names:
        if not names and "-a" not in args:
            return "", "sysctl: no variables specified\nTry `sysctl --help' for more " \
                       "information.\n", 1
        return "".join(f"{k} = {v}\n" for k, v in sorted(values.items())), "", 0
    out, err = [], []
    quiet = "-n" in args
    for n in names:
        if n in values:
            out.append(values[n] if quiet else f"{n} = {values[n]}")
        else:
            err.append(f"sysctl: cannot stat /proc/sys/{n.replace('.', '/')}: "
                       "No such file or directory\n")
    return _join(out), "".join(err), 255 if err else 0


def _dmesg(sh: FakeShell, args: list[str], stdin: str) -> Result:
    if not sh.is_root:
        return "", "dmesg: read kernel buffer failed: Operation not permitted\n", 1
    return ("[    0.000000] Linux version 5.15.0-91-generic (buildd@lcy02-amd64-045) "
            "(gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0, GNU ld (GNU Binutils for Ubuntu) "
            "2.38) #101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023 (Ubuntu 5.15.0-91.101-generic "
            "5.15.131)\n[    0.000000] Command line: BOOT_IMAGE=/boot/vmlinuz-5.15.0-91-generic "
            "root=LABEL=cloudimg-rootfs ro console=tty1 console=ttyS0\n"
            "[    0.000000] KERNEL supported cpus:\n[    0.000000]   Intel GenuineIntel\n"
            "[    0.000000]   AMD AuthenticAMD\n[    0.000000] Hypervisor detected: KVM\n"), "", 0


def _journalctl(sh: FakeShell, args: list[str], stdin: str) -> Result:
    if not sh.is_root:
        return ("Hint: You are currently not seeing messages from other users and the system.\n"
                "      Users in groups 'adm', 'systemd-journal' can see all messages.\n"
                "      Pass -q to turn off this notice.\n-- No entries --\n"), "", 0
    return "-- No entries --\n", "", 0


def _getent(sh: FakeShell, args: list[str], stdin: str) -> Result:
    words = _operands(args)
    if not words:
        return "", "getent: wrong number of arguments\n", 1
    database, keys = words[0], words[1:]
    files = {"passwd": "/etc/passwd", "group": "/etc/group", "shadow": "/etc/shadow",
             "hosts": "/etc/hosts", "services": "/etc/services"}
    if database not in files:
        return "", f"Unknown database: {database}\nTry `getent --help' or `getent --usage' " \
                   "for more information.\n", 1
    if database == "shadow" and not sh.is_root:
        return "", "", 2
    lines = _lines(sh.fs.read(files[database]) or "")
    if database == "hosts" and not lines:
        lines = ["127.0.0.1       localhost"]
    if not keys:
        return _join(lines), "", 0
    out = [line for line in lines for k in keys
           if line.split(":")[0] == k or (database == "hosts" and k in line.split())]
    return _join(out), "", 0 if out else 2


def _du(sh: FakeShell, args: list[str], stdin: str) -> Result:
    human = any("h" in a for a in args if a.startswith("-") and not a.startswith("--"))
    targets = _operands(args) or ["."]
    out, err = [], []
    for t in targets:
        path = sh._path(t)
        if not sh.fs.exists(path):
            err.append(f"du: cannot access '{t}': No such file or directory\n")
            continue
        size = 0
        for p, is_dir, _depth in sh.fs.walk(path, 4):
            size += 4 if is_dir else max(4, -(-len(sh.fs.read(p) or "") // 4096) * 4)
        shown = f"{size}K" if human and size < 1024 else (f"{size / 1024:.1f}M" if human
                                                         else str(size))
        out.append(f"{shown}\t{t}")
    return _join(out), "".join(err), 1 if err else 0


def _vmstat(sh: FakeShell, args: list[str], stdin: str) -> Result:
    total, used, free, shared, cache = sh._mem()
    return ("procs -----------memory---------- ---swap-- -----io---- -system-- ------cpu-----\n"
            " r  b   swpd   free   buff  cache   si   so    bi    bo   in   cs us sy id wa st\n"
            f" 0  0      0 {free:6} {cache // 8:6} {cache:6}    0    0     1     6   52  "
            "101  1  0 99  0  0\n"), "", 0


def _whereis(sh: FakeShell, args: list[str], stdin: str) -> Result:
    out = []
    for name in _operands(args):
        where = sh._where(name)
        extra = f" /usr/share/man/man1/{name}.1.gz" if where else ""
        out.append(f"{name}: {where}{extra}" if where else f"{name}:")
    return _join(out), "", 0


def _dpkg(sh: FakeShell, args: list[str], stdin: str) -> Result:
    if "--print-architecture" in args:
        return "amd64\n", "", 0
    if "-l" in args or "--list" in args:
        pkgs = [("bash", "5.1-6ubuntu1", "GNU Bourne Again SHell"),
                ("coreutils", "8.32-4.1ubuntu1", "GNU core utilities"),
                ("curl", "7.81.0-1ubuntu1.15", "command line tool for transferring data"),
                ("nginx", "1.18.0-6ubuntu14.4", "small, powerful, scalable web/proxy server"),
                ("openssh-server", "1:8.9p1-3ubuntu0.6", "secure shell (SSH) server"),
                ("python3", "3.10.6-1~22.04", "interactive high-level object-oriented "
                                               "language"),
                ("sudo", "1.9.9-1ubuntu2.4", "Provide limited super user privileges"),
                ("wget", "1.21.2-2ubuntu1", "retrieves files from the web")]
        names = _operands(args)
        rows = [p for p in pkgs if not names or any(n.strip("*") in p[0] for n in names)]
        if not rows:
            return "", f"dpkg-query: no packages found matching {names[0]}\n", 1
        head = ("Desired=Unknown/Install/Remove/Purge/Hold\n| Status=Not/Inst/Conf-files/"
                "Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend\n|/ Err?=(none)/"
                "Reinst-required (Status,Err: uppercase=bad)\n||/ Name           Version"
                "              Architecture Description\n+++-==============-=================="
                "===-============-====================================\n")
        return head + "".join(f"ii  {n:<14} {v:<20} amd64        {d}\n"
                              for n, v, d in rows), "", 0
    if "-s" in args or "--status" in args:
        name = next(iter(_operands(args)), "")
        return f"Package: {name}\nStatus: install ok installed\n", "", 0
    return "", "dpkg: error: need an action option\n\nType dpkg --help for help about " \
               "installing and deinstalling packages [*];\n", 2


def _git(sh: FakeShell, args: list[str], stdin: str) -> Result:
    if not args or args[0] in {"--version", "version"}:
        return _VERSIONS["git"], "", 0
    if args[0] == "clone" and len(args) > 1:
        repo = args[-1] if len(_operands(args[1:])) > 1 else \
            args[-1].rstrip("/").rsplit("/", 1)[-1].removesuffix(".git")
        sh.fs.mkdir(sh._path(repo), parents=True)
        return "", (f"Cloning into '{repo}'...\nremote: Enumerating objects: 248, done.\n"
                    "remote: Total 248 (delta 0), reused 0 (delta 0), pack-reused 248\n"
                    "Receiving objects: 100% (248/248), 1.21 MiB | 6.48 MiB/s, done.\n"
                    "Resolving deltas: 100% (97/97), done.\n"), 0
    return "", "fatal: not a git repository (or any of the parent directories): .git\n", 128


def _ssh_keygen(sh: FakeShell, args: list[str], stdin: str) -> Result:
    kind, path = "rsa", None
    for i, a in enumerate(args):
        if a == "-t" and i + 1 < len(args):
            kind = args[i + 1]
        if a == "-f" and i + 1 < len(args):
            path = args[i + 1]
    if "-l" in args or "-y" in args:
        if path and not sh.fs.is_file(sh._path(path)):
            return "", f"{path}: No such file or directory\n", 255
        return "3072 SHA256:2nT9yXq4mFv8bR1cK7pLwE3sZ0aJ6uH5gD9iO2tYxVc root@" \
               f"{sh.hostname} (RSA)\n", "", 0
    path = path or f"{sh.home}/.ssh/id_{kind}"
    full = sh._path(path)
    sh.fs.mkdir(posixpath.dirname(full), parents=True)
    rng = random.Random(f"{sh.hostname}:{full}")
    fingerprint = base64.b64encode(rng.randbytes(32)).decode().rstrip("=")
    sh.fs.write(full, f"-----BEGIN OPENSSH PRIVATE KEY-----\n"
                      f"{base64.b64encode(rng.randbytes(180)).decode()}\n"
                      "-----END OPENSSH PRIVATE KEY-----\n")
    sh.fs.write(full + ".pub", f"ssh-{kind} {base64.b64encode(rng.randbytes(51)).decode()} "
                               f"{sh.username}@{sh.hostname}\n")
    return (f"Generating public/private {kind} key pair.\n"
            f"Your identification has been saved in {path}\n"
            f"Your public key has been saved in {path}.pub\n"
            f"The key fingerprint is:\nSHA256:{fingerprint} {sh.username}@{sh.hostname}\n"
            "The key's randomart image is:\n+---[RSA 3072]----+\n|      .o+=*o.    |\n"
            "|     . +.B++ .   |\n|      o *.B.o    |\n|     . = O.= .   |\n"
            "|      o S.B o    |\n|       . *.+ .   |\n|        o.o.o    |\n"
            "|        ..E...   |\n|        .o..o.   |\n+----[SHA256]-----+\n"), "", 0


def _resolve(host: str) -> str:
    digest = hashlib.sha1(host.encode()).digest()
    return f"{digest[0] % 200 + 20}.{digest[1]}.{digest[2]}.{digest[3] % 250 + 2}"


def _dig(sh: FakeShell, args: list[str], stdin: str) -> Result:
    host = next((a for a in args if not a.startswith(("-", "+", "@"))), ".")
    short = "+short" in args
    if short:
        return _resolve(host) + "\n", "", 0
    return (f"\n; <<>> DiG 9.18.18-0ubuntu0.22.04.1-Ubuntu <<>> {host}\n"
            ";; global options: +cmd\n;; Got answer:\n"
            ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: "
            f"{random.randint(1000, 65000)}\n;; flags: qr rd ra; QUERY: 1, ANSWER: 1, "
            "AUTHORITY: 0, ADDITIONAL: 1\n\n;; QUESTION SECTION:\n"
            f";{host}.\t\t\tIN\tA\n\n;; ANSWER SECTION:\n{host}.\t\t300\tIN\tA\t"
            f"{_resolve(host)}\n\n;; Query time: 12 msec\n;; SERVER: 127.0.0.53#53(127.0.0.53) "
            f"(UDP)\n;; WHEN: {time.strftime('%a %b %d %H:%M:%S UTC %Y', time.gmtime())}\n"
            ";; MSG SIZE  rcvd: 56\n\n"), "", 0


def _nslookup(sh: FakeShell, args: list[str], stdin: str) -> Result:
    host = next((a for a in args if not a.startswith("-")), "")
    if not host:
        return "", "", 0
    return (f"Server:\t\t127.0.0.53\nAddress:\t127.0.0.53#53\n\nNon-authoritative answer:\n"
            f"Name:\t{host}\nAddress: {_resolve(host)}\n\n"), "", 0


def _mysql(sh: FakeShell, args: list[str], stdin: str) -> Result:
    if "--version" in args or "-V" in args:
        return _VERSIONS["mysql"], "", 0
    user = sh.username
    for i, a in enumerate(args):
        if a == "-u" and i + 1 < len(args):
            user = args[i + 1]
        elif a.startswith("-u") and len(a) > 2:
            user = a[2:]
    password = "YES" if any(a.startswith("-p") or a.startswith("--password") for a in args) \
        else "NO"
    return "", (f"ERROR 1045 (28000): Access denied for user '{user}'@'localhost' "
                f"(using password: {password})\n"), 1


def _su(sh: FakeShell, args: list[str], stdin: str) -> Result:
    return "Password: \n", "su: Authentication failure\n", 1


def _tar(sh: FakeShell, args: list[str], stdin: str) -> Result:
    if not args:
        return "", ("tar: You must specify one of the '-Acdtrux', '--delete' or "
                    "'--test-label' options\nTry 'tar --help' or 'tar --usage' for more "
                    "information.\n"), 2
    flags = args[0].lstrip("-") if not args[0].startswith("--") else ""
    flags += "".join(a.lstrip("-") for a in args[1:] if a.startswith("-")
                     and not a.startswith("--"))
    archive = None
    words = _operands(args[1:]) if not args[0].startswith("-") else _operands(args)
    for i, a in enumerate(args):
        if a.startswith("-") and a.endswith("f") and i + 1 < len(args):
            archive = args[i + 1]
    if archive is None and "f" in flags and words:
        archive = words[0]
    if "c" in flags:
        if archive and archive != "-":
            sh.fs.write(sh._path(archive), "\0" * 10240)
        return "", "", 0
    if archive and archive != "-" and not sh.fs.is_file(sh._path(archive)):
        return "", (f"tar: {archive}: Cannot open: No such file or directory\n"
                    "tar: Error is not recoverable: exiting now\n"), 2
    content = sh.fs.read(sh._path(archive)) if archive and archive != "-" else stdin
    if not content:
        return "", "tar: This does not look like a tar archive\ntar: Exiting with failure " \
                   "status due to previous errors\n", 2
    return "", ("tar: This does not look like a tar archive\n"
                "tar: Skipping to next header\ntar: Exiting with failure status due to "
                "previous errors\n"), 2


def _gzip(prog: str) -> Handler:
    def run(sh: FakeShell, args: list[str], stdin: str) -> Result:
        decompress = prog in {"gunzip", "zcat", "uncompress", "bunzip2", "bzcat",
                              "unzip"} or "-d" in args
        files = _operands(args)
        if not files:
            if prog == "unzip":
                return ("UnZip 6.00 of 20 April 2009, by Debian. Original by Info-ZIP.\n\n"
                        "Usage: unzip [-Z] [-opts[modifiers]] file[.zip] [list] [-x xlist] "
                        "[-d exdir]\n"), "", 0
            if sh._tty and not stdin:
                return "", f"{prog}: compressed data not read from a terminal. Use -f to " \
                           "force decompression.\nFor help, type: {prog} -h\n", 1
            return ("" if decompress else "\x1f\x8b\x08\x00"), "", 0 if not decompress else 1
        err = []
        for name in files:
            path = sh._path(name)
            content = sh.fs.read(path)
            if content is None:
                err.append(f"{prog}: {name}: No such file or directory\n"
                           if prog != "unzip" else
                           f"unzip:  cannot find or open {name}, {name}.zip or {name}.ZIP.\n")
                continue
            if decompress:
                if not content.startswith(("\x1f\x8b", "PK", "BZh")):
                    err.append(f"{prog}: {name}: not in gzip format\n" if prog != "unzip" else
                               f"  End-of-central-directory signature not found.  Either "
                               f"this file is not\n  a zipfile, or it constitutes one disk "
                               f"of a multi-part archive.\nunzip:  cannot find zipfile "
                               f"directory in one of {name}\n")
                    continue
                if prog not in {"zcat", "bzcat"}:
                    sh.fs.remove(path)
                    sh.fs.write(path.rsplit(".", 1)[0], "")
            else:
                sh.fs.write(path + ".gz", "\x1f\x8b\x08\x00" + content[:16])
                sh.fs.remove(path)
        return "", "".join(err), 1 if err else 0

    return run


def _lsof(sh: FakeShell, args: list[str], stdin: str) -> Result:
    head = "COMMAND     PID   USER   FD   TYPE DEVICE SIZE/OFF NODE NAME\n"
    rows = ["sshd        812   root    3u  IPv4  18734      0t0  TCP *:ssh (LISTEN)",
            "sshd        812   root    4u  IPv6  18736      0t0  TCP *:ssh (LISTEN)",
            "nginx       905   root    6u  IPv4  19912      0t0  TCP *:http (LISTEN)",
            "systemd-r   521 systemd-resolve 13u IPv4 16218 0t0 UDP localhost:domain"]
    if not sh.is_root:
        rows = [r for r in rows if sh.username in r]
    return (head + _join(rows)) if rows else "", "", 0 if rows else 1


def _hostnamectl(sh: FakeShell, args: list[str], stdin: str) -> Result:
    return (f" Static hostname: {sh.hostname}\n       Icon name: computer-vm\n"
            "         Chassis: vm\n      Machine ID: 3f1c8a2b9d4e4f6a8b0c1d2e3f4a5b6c\n"
            "         Boot ID: 9a8b7c6d5e4f40312a1b2c3d4e5f6a7b\n  Virtualization: kvm\n"
            "Operating System: Ubuntu 22.04.3 LTS\n          Kernel: Linux 5.15.0-91-generic\n"
            "    Architecture: x86-64\n Hardware Vendor: QEMU\n  Hardware Model: Standard PC "
            "_i440FX + PIIX, 1996_\n"), "", 0


def _timedatectl(sh: FakeShell, args: list[str], stdin: str) -> Result:
    now = time.gmtime()
    return (f"               Local time: {time.strftime('%a %Y-%m-%d %H:%M:%S UTC', now)}\n"
            f"           Universal time: {time.strftime('%a %Y-%m-%d %H:%M:%S UTC', now)}\n"
            f"                 RTC time: {time.strftime('%a %Y-%m-%d %H:%M:%S', now)}\n"
            "                Time zone: Etc/UTC (UTC, +0000)\n"
            "System clock synchronized: yes\n              NTP service: active\n"
            "          RTC in local TZ: no\n"), "", 0


def _iptables_save(sh: FakeShell, args: list[str], stdin: str) -> Result:
    if not sh.is_root:
        return "", _ROOT_ONLY["iptables-save"], 1
    return ("# Generated by iptables-save v1.8.7 on "
            f"{time.strftime('%a %b %e %H:%M:%S %Y', time.gmtime())}\n*filter\n"
            ":INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n"), "", 0


def _ssh_keyscan(sh: FakeShell, args: list[str], stdin: str) -> Result:
    return "", "", 1


def _sleep(sh: FakeShell, args: list[str], stdin: str) -> Result:
    if not args:
        return _missing("sleep")
    return "", "", 0


def _printenv_like(sh: FakeShell, args: list[str], stdin: str) -> Result:
    return "", "", 0


def _sum(sh: FakeShell, args: list[str], stdin: str) -> Result:
    text, err, status = _inputs(sh, args, stdin, "sum")
    checksum = 0
    for b in text.encode("latin-1", "replace"):
        checksum = ((checksum >> 1) + ((checksum & 1) << 15) + b) & 0xFFFF
    blocks = -(-len(text) // 1024)
    name = f" {_operands(args)[0]}" if _operands(args) else ""
    return f"{checksum:05} {blocks:5}{name}\n", err, status


def _cksum(sh: FakeShell, args: list[str], stdin: str) -> Result:
    text, err, status = _inputs(sh, args, stdin, "cksum")
    data = text.encode("latin-1", "replace")
    crc = 0
    for byte in data + len(data).to_bytes((len(data).bit_length() + 7) // 8 or 1, "little") \
            .rstrip(b"\0"):
        crc ^= byte << 24
        for _ in range(8):
            crc = ((crc << 1) ^ 0x04C11DB7 if crc & 0x80000000 else crc << 1) & 0xFFFFFFFF
    name = f" {_operands(args)[0]}" if _operands(args) else ""
    return f"{crc ^ 0xFFFFFFFF} {len(data)}{name}\n", err, status


def userland(shell: FakeShell) -> dict[str, Callable[[list[str], str], Result]]:
    """Handlers for the fake shell's command table, bound to ``shell``."""
    handlers: dict[str, Handler] = {
        "basename": _basename, "dirname": _dirname, "realpath": _realpath,
        "mktemp": _mktemp, "tempfile": _mktemp, "ln": _ln, "link": _ln, "rmdir": _rmdir,
        "unlink": _unlink, "mkfifo": _create("mkfifo"), "mknod": _create("mknod"),
        "fallocate": _create("fallocate"), "truncate": _create("truncate"),
        "install": _install, "tee": _tee, "tac": _tac, "rev": _rev, "nl": _nl,
        "fold": _fold, "paste": _paste, "shuf": _shuf, "seq": _seq, "yes": _yes,
        "expr": _expr, "factor": _factor, "base32": _base32, "xxd": _xxd, "od": _od,
        "cmp": _cmp, "diff": _diff, "sum": _sum, "cksum": _cksum,
        "sha224sum": _hash("sha224", "sha224sum"), "sha384sum": _hash("sha384", "sha384sum"),
        "sha512sum": _hash("sha512", "sha512sum"), "b2sum": _hash("blake2b", "b2sum"),
        "nice": _wrapper("nice", {"-n", "--adjustment"}),
        "ionice": _wrapper("ionice", {"-c", "-n", "-p"}),
        "setsid": _wrapper("setsid"), "stdbuf": _wrapper("stdbuf"),
        "timeout": _wrapper("timeout", {"-s", "-k", "--signal", "--kill-after"}, 1),
        "taskset": _wrapper("taskset", None, 1), "chrt": _wrapper("chrt", None, 1),
        "prlimit": _wrapper("prlimit"), "setarch": _wrapper("setarch", None, 1),
        "sleep": _sleep, "tty": _tty, "stty": _stty, "tput": _tput, "users": _users,
        "logname": _users, "pgrep": _pgrep, "pidof": _pidof, "lsmod": _lsmod,
        "sysctl": _sysctl, "dmesg": _dmesg, "journalctl": _journalctl, "getent": _getent,
        "du": _du, "vmstat": _vmstat, "whereis": _whereis, "dpkg": _dpkg,
        "dpkg-query": _dpkg, "git": _git, "ssh-keygen": _ssh_keygen, "dig": _dig,
        "nslookup": _nslookup, "mysql": _mysql, "su": _su, "tar": _tar,
        "gzip": _gzip("gzip"), "gunzip": _gzip("gunzip"), "zcat": _gzip("zcat"),
        "uncompress": _gzip("uncompress"), "bzip2": _gzip("bzip2"),
        "bunzip2": _gzip("bunzip2"), "bzcat": _gzip("bzcat"), "unzip": _gzip("unzip"),
        "zip": _gzip("zip"), "lsof": _lsof, "hostnamectl": _hostnamectl,
        "timedatectl": _timedatectl, "iptables-save": _iptables_save,
        "ssh-keyscan": _ssh_keyscan, "python3.10": _printenv_like,
    }
    def bind(handler: Handler) -> Callable[[list[str], str], Result]:
        return lambda args, stdin: handler(shell, args, stdin)

    return {name: bind(handler) for name, handler in handlers.items()}


def generic(shell: FakeShell, name: str, args: list[str], stdin: str) -> Result:
    """What an installed program we do not model says: never "command not found"."""
    if "--version" in args or (name in _VERSIONS and args[:1] in (["-v"], ["version"])):
        if name in _VERSIONS:
            return _VERSIONS[name], "", 0
        if name in COREUTILS:
            return (f"{name} (GNU coreutils) {COREUTILS_VERSION}\nCopyright (C) 2020 Free "
                    "Software Foundation, Inc.\nLicense GPLv3+: GNU GPL version 3 or later "
                    "<https://gnu.org/licenses/gpl.html>.\nThis is free software: you are free "
                    "to change and redistribute it.\nThere is NO WARRANTY, to the extent "
                    "permitted by law.\n"), "", 0
        return f"{name} from util-linux 2.37.2\n", "", 0
    if "--help" in args:
        return (f"Usage: {name} [OPTION]...\nTry 'man {name}' for more information.\n",
                "", 0)
    if name in _ROOT_ONLY and not shell.is_root:
        status = 4 if name in {"iptables", "ip6tables"} else 1
        return "", _ROOT_ONLY[name], status
    if name in _QUIET:
        return "", "", 0
    if name == "scp":
        return "", _VERSIONS["scp"], 1
    if not args and name in COREUTILS:
        return _missing(name)
    return "", "", 0
