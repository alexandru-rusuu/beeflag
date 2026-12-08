"""A fake bash shell.

Nothing typed here is ever executed. Every command is answered from canned output and the
in-memory :class:`FakeFS`. Downloads are never fetched: ``wget`` prints a plausible
transcript and leaves an empty file behind so the attacker keeps going and shows us the
next steps of the attack.
"""

from __future__ import annotations

import hashlib
import posixpath
import random
import re
import shlex
import time
from collections.abc import Callable

from ..honeytokens import Honeytokens
from .fake_fs import (
    ARCH,
    CPU_CORES,
    CPU_CORES_PER_SOCKET,
    CPU_MODEL,
    CPU_SOCKETS,
    CPU_THREADS_PER_CORE,
    GPU_COUNT,
    GPU_MODEL,
    KERNEL_RELEASE,
    KERNEL_VERSION,
    MEM_TOTAL_KB,
    FakeFS,
)

Result = tuple[str, str, int]  # stdout, stderr, exit status

_ESCAPES = re.compile(r"\\(x[0-9a-fA-F]{1,2}|0[0-7]{0,3}|[ntrabefv\\])")
_SIMPLE_ESCAPES = {
    "n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "e": "\x1b", "f": "\f",
    "v": "\v", "\\": "\\",
}
_VAR = re.compile(r"\$\{(\w+)\}|\$(\w+|\?|\$)")
_SUBST = re.compile(r"\$\(([^()]*)\)|`([^`]*)`")
_MINER = re.compile(
    r"xmrig|xmr-?stak|minerd|cpuminer|nbminer|t-rex|lolminer|kdevtmpfsi|kinsing|c3pool|"
    r"moneroocean|nicehash|stratum\+(tcp|ssl)|--donate-level|\bminer\b|\.miner|\bmine\b",
    re.I,
)
_WIPE_TARGETS = {"/", "/*", "/.", "/..", "/bin", "/etc", "/usr", "/var", "/home", "/root", "/boot"}


def _duration(seconds: float) -> str:
    if seconds < 60:
        return f"{seconds:.1f}s"
    minutes, secs = divmod(int(seconds), 60)
    return f"{minutes}m {secs}s"


def unescape(text: str) -> str:
    def replace(match: re.Match[str]) -> str:
        code = match.group(1)
        if code[0] == "x":
            return chr(int(code[1:], 16))
        if code[0] == "0":
            return chr(int(code[1:] or "0", 8) & 0xFF)
        return _SIMPLE_ESCAPES[code]

    return _ESCAPES.sub(replace, text)


def _outside_single_quotes(text: str, fn: Callable[[str], str]) -> str:
    """Apply ``fn`` to every part of ``text`` that is not inside single quotes."""
    out: list[str] = []
    buf: list[str] = []
    in_double = False
    i = 0
    while i < len(text):
        c = text[i]
        if c == "'" and not in_double:
            end = text.find("'", i + 1)
            end = len(text) - 1 if end == -1 else end
            out.append(fn("".join(buf)))
            out.append(text[i : end + 1])
            buf = []
            i = end + 1
            continue
        if c == '"':
            in_double = not in_double
        if c == "\\" and i + 1 < len(text):
            buf.append(text[i : i + 2])
            i += 2
            continue
        buf.append(c)
        i += 1
    out.append(fn("".join(buf)))
    return "".join(out)


def _split_unquoted(text: str, separators: tuple[str, ...]) -> list[tuple[str | None, str]]:
    """Split ``text`` on any of ``separators`` outside quotes; keep the separator found."""
    parts: list[tuple[str | None, str]] = []
    buf: list[str] = []
    quote: str | None = None
    op: str | None = None
    i = 0
    while i < len(text):
        c = text[i]
        if quote:
            buf.append(c)
            if c == quote:
                quote = None
            elif c == "\\" and quote == '"' and i + 1 < len(text):
                buf.append(text[i + 1])
                i += 1
        elif c in "'\"":
            quote = c
            buf.append(c)
        elif c == "\\" and i + 1 < len(text):
            buf.append(text[i : i + 2])
            i += 1
        else:
            sep = next((s for s in separators if text.startswith(s, i)), None)
            # "&" inside "2>&1", "&>" or ">&" is a redirection, not a separator
            if sep == "&" and (
                (buf and buf[-1].endswith(">")) or text.startswith("&>", i)
            ):
                sep = None
            if sep:
                parts.append((op, "".join(buf)))
                buf, op = [], sep
                i += len(sep)
                continue
            buf.append(c)
        i += 1
    parts.append((op, "".join(buf)))
    return [(o, s) for o, s in parts if s.strip()]


def split_chain(line: str) -> list[tuple[str | None, str]]:
    return _split_unquoted(line, ("&&", "||", ";", "\n", "&"))


def split_pipeline(segment: str) -> list[str]:
    return [s for _, s in _split_unquoted(segment, ("|",))]


def tokenize(text: str) -> list[str]:
    lexer = shlex.shlex(text, posix=True, punctuation_chars="<>&")
    lexer.whitespace_split = True
    lexer.commenters = ""
    try:
        return list(lexer)
    except ValueError:  # unbalanced quotes: fall back to plain words
        return text.split()


class FakeShell:
    """Answers shell commands for one SSH session."""

    MAX_DEPTH = 4

    def __init__(self, hostname: str = "srv-prod-01", username: str = "root",
                 client_ip: str = "10.0.0.2", *, honeytokens: Honeytokens | None = None,
                 troll: bool = False):
        self.hostname = hostname
        self.username = username
        self.client_ip = client_ip
        self.home = "/root" if username == "root" else f"/home/{username}"
        self.fs = FakeFS(hostname, username, honeytokens)
        self.troll = troll
        #: extra seconds the SSH server should wait before showing the last output
        #: (troll mode: downloads crawl, "rm -rf /" takes its time)
        self.pending_delay = 0.0
        if not self.fs.is_dir(self.home):
            self.fs.mkdir(self.home, parents=True)
        self.cwd = self.home
        self.env: dict[str, str] = {
            "HOME": self.home, "USER": username, "LOGNAME": username, "SHELL": "/bin/bash",
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "PWD": self.cwd, "LANG": "C.UTF-8", "TERM": "xterm-256color",
            "HOSTNAME": hostname, "SHLVL": "1",
        }
        self.history: list[str] = []
        self.exited = False
        self.last_status = 0
        self.boot_time = time.time() - random.randint(3, 60) * 86400 - random.randint(0, 86400)
        self._depth = 0
        self.commands: dict[str, Callable[[list[str], str], Result]] = self._command_table()

    # -- public API ------------------------------------------------------------------------

    @property
    def is_root(self) -> bool:
        return self.username == "root"

    @property
    def prompt(self) -> str:
        path = self.cwd
        if path == self.home:
            path = "~"
        elif path.startswith(self.home + "/"):
            path = "~" + path[len(self.home):]
        return f"{self.username}@{self.hostname}:{path}{'#' if self.is_root else '$'} "

    def motd(self) -> str:
        now = time.strftime("%a %b %e %H:%M:%S UTC %Y", time.gmtime())
        last = time.strftime(
            "%a %b %e %H:%M:%S %Y", time.gmtime(time.time() - random.randint(3600, 400000))
        )
        return (
            f"Welcome to Ubuntu 22.04.3 LTS (GNU/Linux {KERNEL_RELEASE} {ARCH})\n\n"
            " * Documentation:  https://help.ubuntu.com\n"
            " * Management:     https://landscape.canonical.com\n"
            " * Support:        https://ubuntu.com/pro\n\n"
            f"  System information as of {now}\n\n"
            "  System load:  0.08               Processes:             1043\n"
            "  Usage of /:   23.4% of 38.58GB   Users logged in:       0\n"
            "  Memory usage: 2%                 IPv4 address for eth0: 10.0.0.12\n"
            "  Swap usage:   0%\n\n"
            f"Last login: {last} from 10.0.0.2\n"
        )

    def run(self, line: str) -> tuple[str, int]:
        """Run one command line; return what the terminal shows and the exit status."""
        if self._depth == 0 and line.strip():
            self.history.append(line)
        self._depth += 1
        try:
            line = self._substitute(line)
            output: list[str] = []
            status = self.last_status
            for op, segment in split_chain(line):
                if self.exited:
                    break
                if (op == "&&" and status != 0) or (op == "||" and status == 0):
                    continue
                out, status = self._run_pipeline(segment)
                self.last_status = status
                output.append(out)
            return "".join(output), status
        finally:
            self._depth -= 1

    # -- parsing ---------------------------------------------------------------------------

    def _substitute(self, line: str) -> str:
        if self._depth > self.MAX_DEPTH:
            return line

        def command(match: re.Match[str]) -> str:
            inner = match.group(1) if match.group(1) is not None else match.group(2)
            out, _ = self.run(inner)
            return out.rstrip("\n")

        def variable(match: re.Match[str]) -> str:
            name = match.group(1) or match.group(2)
            if name == "?":
                return str(self.last_status)
            if name == "$":
                return str(random.randint(1000, 30000))
            return self.env.get(name, "")

        return _outside_single_quotes(line, lambda part: _VAR.sub(variable,
                                                                    _SUBST.sub(command, part)))

    def _run_pipeline(self, segment: str) -> tuple[str, int]:
        stdin, errors, status = "", [], 0
        for stage in split_pipeline(segment):
            stdin, err, status = self._run_simple(stage, stdin)
            errors.append(err)
        return "".join(errors) + stdin, status

    def _run_simple(self, stage: str, stdin: str) -> Result:
        tokens = tokenize(stage.strip())
        if not tokens or tokens[0].startswith("#"):
            return "", "", 0
        args, redirects = self._parse_redirects(tokens)
        for path in redirects["stdin"]:
            stdin = self.fs.read(self._path(path)) or ""

        while args and re.fullmatch(r"[A-Za-z_]\w*=.*", args[0]):
            name, _, value = args.pop(0).partition("=")
            if not args:
                self.env[name] = value
        while args and args[0] in {"sudo", "nohup", "exec", "time", "command"}:
            if args[0] == "command" and len(args) > 1 and args[1] in {"-v", "-V"}:
                break
            args.pop(0)
            while args and args[0].startswith("-") and args[0] != "-v":
                args.pop(0)
        if not args:
            return "", "", 0

        name = args[0]
        program = name.rsplit("/", 1)[-1]
        handler = self.commands.get(program)
        if handler is None:
            out, err, status = self._run_unknown(name, args[1:])
        else:
            try:
                out, err, status = handler(args[1:], stdin)
            except Exception:
                out, err, status = "", f"-bash: {program}: Segmentation fault\n", 139
        return self._apply_redirects(out, err, status, redirects)

    def _parse_redirects(self, tokens: list[str]) -> tuple[list[str], dict[str, list]]:
        args: list[str] = []
        redirects: dict[str, list] = {"stdout": [], "stderr": [], "stdin": [], "merge": []}
        i = 0
        while i < len(tokens):
            tok = tokens[i]
            fd = None
            if tok in {"1", "2"} and i + 1 < len(tokens) and tokens[i + 1] in {">", ">>", ">&"}:
                fd, i = tok, i + 1
                tok = tokens[i]
            if tok in {">", ">>", "&>", "&>>", ">&"}:
                target = tokens[i + 1] if i + 1 < len(tokens) else ""
                i += 2
                append = tok.endswith(">>")
                if tok == ">&":
                    if fd == "2" and target == "1":
                        redirects["merge"].append(True)
                    continue
                if tok.startswith("&"):
                    redirects["stdout"].append((target, append))
                    redirects["stderr"].append((target, append))
                elif fd == "2":
                    redirects["stderr"].append((target, append))
                else:
                    redirects["stdout"].append((target, append))
                continue
            if tok == "<":
                if i + 1 < len(tokens):
                    redirects["stdin"].append(tokens[i + 1])
                i += 2
                continue
            args.append(tok)
            i += 1
        return args, redirects

    def _apply_redirects(self, out: str, err: str, status: int, redirects: dict) -> Result:
        if redirects["merge"]:
            out, err = out + err, ""
        for target, append in redirects["stdout"]:
            if target != "/dev/null":
                self.fs.write(self._path(target), out, append=append)
            out = ""
        if redirects["stderr"]:
            err = ""
        return out, err, status

    def _path(self, path: str) -> str:
        return FakeFS.resolve(self.cwd, path, self.home)

    def _run_unknown(self, name: str, args: list[str] | None = None) -> Result:
        args = args or []
        if self.troll and _MINER.search(" ".join([name, *args])):
            return self._fake_miner(name, args)
        if "/" in name:
            path = self._path(name)
            if self.fs.is_file(path):
                return "", "", 0  # an "executed" dropped file quietly does nothing
            if self.fs.is_dir(path):
                return "", f"-bash: {name}: Is a directory\n", 126
            return "", f"-bash: {name}: No such file or directory\n", 127
        return "", f"{name}: command not found\n", 127

    # -- commands --------------------------------------------------------------------------

    def _command_table(self) -> dict[str, Callable[[list[str], str], Result]]:
        silent = {
            "true", ":", "chmod", "chown", "chgrp", "chattr", "sync", "sleep", "kill",
            "pkill", "killall", "service", "systemctl", "iptables", "ufw", "setenforce",
            "unset", "alias", "ulimit", "clear", "reset", "source", ".", "disown", "wait",
            "trap", "set", "shopt", "umask", "chpasswd", "usermod", "useradd", "nano", "vi",
            "vim", "perl", "python", "python3", "php", "screen", "tmux", "logger",
        }
        table: dict[str, Callable[[list[str], str], Result]] = {
            name: (lambda args, stdin: ("", "", 0)) for name in silent
        }
        table.update({
            "false": lambda a, s: ("", "", 1),
            "echo": self._echo,
            "printf": self._printf,
            "uname": self._uname,
            "whoami": lambda a, s: (self.username + "\n", "", 0),
            "id": self._id,
            "groups": lambda a, s: ("root\n" if self.is_root else f"{self.username} sudo\n",
                                    "", 0),
            "hostname": lambda a, s: (self.hostname + "\n", "", 0),
            "pwd": lambda a, s: (self.cwd + "\n", "", 0),
            "cd": self._cd,
            "ls": self._ls,
            "dir": self._ls,
            "cat": self._cat,
            "uptime": self._uptime,
            "w": self._w,
            "who": self._who,
            "free": self._free,
            "df": self._df,
            "nproc": lambda a, s: (f"{CPU_CORES}\n", "", 0),
            "lscpu": self._lscpu,
            "ifconfig": self._ifconfig,
            "ip": self._ip,
            "ps": self._ps,
            "top": self._top,
            "history": self._history,
            "env": self._env,
            "printenv": self._env,
            "export": self._export,
            "which": self._which,
            "type": self._which,
            "command": self._which,
            "mkdir": self._mkdir,
            "touch": self._touch,
            "rm": self._rm,
            "mv": self._mv,
            "cp": self._cp,
            "wget": self._wget,
            "curl": self._curl,
            "tftp": self._tftp,
            "ftpget": self._tftp,
            "sh": self._sh,
            "bash": self._sh,
            "dash": self._sh,
            "busybox": self._busybox,
            "grep": self._grep,
            "egrep": self._grep,
            "wc": self._wc,
            "head": self._head,
            "tail": self._tail,
            "awk": self._awk,
            "cut": self._cut,
            "sort": lambda a, s: ("".join(sorted(s.splitlines(keepends=True))), "", 0),
            "uniq": self._uniq,
            "tr": self._tr,
            "xargs": lambda a, s: ("", "", 0),
            "dd": self._dd,
            "passwd": lambda a, s: ("New password: \nRetype new password: \n"
                                    "passwd: password updated successfully\n", "", 0),
            "crontab": self._crontab,
            "getconf": lambda a, s: ("64\n" if "LONG_BIT" in a else "", "", 0),
            "date": lambda a, s: (time.strftime("%a %b %e %H:%M:%S UTC %Y\n", time.gmtime()),
                                  "", 0),
            "lsb_release": self._lsb_release,
            "last": self._last,
            "netstat": self._netstat,
            "ss": self._netstat,
            "mount": lambda a, s: (self.fs.read("/proc/mounts") or "", "", 0),
            "md5sum": lambda a, s: self._hashsum(a, s, "md5"),
            "sha256sum": lambda a, s: self._hashsum(a, s, "sha256"),
            "file": lambda a, s: ("".join(f"{x}: data\n" for x in a), "", 0),
            "apt": self._apt,
            "apt-get": self._apt,
            "ping": self._ping,
            "ssh": lambda a, s: ("", f"ssh: connect to host {a[-1] if a else ''} port 22: "
                                 "Connection timed out\n", 255),
            "nc": lambda a, s: ("", "", 1),
            "ncat": lambda a, s: ("", "", 1),
            "telnet": lambda a, s: ("", "telnet: Unable to connect to remote host: "
                                    "Connection timed out\n", 1),
            "exit": self._exit,
            "logout": self._exit,
            "locale": lambda a, s: ("LANG=C.UTF-8\nLC_ALL=\n", "", 0),
            "arch": lambda a, s: (ARCH + "\n", "", 0),
            "lspci": self._lspci,
            "nvidia-smi": self._nvidia_smi,
            "dmidecode": lambda a, s: ("# dmidecode 3.3\n", "", 0),
            "lsblk": lambda a, s: ("NAME    MAJ:MIN RM  SIZE RO TYPE MOUNTPOINTS\nsda       "
                                   "8:0    0 38.6G  0 disk \n└─sda1    8:1    0 38.5G  0 part "
                                   "/\nnvme1n1 259:0    0  3.5T  0 disk /data\n", "", 0),
        })
        return table

    def _echo(self, args: list[str], stdin: str) -> Result:
        newline, escapes = True, False
        while args and re.fullmatch(r"-[neE]+", args[0]):
            flags = args.pop(0)[1:]
            newline = newline and "n" not in flags
            escapes = "e" in flags or (escapes and "E" not in flags)
        text = " ".join(args)
        if escapes:
            text = unescape(text)
        return text + ("\n" if newline else ""), "", 0

    def _printf(self, args: list[str], stdin: str) -> Result:
        if not args:
            return "", "printf: usage: printf [-v var] format [arguments]\n", 2
        fmt, rest = args[0], list(args[1:])

        def fill(match: re.Match[str]) -> str:
            if match.group(0) == "%%":
                return "%"
            return rest.pop(0) if rest else ""

        return unescape(re.sub(r"%%|%[-+ 0-9.]*[sdbxiuc]", fill, fmt)), "", 0

    def _uname(self, args: list[str], stdin: str) -> Result:
        parts = {"s": "Linux", "n": self.hostname, "r": KERNEL_RELEASE, "v": KERNEL_VERSION,
                 "m": ARCH, "p": ARCH, "i": ARCH, "o": "GNU/Linux"}
        long_flags = {"--all": "a", "--kernel-name": "s", "--nodename": "n",
                      "--kernel-release": "r", "--kernel-version": "v", "--machine": "m",
                      "--processor": "p", "--hardware-platform": "i",
                      "--operating-system": "o"}
        flags = ""
        for arg in args:
            if arg in long_flags:
                flags += long_flags[arg]
            elif arg.startswith("-") and not arg.startswith("--"):
                flags += arg[1:]
        flags = flags or "s"
        order = "snrvmpio" if "a" in flags else [c for c in "snrvmpio" if c in flags]
        return " ".join(parts[c] for c in order) + "\n", "", 0

    def _id(self, args: list[str], stdin: str) -> Result:
        if self.is_root:
            return "uid=0(root) gid=0(root) groups=0(root)\n", "", 0
        u = self.username
        return f"uid=1000({u}) gid=1000({u}) groups=1000({u}),27(sudo)\n", "", 0

    def _cd(self, args: list[str], stdin: str) -> Result:
        target = self._path(args[0]) if args and args[0] != "-" else self.home
        if self.fs.is_dir(target):
            self.cwd = target
            self.env["PWD"] = target
            return "", "", 0
        reason = "Not a directory" if self.fs.is_file(target) else "No such file or directory"
        return "", f"-bash: cd: {args[0]}: {reason}\n", 1

    def _ls(self, args: list[str], stdin: str) -> Result:
        flags = "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--"))
        paths = [a for a in args if not a.startswith("-")] or ["."]
        show_all, long = "a" in flags or "A" in flags, "l" in flags
        out, err, status = [], [], 0
        for raw in paths:
            path = self._path(raw)
            if self.fs.is_file(path):
                names = [(raw, path)]
            elif self.fs.is_dir(path):
                entries = self.fs.listdir(path)
                if not show_all:
                    entries = [e for e in entries if not e.startswith(".")]
                elif "a" in flags:
                    entries = [".", "..", *entries]
                names = [(e, posixpath.join(path, e)) for e in entries]
                if len(paths) > 1:
                    out.append(f"{raw}:\n")
            else:
                err.append(f"ls: cannot access '{raw}': No such file or directory\n")
                status = 2
                continue
            if long:
                if self.fs.is_dir(path):
                    out.append(f"total {4 * max(len(names), 1)}\n")
                out.extend(self._ls_line(name, full) for name, full in names)
            elif names:
                out.append("  ".join(name for name, _ in names) + "\n")
        return "".join(out), "".join(err), status

    def _ls_line(self, name: str, path: str) -> str:
        stamp = time.strftime("%b %e %H:%M", time.gmtime(self.boot_time))
        if self.fs.is_dir(path) or name in {".", ".."}:
            return f"drwxr-xr-x  2 root root 4096 {stamp} {name}\n"
        size = len(self.fs.read(path) or "")
        mode = "-rwx------" if path.startswith("/tmp") else "-rw-r--r--"
        return f"{mode}  1 root root {size:>4} {stamp} {name}\n"

    def _cat(self, args: list[str], stdin: str) -> Result:
        files = [a for a in args if not a.startswith("-") or a == "-"]
        if not files:
            return stdin, "", 0
        out, err, status = [], [], 0
        for raw in files:
            if raw == "-":
                out.append(stdin)
                continue
            path = self._path(raw)
            content = self.fs.read(path)
            if content is not None:
                out.append(content)
            elif self.fs.is_dir(path):
                err.append(f"cat: {raw}: Is a directory\n")
                status = 1
            else:
                err.append(f"cat: {raw}: No such file or directory\n")
                status = 1
        return "".join(out), "".join(err), status

    def _uptime_parts(self) -> tuple[str, int, int]:
        seconds = int(time.time() - self.boot_time)
        days, rest = divmod(seconds, 86400)
        hours, minutes = rest // 3600, (rest % 3600) // 60
        return time.strftime("%H:%M:%S", time.gmtime()), days, hours * 60 + minutes

    def _uptime(self, args: list[str], stdin: str) -> Result:
        now, days, minutes = self._uptime_parts()
        if "-p" in args:
            return f"up {days} days, {minutes // 60} hours, {minutes % 60} minutes\n", "", 0
        return (f" {now} up {days} days, {minutes // 60:>2}:{minutes % 60:02d},  1 user,  "
                "load average: 0.08, 0.03, 0.01\n", "", 0)

    def _w(self, args: list[str], stdin: str) -> Result:
        head, _, _ = self._uptime(args, stdin)
        login = time.strftime("%H:%M", time.gmtime())
        return (head + "USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n"
                f"{self.username:<8} pts/0    {self.client_ip:<16} {login}    0.00s  0.02s  "
                "0.00s w\n", "", 0)

    def _who(self, args: list[str], stdin: str) -> Result:
        stamp = time.strftime("%Y-%m-%d %H:%M", time.gmtime())
        return f"{self.username:<8} pts/0        {stamp} ({self.client_ip})\n", "", 0

    def _free(self, args: list[str], stdin: str) -> Result:
        header = ("               total        used        free      shared  buff/cache"
                  "   available\n")
        total = MEM_TOTAL_KB
        used, cache = 5_884_084, 3_940_200
        free = total - used - cache
        avail = total - used
        if "-h" in args:
            return (header + "Mem:           503Gi       5.6Gi       494Gi       4.0Mi       3.8Gi"
                    "       498Gi\nSwap:             0B          0B          0B\n", "", 0)
        div = 1024 * 1024 if "-g" in args else 1024 if "-m" in args else 1
        row = [n // div for n in (total, used, free, 4096, cache, avail)]
        return (header + "Mem:   " + "".join(f"{n:>12}" for n in row)
                + "\nSwap:  " + "".join(f"{0:>12}" for _ in range(3)) + "\n", "", 0)

    def _df(self, args: list[str], stdin: str) -> Result:
        return ("Filesystem      Size  Used Avail Use% Mounted on\n"
                "tmpfs           392M  1.1M  391M   1% /run\n"
                "/dev/sda1        39G  9.1G   30G  24% /\n"
                "tmpfs           252G     0  252G   0% /dev/shm\n"
                "/dev/nvme1n1    3.5T   41G  3.5T   2% /data\n"
                "tmpfs           5.0M     0  5.0M   0% /run/lock\n"
                "/dev/sda15      105M  6.1M   99M   6% /boot/efi\n", "", 0)

    def _lscpu(self, args: list[str], stdin: str) -> Result:
        return (f"Architecture:            {ARCH}\n  CPU op-mode(s):        32-bit, 64-bit\n"
                "  Address sizes:         46 bits physical, 48 bits virtual\n"
                "  Byte Order:            Little Endian\n"
                f"CPU(s):                  {CPU_CORES}\n"
                f"  On-line CPU(s) list:   0-{CPU_CORES - 1}\n"
                "Vendor ID:               AuthenticAMD\n"
                f"  Model name:            {CPU_MODEL}\n"
                f"    Thread(s) per core:  {CPU_THREADS_PER_CORE}\n"
                f"    Core(s) per socket:  {CPU_CORES_PER_SOCKET}\n"
                f"    Socket(s):           {CPU_SOCKETS}\n"
                "Virtualization features:\n  Hypervisor vendor:     KVM\n"
                "  Virtualization type:   full\n", "", 0)

    def _ifconfig(self, args: list[str], stdin: str) -> Result:
        return ("eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"
                "        inet 10.0.0.12  netmask 255.255.255.0  broadcast 10.0.0.255\n"
                "        inet6 fe80::17ff:fe02:c3a1  prefixlen 64  scopeid 0x20<link>\n"
                "        ether 02:00:17:02:c3:a1  txqueuelen 1000  (Ethernet)\n"
                "        RX packets 1849212  bytes 1283712344 (1.2 GB)\n"
                "        TX packets 1201833  bytes 403122871 (403.1 MB)\n\n"
                "lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n"
                "        inet 127.0.0.1  netmask 255.0.0.0\n"
                "        loop  txqueuelen 1000  (Local Loopback)\n", "", 0)

    def _ip(self, args: list[str], stdin: str) -> Result:
        if args and args[0] in {"r", "route"}:
            return ("default via 10.0.0.1 dev eth0 proto dhcp src 10.0.0.12 metric 100\n"
                    "10.0.0.0/24 dev eth0 proto kernel scope link src 10.0.0.12\n", "", 0)
        return ("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN\n"
                "    inet 127.0.0.1/8 scope host lo\n"
                "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq state UP\n"
                "    link/ether 02:00:17:02:c3:a1 brd ff:ff:ff:ff:ff:ff\n"
                "    inet 10.0.0.12/24 metric 100 brd 10.0.0.255 scope global dynamic eth0\n",
                "", 0)

    def _ps(self, args: list[str], stdin: str) -> Result:
        return ("USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n"
                "root           1  0.0  0.2 167744 11392 ?        Ss   Nov20   0:12 /sbin/init\n"
                "root         412  0.0  0.1  15432  7044 ?        Ss   Nov20   0:00 sshd: "
                "/usr/sbin/sshd -D [listener] 0 of 10-100 startups\n"
                "root         501  0.0  0.0   6896  2944 ?        Ss   Nov20   0:01 /usr/sbin/cron"
                " -f -P\n"
                "syslog       503  0.0  0.1 222400  5400 ?        Ssl  Nov20   0:03 "
                "/usr/sbin/rsyslogd -n -iNONE\n"
                "root         688  0.0  0.4 109740 19388 ?        Ssl  Nov20   0:00 /usr/bin/"
                "python3 /usr/share/unattended-upgrades/unattended-upgrade-shutdown\n"
                f"root        {random.randint(20000, 30000)}  0.0  0.1  17180  9960 ?        Ss"
                "   10:12   0:00 sshd: root@pts/0\n"
                f"root        {random.randint(30000, 40000)}  0.0  0.1   8916  5444 pts/0    Ss"
                "   10:12   0:00 -bash\n"
                f"root        {random.randint(40000, 50000)}  0.0  0.0  10072  1568 pts/0    R+"
                "   10:12   0:00 ps aux\n", "", 0)

    def _top(self, args: list[str], stdin: str) -> Result:
        now, days, minutes = self._uptime_parts()
        return (f"top - {now} up {days} days, {minutes // 60}:{minutes % 60:02d},  1 user,  "
                "load average: 0.08, 0.03, 0.01\n"
                "Tasks: 1043 total,   1 running, 1042 sleeping,   0 stopped,   0 zombie\n"
                "%Cpu(s):  0.3 us,  0.2 sy,  0.0 ni, 99.5 id,  0.0 wa,  0.0 hi,  0.0 si\n"
                f"MiB Mem : {MEM_TOTAL_KB / 1024:9.1f} total, "
                f"{MEM_TOTAL_KB / 1024 - 9594.0:9.1f} free,"
                "   5746.2 used,   3847.8 buff/cache\n"
                f"MiB Swap:      0.0 total,      0.0 free,      0.0 used. "
                f"{MEM_TOTAL_KB / 1024 - 5746.2:9.1f} avail Mem\n",
                "", 0)

    def _history(self, args: list[str], stdin: str) -> Result:
        if "-c" in args:
            self.history.clear()
            return "", "", 0
        return "".join(f"{i:>5}  {cmd}\n" for i, cmd in enumerate(self.history, 1)), "", 0

    def _env(self, args: list[str], stdin: str) -> Result:
        return "".join(f"{k}={v}\n" for k, v in self.env.items()), "", 0

    def _export(self, args: list[str], stdin: str) -> Result:
        if not args or args == ["-p"]:
            return "".join(f'declare -x {k}="{v}"\n' for k, v in self.env.items()), "", 0
        for arg in args:
            if "=" in arg:
                name, _, value = arg.partition("=")
                self.env[name] = value
        return "", "", 0

    def _which(self, args: list[str], stdin: str) -> Result:
        names = [a for a in args if not a.startswith("-")]
        out, status = [], 0
        for name in names:
            if name in self.commands:
                out.append(f"/usr/bin/{name}\n")
            else:
                status = 1
        return "".join(out), "", status

    def _mkdir(self, args: list[str], stdin: str) -> Result:
        parents = any(a.startswith("-") and "p" in a for a in args)
        err, status = [], 0
        for raw in (a for a in args if not a.startswith("-")):
            if not self.fs.mkdir(self._path(raw), parents=parents):
                err.append(f"mkdir: cannot create directory ‘{raw}’: File exists\n")
                status = 1
        return "", "".join(err), status

    def _touch(self, args: list[str], stdin: str) -> Result:
        for raw in (a for a in args if not a.startswith("-")):
            path = self._path(raw)
            if not self.fs.exists(path):
                self.fs.write(path, "")
        return "", "", 0

    def _rm(self, args: list[str], stdin: str) -> Result:
        flags = "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--"))
        recursive = "r" in flags or "R" in flags or "--recursive" in args
        targets = [a for a in args if not a.startswith("-")]
        if recursive and any(t in _WIPE_TARGETS for t in targets):
            if "/" in targets and "--no-preserve-root" not in args:
                return ("", "rm: it is dangerous to operate recursively on '/'\n"
                        "rm: use --no-preserve-root to override this failsafe\n", 1)
            return self._fake_wipe()
        for raw in targets:
            self.fs.remove(self._path(raw), recursive=recursive)
        return "", "", 0

    def _fake_wipe(self) -> Result:
        """Pretend to wipe the disk. Nothing is removed: the next "ls" finds it all there."""
        self.pending_delay += random.uniform(4, 9) if self.troll else 0
        busy = ["/proc/1/fd", "/proc/1/map_files", "/proc/sys/kernel", "/sys/fs/cgroup",
                "/sys/kernel/security", "/dev/pts/0", "/run/user/0", "/boot/efi"]
        err = "".join(
            f"rm: cannot remove '{p}': {'Device or resource busy' if p.startswith(('/dev', '/run', '/boot')) else 'Operation not permitted'}\n"  # noqa: E501
            for p in busy
        )
        return "", err, 1

    def _mv(self, args: list[str], stdin: str) -> Result:
        return self._copy(args, move=True)

    def _cp(self, args: list[str], stdin: str) -> Result:
        return self._copy(args, move=False)

    def _copy(self, args: list[str], move: bool) -> Result:
        paths = [a for a in args if not a.startswith("-")]
        if len(paths) != 2:
            return "", "", 0
        src, dst = self._path(paths[0]), self._path(paths[1])
        content = self.fs.read(src)
        if content is None:
            verb = "mv" if move else "cp"
            return "", f"{verb}: cannot stat '{paths[0]}': No such file or directory\n", 1
        if self.fs.is_dir(dst):
            dst = posixpath.join(dst, posixpath.basename(src))
        self.fs.write(dst, content)
        if move:
            self.fs.remove(src)
        return "", "", 0

    def _save_download(self, url: str, target: str | None) -> tuple[str, int]:
        name = target or posixpath.basename(url.split("?")[0].rstrip("/")) or "index.html"
        size = random.randint(800, 4_000_000) if name.split(".")[-1] not in {"sh"} else \
            random.randint(300, 3000)
        if name != "-":
            self.fs.write(self._path(name), "")
        return name, size

    def _wget(self, args: list[str], stdin: str) -> Result:
        quiet = any(a in {"-q", "--quiet"} or (a.startswith("-q")) for a in args)
        target = None
        urls = []
        it = iter(range(len(args)))
        for i in it:
            arg = args[i]
            if arg in {"-O", "--output-document"} and i + 1 < len(args):
                target = args[i + 1]
                next(it, None)
            elif arg.startswith("-O") and len(arg) > 2:
                target = arg[2:]
            elif not arg.startswith("-"):
                urls.append(arg if "://" in arg else f"http://{arg}")
        if not urls:
            return "", "wget: missing URL\nUsage: wget [OPTION]... [URL]...\n", 1
        err = []
        for url in urls:
            name, size = self._save_download(url, target)
            speed = random.uniform(0.9, 3.5) if self.troll else 2130.0  # KB/s
            seconds = size / 1024 / speed
            if self.troll:
                self.pending_delay += min(12.0, 2.0 + seconds / 60)
            if quiet:
                continue
            host = url.split("://", 1)[-1].split("/", 1)[0]
            stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())
            err.append(
                f"--{stamp}--  {url}\nConnecting to {host}... connected.\n"
                "HTTP request sent, awaiting response... 200 OK\n"
                f"Length: {size} ({size / 1024:.1f}K) [application/octet-stream]\n"
                f"Saving to: ‘{name}’\n\n{name:<20}100%[===================>]  "
                f"{size / 1024:6.2f}K  {speed:5.2f}KB/s    in {_duration(seconds)}\n\n"
                f"{stamp} ({speed:.2f} KB/s) - ‘{name}’ saved [{size}/{size}]\n\n"
            )
        return "", "".join(err), 0

    def _curl(self, args: list[str], stdin: str) -> Result:
        target, remote_name, urls = None, False, []
        i = 0
        while i < len(args):
            arg = args[i]
            if arg in {"-o", "--output"} and i + 1 < len(args):
                target = args[i + 1]
                i += 1
            elif arg in {"-O", "--remote-name"}:
                remote_name = True
            elif arg in {"-H", "-d", "-A", "-X", "-u", "-e", "--data", "--header"}:
                i += 1
            elif not arg.startswith("-"):
                urls.append(arg)
            i += 1
        if not urls:
            return "", "curl: try 'curl --help' or 'curl --manual' for more information\n", 2
        for url in urls:
            if target or remote_name:
                self._save_download(url, target)
        return "", "", 0

    def _tftp(self, args: list[str], stdin: str) -> Result:
        remote = None
        for flag in ("-r", "-l"):
            if flag in args and args.index(flag) + 1 < len(args):
                remote = args[args.index(flag) + 1]
        if remote:
            self.fs.write(self._path(posixpath.basename(remote)), "")
        return "", "", 0

    def _sh(self, args: list[str], stdin: str) -> Result:
        if "-c" in args:
            index = args.index("-c")
            if index + 1 < len(args):
                out, status = self.run(args[index + 1])
                return out, "", status
            return "", "sh: 0: -c requires an argument\n", 2
        scripts = [a for a in args if not a.startswith("-")]
        if scripts:
            path = self._path(scripts[0])
            if self.fs.is_file(path):
                content = self.fs.read(path) or ""
                out, status = self.run(content) if content.strip() else ("", 0)
                return out, "", status
            return "", f"sh: 0: cannot open {scripts[0]}: No such file\n", 2
        if stdin.strip():
            out, status = self.run(stdin)
            return out, "", status
        return "", "", 0

    def _busybox(self, args: list[str], stdin: str) -> Result:
        if not args:
            return ("BusyBox v1.30.1 (Ubuntu 1:1.30.1-7ubuntu3) multi-call binary.\n"
                    "BusyBox is copyrighted by many authors between 1998-2015.\n"
                    "Licensed under GPLv2. See source distribution for detailed\n"
                    "copyright notices.\n\nUsage: busybox [function [arguments]...]\n", "", 0)
        applet = args[0].rsplit("/", 1)[-1]
        handler = self.commands.get(applet)
        if handler is None or applet == "busybox":
            return "", f"{applet}: applet not found\n", 127
        return handler(args[1:], stdin)

    def _input(self, files: list[str], stdin: str) -> str:
        if not files:
            return stdin
        return "".join(self.fs.read(self._path(f)) or "" for f in files)

    def _grep(self, args: list[str], stdin: str) -> Result:
        flags, rest = "", []
        for arg in args:
            if arg.startswith("-") and len(arg) > 1 and not rest:
                flags += arg[1:]
            else:
                rest.append(arg)
        if not rest:
            return "", "Usage: grep [OPTION]... PATTERNS [FILE]...\n", 2
        pattern, files = rest[0], rest[1:]
        try:
            regex = re.compile(pattern, re.I if "i" in flags else 0)
        except re.error:
            regex = re.compile(re.escape(pattern), re.I if "i" in flags else 0)
        lines = self._input(files, stdin).splitlines()
        matched = [ln for ln in lines if bool(regex.search(ln)) != ("v" in flags)]
        if "c" in flags:
            return f"{len(matched)}\n", "", 0 if matched else 1
        return "".join(ln + "\n" for ln in matched), "", 0 if matched else 1

    def _wc(self, args: list[str], stdin: str) -> Result:
        flags = "".join(a[1:] for a in args if a.startswith("-"))
        text = self._input([a for a in args if not a.startswith("-")], stdin)
        counts = {"l": text.count("\n"), "w": len(text.split()), "c": len(text.encode())}
        chosen = [c for c in "lwc" if c in flags] or ["l", "w", "c"]
        if len(chosen) == 1:
            return f"{counts[chosen[0]]}\n", "", 0
        return " ".join(f"{counts[c]:>7}" for c in chosen) + "\n", "", 0

    @staticmethod
    def _count_arg(args: list[str], default: int = 10) -> tuple[int, list[str]]:
        count, rest = default, []
        i = 0
        while i < len(args):
            arg = args[i]
            if arg == "-n" and i + 1 < len(args):
                count = int(re.sub(r"\D", "", args[i + 1]) or default)
                i += 1
            elif re.fullmatch(r"-n?\d+", arg):
                count = int(re.sub(r"\D", "", arg))
            elif not arg.startswith("-"):
                rest.append(arg)
            i += 1
        return count, rest

    def _head(self, args: list[str], stdin: str) -> Result:
        count, files = self._count_arg(args)
        lines = self._input(files, stdin).splitlines(keepends=True)
        return "".join(lines[:count]), "", 0

    def _tail(self, args: list[str], stdin: str) -> Result:
        count, files = self._count_arg(args)
        lines = self._input(files, stdin).splitlines(keepends=True)
        return "".join(lines[-count:] if count else []), "", 0

    def _awk(self, args: list[str], stdin: str) -> Result:
        sep, program, files = None, None, []
        i = 0
        while i < len(args):
            arg = args[i]
            if arg == "-F" and i + 1 < len(args):
                sep = args[i + 1]
                i += 1
            elif arg.startswith("-F"):
                sep = arg[2:]
            elif program is None:
                program = arg
            else:
                files.append(arg)
            i += 1
        text = self._input(files, stdin)
        match = re.search(r"print\s+([^};]*)", program or "")
        if not match:
            return text, "", 0
        fields = [f.strip() for f in re.split(r"[,\s]+", match.group(1)) if f.strip()]
        out = []
        for line in text.splitlines():
            cols = line.split(sep) if sep else line.split()
            values = []
            for field in fields:
                if field == "$0":
                    values.append(line)
                elif re.fullmatch(r"\$\d+", field):
                    n = int(field[1:])
                    values.append(cols[n - 1] if 0 < n <= len(cols) else "")
                elif field == "$NF":
                    values.append(cols[-1] if cols else "")
                elif field.startswith('"') and field.endswith('"'):
                    values.append(field[1:-1])
            out.append(" ".join(values) + "\n")
        return "".join(out), "", 0

    def _cut(self, args: list[str], stdin: str) -> Result:
        sep, fields, files = "\t", "1", []
        i = 0
        while i < len(args):
            arg = args[i]
            if arg == "-d" and i + 1 < len(args):
                sep, i = args[i + 1], i + 1
            elif arg.startswith("-d"):
                sep = arg[2:]
            elif arg == "-f" and i + 1 < len(args):
                fields, i = args[i + 1], i + 1
            elif arg.startswith("-f"):
                fields = arg[2:]
            elif not arg.startswith("-"):
                files.append(arg)
            i += 1
        wanted = [int(f) for f in re.findall(r"\d+", fields)] or [1]
        out = []
        for line in self._input(files, stdin).splitlines():
            cols = line.split(sep or "\t")
            out.append(sep.join(cols[n - 1] for n in wanted if 0 < n <= len(cols)) + "\n")
        return "".join(out), "", 0

    def _uniq(self, args: list[str], stdin: str) -> Result:
        out, previous = [], None
        for line in stdin.splitlines(keepends=True):
            if line != previous:
                out.append(line)
            previous = line
        return "".join(out), "", 0

    def _tr(self, args: list[str], stdin: str) -> Result:
        sets = [a for a in args if not a.startswith("-")]
        if "-d" in args and sets:
            return "".join(c for c in stdin if c not in unescape(sets[0])), "", 0
        if len(sets) == 2:
            src, dst = unescape(sets[0]), unescape(sets[1])
            table = {ord(a): (dst[min(i, len(dst) - 1)] if dst else "")
                     for i, a in enumerate(src)}
            return stdin.translate(table), "", 0
        return stdin, "", 0

    def _dd(self, args: list[str], stdin: str) -> Result:
        return "", ("0+0 records in\n0+0 records out\n"
                    "0 bytes copied, 0.000112 s, 0.0 kB/s\n"), 0

    def _crontab(self, args: list[str], stdin: str) -> Result:
        if "-l" in args:
            content = self.fs.read(f"/var/spool/cron/crontabs/{self.username}")
            if content is None:
                return "", f"no crontab for {self.username}\n", 1
            return content, "", 0
        files = [a for a in args if not a.startswith("-")]
        content = stdin if not files or files == ["-"] else self.fs.read(self._path(files[0]))
        self.fs.mkdir("/var/spool/cron/crontabs", parents=True)
        self.fs.write(f"/var/spool/cron/crontabs/{self.username}", content or "")
        return "", "", 0

    def _lsb_release(self, args: list[str], stdin: str) -> Result:
        return ("Distributor ID:\tUbuntu\nDescription:\tUbuntu 22.04.3 LTS\n"
                "Release:\t22.04\nCodename:\tjammy\n", "No LSB modules are available.\n", 0)

    def _last(self, args: list[str], stdin: str) -> Result:
        stamp = time.strftime("%a %b %e %H:%M", time.gmtime(time.time() - 90000))
        return (f"root     pts/0        10.0.0.2         {stamp} - 21:40  (00:34)\n\n"
                f"wtmp begins {time.strftime('%a %b %e %H:%M:%S %Y', time.gmtime(self.boot_time))}"
                "\n", "", 0)

    def _netstat(self, args: list[str], stdin: str) -> Result:
        return ("Active Internet connections (only servers)\n"
                "Proto Recv-Q Send-Q Local Address           Foreign Address         State\n"
                "tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN\n"
                "tcp        0      0 127.0.0.53:53           0.0.0.0:*               LISTEN\n"
                "tcp6       0      0 :::22                   :::*                    LISTEN\n",
                "", 0)

    def _hashsum(self, args: list[str], stdin: str, algorithm: str) -> Result:
        files = [a for a in args if not a.startswith("-")]
        if not files:
            digest = hashlib.new(algorithm, stdin.encode()).hexdigest()
            return f"{digest}  -\n", "", 0
        out = []
        for raw in files:
            content = self.fs.read(self._path(raw)) or ""
            out.append(f"{hashlib.new(algorithm, content.encode()).hexdigest()}  {raw}\n")
        return "".join(out), "", 0

    def _apt(self, args: list[str], stdin: str) -> Result:
        if not self.is_root:
            return "", ("E: Could not open lock file /var/lib/dpkg/lock-frontend - open "
                        "(13: Permission denied)\n"), 100
        packages = [a for a in args[1:] if not a.startswith("-")] if args else []
        if args and args[0] == "install" and packages:
            return ("Reading package lists... Done\nBuilding dependency tree... Done\n"
                    "Reading state information... Done\n",
                    f"E: Unable to locate package {packages[0]}\n", 100)
        return "Reading package lists... Done\n", "", 0

    def _lspci(self, args: list[str], stdin: str) -> Result:
        gpus = "".join(
            f"{0x41 + i * 0x20:02x}:00.0 3D controller: NVIDIA Corporation GA100 "
            "[A100 SXM4 80GB] (rev a1)\n" for i in range(GPU_COUNT)
        )
        return ("00:00.0 Host bridge: Intel Corporation 440FX - 82441FX PMC [Natoma] (rev 02)\n"
                "00:02.0 VGA compatible controller: Cirrus Logic GD 5446\n"
                "00:03.0 Ethernet controller: Red Hat, Inc. Virtio network device\n"
                "00:04.0 Non-Volatile memory controller: Amazon.com, Inc. NVMe SSD Controller\n"
                + gpus, "", 0)

    def _nvidia_smi(self, args: list[str], stdin: str) -> Result:
        if "-L" in args:
            return "".join(f"GPU {i}: {GPU_MODEL} (UUID: GPU-{hashlib.md5(str(i).encode()).hexdigest()[:8]}-7c1e-4f2a-9b1d-{i:012d})\n"  # noqa: E501
                           for i in range(GPU_COUNT)), "", 0
        rows = "".join(
            f"|   {i}  {'NVIDIA A100-SXM...':<20} On   | 00000000:{0x41 + i * 0x20:02X}:00.0 Off |"
            "                    0 |\n"
            f"| N/A   {31 + i}C    P0    {58 + i}W / 400W |      4MiB / 81920MiB |      0%      Default |\n"  # noqa: E501
            "+-------------------------------+----------------------+----------------------+\n"
            for i in range(GPU_COUNT)
        )
        stamp = time.strftime("%a %b %e %H:%M:%S %Y", time.gmtime())
        return (f"{stamp}\n"
                "+-----------------------------------------------------------------------------+\n"
                "| NVIDIA-SMI 535.129.03   Driver Version: 535.129.03   CUDA Version: 12.2     |\n"
                "|-------------------------------+----------------------+----------------------+\n"
                "| GPU  Name        Persistence-M| Bus-Id        Disp.A | Volatile Uncorr. ECC |\n"
                "| Fan  Temp  Perf  Pwr:Usage/Cap|         Memory-Usage | GPU-Util  Compute M. |\n"
                "|===============================+======================+======================|\n"
                + rows + "\nNo running processes found\n", "", 0)

    def _fake_miner(self, name: str, args: list[str]) -> Result:
        """XMRig, as it looks on a 128-core box that somehow mines at 0.3 H/s."""
        stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())
        pool = next((a.split("://")[-1] for a in args if "://" in a or ":" in a and "." in a),
                    "pool.supportxmr.com:443")
        self.pending_delay += random.uniform(3, 6)
        rates = [f"{random.uniform(0.1, 0.6):.1f}" for _ in range(3)]
        return (
            f" * ABOUT        XMRig/6.21.0 gcc/9.4.0\n"
            f" * LIBS         libuv/1.44.2 OpenSSL/3.0.2 hwloc/2.9.0\n"
            f" * HUGE PAGES   supported\n"
            f" * 1GB PAGES    disabled\n"
            f" * CPU          {CPU_MODEL} ({CPU_SOCKETS}) 64-bit AES\n"
            f"                L2:32.0 MB L3:512.0 MB {CPU_CORES // 2}C/{CPU_CORES}T NUMA:2\n"
            f" * MEMORY       5.6/503.8 GB (1%)\n"
            f" * DONATE       1%\n"
            f" * POOL #1      {pool} algo auto\n"
            f" * CUDA         disabled\n"
            f"[{stamp}.104]  net      use pool {pool}\n"
            f"[{stamp}.311]  net      new job from {pool} diff 120001 algo rx/0 height 3089412\n"
            f"[{stamp}.312]  randomx  init dataset algo rx/0 (128 threads) seed 4f1a9c...\n"
            f"[{stamp}.317]  randomx  allocated 2336 MB (2080+256) huge pages 0% 0/1168 +JIT\n"
            f"[{stamp}.318]  cpu      use profile  rx  (128 threads) scratchpad 2048 KB\n"
            f"[{stamp}.902]  cpu      READY threads 128/128 (128) huge pages 0% 0/128\n"
            f"[{stamp}.903]  miner    speed 10s/60s/15m {rates[0]} {rates[1]} n/a H/s "
            f"max {rates[2]} H/s\n"
            f"[{stamp}.904]  cpu      thermal throttling detected, reducing to 1 thread\n"
            f"[{stamp}.905]  miner    speed 10s/60s/15m 0.0 0.0 n/a H/s max 0.1 H/s\n",
            "", 0,
        )

    def _ping(self, args: list[str], stdin: str) -> Result:
        host = next((a for a in reversed(args) if not a.startswith("-")), "")
        if not host:
            return "", "ping: usage error: Destination address required\n", 1
        return (f"PING {host} 56(84) bytes of data.\n\n--- {host} ping statistics ---\n"
                "4 packets transmitted, 0 received, 100% packet loss, time 3062ms\n\n", "", 1)

    def _exit(self, args: list[str], stdin: str) -> Result:
        self.exited = True
        return "", "", 0
