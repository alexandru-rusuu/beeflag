"""A fake bash shell.

Nothing typed here is ever executed. Every command is answered from canned output and the
in-memory :class:`FakeFS`. Downloads are never fetched: ``wget`` prints a plausible
transcript and leaves an empty file behind so the attacker keeps going and shows us the
next steps of the attack.
"""

from __future__ import annotations

import ast
import base64
import fnmatch
import hashlib
import posixpath
import random
import re
import shlex
import time
from collections.abc import Callable

from ..honeytokens import Honeytokens
from .fake_awk import run_awk
from .fake_fs import ARCH, DREAM, KERNEL_RELEASE, KERNEL_VERSION, STEALTH, FakeFS, Machine
from .fake_sed import SedError, run_sed
from .fake_userland import generic, userland

Result = tuple[str, str, int]  # stdout, stderr, exit status

_ESCAPES = re.compile(r"\\(x[0-9a-fA-F]{1,2}|0[0-7]{0,3}|[ntrabefv\\])")
_SIMPLE_ESCAPES = {
    "n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "e": "\x1b", "f": "\f",
    "v": "\v", "\\": "\\",
}
_VAR = re.compile(r"\$\{(#?)(\w+)(?::?-([^}]*))?\}|\$([A-Za-z_]\w*|[0-9]|\?|\$|#|@|\*)")
#: "name() {", "name () {" or "function name {": the start of a shell function
_FUNC_DEF = re.compile(
    r"(?:function\s+([A-Za-z_][\w.:-]*)\s*(?:\(\s*\))?|([A-Za-z_][\w.:-]*)\s*\(\s*\))\s*(.*)",
    re.S)
_ASSIGN_END = re.compile(r"(?:^|[\s;&|(])[A-Za-z_]\w*=$")
_UNQUOTED_SPECIAL = re.compile(r"([\\'\"|&;<>()`$*?\[\]{}])")
_ARITH_OK = re.compile(r"[\d\s+\-*/%()<>=!&|^~?:]*")
_SYMLINKS = {"/bin": "usr/bin", "/sbin": "usr/sbin", "/lib": "usr/lib",
             "/lib32": "usr/lib32", "/lib64": "usr/lib64", "/libx32": "usr/libx32"}


def _arith(expr: str, env: dict[str, str]) -> str:
    """Evaluate a bash $((...)) integer expression without ever running Python code."""
    expr = re.sub(r"\$?\b([A-Za-z_]\w*)\b",
                  lambda m: str(int(env.get(m.group(1), "0") or 0)
                                if (env.get(m.group(1), "0") or "0").lstrip("-").isdigit()
                                else 0), expr)
    if not _ARITH_OK.fullmatch(expr) or len(expr) > 200:
        return "0"
    expr = expr.replace("&&", " and ").replace("||", " or ").replace("/", "//")
    expr = re.sub(r"!(?!=)", " not ", expr)
    try:
        tree = ast.parse(expr.strip() or "0", mode="eval")
        allowed = (ast.Expression, ast.BinOp, ast.UnaryOp, ast.BoolOp, ast.Compare,
                   ast.Constant, ast.operator, ast.unaryop, ast.boolop, ast.cmpop, ast.IfExp)
        if not all(isinstance(n, allowed) for n in ast.walk(tree)):
            return "0"
        for n in ast.walk(tree):
            if isinstance(n, ast.BinOp) and isinstance(n.op, (ast.Pow, ast.LShift)):
                return "0"
        value = eval(compile(tree, "<arith>", "eval"), {"__builtins__": {}}, {})  # noqa: S307
        return str(int(value))
    except Exception:  # noqa: BLE001
        return "0"
_MINER = re.compile(
    r"xmrig|xmr-?stak|minerd|cpuminer|nbminer|t-rex|lolminer|kdevtmpfsi|kinsing|c3pool|"
    r"moneroocean|nicehash|stratum\+(tcp|ssl)|--donate-level|\bminer\b|\.miner|\bmine\b",
    re.I,
)
_STARTED = time.time()
_BUILTINS = {
    "cd", "echo", "printf", "export", "pwd", "history", "exit", "logout", "test", "[", "[[",
    "type", "command", "alias", "unalias", "unset", "set", "source", ".", "true", "false",
    "read", "kill", "ulimit", "umask", "wait", "trap", "shopt", "disown", "jobs", "bg", "fg",
    "hash", "help", "let", "local", "declare", "eval", "exec", "times", ":", "shift",
    "return",
}
_KEYWORDS = {"if", "then", "elif", "else", "fi", "for", "while", "until", "do", "done", "}"}
MAX_LOOP = 200  # iterations per loop, so "while true" cannot hang the session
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


def _closing(text: str, start: int) -> int | None:
    """Index of the ")" matching the "(" at ``text[start]``, honouring quotes; or None."""
    depth, i, quote = 0, start, None
    while i < len(text):
        c = text[i]
        if quote:
            if c == quote:
                quote = None
            elif c == "\\" and quote == '"':
                i += 1
        elif c in "'\"":
            quote = c
        elif c == "\\":
            i += 1
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return None


def _split_unquoted(text: str, separators: tuple[str, ...]) -> list[tuple[str | None, str]]:
    """Split ``text`` on any of ``separators`` outside quotes; keep the separator found."""
    parts: list[tuple[str | None, str]] = []
    buf: list[str] = []
    quote: str | None = None
    op: str | None = None
    depth, backtick = 0, False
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
        elif c == "$" and text.startswith("$(", i):
            depth += 1
            buf.append("$(")
            i += 1
        elif c == ")" and depth:
            depth -= 1
            buf.append(c)
        elif c == "`":
            backtick = not backtick
            buf.append(c)
        elif depth or backtick:
            buf.append(c)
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


def _split_keywords(parts: list[tuple[str | None, str]]) -> list[tuple[str | None, str]]:
    """Peel shell keywords off the front of each segment: "do echo x" -> "do", "echo x"."""
    out: list[tuple[str | None, str]] = []
    for op, text in parts:
        rest = text.strip()
        while True:
            word, _, tail = rest.partition(" ")
            if word in {"then", "do", "else", "{"} and tail.strip():
                out.append((op, word))
                op, rest = None, tail.strip()
                continue
            if word in {"if", "elif", "while", "until"} and tail.strip():
                out.append((op, word))
                op, rest = None, tail.strip()
                break
            if word in {"fi", "done"}:  # "done 2>/dev/null", "done < file": ignore the rest
                rest = word
            break
        out.append((op, rest))
    return out


class _Parse:
    """Turns a chain of segments into nested if/for/while nodes."""

    def __init__(self, parts: list[tuple[str | None, str]]):
        self.parts = _split_keywords(parts)
        self.i = 0

    def word(self) -> str:
        if self.i >= len(self.parts):
            return ""
        return self.parts[self.i][1].split(" ", 1)[0]

    def block(self, stop: set[str]) -> list[tuple[str | None, tuple]]:
        items: list[tuple[str | None, tuple]] = []
        while self.i < len(self.parts) and self.word() not in stop:
            op, text = self.parts[self.i]
            word = self.word()
            if word not in _KEYWORDS and (fn := _FUNC_DEF.fullmatch(text.strip())):
                self.i += 1
                items.append((op, self._function(fn.group(1) or fn.group(2), fn.group(3))))
            elif word == "if":
                self.i += 1
                items.append((op, self._if()))
            elif word in {"while", "until"}:
                self.i += 1
                cond = self.block({"do"})
                body = self._do_body()
                items.append((op, ("while", cond, body, word == "until")))
            elif word == "for":
                self.i += 1
                header = text[3:].strip()
                var, _, words = header.partition(" ")
                words = words.strip()
                words = words[2:].strip() if words.startswith("in") else ""
                items.append((op, ("for", var, words, self._do_body())))
            elif word == "{":
                self.i += 1
                body = self.block({"}"})
                redirects = ""
                if self.word() == "}":
                    redirects = self.parts[self.i][1].strip()[1:].strip()
                    self.i += 1
                items.append((op, ("group", body, redirects)))
            elif word in _KEYWORDS:  # stray keyword: bash says it is a syntax error
                self.i += 1
                items.append((op, ("error", word)))
            else:
                self.i += 1
                items.append((op, ("cmd", text)))
        return items

    def _expect(self, word: str) -> None:
        if self.word() == word:
            self.i += 1

    def _do_body(self) -> list:
        self._expect("do")
        body = self.block({"done"})
        self._expect("done")
        return body

    def _function(self, name: str, rest: str) -> tuple:
        rest = rest.strip()
        if not rest and self.word() == "{":  # the body opens on the next line
            self.i += 1
        elif rest.startswith("{"):
            inner = rest[1:].strip()
            if inner:
                self.parts[self.i:self.i] = _split_keywords([(None, inner)])
        else:
            return ("error", rest.split(" ", 1)[0] if rest else "newline")
        body = self.block({"}"})
        self._expect("}")
        return ("func", name, body)

    def _if(self) -> tuple:
        branches = []
        cond = self.block({"then"})
        self._expect("then")
        body = self.block({"elif", "else", "fi"})
        branches.append((cond, body))
        other: list = []
        while self.word() == "elif":
            self.i += 1
            cond = self.block({"then"})
            self._expect("then")
            branches.append((cond, self.block({"elif", "else", "fi"})))
        if self.word() == "else":
            self.i += 1
            other = self.block({"fi"})
        self._expect("fi")
        return ("if", branches, other)


_KTHREADS = [
    "kthreadd", "rcu_gp", "rcu_par_gp", "slub_flushwq", "netns", "kworker/0:0H-events_highpri",
    "mm_percpu_wq", "rcu_tasks_rude_kthread", "rcu_tasks_trace_kthread", "ksoftirqd/0",
    "rcu_sched", "migration/0", "idle_inject/0", "cpuhp/0", "kdevtmpfs", "inet_frag_wq",
    "kauditd", "khungtaskd", "oom_reaper", "writeback", "kcompactd0", "ksmd", "khugepaged",
    "kintegrityd", "kblockd", "blkcg_punt_bio", "tpm_dev_wq", "ata_sff", "md", "edac-poller",
    "devfreq_wq", "watchdogd", "kworker/u4:1-events_unbound", "kswapd0", "ecryptfs-kthread",
    "kthrotld", "acpi_thermal_pm", "scsi_eh_0", "scsi_tmf_0", "vfio-irqfd-clea", "mld",
    "ipv6_addrconf", "kstrp", "zswap-shrink", "kworker/u5:0", "charger_manager", "jbd2/sda1-8",
    "ext4-rsv-conver", "cryptd", "kworker/0:1H-kblockd", "kworker/1:2-events",
]
_SERVICES = [
    ("root", "/lib/systemd/systemd-journald", 48_000, 15_872, "Ss"),
    ("root", "/lib/systemd/systemd-udevd", 25_000, 6_528, "Ss"),
    ("root", "/sbin/multipathd -d -s", 280_000, 27_200, "SLsl"),
    ("systemd+", "/lib/systemd/systemd-networkd", 16_000, 8_064, "Ss"),
    ("systemd+", "/lib/systemd/systemd-resolved", 25_000, 12_800, "Ss"),
    ("systemd+", "/lib/systemd/systemd-timesyncd", 89_000, 6_656, "Ssl"),
    ("root", "/usr/sbin/cron -f -P", 6_896, 2_944, "Ss"),
    ("message+", "@dbus-daemon --system --address=systemd: --nofork --nopidfile "
     "--systemd-activation --syslog-only", 8_800, 4_992, "Ss"),
    ("root", "/usr/bin/python3 /usr/bin/networkd-dispatcher --run-startup-triggers",
     32_000, 20_224, "Ss"),
    ("syslog", "/usr/sbin/rsyslogd -n -iNONE", 222_400, 5_400, "Ssl"),
    ("root", "/usr/lib/snapd/snapd", 1_456_000, 32_768, "Ssl"),
    ("root", "/lib/systemd/systemd-logind", 15_000, 7_424, "Ss"),
    ("root", "/sbin/agetty -o -p -- \\u --noclear tty1 linux", 6_172, 1_152, "Ss+"),
    ("root", "/sbin/agetty -o -p -- \\u --keep-baud 115200,57600,38400,9600 ttyS0 vt220",
     6_216, 2_048, "Ss+"),
    ("root", "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups", 15_432, 9_044, "Ss"),
    ("root", "/usr/bin/python3 /usr/share/unattended-upgrades/unattended-upgrade-shutdown "
     "--wait-for-signal", 109_740, 21_388, "Ssl"),
    ("root", "/usr/libexec/polkitd --no-debug", 234_000, 7_552, "Ssl"),
    ("root", "nginx: master process /usr/sbin/nginx -g daemon on; master_process on;",
     55_276, 1_588, "Ss"),
    ("www-data", "nginx: worker process", 55_924, 5_524, "S"),
    ("www-data", "nginx: worker process", 55_924, 5_524, "S"),
    ("root", "php-fpm: master process (/etc/php/8.1/fpm/php-fpm.conf)", 205_000, 21_000,
     "Ss"),
    ("www-data", "php-fpm: pool www", 205_480, 10_812, "S"),
    ("www-data", "php-fpm: pool www", 205_480, 10_812, "S"),
    ("mysql", "/usr/sbin/mysqld", 1_757_000, 389_120, "Ssl"),
    ("root", "/usr/lib/policykit-1/polkitd --no-debug", 234_000, 7_200, "Ssl"),
]


def _process_table(shell: FakeShell, rng: random.Random) -> list[dict]:
    """Kernel threads, services and this session: what ps and /proc agree on."""
    boot = time.strftime("%b%d", time.gmtime(shell.boot_time))
    procs = [{"user": "root", "pid": 1, "cmd": "/sbin/init", "vsz": 167_744, "rss": 11_392,
              "stat": "Ss", "tty": "?", "start": boot, "kernel": False}]
    pid = 2
    threads = list(_KTHREADS)
    for cpu in range(1, min(shell.m.cpus, 32)):
        threads[10:10] = [f"cpuhp/{cpu}", f"idle_inject/{cpu}", f"migration/{cpu}",
                          f"ksoftirqd/{cpu}", f"kworker/{cpu}:0H-events_highpri"]
    for name in threads:
        procs.append({"user": "root", "pid": pid, "cmd": f"[{name}]", "vsz": 0, "rss": 0,
                      "stat": "I<" if "kworker" in name or name.endswith("wq") else "S",
                      "tty": "?", "start": boot, "kernel": True})
        pid += rng.randint(1, 3)
    pid += rng.randint(100, 300)
    for user, cmd, vsz, rss, stat in _SERVICES:
        procs.append({"user": user, "pid": pid, "cmd": cmd, "vsz": vsz, "rss": rss,
                      "stat": stat, "tty": "tty1" if "tty1" in cmd else "ttyS0"
                      if "ttyS0" in cmd else "?", "start": boot, "kernel": False})
        pid += rng.randint(2, 60)
    now = time.strftime("%H:%M", time.gmtime())
    base = random.randint(20_000, 60_000)
    shell.session_pid = base + 3
    procs += [
        {"user": "root", "pid": base, "cmd": f"sshd: {shell.username} [priv]", "vsz": 17_180,
         "rss": 10_960, "stat": "Ss", "tty": "?", "start": now, "kernel": False},
        {"user": shell.username, "pid": base + 2, "cmd": f"sshd: {shell.username}@pts/0",
         "vsz": 17_312, "rss": 6_980, "stat": "S", "tty": "?", "start": now, "kernel": False},
        {"user": shell.username, "pid": base + 3, "cmd": "-bash", "vsz": 8_916, "rss": 5_444,
         "stat": "Ss", "tty": "pts/0", "start": now, "kernel": False},
    ]
    return procs


def _hex_addr(ip: str, port: int) -> str:
    parts = [int(p) for p in ip.split(".")] if ip.count(".") == 3 else [0, 0, 0, 0]
    return "".join(f"{p:02X}" for p in reversed(parts)) + f":{port:04X}"


def _raw(text: str) -> bytes:
    """The bytes behind a fake file: uploads are stored as latin-1, our own text as UTF-8."""
    return text.encode("latin-1") if all(ord(ch) < 256 for ch in text) else text.encode()


class FakeShell:
    """Answers shell commands for one SSH session."""

    MAX_DEPTH = 4

    def __init__(self, hostname: str = "srv-prod-01", username: str = "root",
                 client_ip: str = "10.0.0.2", *, honeytokens: Honeytokens | None = None,
                 troll: bool = False, fs: FakeFS | None = None,
                 machine: Machine | None = None):
        self.hostname = hostname
        self.username = username
        self.client_ip = client_ip
        self.home = "/root" if username == "root" else f"/home/{username}"
        self.troll = troll
        self.m: Machine = machine or (DREAM if troll else STEALTH)
        #: ``fs`` lets an attacker who comes back find the files they left last time
        self.fs = fs if fs is not None else FakeFS(hostname, username, honeytokens, self.m)
        #: whether stdout is a terminal (ls prints one name per line into a pipe)
        self._tty = True
        self._last_stage = True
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
        # the same host must report the same uptime on every visit
        seed = random.Random(f"{hostname}:boot")
        self.boot_time = _STARTED - seed.randint(20, 60) * 86400 - seed.randint(0, 86400)
        self.last_login = time.time() - seed.randint(3600, 400000)
        self.session_pid = 0
        self.processes = _process_table(self, seed)
        self._register_proc()
        #: $$ of the shell running right now; "sh -c" gets a fresh one
        self.pid = self.session_pid
        self._next_pid = self.session_pid + 40
        #: $0 and $1.. ("set --", "sh -c cmd a b", function arguments)
        self.arg0 = "-bash"
        self.positional: list[str] = []
        self.functions: dict[str, list] = {}
        self._calls = 0
        #: exit status given to "return", until the function call unwinds
        self._returning: int | None = None
        self._depth = 0
        self._steps = 0
        #: stdin of an exec request ("cat > x" with a file piped in), used once
        self.pending_stdin: str | None = None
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
        last = time.strftime("%a %b %e %H:%M:%S %Y", time.gmtime(self.last_login))
        mem = 2 if self.troll else 23
        return (
            f"Welcome to Ubuntu 22.04.3 LTS (GNU/Linux {KERNEL_RELEASE} {ARCH})\n\n"
            " * Documentation:  https://help.ubuntu.com\n"
            " * Management:     https://landscape.canonical.com\n"
            " * Support:        https://ubuntu.com/pro\n\n"
            f"  System information as of {now}\n\n"
            f"  System load:  0.08               Processes:             "
            f"{len(self.processes)}\n"
            "  Usage of /:   23.4% of 38.58GB   Users logged in:       0\n"
            f"  Memory usage: {mem}%                IPv4 address for eth0: 10.0.0.12\n"
            "  Swap usage:   0%\n\n"
            "Expanded Security Maintenance for Applications is not enabled.\n\n"
            "14 updates can be applied immediately.\n"
            "To see these additional updates run: apt list --upgradable\n\n"
            "Enable ESM Apps to receive additional future security updates.\n"
            "See https://ubuntu.com/esm or run: sudo pro status\n\n\n"
            f"Last login: {last} from 10.0.0.2\n"
        )

    def save_history(self) -> None:
        """Like bash on logout: append this session's commands to ~/.bash_history."""
        if self.history:
            self.fs.write(f"{self.home}/.bash_history",
                          "".join(f"{c}\n" for c in self.history), append=True)

    def _register_proc(self) -> None:
        """Fill /proc so it agrees with ps, uptime and the network."""
        fs = self.fs
        # a returning visitor's FS still holds the last session's pids: start clean
        stale = re.compile(r"/proc/\d+(/|$)")
        fs.dirs = {d for d in fs.dirs if not stale.match(d)}
        fs.dynamic = {k: v for k, v in fs.dynamic.items() if not stale.match(k)}
        for proc in self.processes:
            pid = proc["pid"]
            fs.dirs.add(f"/proc/{pid}")
            cmd = proc["cmd"]
            name = cmd.strip("[]").split()[0].rsplit("/", 1)[-1].rstrip(":").lstrip("-")
            fs.dynamic[f"/proc/{pid}/cmdline"] = (
                lambda c=cmd: "" if c.startswith("[") else c.replace(" ", "\0") + "\0")
            fs.dynamic[f"/proc/{pid}/comm"] = lambda n=name: n[:15] + "\n"
            fs.dynamic[f"/proc/{pid}/status"] = (
                lambda n=name, p=pid, u=proc["user"]: f"Name:\t{n[:15]}\nState:\tS (sleeping)\n"
                f"Pid:\t{p}\nPPid:\t{1 if p > 2 else 0}\nUid:\t"
                f"{0 if u == 'root' else 1000}\nThreads:\t1\n")
        fs.dirs.add("/proc/self")
        for name in ("cmdline", "comm", "status"):
            fs.dynamic[f"/proc/self/{name}"] = fs.dynamic[f"/proc/{self.session_pid}/{name}"]
        fs.dynamic.update({
            "/proc/uptime": self._proc_uptime,
            "/proc/loadavg": lambda: f"0.08 0.03 0.01 1/{len(self.processes)} "
                                     f"{self.session_pid + 40}\n",
            "/proc/net/tcp": self._proc_net_tcp,
            "/proc/net/dev": self._proc_net_dev,
            "/proc/stat": self._proc_stat,
        })

    def _proc_uptime(self) -> str:
        up = time.time() - self.boot_time
        return f"{up:.2f} {up * self.m.cpus * 0.97:.2f}\n"

    def _proc_stat(self) -> str:
        up = int(time.time() - self.boot_time)
        return (f"cpu  {up * 3} 0 {up} {up * 97} 0 0 0 0 0 0\nbtime {int(self.boot_time)}\n"
                f"processes {self.session_pid + 40}\n")

    def _proc_net_tcp(self) -> str:
        head = ("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt"
                "   uid  timeout inode\n")
        rows = [("0.0.0.0", 22, "0.0.0.0", 0, "0A"), ("127.0.0.53", 53, "0.0.0.0", 0, "0A"),
                ("0.0.0.0", 80, "0.0.0.0", 0, "0A"), ("127.0.0.1", 3306, "0.0.0.0", 0, "0A"),
                ("10.0.0.12", 22, self.client_ip, 51234, "01"),
                ("10.0.0.12", 46018, "169.254.169.254", 80, "06")]
        return head + "".join(
            f"{i:>4}: {_hex_addr(a, ap)} {_hex_addr(b, bp)} {st} 00000000:00000000 "
            f"00:00000000 00000000     0        0 {18741 + i * 113} 1 0000000000000000 100 0 0"
            " 10 0\n" for i, (a, ap, b, bp, st) in enumerate(rows))

    def _proc_net_dev(self) -> str:
        up = int(time.time() - self.boot_time)
        return ("Inter-|   Receive                                                |  Transmit\n"
                " face |bytes    packets errs drop fifo frame compressed multicast|bytes    "
                "packets errs drop fifo colls carrier compressed\n"
                f"    lo: {up * 41:>8} {up // 9:>7}    0    0    0     0          0         0 "
                f"{up * 41:>8} {up // 9:>7}    0    0    0     0       0          0\n"
                f"  eth0: {up * 7313:>8} {up * 3:>7}    0    0    0     0          0         0 "
                f"{up * 2287:>8} {up * 2:>7}    0    0    0     0       0          0\n")

    def run(self, line: str) -> tuple[str, int]:
        """Run one command line; return what the terminal shows and the exit status."""
        if self._depth == 0 and line.strip():
            self.history.append(line)
        self._depth += 1
        try:
            if self._depth > self.MAX_DEPTH + 2:
                return "", 0
            self._steps = 0 if self._depth == 1 else self._steps
            return self._exec(_Parse(split_chain(line)).block(set()))
        finally:
            self._depth -= 1

    def _exec(self, items: list) -> tuple[str, int]:
        output: list[str] = []
        status = self.last_status
        for op, node in items:
            if self._stopped():
                break
            if (op == "&&" and status != 0) or (op == "||" and status == 0):
                continue
            out, status = self._exec_node(node)
            self.last_status = status
            output.append(out)
        return "".join(output), status

    def _stopped(self) -> bool:
        return self.exited or self._returning is not None

    def _exec_node(self, node: tuple) -> tuple[str, int]:
        self._steps += 1
        if self._steps > MAX_LOOP * 5:
            return "", 1
        kind = node[0]
        if kind == "cmd":
            return self._run_pipeline(self._substitute(node[1]))
        if kind == "if":
            for cond, body in node[1]:
                out, status = self._exec(cond)
                if status == 0:
                    more, status = self._exec(body)
                    return out + more, status
                if self._stopped():
                    return out, status
            if node[2]:
                return self._exec(node[2])
            return "", 0
        if kind == "for":
            _, var, words, body = node
            output, status = [], 0
            for word in tokenize(self._substitute(words))[:MAX_LOOP]:
                self.env[var] = word
                out, status = self._exec(body)
                output.append(out)
                if self._stopped():
                    break
            return "".join(output), status
        if kind == "while":
            _, cond, body, until = node
            output, status = [], 0
            for _ in range(MAX_LOOP):
                out, cstatus = self._exec(cond)
                output.append(out)
                if (cstatus == 0) == until or self._stopped():
                    break
                out, status = self._exec(body)
                output.append(out)
            return "".join(output), status
        if kind == "group":
            out, status = self._exec(node[1])
            if node[2]:
                _, redirects = self._parse_redirects(tokenize(self._substitute(node[2])))
                out, err, _ = self._apply_redirects(out, "", status, redirects)
                out = err + out
            return out, status
        if kind == "func":
            self.functions[node[1]] = node[2]
            return "", 0
        return f"-bash: syntax error near unexpected token `{node[1]}'\n", 2

    def _call(self, name: str, args: list[str]) -> tuple[str, int]:
        """Run a shell function with its own $1.. ; "return" ends it early."""
        if self._calls >= self.MAX_DEPTH * 4:  # "f() { f; }; f" must not hang the sensor
            return f"-bash: {name}: maximum function nesting level exceeded (16)\n", 1
        saved = self.positional
        self.positional = list(args)
        self._calls += 1
        try:
            out, status = self._exec(self.functions[name])
        finally:
            self._calls -= 1
            self.positional = saved
        if self._returning is not None:
            status, self._returning = self._returning, None
        return out, status

    def _subshell(self, script: str, arg0: str, args: list[str]) -> tuple[str, int]:
        """A child shell ("sh -c", "bash script"): its own $$, $0, $@, functions and exit."""
        saved = (self.pid, self.arg0, self.positional, self.functions, self.exited)
        self._next_pid += random.randint(1, 4)
        self.pid = self._next_pid
        self.arg0, self.positional = arg0, list(args)
        self.functions = dict(self.functions)
        self.exited = False
        try:
            return self.run(script)
        finally:
            self.pid, self.arg0, self.positional, self.functions, self.exited = saved

    # -- parsing ---------------------------------------------------------------------------

    def _substitute(self, line: str) -> str:
        """Expand $(...), `...`, $((...)), variables and ~ the way bash would."""
        if self._depth > self.MAX_DEPTH:
            return line
        out: list[str] = []
        i, n, dq = 0, len(line), False

        def insert(value: str) -> None:
            if dq:
                out.append(value.replace("\\", "\\\\").replace('"', '\\"'))
            elif _ASSIGN_END.search("".join(out[-64:])):
                out.append(shlex.quote(value))
            else:  # unquoted: word splitting, nothing in it is shell syntax any more
                out.append(_UNQUOTED_SPECIAL.sub(r"\\\1", " ".join(value.split())))

        while i < n:
            c = line[i]
            if c == "'" and not dq:
                end = line.find("'", i + 1)
                end = n - 1 if end == -1 else end
                out.append(line[i:end + 1])
                i = end + 1
            elif c == "\\" and i + 1 < n:
                out.append(line[i:i + 2])
                i += 2
            elif c == '"':
                dq = not dq
                out.append(c)
                i += 1
            elif line.startswith("$((", i):
                inner = _closing(line, i + 2)
                outer = _closing(line, i + 1)
                if inner is not None and outer == inner + 1:
                    out.append(_arith(self._substitute(line[i + 3:inner]), self.env))
                    i = outer + 1
                else:
                    i = self._command_subst(line, i, outer, insert, out)
            elif line.startswith("$(", i):
                i = self._command_subst(line, i, _closing(line, i + 1), insert, out)
            elif c == "`":
                end = line.find("`", i + 1)
                if end == -1:
                    out.append(line[i:])
                    break
                insert(self.run(line[i + 1:end])[0].rstrip("\n"))
                i = end + 1
            elif c == "$" and (match := _VAR.match(line, i)):
                insert(self._variable(match))
                i = match.end()
            elif (c == "~" and not dq and (i == 0 or line[i - 1] in " \t=:")
                  and (i + 1 == n or line[i + 1] in "/ \t;|&)")):
                out.append(self.home)
                i += 1
            else:
                out.append(c)
                i += 1
        return "".join(out)

    def _command_subst(self, line: str, i: int, end: int | None,
                       insert: Callable[[str], None], out: list[str]) -> int:
        if end is None:  # unbalanced: leave it as typed
            out.append(line[i:])
            return len(line)
        insert(self.run(line[i + 2:end])[0].rstrip("\n"))
        return end + 1

    def _variable(self, match: re.Match[str]) -> str:
        length, name, default, plain = match.groups()
        name = name or plain
        if name == "?":
            return str(self.last_status)
        if name == "$":
            return str(self.pid)
        if name == "#":
            return str(len(self.positional))
        if name in {"@", "*"}:
            return " ".join(self.positional)
        if name.isdigit():
            index = int(name)
            value = self.arg0 if index == 0 else (
                self.positional[index - 1] if index <= len(self.positional) else "")
        else:
            value = self.env.get(name, "")
        if length:
            return str(len(value))
        if not value and default is not None:
            return self._substitute(default)
        return value

    def _run_pipeline(self, segment: str) -> tuple[str, int]:
        # data the client piped into "ssh host 'cat > x'" goes to the first command reading it
        stdin, self.pending_stdin = self.pending_stdin or "", None
        errors, status = [], 0
        stages = split_pipeline(segment)
        for index, stage in enumerate(stages):
            self._last_stage = index == len(stages) - 1
            stdin, err, status = self._run_simple(stage, stdin)
            errors.append(err)
        self._last_stage = True
        return "".join(errors) + stdin, status

    def _run_simple(self, stage: str, stdin: str) -> Result:
        tokens = tokenize(stage.strip())
        if not tokens or tokens[0].startswith("#"):
            return "", "", 0
        args, redirects = self._parse_redirects(tokens)
        self._tty = self._last_stage and not redirects["stdout"] and self._depth <= 1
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
        if redirects["net"]:
            target = redirects["net"][0]
            return "", ("-bash: connect: Connection refused\n"
                        f"-bash: {target}: Connection refused\n"), 1
        if not args:
            return "", "", 0

        name = args[0]
        if name in self.functions:
            out, status = self._call(name, args[1:])
            return self._apply_redirects(out, "", status, redirects)
        program = name.rsplit("/", 1)[-1]
        handler = self.commands.get(program)
        if handler is not None and program not in _BUILTINS and self._where(name) is None:
            handler = None  # e.g. busybox or tftp: not on a stock Ubuntu server
        if handler is None and self._where(name) is not None:
            out, err, status = generic(self, program, args[1:], stdin)
        elif handler is None:
            out, err, status = self._run_unknown(name, args[1:])
        else:
            try:
                out, err, status = handler(args[1:], stdin)
            except Exception:
                out, err, status = "", f"-bash: {program}: Segmentation fault\n", 139
        return self._apply_redirects(out, err, status, redirects)

    def _parse_redirects(self, tokens: list[str]) -> tuple[list[str], dict[str, list]]:
        args: list[str] = []
        redirects: dict[str, list] = {"stdout": [], "stderr": [], "stdin": [], "merge": [],
                                      "net": []}
        i = 0
        while i < len(tokens):
            tok = tokens[i]
            fd = None
            if tok.isdigit() and i + 1 < len(tokens) and tokens[i + 1] in {
                    ">", ">>", ">&", "<", "<>", "<&"}:
                fd, i = tok, i + 1
                tok = tokens[i]
            if fd not in {None, "0", "1", "2"} or tok in {"<>", "<&"}:
                target = tokens[i + 1] if i + 1 < len(tokens) else ""
                i += 2
                if target.startswith(("/dev/tcp/", "/dev/udp/")):
                    redirects["net"].append(target)
                continue
            if tok in {">", ">>", "&>", "&>>", ">&"}:
                target = tokens[i + 1] if i + 1 < len(tokens) else ""
                i += 2
                append = tok.endswith(">>")
                if tok == ">&":
                    if fd == "2" and target == "1":
                        redirects["merge"].append(True)
                    elif target.isdigit() and target not in {"1", "2"}:
                        redirects["stdout"].append(("/dev/null", False))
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
            "pkill", "killall", "service", "systemctl", "ufw", "setenforce",
            "unset", "alias", "ulimit", "clear", "reset", "source", ".", "disown", "wait",
            "trap", "set", "shopt", "umask", "chpasswd", "usermod", "useradd", "nano", "vi",
            "vim", "perl", "python", "python3", "php", "screen", "tmux", "logger",
        }
        table: dict[str, Callable[[list[str], str], Result]] = {
            name: (lambda args, stdin: ("", "", 0)) for name in silent
        }
        table.update({
            "false": lambda a, s: ("", "", 1),
            "set": self._set,
            "shift": self._shift,
            "return": self._return,
            "local": self._local,
            "declare": self._local,
            "unset": self._unset,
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
            "nproc": lambda a, s: (f"{self.m.cpus}\n", "", 0),
            "find": self._find,
            "test": self._test,
            "[": self._test,
            "[[": self._test,
            "stat": self._stat,
            "readlink": lambda a, s: ("/usr/bin/bash\n" if a and "exe" in a[-1] else "", "",
                                      0 if a and "exe" in a[-1] else 1),
            "sha1sum": lambda a, s: self._hashsum(a, s, "sha1"),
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
            "type": lambda a, s: self._which(a, s, "type"),
            "command": lambda a, s: self._which(a, s, "command"),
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
            "bash": lambda a, s: self._sh(a, s, "bash"),
            "dash": self._sh,
            "busybox": self._busybox,
            "grep": self._grep,
            "egrep": self._grep,
            "wc": self._wc,
            "head": self._head,
            "tail": self._tail,
            "awk": self._awk,
            "sed": self._sed,
            "base64": self._base64,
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
                                   "8:0    0 38.6G  0 disk \n├─sda1    8:1    0 38.5G  0 part "
                                   "/\n└─sda15   8:15   0  105M  0 part /boot/efi\n"
                                   + ("nvme1n1 259:0    0  3.5T  0 disk /data\n"
                                      if self.m.data_disk else ""), "", 0),
        })
        for name, handler in userland(self).items():
            table.setdefault(name, handler)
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
        u, uid = self.username, "1000"
        for line in (self.fs.read("/etc/passwd") or "").splitlines():  # agree with passwd
            fields = line.split(":")
            if fields[0] == u and len(fields) > 2:
                uid = fields[2]
        return f"uid={uid}({u}) gid={uid}({u}) groups={uid}({u}),27(sudo)\n", "", 0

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
            link = _SYMLINKS.get(posixpath.normpath(posixpath.join(self.cwd, raw)))
            if link and (long or "d" in flags) and not raw.endswith("/"):
                names = [(raw, path)]
                out.append(self._ls_line(raw, path, link) if long else raw + "\n")
                continue
            if self.fs.is_file(path) or "d" in flags:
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
                if self.fs.is_dir(path) and "d" not in flags:
                    out.append(f"total {4 * max(len(names), 1)}\n")
                out.extend(self._ls_line(name, full, _SYMLINKS.get(full))
                           for name, full in names)
            elif names:
                joiner = "  " if self._tty and "1" not in flags else "\n"
                out.append(joiner.join(name for name, _ in names) + "\n")
        return "".join(out), "".join(err), status

    def _ls_line(self, name: str, path: str, link: str | None = None) -> str:
        stamp = time.strftime("%b %e %H:%M", time.gmtime(self.boot_time))
        if link:
            return f"lrwxrwxrwx  1 root root {len(link):>4} {stamp} {name} -> {link}\n"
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
        if "-p" in args or "--pretty" in args:  # procps: "up 8 weeks, 2 days, 1 hour, 7 minutes"
            parts = []
            for value, unit in ((days // 7, "week"), (days % 7, "day"), (minutes // 60, "hour"),
                                (minutes % 60, "minute")):
                if value:
                    parts.append(f"{value} {unit}{'' if value == 1 else 's'}")
            return "up " + (", ".join(parts) or "0 minutes") + "\n", "", 0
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

    def _mem(self) -> tuple[int, int, int, int, int]:
        """total, used, free, cache, available in KiB, consistent with /proc/meminfo."""
        total = self.m.mem_kb
        used = min(total // 4, 1_884_084) if not self.troll else 5_884_084
        cache = min(total // 5, 3_940_200)
        return total, used, total - used - cache, cache, total - used

    @staticmethod
    def _human(kib: int) -> str:
        for unit, size in (("Ti", 1024 ** 3), ("Gi", 1024 ** 2), ("Mi", 1024)):
            if kib >= size:
                value = kib / size
                return f"{value:.1f}{unit}" if value < 10 else f"{value:.0f}{unit}"
        return f"{kib}Ki"

    def _free(self, args: list[str], stdin: str) -> Result:
        header = ("               total        used        free      shared  buff/cache"
                  "   available\n")
        total, used, free, cache, avail = self._mem()
        if "-h" in args:
            row = [self._human(n) for n in (total, used, free, 4096, cache, avail)]
            return (header + "Mem:   " + "".join(f"{n:>12}" for n in row)
                    + "\nSwap:             0B          0B          0B\n", "", 0)
        div = 1024 * 1024 if "-g" in args else 1024 if "-m" in args else 1
        row = [n // div for n in (total, used, free, 4096, cache, avail)]
        return (header + "Mem:   " + "".join(f"{n:>12}" for n in row)
                + "\nSwap:  " + "".join(f"{0:>12}" for _ in range(3)) + "\n", "", 0)

    def _df(self, args: list[str], stdin: str) -> Result:
        shm = self._human(self.m.mem_kb // 2).replace("i", "")
        return ("Filesystem      Size  Used Avail Use% Mounted on\n"
                "tmpfs           392M  1.1M  391M   1% /run\n"
                "/dev/sda1        39G  9.1G   30G  24% /\n"
                f"tmpfs          {shm:>5}     0 {shm:>5}   0% /dev/shm\n"
                + ("/dev/nvme1n1    3.5T   41G  3.5T   2% /data\n" if self.m.data_disk else "")
                + "tmpfs           5.0M     0  5.0M   0% /run/lock\n"
                "/dev/sda15      105M  6.1M   99M   6% /boot/efi\n"
                "tmpfs           392M  4.0K  392M   1% /run/user/0\n", "", 0)

    def _lscpu(self, args: list[str], stdin: str) -> Result:
        m = self.m
        return (f"Architecture:            {ARCH}\n  CPU op-mode(s):        32-bit, 64-bit\n"
                "  Address sizes:         46 bits physical, 48 bits virtual\n"
                "  Byte Order:            Little Endian\n"
                f"CPU(s):                  {m.cpus}\n"
                f"  On-line CPU(s) list:   0-{m.cpus - 1}\n"
                f"Vendor ID:               {m.vendor}\n"
                f"  Model name:            {m.cpu_model}\n"
                f"    Thread(s) per core:  {m.threads_per_core}\n"
                f"    Core(s) per socket:  {m.cores_per_socket}\n"
                f"    Socket(s):           {m.sockets}\n"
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
        flags = "".join(a.lstrip("-") for a in args)
        me = {"pid": random.randint(self.session_pid + 30, self.session_pid + 900),
              "user": self.username, "cmd": "ps " + " ".join(args), "vsz": 10_072, "rss": 1_568,
              "stat": "R+", "tty": "pts/0", "start": time.strftime("%H:%M", time.gmtime()),
              "kernel": False}
        procs = [*self.processes, me]
        if not ({"a", "e", "x", "A"} & set(flags)):  # plain "ps": this terminal only
            mine = [p for p in procs if p["tty"] == "pts/0"]
            return ("    PID TTY          TIME CMD\n" + "".join(
                f"{p['pid']:>7} pts/0    00:00:00 {p['cmd'].split()[0].lstrip('-')}\n"
                for p in mine), "", 0)
        if "f" in flags or ("e" in flags and "u" not in flags and "x" not in flags):
            return ("UID          PID    PPID  C STIME TTY          TIME CMD\n" + "".join(
                f"{p['user']:<8} {p['pid']:>7} "
                f"{(0 if p['pid'] == 1 else 2 if p['kernel'] else 1):>7}"
                f"  0 {p['start']:<5} {p['tty']:<8} 00:00:00 {p['cmd']}\n" for p in procs),
                "", 0)
        total = self.m.mem_kb
        return ("USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n"
                + "".join(
                    f"{p['user']:<8} {p['pid']:>7}  0.0 {100 * p['rss'] / total:4.1f} "
                    f"{p['vsz']:>6} {p['rss']:>5} {p['tty']:<8} {p['stat']:<4} "
                    f"{p['start']:<5}   0:00 {p['cmd']}\n" for p in procs), "", 0)

    def _top(self, args: list[str], stdin: str) -> Result:
        now, days, minutes = self._uptime_parts()
        total, used, free, cache, avail = self._mem()
        n = len(self.processes) + 1
        return (f"top - {now} up {days} days, {minutes // 60}:{minutes % 60:02d},  1 user,  "
                "load average: 0.08, 0.03, 0.01\n"
                f"Tasks: {n} total,   1 running, {n - 1} sleeping,   0 stopped,   0 zombie\n"
                "%Cpu(s):  0.3 us,  0.2 sy,  0.0 ni, 99.5 id,  0.0 wa,  0.0 hi,  0.0 si\n"
                f"MiB Mem : {total / 1024:9.1f} total, {free / 1024:9.1f} free, "
                f"{used / 1024:9.1f} used, {cache / 1024:9.1f} buff/cache\n"
                f"MiB Swap:      0.0 total,      0.0 free,      0.0 used. "
                f"{avail / 1024:9.1f} avail Mem\n", "", 0)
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

    def _where(self, name: str) -> str | None:
        """The path a command would run from, or None when it is not installed."""
        if "/" in name:
            if self.fs.is_file(self._path(name)):
                return name
            base = name.rsplit("/", 1)[-1]
            return name if self.troll and base in self.commands else None
        for directory in ("/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin"):
            if self.fs.is_file(f"{directory}/{name}"):
                return f"{directory}/{name}"
        if self.troll and name in self.commands and name not in _BUILTINS:
            return f"/usr/bin/{name}"
        return None

    def _which(self, args: list[str], stdin: str, style: str = "which") -> Result:
        names = [a for a in args if not a.startswith("-")]
        out, status = [], 0
        for name in names:
            path = self._where(name)
            if style == "type":
                if name in self.functions:
                    out.append(f"{name} is a function\n")
                elif name in _BUILTINS:
                    out.append(f"{name} is a shell builtin\n")
                elif path:
                    out.append(f"{name} is {path}\n")
                else:
                    status = 1
                    out.append(f"-bash: type: {name}: not found\n")
            elif name in _BUILTINS and style == "command":
                out.append(f"{name}\n")
            elif path:
                out.append(f"{path}\n")
            else:
                status = 1
        return "".join(out), "", status

    def _test(self, args: list[str], stdin: str) -> Result:
        if args and args[-1] in {"]", "]]"}:
            args = args[:-1]
        return "", "", 0 if self._test_expr(list(args)) else 1

    def _test_expr(self, args: list[str]) -> bool:
        for joiner in ("-o", "||", "-a", "&&"):
            if joiner in args:
                i = args.index(joiner)
                left, right = self._test_expr(args[:i]), self._test_expr(args[i + 1:])
                return (left or right) if joiner in {"-o", "||"} else (left and right)
        if args and args[0] == "!":
            return not self._test_expr(args[1:])
        if not args:
            return False
        if len(args) == 1:
            return args[0] != ""
        if len(args) == 2:
            op, value = args
            path = self._path(value) if value else ""
            checks = {
                "-z": lambda: value == "", "-n": lambda: value != "",
                "-e": lambda: self.fs.exists(path), "-a": lambda: self.fs.exists(path),
                "-f": lambda: self.fs.is_file(path), "-d": lambda: self.fs.is_dir(path),
                "-s": lambda: bool(self.fs.read(path)) or self.fs.is_dir(path),
                "-r": lambda: self.fs.exists(path), "-w": lambda: self.fs.exists(path)
                and (self.is_root or path.startswith(("/tmp", self.home))),
                "-x": lambda: self.fs.is_dir(path) or path.startswith(
                    ("/usr/bin", "/usr/sbin", "/bin", "/sbin")) or path in self.fs.modes,
                "-L": lambda: value in {"/bin", "/sbin", "/lib", "/lib64"},
                "-h": lambda: value in {"/bin", "/sbin", "/lib", "/lib64"},
            }
            return checks.get(op, lambda: False)()
        a, op, b = args[0], args[1], args[2]
        if op in {"=", "=="}:
            return a == b
        if op == "!=":
            return a != b
        try:
            x, y = int(a), int(b)
        except ValueError:
            return False
        return {"-eq": x == y, "-ne": x != y, "-lt": x < y, "-le": x <= y, "-gt": x > y,
                "-ge": x >= y}.get(op, False)

    def _find(self, args: list[str], stdin: str) -> Result:
        roots: list[str] = []
        i = 0
        while i < len(args) and not args[i].startswith(("-", "(", "!")):
            roots.append(args[i])
            i += 1
        roots = roots or ["."]
        max_depth = min_depth = None
        kind = name = iname = None
        perm_suid = xdev = False
        while i < len(args):
            arg = args[i]
            value = args[i + 1] if i + 1 < len(args) else ""
            if arg == "-maxdepth":
                max_depth, i = int(value) if value.isdigit() else None, i + 1
            elif arg == "-mindepth":
                min_depth, i = int(value) if value.isdigit() else None, i + 1
            elif arg == "-type":
                kind, i = value, i + 1
            elif arg == "-name":
                name, i = value, i + 1
            elif arg == "-iname":
                iname, i = value.lower(), i + 1
            elif arg == "-perm":
                perm_suid, i = "4000" in value or "u=s" in value, i + 1
            elif arg in {"-xdev", "-mount"}:
                xdev = True
            elif arg == "-exec":  # never run anything: skip to the terminator
                while i < len(args) and args[i] not in {";", "\\;", "+"}:
                    i += 1
            elif arg in {"-user", "-group", "-size", "-mtime", "-newer", "-path", "-mmin",
                         "-regex", "-printf", "-uid", "-atime", "-ctime"}:
                i += 1
            i += 1
        suid = {"/usr/bin/sudo", "/usr/bin/passwd", "/usr/bin/su", "/usr/bin/mount",
                "/usr/bin/umount", "/usr/bin/chsh", "/usr/bin/chfn", "/usr/bin/gpasswd",
                "/usr/bin/newgrp", "/usr/bin/fusermount3"}
        skip = {"/proc", "/sys", "/dev", "/run"} if xdev else set()
        out, err, status = [], [], 0
        for raw in roots:
            top = self._path(raw)
            if not self.fs.exists(top):
                err.append(f"find: ‘{raw}’: No such file or directory\n")
                status = 1
                continue
            for path, is_dir, depth in self.fs.walk(top, max_depth):
                if depth and path in skip:
                    continue
                if any(path.startswith(s + "/") for s in skip) and top not in skip:
                    continue
                if min_depth is not None and depth < min_depth:
                    continue
                if kind == "f" and is_dir or kind == "d" and not is_dir:
                    continue
                base = posixpath.basename(path) or "/"
                if name and not fnmatch.fnmatchcase(base, name):
                    continue
                if iname and not fnmatch.fnmatchcase(base.lower(), iname):
                    continue
                if perm_suid and path not in suid:
                    continue
                shown = raw.rstrip("/") + path[len(top.rstrip("/")):] if raw != "/" else path
                out.append((shown or raw) + "\n")
                if len(out) > 60_000:
                    break
        return "".join(out), "".join(err), status

    def _stat(self, args: list[str], stdin: str) -> Result:
        out, err, status = [], [], 0
        stamp = time.strftime("%Y-%m-%d %H:%M:%S.000000000 +0000", time.gmtime(self.boot_time))
        for raw in (a for a in args if not a.startswith("-")):
            path = self._path(raw)
            if not self.fs.exists(path):
                err.append(f"stat: cannot statx '{raw}': No such file or directory\n")
                status = 1
                continue
            is_dir = self.fs.is_dir(path)
            size = 4096 if is_dir else len(self.fs.read(path) or "")
            out.append(f"  File: {raw}\n  Size: {size:<15} Blocks: {8 if size else 0:<10} "
                       f"IO Block: 4096   {'directory' if is_dir else 'regular file'}\n"
                       f"Device: 801h/2049d\tInode: {abs(hash(path)) % 4_000_000:<11} "
                       f"Links: {2 if is_dir else 1}\nAccess: "
                       f"({'0755/drwxr-xr-x' if is_dir else '0644/-rw-r--r--'})  "
                       "Uid: (    0/    root)   Gid: (    0/    root)\n"
                       f"Access: {stamp}\nModify: {stamp}\nChange: {stamp}\n Birth: -\n")
        return "".join(out), "".join(err), status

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
            start = time.time()
            stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(start))
            done = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(start + seconds))
            rate = f"{speed:.2f} KB/s" if speed < 1024 else f"{speed / 1024:.2f} MB/s"
            ip = ".".join(str(b) for b in hashlib.md5(host.encode()).digest()[:4])
            err.append(
                f"--{stamp}--  {url}\nResolving {host} ({host})... {ip}\n"
                f"Connecting to {host} ({host})|{ip}|:80... connected.\n"
                "HTTP request sent, awaiting response... 200 OK\n"
                f"Length: {size} ({size / 1024:.1f}K) [application/octet-stream]\n"
                f"Saving to: ‘{name}’\n\n{name:<20}100%[===================>]  "
                f"{size / 1024:6.2f}K  {rate:>10}    in {_duration(seconds)}\n\n"
                f"{done} ({rate}) - ‘{name}’ saved [{size}/{size}]\n\n"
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

    def _sh(self, args: list[str], stdin: str, name: str = "sh") -> Result:
        if "-c" in args:
            index = args.index("-c")
            if index + 1 < len(args):
                rest = args[index + 2:]
                out, status = self._subshell(args[index + 1], rest[0] if rest else name,
                                             rest[1:])
                return out, "", status
            return "", "sh: 0: -c requires an argument\n", 2
        first = next((i for i, a in enumerate(args) if not a.startswith("-")), None)
        if first is not None:
            script = args[first]
            path = self._path(script)
            if self.fs.is_file(path):
                content = self.fs.read(path) or ""
                out, status = (self._subshell(content, script, args[first + 1:])
                               if content.strip() else ("", 0))
                return out, "", status
            return "", f"sh: 0: cannot open {script}: No such file\n", 2
        if stdin.strip():
            out, status = self._subshell(stdin, name, [])
            return out, "", status
        return "", "", 0

    def _set(self, args: list[str], stdin: str) -> Result:
        if not args:
            return "".join(f"{k}={shlex.quote(v)}\n" for k, v in sorted(self.env.items())), "", 0
        i = 0
        while i < len(args):
            arg = args[i]
            if arg == "--":
                self.positional = args[i + 1:]
                break
            if arg in {"-o", "+o"}:
                i += 2
                continue
            if arg[:1] not in {"-", "+"}:
                self.positional = args[i:]
                break
            i += 1
        return "", "", 0

    def _shift(self, args: list[str], stdin: str) -> Result:
        count = int(args[0]) if args and args[0].isdigit() else 1
        if count > len(self.positional):
            return "", "", 1
        self.positional = self.positional[count:]
        return "", "", 0

    def _return(self, args: list[str], stdin: str) -> Result:
        if not self._calls:
            return "", "-bash: return: can only `return' from a function or sourced script\n", 1
        if args and not args[0].lstrip("-").isdigit():
            self._returning = 2
            return "", f"-bash: return: {args[0]}: numeric argument required\n", 2
        self._returning = int(args[0]) & 255 if args else self.last_status
        return "", "", self._returning

    def _local(self, args: list[str], stdin: str) -> Result:
        for arg in args:
            if not arg.startswith("-"):
                name, eq, value = arg.partition("=")
                if eq or name not in self.env:
                    self.env[name] = value
        return "", "", 0

    def _unset(self, args: list[str], stdin: str) -> Result:
        functions = "-f" in args
        for name in (a for a in args if not a.startswith("-")):
            if functions or name not in self.env:
                self.functions.pop(name, None)
            if not functions:
                self.env.pop(name, None)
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
        # GNU grep takes options anywhere: "grep VGA -c" works like "grep -c VGA"
        flags, rest, patterns, i, only_args = "", [], [], 0, False
        while i < len(args):
            arg = args[i]
            if only_args or arg == "-" or not arg.startswith("-"):
                rest.append(arg)
            elif arg == "--":
                only_args = True
            elif arg in ("-e", "--regexp") and i + 1 < len(args):
                patterns.append(args[i + 1])
                i += 1
            elif arg.startswith("--"):
                flags += {"--count": "c", "--ignore-case": "i", "--invert-match": "v",
                          "--quiet": "q", "--silent": "q", "--word-regexp": "w",
                          "--only-matching": "o"}.get(arg, "")
            else:
                flags += arg[1:]
            i += 1
        if not patterns:
            if not rest:
                return "", "Usage: grep [OPTION]... PATTERNS [FILE]...\n", 2
            patterns, rest = [rest[0]], rest[1:]
        source = "|".join(f"(?:{p})" for p in patterns)
        if "F" in flags:
            source = "|".join(re.escape(p) for p in patterns)
        if "w" in flags:
            source = rf"\b(?:{source})\b"
        case = re.I if "i" in flags else 0
        try:
            regex = re.compile(source, case)
        except re.error:
            regex = re.compile("|".join(re.escape(p) for p in patterns), case)
        lines = self._input(rest, stdin).splitlines()
        matched = [ln for ln in lines if bool(regex.search(ln)) != ("v" in flags)]
        status = 0 if matched else 1
        if "q" in flags:
            return "", "", status
        if "c" in flags:
            return f"{len(matched)}\n", "", status
        if "o" in flags and "v" not in flags:
            return "".join(m.group(0) + "\n" for ln in matched for m in regex.finditer(ln)
                           if m.group(0)), "", status
        return "".join(ln + "\n" for ln in matched), "", status

    def _wc(self, args: list[str], stdin: str) -> Result:
        flags = "".join(a[1:] for a in args if a.startswith("-"))
        text = self._input([a for a in args if not a.startswith("-")], stdin)
        counts = {"l": text.count("\n"), "w": len(text.split()), "c": len(_raw(text))}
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

    @staticmethod
    def _bytes_arg(args: list[str]) -> tuple[str | None, list[str]]:
        """``-c N`` / ``-cN`` / ``--bytes=N``: the raw count (may start with +), other args."""
        count, rest, i = None, [], 0
        while i < len(args):
            arg = args[i]
            if arg == "-c" and i + 1 < len(args):
                count, i = args[i + 1], i + 1
            elif arg.startswith("-c") and len(arg) > 2:
                count = arg[2:]
            elif arg.startswith("--bytes="):
                count = arg[8:]
            else:
                rest.append(arg)
            i += 1
        return count, rest

    def _head(self, args: list[str], stdin: str) -> Result:
        raw, args = self._bytes_arg(args)
        if raw is not None:
            files = [a for a in args if not a.startswith("-")]
            n = int(re.sub(r"\D", "", raw) or 0)
            data = self._input(files, stdin).encode("utf-8", "surrogateescape")
            return data[:n].decode("utf-8", "replace"), "", 0
        count, files = self._count_arg(args)
        lines = self._input(files, stdin).splitlines(keepends=True)
        return "".join(lines[:count]), "", 0

    def _tail(self, args: list[str], stdin: str) -> Result:
        raw, args = self._bytes_arg(args)
        if raw is not None:
            files = [a for a in args if not a.startswith("-")]
            n = int(re.sub(r"\D", "", raw) or 0)
            data = self._input(files, stdin).encode("utf-8", "surrogateescape")
            chunk = data[max(n - 1, 0):] if raw.startswith("+") else (data[-n:] if n else b"")
            return chunk.decode("utf-8", "replace"), "", 0
        from_line, rest, i = None, [], 0
        while i < len(args):  # pull out "-n +N", "-n+N" and "+N"
            arg = args[i]
            if arg == "-n" and i + 1 < len(args) and args[i + 1].startswith("+"):
                from_line, i = args[i + 1], i + 1
            elif re.fullmatch(r"(-n)?\+\d+", arg):
                from_line = arg.removeprefix("-n")
            else:
                rest.append(arg)
            i += 1
        count, files = self._count_arg(rest)
        lines = self._input(files, stdin).splitlines(keepends=True)
        if from_line is not None:  # tail -n +N: from line N on
            return "".join(lines[max(int(from_line[1:]) - 1, 0):]), "", 0
        return "".join(lines[-count:] if count else []), "", 0

    def _awk(self, args: list[str], stdin: str) -> Result:
        sep, program, files, assigns = None, None, [], {}
        i = 0
        while i < len(args):
            arg = args[i]
            if arg == "-F" and i + 1 < len(args):
                sep, i = args[i + 1], i + 1
            elif arg.startswith("-F"):
                sep = arg[2:]
            elif arg == "-v" and i + 1 < len(args):
                name, _, value = args[i + 1].partition("=")
                assigns[name] = value
                i += 1
            elif program is None:
                program = arg
            else:
                files.append(arg)
            i += 1
        if program is None:
            return "", ("usage: awk [-F value] [-v var=value] [--] 'program text' "
                        "[file ...]\n"), 2
        missing = [f for f in files if not self.fs.is_file(self._path(f))]
        if missing:
            return "", f"awk: cannot open {missing[0]} (No such file or directory)\n", 2
        return run_awk(program, self._input(files, stdin), sep, assigns)

    def _sed(self, args: list[str], stdin: str) -> Result:
        scripts, files, quiet, extended, in_place = [], [], False, False, False
        i = 0
        while i < len(args):
            arg = args[i]
            if arg in {"-e", "--expression"} and i + 1 < len(args):
                scripts.append(args[i + 1])
                i += 1
            elif arg.startswith("--expression="):
                scripts.append(arg.split("=", 1)[1])
            elif arg in {"-n", "--quiet", "--silent"}:
                quiet = True
            elif arg in {"-E", "-r", "--regexp-extended"}:
                extended = True
            elif arg.startswith("-i") or arg.startswith("--in-place"):
                in_place = True
            elif arg.startswith("-") and len(arg) > 1 and not scripts and not files:
                quiet = quiet or "n" in arg
                extended = extended or "E" in arg or "r" in arg
                in_place = in_place or "i" in arg
            elif not scripts:
                scripts.append(arg)
            else:
                files.append(arg)
            i += 1
        if not scripts:
            return "", ("Usage: sed [OPTION]... {script-only-if-no-other-script} "
                        "[input-file]...\n"), 1
        script = "\n".join(scripts)
        errors = []
        try:
            if in_place:
                if not files:
                    return "", "sed: no input files\n", 1
                for name in files:
                    path = self._path(name)
                    if not self.fs.is_file(path):
                        errors.append(f"sed: can't read {name}: No such file or directory\n")
                        continue
                    self.fs.write(path, run_sed(script, self.fs.read(path) or "", quiet,
                                                extended))
                return "", "".join(errors), 2 if errors else 0
            text = []
            for name in files or ["-"]:
                if name == "-":
                    text.append(stdin)
                elif self.fs.is_file(self._path(name)):
                    text.append(self.fs.read(self._path(name)) or "")
                else:
                    errors.append(f"sed: can't read {name}: No such file or directory\n")
            return (run_sed(script, "".join(text), quiet, extended), "".join(errors),
                    2 if errors else 0)
        except SedError as exc:
            return "", f"sed: {exc}\n", 1

    def _base64(self, args: list[str], stdin: str) -> Result:
        decode, wrap, files = False, 76, []
        i = 0
        while i < len(args):
            arg = args[i]
            if arg in {"-d", "--decode", "-D"}:
                decode = True
            elif arg in {"-w", "--wrap"} and i + 1 < len(args):
                wrap, i = int(args[i + 1]) if args[i + 1].isdigit() else 76, i + 1
            elif arg.startswith("--wrap="):
                wrap = int(arg[7:]) if arg[7:].isdigit() else 76
            elif arg.startswith("-w") and arg[2:].isdigit():
                wrap = int(arg[2:])
            elif arg in {"-i", "--ignore-garbage"}:
                pass
            elif arg.startswith("-") and arg != "-" and not arg.startswith("--"):
                decode = decode or "d" in arg
            else:
                files.append(arg)
            i += 1
        if len(files) > 1:
            return "", (f"base64: extra operand ‘{files[1]}’\n"
                        "Try 'base64 --help' for more information.\n"), 1
        data = stdin
        if files and files[0] != "-":
            path = self._path(files[0])
            if not self.fs.is_file(path):
                return "", f"base64: {files[0]}: No such file or directory\n", 1
            data = self.fs.read(path) or ""
        if decode:
            clean = "".join(data.split())
            try:
                raw = base64.b64decode(clean, validate=True)
                return raw.decode("latin-1"), "", 0
            except ValueError:
                cut = len(clean) // 4 * 4
                try:
                    raw = base64.b64decode(clean[:cut])
                except ValueError:
                    raw = b""
                return raw.decode("latin-1"), "base64: invalid input\n", 1
        raw = _raw(data)
        encoded = base64.b64encode(raw).decode()
        if not encoded:
            return "", "", 0
        if wrap:
            encoded = "\n".join(encoded[k:k + wrap] for k in range(0, len(encoded), wrap))
        return encoded + "\n", "", 0

    def _cut(self, args: list[str], stdin: str) -> Result:
        sep, fields, files, chars, only_delimited = "\t", "1", [], None, False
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
            elif arg == "-c" and i + 1 < len(args):
                chars, i = args[i + 1], i + 1
            elif arg.startswith("-c"):
                chars = arg[2:]
            elif arg == "-s":
                only_delimited = True
            elif not arg.startswith("-"):
                files.append(arg)
            i += 1

        def picks(spec: str, size: int) -> list[int]:
            """1-based positions from a list such as 1,3 or 2-4 or 5- or -2."""
            chosen: set[int] = set()
            for part in spec.split(","):
                lo, dash, hi = part.partition("-")
                if not dash:
                    if lo.isdigit():
                        chosen.add(int(lo))
                    continue
                start = int(lo) if lo.isdigit() else 1
                stop = int(hi) if hi.isdigit() else size
                chosen.update(range(start, min(stop, size) + 1))
            return sorted(n for n in chosen if 0 < n <= size)

        out = []
        for line in self._input(files, stdin).splitlines():
            if chars is not None:
                out.append("".join(line[n - 1] for n in picks(chars, len(line))) + "\n")
                continue
            sep = sep or "\t"
            if sep not in line:  # lines without the delimiter pass through, like GNU cut
                if not only_delimited:
                    out.append(line + "\n")
                continue
            cols = line.split(sep)
            out.append(sep.join(cols[n - 1] for n in picks(fields, len(cols))) + "\n")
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
            digest = hashlib.new(algorithm, _raw(stdin)).hexdigest()
            return f"{digest}  -\n", "", 0
        out = []
        for raw in files:
            content = self.fs.read(self._path(raw)) or ""
            out.append(f"{hashlib.new(algorithm, _raw(content)).hexdigest()}  {raw}\n")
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
            "[A100 SXM4 80GB] (rev a1)\n" for i in range(self.m.gpus)
        )
        return ("00:00.0 Host bridge: Intel Corporation 440FX - 82441FX PMC [Natoma] (rev 02)\n"
                "00:02.0 VGA compatible controller: Cirrus Logic GD 5446\n"
                "00:03.0 Ethernet controller: Red Hat, Inc. Virtio network device\n"
                "00:04.0 Non-Volatile memory controller: Amazon.com, Inc. NVMe SSD Controller\n"
                + gpus, "", 0)

    def _nvidia_smi(self, args: list[str], stdin: str) -> Result:
        if not self.m.gpus:
            return self._run_unknown("nvidia-smi")
        if "-L" in args:
            return "".join(f"GPU {i}: {self.m.gpu_model} (UUID: GPU-{hashlib.md5(str(i).encode()).hexdigest()[:8]}-7c1e-4f2a-9b1d-{i:012d})\n"  # noqa: E501
                           for i in range(self.m.gpus)), "", 0
        rows = "".join(
            f"|   {i}  {'NVIDIA A100-SXM...':<20} On   | 00000000:{0x41 + i * 0x20:02X}:00.0 Off |"
            "                    0 |\n"
            f"| N/A   {31 + i}C    P0    {58 + i}W / 400W |      4MiB / 81920MiB |      0%      Default |\n"  # noqa: E501
            "+-------------------------------+----------------------+----------------------+\n"
            for i in range(self.m.gpus)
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
            f" * CPU          {self.m.cpu_model} ({self.m.sockets}) 64-bit AES\n"
            f"                L2:32.0 MB L3:512.0 MB {self.m.cpus // 2}C/{self.m.cpus}T NUMA:2\n"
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
        return "", "", int(args[0]) & 255 if args and args[0].isdigit() else self.last_status
