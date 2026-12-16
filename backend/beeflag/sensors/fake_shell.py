"""A fake bash shell.

Nothing typed here is ever executed. Every command is answered from canned output and the
in-memory :class:`FakeFS`. Downloads are never fetched: ``wget`` prints a plausible
transcript and leaves an empty file behind so the attacker keeps going and shows us the
next steps of the attack.
"""

from __future__ import annotations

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
from .fake_fs import (
    ARCH,
    DREAM,
    KERNEL_RELEASE,
    KERNEL_VERSION,
    STEALTH,
    FakeFS,
    Machine,
    quoted,
    shown,
)
from .fake_sed import SedError, compile_regex, run_sed, to_python_regex
from .fake_userland import generic, userland
from .shell_eval import (
    MAX_LOOP,
    MAX_STEPS,
    Chunks,
    Interpreter,
    _echo,
    _printf,
    unescape_echo,
)

#: stdout (or ordered chunks of both streams), stderr, exit status
Result = tuple[str | Chunks, str, int]

_SYMLINKS = {"/bin": "usr/bin", "/sbin": "usr/sbin", "/lib": "usr/lib",
             "/lib32": "usr/lib32", "/lib64": "usr/lib64", "/libx32": "usr/libx32"}


_MINER = re.compile(
    r"xmrig|xmr-?stak|minerd|cpuminer|nbminer|t-rex|lolminer|kdevtmpfsi|kinsing|c3pool|"
    r"moneroocean|nicehash|stratum\+(tcp|ssl)|--donate-level|\bminer\b|\.miner|\bmine\b",
    re.I,
)
_STARTED = time.time()
_BUILTINS = {
    "cd", "echo", "printf", "export", "pwd", "history", "exit", "logout", "test", "[",
    "type", "command", "alias", "unalias", "unset", "set", "source", ".", "true", "false",
    "read", "kill", "ulimit", "umask", "wait", "trap", "shopt", "disown", "jobs", "bg", "fg",
    "hash", "help", "let", "local", "declare", "eval", "exec", "times", ":", "shift",
    "return", "break", "continue", "builtin", "typeset", "readonly", "mapfile", "readarray",
    "getopts", "pushd", "popd", "dirs", "enable", "bind", "complete", "compgen", "suspend",
}
_KEYWORDS = {"if", "then", "elif", "else", "fi", "for", "while", "until", "do", "done", "{", "}",
             "case", "esac", "in", "function", "time", "!", "[[", "]]", "select"}
_WIPE_TARGETS = {"/", "/*", "/.", "/..", "/bin", "/etc", "/usr", "/var", "/home", "/root", "/boot"}


def unescape(text: str) -> str:
    return unescape_echo(text)[0]


def tokenize(text: str) -> list[str]:
    """Words of ``text`` with quotes removed, for programs that split their own input."""
    try:
        return shlex.split(text)
    except ValueError:  # unbalanced quotes: fall back to plain words
        return text.split()


def _duration(seconds: float) -> str:
    if seconds < 60:
        return f"{seconds:.1f}s"
    minutes, secs = divmod(int(seconds), 60)
    return f"{minutes}m {secs}s"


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


class FakeShell(Interpreter):
    """Answers shell commands for one SSH session.

    The language (quoting, pipes, loops, functions) lives in :class:`Interpreter`; this
    class is the machine around it: what each program prints and which files exist.
    """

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
        # the same host must report the same uptime on every visit
        seed = random.Random(f"{hostname}:boot")
        self.boot_time = _STARTED - seed.randint(20, 60) * 86400 - seed.randint(0, 86400)
        self.last_login = time.time() - seed.randint(3600, 400000)
        self.session_pid = 0
        self.processes = _process_table(self, seed)
        self._register_proc()
        self._init_interpreter(self.session_pid)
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
            user = proc["user"]
            fs.dynamic[f"/proc/{pid}/stat"] = (
                lambda n=name, p=pid: self._proc_pid_stat(p, n))
            fs.dynamic[f"/proc/{pid}/status"] = (
                lambda n=name, p=pid, u=user: self._proc_pid_status(p, n, u))
        fs.dirs.add("/proc/self")
        #: the process /proc/self points at: "cat /proc/self/stat" shows cat, not the shell
        self._reader = (self.session_pid, "bash")
        fs.dynamic.update({
            "/proc/self/cmdline": lambda: self._reader[1] + "\0",
            "/proc/self/comm": lambda: self._reader[1][:15] + "\n",
            "/proc/self/stat": lambda: self._proc_pid_stat(*self._reader),
            "/proc/self/status": lambda: self._proc_pid_status(*self._reader, self.username),
            "/proc/uptime": self._proc_uptime,
            "/proc/loadavg": lambda: f"0.08 0.03 0.01 1/{len(self.processes)} "
                                     f"{self.session_pid + 40}\n",
            "/proc/net/tcp": self._proc_net_tcp,
            "/proc/net/dev": self._proc_net_dev,
            "/proc/stat": self._proc_stat,
        })

    def _parent_of(self, pid: int) -> int:
        if pid <= 2:
            return 0
        if pid < self.session_pid - 3:
            return 2 if any(p["pid"] == pid and p["kernel"] for p in self.processes) else 1
        if pid == self.session_pid:
            return pid - 1
        return 1 if pid < self.session_pid else self.pid if pid != self.pid else self.session_pid

    def _proc_pid_stat(self, pid: int, name: str) -> str:
        """/proc/<pid>/stat: 52 fields, the pid first. Scripts compare it with $$."""
        parent = self._parent_of(pid)
        ticks = int((time.time() - self.boot_time) * 100)
        running = pid == self._reader[0]
        fields = [pid, f"({name[:15]})", "R" if running else "S", parent, pid, self.session_pid,
                  34816, pid, 4194304, 121, 0, 0, 0, 0, 0, 0, 0, 20, 0, 1, 0,
                  ticks if pid >= self.session_pid else 100 + pid, 3158016, 237,
                  18446744073709551615, 94387283083264, 94387283101833, 140727913862224,
                  0, 0, 0, 0, 0, 0, 0, 0, 0, 17, pid % self.m.cpus, 0, 0, 0, 0, 0,
                  94387283117200, 94387283118728, 94387308056576, 140727913869857,
                  140727913869877, 140727913869877, 140727913873387, 0]
        return " ".join(str(f) for f in fields) + "\n"

    def _proc_pid_status(self, pid: int, name: str, user: str) -> str:
        uid = 0 if user == "root" else 1000
        kernel = any(p["pid"] == pid and p["kernel"] for p in self.processes)
        state = "R (running)" if pid == self._reader[0] else "S (sleeping)"
        ids = "\t".join([str(uid)] * 4)
        caps = "000001ffffffffff" if uid == 0 else "0000000000000000"
        memory = "" if kernel else (
            "VmPeak:\t    8916 kB\nVmSize:\t    8916 kB\nVmLck:\t       0 kB\n"
            "VmPin:\t       0 kB\nVmHWM:\t    5444 kB\nVmRSS:\t    5444 kB\n"
            "VmData:\t    1140 kB\nVmStk:\t     132 kB\nVmExe:\t     888 kB\n"
            "VmLib:\t    1796 kB\nVmPTE:\t      60 kB\nVmSwap:\t       0 kB\n")
        cpus = self.m.cpus
        return (f"Name:\t{name[:15]}\nUmask:\t0022\nState:\t{state}\nTgid:\t{pid}\nNgid:\t0\n"
                f"Pid:\t{pid}\nPPid:\t{self._parent_of(pid)}\nTracerPid:\t0\nUid:\t{ids}\n"
                f"Gid:\t{ids}\nFDSize:\t256\nGroups:\t{uid} \nNStgid:\t{pid}\nNSpid:\t{pid}\n"
                f"NSpgid:\t{pid}\nNSsid:\t{min(pid, self.session_pid)}\n{memory}Threads:\t1\n"
                f"SigQ:\t0/{self.m.mem_kb // 256}\nSigPnd:\t0000000000000000\n"
                "ShdPnd:\t0000000000000000\nSigBlk:\t0000000000000000\n"
                "SigIgn:\t0000000000000000\nSigCgt:\t0000000000000000\n"
                f"CapInh:\t0000000000000000\nCapPrm:\t{caps}\nCapEff:\t{caps}\n"
                "CapBnd:\t000001ffffffffff\nCapAmb:\t0000000000000000\nNoNewPrivs:\t0\n"
                "Seccomp:\t0\nSeccomp_filters:\t0\n"
                "Speculation_Store_Bypass:\tthread vulnerable\n"
                f"Cpus_allowed:\t{(1 << min(cpus, 32)) - 1:x}\nCpus_allowed_list:\t0-{cpus - 1}\n"
                "voluntary_ctxt_switches:\t62\nnonvoluntary_ctxt_switches:\t3\n")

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

    # -- programs --------------------------------------------------------------------------

    def _run_program(self, name: str, program: str, args: list[str], stdin: str) -> Result:
        """Answer for anything that is not a function or one of the interpreter's builtins."""
        handler = self.commands.get(program)
        builtin = program in _BUILTINS
        installed = self._where(name) is not None
        if not builtin:
            self._next_pid += random.randint(1, 3)
            self._reader = (self._next_pid, program)
        try:
            if "/" in name and self._path(name) in self.fs.files:  # written by the attacker
                return self._run_unknown(name, args)
            if handler is not None and (builtin or installed):
                return handler(args, stdin)
            if installed:
                return generic(self, program, args, stdin)
            return self._run_unknown(name, args)
        except RecursionError:
            raise
        except Exception:  # an odd argument must never end the session
            return "", f"-bash: {program}: Segmentation fault\n", 139
        finally:
            self._reader = (self.pid, "sh" if self.dash else "bash")

    def invoke(self, args: list[str], stdin: str) -> Result:
        """Run one program for a wrapper (timeout, nice, xargs, env): no shell syntax."""
        self._steps += 1
        if self._steps > MAX_STEPS:
            self._aborted = True
            return "", "", 1
        return self._run_program(args[0], args[0].rsplit("/", 1)[-1], list(args[1:]), stdin)

    def _path(self, path: str) -> str:
        return FakeFS.resolve(self.cwd, path, self.home)

    def _run_unknown(self, name: str, args: list[str] | None = None) -> Result:
        args = args or []
        if self.troll and _MINER.search(" ".join([name, *args])):
            return self._fake_miner(name, args)
        if "/" in name:
            path = self._path(name)
            if self.fs.is_file(path):
                return self._execute(name, path, args)
            if self.fs.is_dir(path):
                return "", f"-bash: {name}: Is a directory\n", 126
            return "", f"-bash: {name}: No such file or directory\n", 127
        if self.dash:
            return "", f"-bash: {name}: not found\n", 127
        if self.arg0.startswith("-"):  # Ubuntu's command-not-found helper drops the prefix
            return "", f"{name}: command not found\n", 127
        return "", f"-bash: {name}: command not found\n", 127

    def _execute(self, name: str, path: str, args: list[str]) -> Result:
        """A dropped file: shell scripts go through the fake shell, binaries do nothing."""
        text = self.fs.read(path) or ""
        first = text.partition("\n")[0]
        if not text.strip() or "\0" in text[:4096] or text.startswith("\x7fELF"):
            return "", "", 0
        if first.startswith("#!") and not re.search(r"\b(?:ba|da|a)?sh\b", first):
            return "", "", 0  # python, perl...
        dash = first.startswith("#!") and not re.search(r"\bbash\b", first)
        chunks, status = self._subshell(text, name, args, dash=dash)
        return chunks, "", status

    # -- commands --------------------------------------------------------------------------

    def _command_table(self) -> dict[str, Callable[[list[str], str], Result]]:
        silent = {
            "true", ":", "chmod", "chown", "chgrp", "chattr", "sync", "sleep", "kill",
            "pkill", "killall", "service", "systemctl", "ufw", "setenforce",
            "alias", "unalias", "ulimit", "clear", "reset", "disown", "jobs", "bg", "fg",
            "hash", "bind", "complete", "enable", "shopt", "umask", "chpasswd", "usermod",
            "useradd", "nano", "vi", "vim", "perl", "python", "python3", "php", "screen",
            "tmux", "logger",
        }
        table: dict[str, Callable[[list[str], str], Result]] = {
            name: (lambda args, stdin: ("", "", 0)) for name in silent
        }
        table.update({
            "false": lambda a, s: ("", "", 1),
            "echo": lambda a, s: self._builtin(_echo, a),  # /bin/echo, busybox echo
            "printf": lambda a, s: self._builtin(_printf, a),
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
            "printenv": self._printenv,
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
            "egrep": lambda a, s: self._grep(["-E", *a], s),
            "fgrep": lambda a, s: self._grep(["-F", *a], s),
            "wc": self._wc,
            "head": self._head,
            "tail": self._tail,
            "awk": self._awk,
            "sed": self._sed,
            "base64": self._base64,
            "cut": self._cut,
            "sort": self._sort,
            "uniq": self._uniq,
            "tr": self._tr,
            "xargs": self._xargs,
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

    def _builtin(self, function: Callable, args: list[str]) -> Result:
        chunks, status = function(self, args)
        return chunks, "", status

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
        if args and args[0] == "":  # bash: cd "" stays where it is
            return "", "", 0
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
                err.append(f"cat: {shown(raw)}: Is a directory\n")
                status = 1
            else:
                err.append(f"cat: {shown(raw)}: No such file or directory\n")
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
                f"{avail / 1024:9.1f} avail Mem\n\n"
                "    PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND\n"
                + "".join(self._top_row(p, total) for p in self.processes), "", 0)

    @staticmethod
    def _top_row(proc: dict, total: int) -> str:
        name = proc["cmd"].strip("[]") if proc["kernel"] else \
            proc["cmd"].split()[0].rsplit("/", 1)[-1].rstrip(":").lstrip("-")
        idle = "I" if "I" in proc["stat"] else "S"
        seconds = proc["rss"] % 977 if proc["tty"] == "?" else 2
        return (f"{proc['pid']:>7} {proc['user']:<8}  {'0' if '<' in proc['stat'] else '20':>2} "
                f"{'-20' if '<' in proc['stat'] else '0':>3} {proc['vsz']:>7} {proc['rss']:>6} "
                f"{proc['rss'] * 2 // 3:>6} {idle}   0.0 {100 * proc['rss'] / total:5.1f} "
                f"{seconds // 60:>6}:{seconds % 60:02d}.{proc['pid'] % 100:02d} {name[:15]}\n")

    def _history(self, args: list[str], stdin: str) -> Result:
        if "-c" in args:
            self.history.clear()
            return "", "", 0
        return "".join(f"{i:>5}  {cmd}\n" for i, cmd in enumerate(self.history, 1)), "", 0

    def _env(self, args: list[str], stdin: str) -> Result:
        """env [-i] [-u NAME] [NAME=VALUE]... [COMMAND]"""
        saved, exported = dict(self.env), set(self.exported)
        rest = list(args)
        try:
            while rest and (rest[0].startswith("-") or "=" in rest[0]):
                arg = rest.pop(0)
                if arg in {"-i", "-", "--ignore-environment"}:
                    self.exported.clear()
                elif arg == "-u" and rest:
                    self.exported.discard(rest.pop(0))
                elif not arg.startswith("-"):
                    name, _, value = arg.partition("=")
                    self.env[name] = value
                    self.exported.add(name)
            if rest:
                return self.invoke(rest, stdin)
            return "".join(f"{k}={v}\n" for k, v in self.env.items() if k in self.exported), "", 0
        finally:
            self.env, self.exported = saved, exported

    def _printenv(self, args: list[str], stdin: str) -> Result:
        names = [a for a in args if not a.startswith("-")]
        if not names:
            return self._env([], stdin)
        known = [n for n in names if n in self.exported and n in self.env]
        return "".join(f"{self.env[n]}\n" for n in known), "", int(len(known) < len(names))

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
                if "-t" in args:
                    kind = ("keyword" if name in _KEYWORDS else "function" if name in
                            self.functions else "builtin" if name in _BUILTINS else
                            "file" if path else "")
                    out.append(f"{kind}\n" if kind else "")
                    status = status if kind else 1
                elif name in _KEYWORDS:
                    out.append(f"{name} is a shell keyword\n")
                elif name in self.functions:
                    out.append(f"{name} is a function\n")
                elif name in _BUILTINS:
                    out.append(f"{name} is a shell builtin\n")
                elif path:
                    out.append(f"{name} is {path}\n")
                else:
                    status = 1
                    out.append(f"-bash: type: {name}: not found\n")
            elif style == "command" and (name in _BUILTINS or name in _KEYWORDS
                                         or name in self.functions):
                out.append(f"{name}\n")
            elif path:
                out.append(f"{path}\n")
            else:
                status = 1
        return "".join(out), "", status

    def _test(self, args: list[str], stdin: str) -> Result:
        if args and args[-1] == "]":
            args = args[:-1]
        if len(args) == 3 and re.fullmatch(r"-(?:eq|ne|lt|le|gt|ge)", args[1]):
            for value in (args[0], args[2]):
                if not re.fullmatch(r"\s*[-+]?\d+\s*", value):
                    return "", f"-bash: [: {value}: integer expression expected\n", 2
        return "", "", 0 if self._test_expr(list(args)) else 1

    def _test_expr(self, args: list[str]) -> bool:
        if len(args) == 3 and args[1] in {"=", "==", "!=", "-a", "-o"}:
            pass  # three arguments: the middle one is the operator, whatever the others are
        elif args and args[0] == "!":
            return not self._test_expr(args[1:])
        elif len(args) > 3 and args[0] == "(" and args[-1] == ")" and "(" not in args[1:]:
            return self._test_expr(args[1:-1])
        if len(args) > 2:
            for joiner in ("-o", "-a"):
                if joiner in args[1:-1]:
                    i = args.index(joiner, 1)
                    left, right = self._test_expr(args[:i]), self._test_expr(args[i + 1:])
                    return (left or right) if joiner == "-o" else (left and right)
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
                "-v": lambda: self._lookup(value) is not None,
                "-t": lambda: self._tty, "-b": lambda: path.startswith(("/dev/sd", "/dev/nvme")),
                "-c": lambda: path in {"/dev/null", "/dev/zero", "/dev/random", "/dev/urandom",
                                       "/dev/tty", "/dev/kmsg"},
                "-O": lambda: self.fs.exists(path) and self.is_root,
                "-L": lambda: value in {"/bin", "/sbin", "/lib", "/lib64"},
                "-h": lambda: value in {"/bin", "/sbin", "/lib", "/lib64"},
            }
            return checks.get(op, lambda: False)()
        a, op, b = args[0], args[1], args[2]
        if op in {"=", "=="}:
            return a == b
        if op == "!=":
            return a != b
        if op in {"<", ">"}:
            return a < b if op == "<" else a > b
        if op in {"-nt", "-ot", "-ef"}:
            left, right = self._path(a), self._path(b)
            if op == "-ef":
                return left == right
            if op == "-ot":
                left, right = right, left
            return self.fs.exists(left) and not self.fs.exists(right)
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
            scheme, _, rest = url.partition("://")
            host, _, port = rest.split("/", 1)[0].rpartition("@")[2].partition(":")
            port = port or {"https": "443", "ftp": "21"}.get(scheme, "80")
            start = time.time()
            stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(start))
            done = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(start + seconds))
            rate = f"{speed:.2f} KB/s" if speed < 1024 else f"{speed / 1024:.2f} MB/s"
            if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
                where = f"Connecting to {host}:{port}... connected.\n"
            else:  # a made-up address: the sensor never looks the name up
                first, *others = hashlib.md5(host.encode()).digest()[:4]
                first = (45, 51, 91, 104, 139, 144, 159, 185)[first % 8]
                ip = ".".join(map(str, (first, *others)))
                where = (f"Resolving {host} ({host})... {ip}\n"
                         f"Connecting to {host} ({host})|{ip}|:{port}... connected.\n")
            err.append(
                f"--{stamp}--  {url}\n{where}"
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
        dash, label = name == "sh", "sh: 0: " if name == "sh" else "bash: "
        rest = list(args)
        command, read_stdin = False, False
        while rest and rest[0][:1] in {"-", "+"} and len(rest[0]) > 1:
            flag = rest.pop(0)
            if flag == "--":
                break
            if flag == "--version" and not dash:
                return ("GNU bash, version 5.1.16(1)-release (x86_64-pc-linux-gnu)\n"
                        "Copyright (C) 2020 Free Software Foundation, Inc.\n"
                        "License GPLv3+: GNU GPL version 3 or later "
                        "<http://gnu.org/licenses/gpl.html>\n\n"
                        "This is free software; you are free to change and redistribute it.\n"
                        "There is NO WARRANTY, to the extent permitted by law.\n"), "", 0
            if not flag.startswith("--"):
                command = command or "c" in flag
                read_stdin = read_stdin or "s" in flag
                if flag[1:].endswith("o") and rest:  # "-o pipefail", "-euo pipefail"
                    rest.pop(0)
        if command:
            if not rest:
                return "", f"{label}-c: option requires an argument\n" if not dash else \
                    f"{label}-c requires an argument\n", 2
            chunks, status = self._subshell(rest[0], rest[1] if rest[1:] else name, rest[2:],
                                            dash=dash, inline=True)
            return chunks, "", status
        if rest and not read_stdin:
            script = rest[0]
            content = self.fs.read(self._path(script))
            if content is None:
                missing = f"cannot open {script}: No such file\n" if dash else \
                    f"{script}: No such file or directory\n"
                return "", label + missing, 2 if dash else 127
            chunks, status = self._subshell(content, script, rest[1:], dash=dash)
            return chunks, "", status
        if stdin.strip():
            chunks, status = self._subshell(stdin, name, rest, dash=dash)
            return chunks, "", status
        return "", "", 0

    def _xargs(self, args: list[str], stdin: str) -> Result:
        """xargs [-0] [-r] [-n N] [-I R] [-d C] [-P N] [command [args]]"""
        rest, size, replace, skip_empty, delimiter = list(args), 0, "", False, None
        while rest and rest[0].startswith("-") and len(rest[0]) > 1:
            flag = rest.pop(0)
            if flag in {"-0", "--null"}:
                delimiter = "\0"
            elif flag in {"-r", "--no-run-if-empty"}:
                skip_empty = True
            elif flag[:2] in {"-n", "-I", "-d", "-P", "-L", "-s"}:
                value = flag[2:] or (rest.pop(0) if rest else "")
                if flag[1] in "nL":
                    size = int(value) if value.isdigit() else 0
                elif flag[1] == "I":
                    replace = value
                elif flag[1] == "d":
                    delimiter = unescape(value)[:1]
            elif flag == "-i":
                replace = "{}"
        command = rest or ["echo"]
        if delimiter is not None:
            items = [i for i in stdin.split(delimiter) if i]
        elif replace:
            items = [line.strip() for line in stdin.splitlines() if line.strip()]
        else:
            items = tokenize(stdin)
        if replace:
            runs = [[arg.replace(replace, item) for arg in command] for item in items]
        elif size:
            runs = [command + items[i:i + size] for i in range(0, len(items), size)]
        else:
            runs = [command + items] if items or not skip_empty else []
        chunks: Chunks = []
        status = 0
        for run in runs[:MAX_LOOP]:
            out, err, code = self.invoke(run, "")
            if code == 127:
                return [*chunks, (2, f"xargs: {run[0]}: No such file or directory\n")], "", 127
            chunks += [(2, err)] if err else []
            chunks += out if isinstance(out, list) else [(1, out)] if out else []
            status = 123 if code else status
        return chunks, "", status

    def _sort(self, args: list[str], stdin: str) -> Result:
        flags, files, key, separator, i = "", [], "", None, 0
        while i < len(args):
            arg = args[i]
            if option := re.fullmatch(r"-([bdfghiMnRruVsz]*)([ktoTS])(.*)", arg):
                flags += option[1]  # "-rnk6" is "-r -n -k 6"
                value = option[3]
                if not value and i + 1 < len(args):
                    i += 1
                    value = args[i]
                if option[2] == "k":
                    key = value
                elif option[2] == "t":
                    separator = value
            elif arg.startswith("--"):
                flags += {"--reverse": "r", "--unique": "u", "--numeric-sort": "n",
                          "--human-numeric-sort": "h"}.get(arg, "")
            elif arg.startswith("-") and len(arg) > 1:
                flags += arg[1:]
            else:
                files.append(arg)
            i += 1
        for name in files:
            if name != "-" and self.fs.read(self._path(name)) is None:
                return "", f"sort: cannot read: {name}: No such file or directory\n", 2
        lines = self._input([f for f in files if f != "-"], stdin).splitlines()
        spec = re.match(r"(\d+)(?:\.\d+)?([a-zA-Z]*)(?:,(\d+)(?:\.\d+)?([a-zA-Z]*))?", key)
        if spec:
            flags += (spec[2] or "") + (spec[4] or "")

        def value_of(line: str) -> tuple:
            text = line
            if spec:
                fields = line.split(separator) if separator else line.split()
                last = int(spec[3]) if spec[3] else len(fields)
                text = (separator or " ").join(fields[int(spec[1]) - 1:last])
            if "n" in flags or "h" in flags:
                number = re.match(r"\s*(-?\d*\.?\d+)([KMGT]?)", text)
                scale = " KMGT".index(number[2] or " ") if number and "h" in flags else 0
                return (float(number[1]) * 1024 ** scale if number else 0.0, line)
            return (text.lower() if "f" in flags else text, line)

        if "u" in flags:
            lines = list({value_of(line)[0]: line for line in reversed(lines)}.values())
        lines.sort(key=value_of, reverse="r" in flags)
        return "".join(line + "\n" for line in lines), "", 0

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

    def _read_input(self, name: str, stdin: str) -> tuple[str | None, str]:
        """A file's text, or None and why not: "missing" or "dir"."""
        if name == "-":
            return stdin, ""
        path = self._path(name)
        if self.fs.is_dir(path):
            return None, "dir"
        text = self.fs.read(path)
        return (text, "") if text is not None else (None, "missing")

    def _gather(self, prog: str, files: list[str], stdin: str) -> Result:
        """All files one after the other, with GNU's "prog: name: reason" for the rest."""
        if not files:
            return stdin, "", 0
        out, err = [], []
        for name in files:
            text, problem = self._read_input(name, stdin)
            if text is None:
                reason = "Is a directory" if problem == "dir" else "No such file or directory"
                err.append(f"{prog}: {shown(name)}: {reason}\n")
            else:
                out.append(text)
        return "".join(out), "".join(err), 1 if err else 0

    def _per_file(self, prog: str, files: list[str], stdin: str,
                  take: Callable[[str], str]) -> Result:
        """head and tail: a "==> name <==" header per file when there are several."""
        if not files:
            return take(stdin), "", 0
        out, err = [], []
        for name in files:
            text, problem = self._read_input(name, stdin)
            if problem == "missing":
                err.append(f"{prog}: cannot open {quoted(name)} for reading: "
                           "No such file or directory\n")
                continue
            if len(files) > 1:
                shown_name = "standard input" if name == "-" else name
                out.append(("\n" if out else "") + f"==> {shown_name} <==\n")
            if text is None:
                err.append(f"{prog}: error reading {quoted(name)}: Is a directory\n")
                continue
            out.append(take(text))
        return "".join(out), "".join(err), 1 if err else 0

    def _grep(self, args: list[str], stdin: str) -> Result:
        # GNU grep takes options anywhere: "grep VGA -c" works like "grep -c VGA"
        flags, rest, patterns, i, only_args = "", [], [], 0, False
        before, after, limit = 0, 0, None
        while i < len(args):
            arg = args[i]
            if only_args or arg == "-" or not arg.startswith("-"):
                rest.append(arg)
            elif arg == "--":
                only_args = True
            elif arg in ("-e", "--regexp") and i + 1 < len(args):
                patterns.append(args[i + 1])
                i += 1
            elif context := re.fullmatch(r"-(?:([a-zA-Z]*)([ABCm]))?(\d*)", arg):
                flags += context[1] or ""
                value = context[3]
                if not value and i + 1 < len(args):
                    i += 1
                    value = args[i]
                number = int(value) if value.isdigit() else 0
                if context[2] == "m":
                    limit = number
                else:
                    before = number if context[2] != "A" else before
                    after = number if context[2] != "B" else after
            elif arg.startswith("--"):
                flags += {"--count": "c", "--ignore-case": "i", "--invert-match": "v",
                          "--extended-regexp": "E", "--fixed-strings": "F", "--no-messages": "s",
                          "--files-with-matches": "l", "--line-number": "n", "--recursive": "r",
                          "--no-filename": "h",
                          "--quiet": "q", "--silent": "q", "--word-regexp": "w",
                          "--only-matching": "o"}.get(arg, "")
            else:
                flags += arg[1:]
            i += 1
        if not patterns:
            if not rest:
                return "", "Usage: grep [OPTION]... PATTERNS [FILE]...\n", 2
            patterns, rest = [rest[0]], rest[1:]
        patterns = [p for text in patterns for p in text.split("\n")]
        if "F" in flags:
            source = "|".join(re.escape(p) for p in patterns)
        else:
            try:
                source = "|".join(f"(?:{to_python_regex(p, 'E' in flags or 'P' in flags)})"
                                  for p in patterns)
            except SedError:
                return "", "grep: Unmatched [, [^, [:, [., or [=\n", 2
        if "w" in flags:
            source = rf"\b(?:{source})\b"
        if "x" in flags:
            source = rf"^(?:{source})$"
        try:
            regex = compile_regex(source, re.I if "i" in flags else 0)
        except re.error:
            return "", "grep: Invalid regular expression\n", 2

        errors, sources = [], []
        if "r" in flags or "R" in flags:
            found = []
            for name in rest or ["."]:
                root = self._path(name)
                if self.fs.is_dir(root):
                    found += [path if name.startswith("/") else posixpath.join(
                        name, posixpath.relpath(path, root)) for path in sorted(
                        self.fs.walk(root)) if self.fs.is_file(path)][:MAX_LOOP]
                else:
                    found.append(name)
            rest = found
        for name in rest or ["-"]:
            text = stdin if name == "-" else self.fs.read(self._path(name))
            if text is None:
                if "s" not in flags:
                    reason = "Is a directory" if self.fs.is_dir(self._path(name)) else \
                        "No such file or directory"
                    errors.append(f"grep: {name}: {reason}\n")
                continue
            sources.append((name, text))
        err = "".join(errors)
        named = (len(rest) > 1 or "H" in flags or "r" in flags or "R" in flags) \
            and "h" not in flags
        out, hit = [], False
        for name, text in sources:
            prefix = f"{name if name != '-' else '(standard input)'}:" if named else ""
            rows = [(n, ln) for n, ln in enumerate(text.splitlines(), 1)
                    if bool(regex.search(ln)) != ("v" in flags)]
            if limit is not None:
                rows = rows[:limit]
            hit = hit or bool(rows)
            if "q" in flags:
                continue
            if "l" in flags or "L" in flags:
                if bool(rows) == ("l" in flags):
                    out.append(f"{name if name != '-' else '(standard input)'}\n")
            elif "c" in flags:
                out.append(f"{prefix}{len(rows)}\n")
            elif "o" in flags:
                out += [f"{prefix}{f'{n}:' if 'n' in flags else ''}{m.group(0)}\n"
                        for n, ln in rows if "v" not in flags
                        for m in regex.finditer(ln) if m.group(0)]
            elif before or after:
                lines = text.splitlines()
                keep = {near: False for n, _ in rows for near in range(
                    max(1, n - before), min(len(lines), n + after) + 1)}
                keep.update({n: True for n, _ in rows})
                previous = 0
                for n in sorted(keep):
                    if previous and n > previous + 1:
                        out.append("--\n")
                    previous = n
                    mark = ":" if keep[n] else "-"
                    out.append(f"{prefix[:-1] + mark if prefix else ''}"
                               f"{f'{n}{mark}' if 'n' in flags else ''}{lines[n - 1]}\n")
            else:
                out += [f"{prefix}{f'{n}:' if 'n' in flags else ''}{ln}\n" for n, ln in rows]
        return "".join(out), err, 2 if errors and not ("q" in flags and hit) else int(not hit)

    def _wc(self, args: list[str], stdin: str) -> Result:
        long = {"--lines": "l", "--words": "w", "--chars": "m", "--bytes": "c"}
        flags = "".join(long.get(a, "") if a.startswith("--") else a[1:]
                        for a in args if a.startswith("-") and a != "-")
        files = [a for a in args if not a.startswith("-") or a == "-"]
        chosen = [c for c in "lwmc" if c in flags] or ["l", "w", "c"]

        def counts(text: str) -> dict[str, int]:
            return {"l": text.count("\n"), "w": len(text.split()), "m": len(text),
                    "c": len(_raw(text))}

        rows: list[tuple[dict[str, int], str]] = []
        err, regular, width = [], 0, 1
        for name in files or ["-"]:
            text, problem = self._read_input(name, stdin)
            if problem == "missing":
                err.append(f"wc: {shown(name)}: No such file or directory\n")
                continue
            if text is None:
                err.append(f"wc: {shown(name)}: Is a directory\n")
                text = ""
            if name == "-" or problem:  # GNU pads to 7 when an input is not a regular file
                width = 7
            elif not self._path(name).startswith(("/proc/", "/sys/")):
                regular += len(_raw(text))
            rows.append((counts(text), "" if not files else name))
        if len(files) > 1:
            rows.append(({c: sum(r[0][c] for r in rows) for c in chosen}, "total"))
        # one number for one input: no padding at all
        width = 1 if len(rows) == len(chosen) == 1 else max(width, len(str(regular)))
        out = "".join(" ".join(f"{values[c]:>{width}}" for c in chosen)
                      + (f" {name}" if name else "") + "\n" for values, name in rows)
        return out, "".join(err), 1 if err else 0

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

            def take(text: str) -> str:
                return text.encode("utf-8", "surrogateescape")[:n].decode("utf-8", "replace")
        else:
            count, files = self._count_arg(args)

            def take(text: str) -> str:
                return "".join(text.splitlines(keepends=True)[:count])
        return self._per_file("head", files, stdin, take)

    def _tail(self, args: list[str], stdin: str) -> Result:
        raw, args = self._bytes_arg(args)
        if raw is not None:
            files = [a for a in args if not a.startswith("-")]
            n = int(re.sub(r"\D", "", raw) or 0)

            def chunk(text: str) -> str:
                data = text.encode("utf-8", "surrogateescape")
                part = data[max(n - 1, 0):] if raw.startswith("+") else (data[-n:] if n else b"")
                return part.decode("utf-8", "replace")
            return self._per_file("tail", files, stdin, chunk)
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

        def take(text: str) -> str:
            lines = text.splitlines(keepends=True)
            if from_line is not None:  # tail -n +N: from line N on
                return "".join(lines[max(int(from_line[1:]) - 1, 0):])
            return "".join(lines[-count:] if count else [])
        return self._per_file("tail", files, stdin, take)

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
        text, err, status = self._gather("cut", files, stdin)
        for line in text.splitlines():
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
        return "".join(out), err, status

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
