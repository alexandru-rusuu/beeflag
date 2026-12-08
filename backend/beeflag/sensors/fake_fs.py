"""An in-memory filesystem for the fake shell. Nothing here touches the real disk."""

from __future__ import annotations

import posixpath
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..honeytokens import Honeytokens

KERNEL_RELEASE = "5.15.0-91-generic"
KERNEL_VERSION = "#101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023"
ARCH = "x86_64"
# The "dream machine": a box any cryptominer would love. 2 sockets x 32 cores x 2 threads.
CPU_MODEL = "AMD EPYC 7543 32-Core Processor"
CPU_SOCKETS = 2
CPU_CORES_PER_SOCKET = 32
CPU_THREADS_PER_CORE = 2
CPU_CORES = CPU_SOCKETS * CPU_CORES_PER_SOCKET * CPU_THREADS_PER_CORE  # 128
MEM_TOTAL_KB = 528_279_552  # 503.8 GiB: what "512 GB" looks like after the kernel's share
GPU_MODEL = "NVIDIA A100-SXM4-80GB"
GPU_COUNT = 4

BASE_DIRS = {
    "/", "/bin", "/boot", "/dev", "/dev/shm", "/etc", "/etc/ssh", "/etc/cron.d", "/home",
    "/lib", "/lib64", "/media", "/mnt", "/opt", "/proc", "/root", "/root/.ssh",
    "/root/.cache", "/run", "/sbin", "/snap", "/srv", "/sys", "/tmp", "/usr", "/usr/bin",
    "/usr/lib", "/usr/local", "/usr/local/bin", "/usr/sbin", "/usr/share", "/var",
    "/var/backups", "/var/cache", "/var/lib", "/var/log", "/var/mail", "/var/run",
    "/var/spool", "/var/tmp", "/var/www", "/var/www/html", "/data",
}


def _cpuinfo() -> str:
    blocks = []
    per_socket = CPU_CORES // CPU_SOCKETS
    for n in range(CPU_CORES):
        socket, core = n // per_socket, (n % per_socket) // CPU_THREADS_PER_CORE
        blocks.append(
            f"processor\t: {n}\n"
            "vendor_id\t: AuthenticAMD\n"
            "cpu family\t: 25\n"
            "model\t\t: 1\n"
            f"model name\t: {CPU_MODEL}\n"
            "stepping\t: 1\n"
            "cpu MHz\t\t: 2794.748\n"
            "cache size\t: 512 KB\n"
            f"physical id\t: {socket}\nsiblings\t: {per_socket}\ncore id\t\t: {core}\n"
            f"cpu cores\t: {CPU_CORES_PER_SOCKET}\n"
            "flags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat "
            "pse36 clflush mmx fxsr sse sse2 ht syscall nx mmxext fxsr_opt pdpe1gb rdtscp lm "
            "constant_tsc rep_good nopl cpuid pni pclmulqdq ssse3 fma cx16 sse4_1 sse4_2 "
            "x2apic movbe popcnt aes xsave avx f16c rdrand hypervisor lahf_lm cmp_legacy "
            "abm sse4a misalignsse 3dnowprefetch bmi1 avx2 smep bmi2 erms rdseed adx smap "
            "clflushopt clwb sha_ni xsaveopt vaes vpclmulqdq rdpid\n"
            "bogomips\t: 5589.49\n"
            "address sizes\t: 48 bits physical, 48 bits virtual\n"
        )
    return "\n".join(blocks) + "\n"


def _meminfo() -> str:
    free = MEM_TOTAL_KB - 9_412_096
    return (f"MemTotal:       {MEM_TOTAL_KB} kB\nMemFree:        {free} kB\n"
            f"MemAvailable:   {free + 3_100_000} kB\nBuffers:          412188 kB\n"
            "Cached:          3528012 kB\nSwapCached:            0 kB\n"
            "SwapTotal:             0 kB\nSwapFree:              0 kB\n"
            "HugePages_Total:       0\nHugePages_Free:        0\nHugepagesize:       2048 kB\n")


def base_files(hostname: str, username: str,
               honeytokens: Honeytokens | None = None) -> dict[str, str]:
    home = "/root" if username == "root" else f"/home/{username}"
    files = {
        "/etc/hostname": f"{hostname}\n",
        "/etc/hosts": f"127.0.0.1 localhost\n127.0.1.1 {hostname}\n\n"
        "::1     ip6-localhost ip6-loopback\nfe00::0 ip6-localnet\n",
        "/etc/issue": "Ubuntu 22.04.3 LTS \\n \\l\n\n",
        "/etc/os-release": 'PRETTY_NAME="Ubuntu 22.04.3 LTS"\nNAME="Ubuntu"\n'
        'VERSION_ID="22.04"\nVERSION="22.04.3 LTS (Jammy Jellyfish)"\n'
        "VERSION_CODENAME=jammy\nID=ubuntu\nID_LIKE=debian\n"
        'HOME_URL="https://www.ubuntu.com/"\nUBUNTU_CODENAME=jammy\n',
        "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\n"
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        "bin:x:2:2:bin:/bin:/usr/sbin/nologin\nsys:x:3:3:sys:/dev:/usr/sbin/nologin\n"
        "sync:x:4:65534:sync:/bin:/bin/sync\n"
        "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
        "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
        "systemd-network:x:100:102:systemd Network Management,,,:/run/systemd:"
        "/usr/sbin/nologin\n"
        "sshd:x:105:65534::/run/sshd:/usr/sbin/nologin\n"
        "ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\n",
        "/etc/shadow": "root:*:19676:0:99999:7:::\ndaemon:*:19676:0:99999:7:::\n"
        "bin:*:19676:0:99999:7:::\nwww-data:*:19676:0:99999:7:::\n"
        "sshd:*:19676:0:99999:7:::\nubuntu:!:19676:0:99999:7:::\n",
        "/etc/group": "root:x:0:\nsudo:x:27:ubuntu\nwww-data:x:33:\nubuntu:x:1000:\n",
        "/etc/resolv.conf": "nameserver 127.0.0.53\noptions edns0 trust-ad\nsearch .\n",
        "/etc/crontab": "SHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:"
        "/usr/sbin:/usr/bin\n\n17 *\t* * *\troot\tcd / && run-parts --report /etc/cron.hourly\n",
        "/etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\n"
        "PermitRootLogin yes\nPasswordAuthentication yes\nKbdInteractiveAuthentication no\n"
        "UsePAM yes\nX11Forwarding yes\nPrintMotd no\n"
        "Subsystem sftp /usr/lib/openssh/sftp-server\n",
        "/proc/cpuinfo": _cpuinfo(),
        "/proc/meminfo": _meminfo(),
        "/proc/version": f"Linux version {KERNEL_RELEASE} (buildd@lcy02-amd64-045) "
        "(gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0, GNU ld (GNU Binutils for Ubuntu) "
        f"2.38) {KERNEL_VERSION}\n",
        "/proc/mounts": "/dev/sda1 / ext4 rw,relatime,discard,errors=remount-ro 0 0\n"
        "proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n"
        "tmpfs /run tmpfs rw,nosuid,nodev,noexec,relatime,size=400512k,mode=755 0 0\n",
        f"{home}/.bashrc": "# ~/.bashrc: executed by bash(1) for non-login shells.\n"
        "[ -z \"$PS1\" ] && return\nHISTCONTROL=ignoreboth\nshopt -s histappend\n"
        "HISTSIZE=1000\nHISTFILESIZE=2000\nalias ll='ls -alF'\nalias la='ls -A'\n",
        f"{home}/.profile": "# ~/.profile: executed by Bourne-compatible login shells.\n"
        'if [ "$BASH" ]; then\n  if [ -f ~/.bashrc ]; then\n    . ~/.bashrc\n  fi\nfi\n',
        f"{home}/.bash_history": "",
        f"{home}/.ssh/authorized_keys": "",
        "/var/log/auth.log": "",
        "/var/log/syslog": "",
        "/var/www/html/index.html": "<html><body><h1>It works!</h1></body></html>\n",
        "/etc/fstab": "LABEL=cloudimg-rootfs\t/\text4\tdiscard,errors=remount-ro\t0 1\n"
        "/dev/nvme1n1\t/data\txfs\tdefaults,noatime\t0 2\n",
    }
    if honeytokens is not None:
        files[f"{home}/.aws/credentials"] = honeytokens.aws_credentials()
        files["/var/www/html/.env"] = honeytokens.env_file()
        files["/var/www/html/.git/config"] = honeytokens.git_config()
    return files


class FakeFS:
    def __init__(self, hostname: str, username: str,
                 honeytokens: Honeytokens | None = None):
        self.dirs: set[str] = set(BASE_DIRS)
        if username != "root":
            self.dirs |= {f"/home/{username}", f"/home/{username}/.ssh"}
        self.dirs.add("/home/ubuntu")
        if honeytokens is not None:
            home = "/root" if username == "root" else f"/home/{username}"
            self.dirs |= {f"{home}/.aws", "/var/www/html/.git", "/data"}
        self.files: dict[str, str] = base_files(hostname, username, honeytokens)
        self.modes: dict[str, str] = {}

    @staticmethod
    def resolve(cwd: str, path: str, home: str) -> str:
        if path == "~" or path.startswith("~/"):
            path = home + path[1:]
        return posixpath.normpath(posixpath.join(cwd, path)).replace("//", "/")

    def is_dir(self, path: str) -> bool:
        return path in self.dirs

    def is_file(self, path: str) -> bool:
        return path in self.files

    def exists(self, path: str) -> bool:
        return self.is_dir(path) or self.is_file(path)

    def listdir(self, path: str) -> list[str]:
        names = {
            posixpath.basename(p)
            for p in (*self.dirs, *self.files)
            if p != path and posixpath.dirname(p) == path
        }
        return sorted(names)

    def read(self, path: str) -> str | None:
        return self.files.get(path)

    def write(self, path: str, content: str, append: bool = False) -> bool:
        if not self.is_dir(posixpath.dirname(path)) or self.is_dir(path):
            return False
        self.files[path] = (self.files.get(path, "") if append else "") + content
        return True

    def mkdir(self, path: str, parents: bool = False) -> bool:
        if self.exists(path):
            return parents and self.is_dir(path)
        parent = posixpath.dirname(path)
        if not self.is_dir(parent):
            if not parents:
                return False
            self.mkdir(parent, parents=True)
        self.dirs.add(path)
        return True

    def remove(self, path: str, recursive: bool = False) -> bool:
        if self.is_file(path):
            del self.files[path]
            return True
        if self.is_dir(path) and path != "/":
            if self.listdir(path) and not recursive:
                return False
            prefix = path.rstrip("/") + "/"
            self.dirs = {d for d in self.dirs if d != path and not d.startswith(prefix)}
            self.files = {f: c for f, c in self.files.items() if not f.startswith(prefix)}
            return True
        return False
