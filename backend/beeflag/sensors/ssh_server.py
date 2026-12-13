"""The SSH honeypot.

It looks like a stock Ubuntu OpenSSH server, records every login attempt, lets weak
credentials in, and hands the attacker a :class:`FakeShell`.
"""

from __future__ import annotations

import asyncio
import logging
import random
import re
import time
import uuid
from collections import OrderedDict
from pathlib import Path

import asyncssh
from asyncssh.encryption import get_encryption_algs
from asyncssh.kex import get_kex_algs
from asyncssh.mac import get_mac_algs

from ..classify import classify_command, extract_urls
from ..config import Settings
from ..honeytokens import Honeytokens
from ..store import Recorder
from .fake_fs import DREAM, EVM_USERS, SERVICE_USERS, SOLANA_USERS, STEALTH, FakeFS
from .fake_sftp import FakeSFTPServer
from .fake_shell import FakeShell
from .shell_parse import is_incomplete
from .uploads import (
    MAX_FS_COPY,
    read_stdin,
    reads_script,
    reads_stdin,
    receive_scp,
    save_sample,
    scp_sink_target,
)

log = logging.getLogger("beeflag.ssh")

IDLE_TIMEOUT = 180  # seconds without input before an interactive shell is closed
MAX_SESSION = 15 * 60  # hard limit for one session
MAX_COMMANDS = 1000
MAX_LINE = 64 * 1024  # longer commands are cut here; the full text is kept as a sample
MAX_ENV = 4096  # characters of each client environment variable that are recorded
MAX_FAILED_AUTH = 6  # OpenSSH's default MaxAuthTries

WEAK_USERS = {
    "root", "admin", "administrator", "user", "ubuntu", "test", "guest", "pi", "oracle",
    "support", "ftpuser", "git", "postgres", "mysql", "debian", "centos", "ec2-user", "dev",
    "deploy", "server", "default", "operator", "service", "sysadmin", "www", "web",
} | SOLANA_USERS | EVM_USERS | SERVICE_USERS  # node and service accounts: let them in
CRYPTO_USERS = SOLANA_USERS | EVM_USERS
WEAK_PASSWORDS = {
    "123456", "1234", "12345", "12345678", "123456789", "1234567890", "password",
    "password1", "Password", "passw0rd", "P@ssw0rd", "admin", "admin123", "admin@123",
    "root", "root123", "toor", "qwerty", "qwerty123", "123123", "111111", "000000",
    "abc123", "test", "test123", "guest", "default", "changeme", "letmein", "welcome",
    "ubuntu", "raspberry", "1q2w3e4r", "1qaz2wsx", "zaq12wsx", "pass", "123qwe", "Aa123456",
}

# What a stock Ubuntu 22.04 sshd (OpenSSH 8.9p1) offers, in its order, so scanners that
# fingerprint the key exchange (HASSH, ssh-audit) see a normal server. asyncssh cannot do
# sntrup761x25519, the only entry we have to leave out.
OPENSSH_KEX = [
    "curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384", "ecdh-sha2-nistp521", "sntrup761x25519-sha512@openssh.com",
    "diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512",
    "diffie-hellman-group18-sha512", "diffie-hellman-group14-sha256",
]
OPENSSH_CIPHERS = [
    "chacha20-poly1305@openssh.com", "aes128-ctr", "aes192-ctr", "aes256-ctr",
    "aes128-gcm@openssh.com", "aes256-gcm@openssh.com",
]
OPENSSH_MACS = [
    "umac-64-etm@openssh.com", "umac-128-etm@openssh.com", "hmac-sha2-256-etm@openssh.com",
    "hmac-sha2-512-etm@openssh.com", "hmac-sha1-etm@openssh.com", "umac-64@openssh.com",
    "umac-128@openssh.com", "hmac-sha2-256", "hmac-sha2-512", "hmac-sha1",
]
FS_CACHE_SIZE = 1000  # attackers coming back get their files back, like on a real box
FS_CACHE_TTL = 7 * 24 * 3600

# Troll mode only: old bots still speak these, but no modern sshd offers them.
LEGACY_KEX = ["diffie-hellman-group-exchange-sha1", "diffie-hellman-group1-sha1"]
LEGACY_CIPHERS = ["aes128-cbc", "aes256-cbc", "3des-cbc"]
LEGACY_MACS = ["hmac-md5", "hmac-sha1-96"]


def _normalize_ip(ip: str) -> str:
    return ip[7:] if ip.startswith("::ffff:") else ip


class LoginPolicy:
    """Decides which logins "succeed": ``weak`` (default), ``all`` or ``none``."""

    def __init__(self, mode: str = "weak"):
        if mode not in {"weak", "all", "none"}:
            raise ValueError(f"unknown login policy {mode!r}")
        self.mode = mode

    def allows(self, username: str, password: str) -> bool:
        if self.mode == "all":
            return True
        if self.mode == "none":
            return False
        if username in WEAK_USERS and password in CRYPTO_USERS:
            return True  # node bots cross names: solana/firedancer, ubuntu/shredstream
        # the default-password variants bots pair with a name: kafka, kafka123, erp@123, ...
        variants = {username + s for s in ("", "1", "123", "@123", "1234", "2024", "2025", "!")}
        return username in WEAK_USERS and (password in WEAK_PASSWORDS or password in variants)


class SensorContext:
    def __init__(self, settings: Settings, recorder: Recorder):
        self.settings = settings
        self.recorder = recorder
        self.store = recorder.store
        self.policy = LoginPolicy(settings.ssh_login_policy)
        self.honeytokens = Honeytokens.from_settings(settings)
        self._filesystems: OrderedDict[tuple[str, str], tuple[float, FakeFS]] = OrderedDict()

    def filesystem(self, ip: str, username: str) -> FakeFS:
        """The same attacker sees the same files on every visit (bounded LRU)."""
        key, now = (ip, username), time.time()
        hit = self._filesystems.pop(key, None)
        fs = hit[1] if hit and now - hit[0] < FS_CACHE_TTL else FakeFS(
            self.settings.ssh_hostname, username, self.honeytokens,
            DREAM if self.settings.troll else STEALTH)
        self._filesystems[key] = (now, fs)
        while len(self._filesystems) > FS_CACHE_SIZE:
            self._filesystems.popitem(last=False)
        return fs


class HoneypotServer(asyncssh.SSHServer):
    """One instance per incoming connection."""

    def __init__(self, ctx: SensorContext):
        self.ctx = ctx
        self.session_id = uuid.uuid4().hex
        self.src_ip = "0.0.0.0"
        self.src_port: int | None = None
        self.username = "root"
        self.failed_auth = 0
        self._conn: asyncssh.SSHServerConnection | None = None
        self._version_recorded = False

    @property
    def sensor(self) -> str:
        return self.ctx.settings.sensor_name

    def _record(self, fn, /, *args, **kwargs) -> None:
        self.ctx.recorder.submit(fn, self.session_id, self.sensor, self.src_ip,
                                 self.src_port, *args, **kwargs)

    def _record_version(self) -> None:
        if self._version_recorded or self._conn is None:
            return
        version = self._conn.get_extra_info("client_version")
        if version:
            self._version_recorded = True
            self._record(self.ctx.store.record_ssh_client_version, version)

    # -- connection lifecycle --------------------------------------------------------------

    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        self._conn = conn
        peer = conn.get_extra_info("peername") or ("0.0.0.0", None)
        self.src_ip, self.src_port = _normalize_ip(peer[0]), peer[1]
        conn.set_extra_info(beeflag_server=self)
        log.info("SSH connection from %s:%s", self.src_ip, self.src_port)
        self._record(self.ctx.store.record_ssh_connect)

    def connection_lost(self, exc: Exception | None) -> None:
        self._record_version()
        self._record(self.ctx.store.record_ssh_disconnect)

    # -- authentication --------------------------------------------------------------------

    def begin_auth(self, username: str) -> bool:
        self._record_version()
        return True  # always ask for credentials

    def password_auth_supported(self) -> bool:
        return True

    def validate_password(self, username: str, password: str) -> bool:
        success = self.ctx.policy.allows(username, password)
        self._record(self.ctx.store.record_ssh_auth, method="password", username=username,
                     password=password, success=success)
        if success:
            self.username = username
            log.info("SSH login accepted for %s from %s", username, self.src_ip)
        else:
            self._count_failure()
        return success

    def public_key_auth_supported(self) -> bool:
        return True

    def validate_public_key(self, username: str, key: asyncssh.SSHKey) -> bool:
        self._record(self.ctx.store.record_ssh_auth, method="publickey", username=username,
                     key_type=key.get_algorithm(), key_fingerprint=key.get_fingerprint(),
                     success=False)
        self._count_failure()
        return False

    def kbdint_auth_supported(self) -> bool:
        return False

    def _count_failure(self) -> None:
        self.failed_auth += 1
        if self.failed_auth >= MAX_FAILED_AUTH and self._conn is not None:
            asyncio.get_running_loop().call_later(0.2, self._conn.close)

    # -- forwarding: recorded, always denied ------------------------------------------------

    def connection_requested(self, dest_host: str, dest_port: int, orig_host: str,
                             orig_port: int) -> bool:
        self._record(self.ctx.store.record_ssh_tunnel, dest_host=dest_host,
                     dest_port=dest_port)
        return False

    def server_requested(self, listen_host: str, listen_port: int) -> bool:
        self._record(self.ctx.store.record_ssh_tunnel, dest_host=f"listen:{listen_host}",
                     dest_port=listen_port)
        return False


def _record_command(server: HoneypotServer, command: str, output: str, mode: str) -> None:
    server._record(
        server.ctx.store.record_ssh_command, command=command, output=output, mode=mode,
        tags=classify_command(command), urls=extract_urls(command),
    )


MAX_TROLL_PAUSE = 20.0  # seconds; bots give up on slower commands and we lose the data


async def _troll_pause(shell: FakeShell) -> None:
    """Troll mode: every answer takes a while, downloads and "rm -rf /" much longer."""
    if not shell.troll:
        return
    delay = random.uniform(0.4, 1.8) + shell.pending_delay
    shell.pending_delay = 0.0
    await asyncio.sleep(min(delay, MAX_TROLL_PAUSE))


async def handle_process(process: asyncssh.SSHServerProcess) -> None:
    server: HoneypotServer = process.get_extra_info("beeflag_server")
    settings = server.ctx.settings
    shell = FakeShell(settings.ssh_hostname, server.username, server.src_ip,
                      honeytokens=server.ctx.honeytokens, troll=settings.troll,
                      fs=server.ctx.filesystem(server.src_ip, server.username))

    _record_env(server, process.env)
    if process.subsystem:  # sftp has its own handler; anything else does not exist
        _record_command(server, f"subsystem {process.subsystem}",
                        f"subsystem request for {process.subsystem} failed\n", "exec")
        process.exit(1)
        return

    if process.command is not None:  # "ssh host <command>"
        command = process.command[:MAX_LINE]
        if len(process.command) > MAX_LINE:  # padding to push the payload out of the log
            full = process.command.encode("utf-8", "replace")
            _keep_upload(server, shell, "(long command)", full, len(full), "long-command",
                         command[:200])
        target = scp_sink_target(command)
        if target is not None:
            await _scp_upload(process, server, shell, command, target)
            return
        script = reads_script(command)
        binary = script or reads_stdin(command)
        logged = command
        if binary:  # the file or the program itself is piped in: keep it as a sample
            data = await read_stdin(process)
            if data:
                name = "(stdin script)" if script else _redirect_target(command)
                _keep_upload(server, shell, name, data, len(data), "stdin", command)
                shell.pending_stdin = data[:MAX_FS_COPY].decode("latin-1")
                if script:
                    text = data[:MAX_LINE].decode("utf-8", "replace").rstrip("\n")
                    logged = f"{command} <<'EOF'\n{text}\nEOF"
        shell.arg0 = "bash"  # sshd runs "bash -c command", without a terminal unless asked
        shell.has_tty = process.get_terminal_type() is not None
        output, status = shell.run(command)
        _record_command(server, logged, output, "exec")
        await _troll_pause(shell)
        process.stdout.write(output.encode() if binary else output)
        process.exit(status)
        return

    try:
        await _interactive(process, server, shell)
    finally:
        shell.save_history()


def _record_env(server: HoneypotServer, env) -> None:
    """Variables the client sent with the channel (``SendEnv``, ``ssh -o SetEnv=...``)."""
    if not env:
        return
    pairs = {str(k)[:128]: str(v)[:MAX_ENV] for k, v in list(env.items())[:64]}
    text = " ".join(f"{k}={v}" for k, v in pairs.items())
    server._record(server.ctx.store.record_ssh_note, type_="ssh.env",
                   message=f"client environment: {text}", data={"env": pairs})


def _record_limit(server: HoneypotServer, reason: str, commands: int) -> None:
    server._record(server.ctx.store.record_ssh_note, type_="ssh.limit",
                   message=f"session closed by the sensor: {reason} ({commands} commands)",
                   data={"reason": reason, "commands": commands})


def _unsent_input(process: asyncssh.SSHServerProcess) -> str:
    """What was typed at the prompt but never sent with Enter (asyncssh's line editor)."""
    editor = getattr(process.channel, "_editor", None)
    return str(getattr(editor, "_line", "") or "")


def _redirect_target(command: str) -> str:
    match = re.search(r">{1,2}\s*([^\s;&|]+)|\bof=([^\s;&|]+)", command)
    return (match.group(1) or match.group(2)).strip("'\"") if match else "-"


def _keep_upload(server: HoneypotServer, shell: FakeShell, name: str, data: bytes, size: int,
                 method: str, command: str) -> None:
    """Store the sample, mirror it in the fake filesystem and record the upload."""
    path = name if name.startswith("(") else shell._path(name)
    sha256 = save_sample(server.ctx.settings.data_dir, data)
    log.info("%s upload from %s: %s (%d bytes, sha256 %s)", method, server.src_ip, path,
             size, sha256)
    server._record(server.ctx.store.record_ssh_upload, path=path, size=size, sha256=sha256,
                   method=method, command=command)


async def _scp_upload(process: asyncssh.SSHServerProcess, server: HoneypotServer,
                      shell: FakeShell, command: str, target: str) -> None:
    received: list[str] = []

    async def on_file(name: str, size: int, data: bytes) -> None:
        path = shell._path(target)
        if shell.fs.is_dir(path):
            path = f"{path.rstrip('/')}/{name}"
        await asyncio.to_thread(_keep_upload, server, shell, path, data, size, "scp", command)
        shell.fs.write(path, data[:MAX_FS_COPY].decode("latin-1") if size <= MAX_FS_COPY
                       else "")
        received.append(f"{path} ({size} bytes)")

    status = await receive_scp(process, on_file)
    _record_command(server, command, "".join(f"received {r}\n" for r in received), "exec")
    process.exit(status)


async def _interactive(process: asyncssh.SSHServerProcess, server: HoneypotServer,
                       shell: FakeShell) -> None:
    settings = server.ctx.settings

    started = time.monotonic()
    motd = shell.motd()
    if settings.troll and settings.ssh_motd_banner:
        motd += f"\n  {settings.ssh_motd_banner}\n"
    process.stdout.write(motd + "\n")
    commands = 0
    pending = ""  # an unfinished loop, quote or here-document: the prompt becomes "> "
    while not shell.exited and commands < MAX_COMMANDS:
        process.stdout.write("> " if pending else shell.prompt)
        remaining = MAX_SESSION - (time.monotonic() - started)
        if remaining <= 0:
            break
        try:
            line = await asyncio.wait_for(process.stdin.readline(),
                                          timeout=min(IDLE_TIMEOUT, remaining))
        except (asyncssh.TerminalSizeChanged, asyncssh.BreakReceived,
                asyncssh.SignalReceived):
            process.stdout.write("\n")
            pending = ""
            continue
        except (TimeoutError, asyncssh.Error, ConnectionError):
            break
        if not line:  # EOF
            break
        if not line.endswith("\n"):  # last line without a newline: not run, but recorded
            _record_command(server, line[:MAX_LINE], "", "unsent")
            break
        command = (pending + line.rstrip("\r\n"))[:MAX_LINE]
        if not command.strip():
            continue
        pending = f"{command}\n" if len(command) < MAX_LINE and is_incomplete(command) else ""
        if pending:
            continue
        output, _ = shell.run(command)
        commands += 1
        _record_command(server, command, output, "shell")
        await _troll_pause(shell)
        if output:
            process.stdout.write(output)
    unsent = (pending + _unsent_input(process)).strip()
    if unsent:
        _record_command(server, unsent[:MAX_LINE], "", "unsent")
    if commands >= MAX_COMMANDS:
        _record_limit(server, "too many commands", commands)
    elif not shell.exited and time.monotonic() - started >= MAX_SESSION:
        _record_limit(server, "session time limit", commands)
    if shell.exited:
        process.stdout.write("logout\n")
    process.exit(0)


def _sftp_factory(chan: asyncssh.SSHServerChannel) -> FakeSFTPServer:
    server: HoneypotServer = chan.get_connection().get_extra_info("beeflag_server")
    settings = server.ctx.settings
    shell = FakeShell(settings.ssh_hostname, server.username, server.src_ip,
                      honeytokens=server.ctx.honeytokens, troll=settings.troll,
                      fs=server.ctx.filesystem(server.src_ip, server.username))
    _record_env(server, chan.get_environment())

    def on_command(action: str, output: str) -> None:
        _record_command(server, f"sftp> {action}", output, "sftp")

    def on_upload(path: str, data: bytes) -> None:
        _keep_upload(server, shell, path, data, len(data), "sftp", f"sftp> put {path}")

    return FakeSFTPServer(chan, shell.fs, server.username, on_command, on_upload)


def load_host_keys(key_dir: Path) -> list[asyncssh.SSHKey]:
    """Load the server's host keys, creating them on first run so the fingerprint stays put."""
    key_dir.mkdir(parents=True, exist_ok=True)
    keys = []
    for algorithm, name in (("ssh-rsa", "ssh_host_rsa_key"),
                            ("ecdsa-sha2-nistp256", "ssh_host_ecdsa_key"),
                            ("ssh-ed25519", "ssh_host_ed25519_key")):
        path = key_dir / name
        if path.exists():
            keys.append(asyncssh.read_private_key(str(path)))
        else:
            key = asyncssh.generate_private_key(algorithm, key_size=3072) \
                if algorithm == "ssh-rsa" else asyncssh.generate_private_key(algorithm)
            key.write_private_key(str(path))
            keys.append(key)
    return keys


def _host_keypairs(key_dir: Path, legacy: bool) -> list[asyncssh.SSHKeyPair]:
    """Offer host key algorithms in OpenSSH 8.9's order; it no longer signs with ssh-rsa."""
    pairs = asyncssh.load_keypairs(load_host_keys(key_dir))
    for pair in pairs:
        if pair.algorithm == b"ssh-rsa":
            pair.host_key_algorithms = [b"rsa-sha2-512", b"rsa-sha2-256"] + (
                [b"ssh-rsa"] if legacy else [])
    return pairs


async def start_ssh_server(settings: Settings, recorder: Recorder,
                           port: int | None = None) -> asyncssh.SSHAcceptor:
    ctx = SensorContext(settings, recorder)
    def supported(wanted: list[str], available: list[bytes]) -> list[str]:
        names = {a.decode() for a in available}
        return [a for a in wanted if a in names]

    legacy = settings.troll  # a real 22.04 box refuses these; offering them is a tell
    kex = supported(OPENSSH_KEX, get_kex_algs()) + (LEGACY_KEX if legacy else [])
    ciphers = supported(OPENSSH_CIPHERS, get_encryption_algs()) + (
        LEGACY_CIPHERS if legacy else [])
    macs = supported(OPENSSH_MACS, get_mac_algs()) + (LEGACY_MACS if legacy else [])
    return await asyncssh.create_server(
        lambda: HoneypotServer(ctx),
        settings.ssh_host,
        settings.ssh_port if port is None else port,
        server_host_keys=_host_keypairs(settings.host_key_dir, legacy),
        server_version=settings.ssh_version,
        process_factory=handle_process,
        encoding="utf-8",
        errors="replace",
        utf8_decode_errors="replace",
        rdns_lookup=False,
        kex_algs=kex,
        encryption_algs=ciphers,
        mac_algs=macs,
        compression_algs=["none", "zlib@openssh.com"],
        login_timeout=60,
        keepalive_interval=30,
        keepalive_count_max=3,
        allow_scp=False,
        sftp_factory=_sftp_factory,
        max_line_length=MAX_LINE,
        agent_forwarding=False,
        x11_forwarding=False,
    )
