"""Tag shell commands and HTTP requests with what they are probably trying to do."""

from __future__ import annotations

import re

# -- shell commands ----------------------------------------------------------------------

RECON_COMMANDS = {
    "uname", "whoami", "id", "w", "who", "uptime", "hostname", "lscpu", "nproc", "free",
    "df", "ifconfig", "ip", "lspci", "lsblk", "dmidecode", "getconf", "ps", "top", "env",
    "printenv", "last", "lastlog", "arch", "netstat", "ss", "groups", "locale", "lsb_release",
}
# run as programs, not read as files: "cat /etc/passwd" is recon, "passwd" is not
CREDENTIAL_COMMANDS = {"passwd", "chpasswd", "usermod", "useradd", "adduser"}
DOWNLOAD_COMMANDS = {"wget", "curl", "tftp", "ftpget", "scp", "lwp-download", "fetch"}

# Probes that only make sense for telling a honeypot from a real box: counting files, /proc
# entries or log lines, looking for Cowrie/Kippo, or writing a marker to read it back later.
HONEYPOT_CHECK = re.compile(
    r"cowrie|kippo|honeypot|dionaea|sshesame|heralding|"
    r"find\s+/\s.*\|\s*wc\b|ls\s+/proc\b.*\|\s*(grep.*\|\s*)?wc\b|"
    r"/proc/net/(tcp|dev)\b.*(\|\s*wc\b|awk)|(wc\s+-l|awk\s.*)\s/proc/net/|"
    r"(auth\.log|/var/log/secure|/var/log/messages|bash_history|ash_history)\b.*\|\s*wc\b|"
    r"for\s+\w+\s+in\s+/tmp\s+/var/tmp\s+/dev/shm",
    re.I,
)

_COMMAND_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("honeypot-check", HONEYPOT_CHECK),
    ("wallet-theft", re.compile(
        r"keypair\.json|/keystore\b|keystore/UTC--|\.config/solana|\.ethereum/|wallet\.dat|"
        r"\bmnemonic|seed[ _-]?phrase|\.electrum|\.bitcoin/|password\.txt|jwt\.hex", re.I)),
    ("recon", re.compile(r"/proc/(cpuinfo|meminfo|version|uptime)|/etc/(issue|os-release)", re.I)),
    ("persistence", re.compile(
        r"authorized_keys|crontab|/etc/rc\.local|systemctl\s+enable|/etc/init\.d|"
        r"\.bashrc|\.profile|/etc/cron", re.I)),
    ("miner", re.compile(
        r"xmrig|minerd|cpuminer|stratum\+tcp|nicehash|monero|c3pool|supportxmr|nanopool|"
        r"moneroocean|xmr", re.I)),
    ("cleanup", re.compile(
        r"history\s+-c|unset\s+HISTFILE|HISTFILE=/dev/null|rm\s+-rf?\s+\S*\.bash_history|"
        r">\s*/var/log|rm\s+-rf?\s+/var/log", re.I)),
    ("execution", re.compile(
        r"chmod\s+(\+x|[0-7]*[1357])\b|\bsh\s+\S+\.sh|\bbash\s+\S+\.sh|\./\S+|perl\s+-e|"
        r"python[0-9.]*\s+-c|\bnohup\b|\|\s*(ba)?sh\b", re.I)),
    ("botnet", re.compile(
        r"mirai|gafgyt|bashlite|mozi|tsunami|kaiten|/bins/|\.(arm[4-7]?|mips|mpsl|x86|m68k|"
        r"ppc|sh4|spc)\b", re.I)),
    ("defense-evasion", re.compile(
        r"chattr\s+[-+]i|setenforce\s+0|ufw\s+disable|iptables\s+-F|systemctl\s+stop\s+"
        r"(firewalld|apparmor)|pkill\s+-9|kill\s+-9", re.I)),
]

_SEGMENT_SPLIT = re.compile(r"\|\||&&|[;|&\n]")
URL_RE = re.compile(r"\b(?:https?|ftp|tftp)://[^\s'\"`;|&<>)]+", re.I)


def _heads(command: str) -> list[str]:
    """The program name of every segment of a command line (``a; b | c`` -> a, b, c)."""
    heads = []
    for segment in _SEGMENT_SPLIT.split(command):
        words = segment.strip().split()
        while words and ("=" in words[0] or words[0] in {"sudo", "busybox", "nohup", "exec"}):
            words = words[1:]
        if words:
            heads.append(words[0].rsplit("/", 1)[-1])
    return heads


def classify_command(command: str) -> list[str]:
    tags: list[str] = []
    heads = set(_heads(command))
    if heads & RECON_COMMANDS:
        tags.append("recon")
    if heads & DOWNLOAD_COMMANDS or URL_RE.search(command):
        tags.append("download")
    if heads & CREDENTIAL_COMMANDS:
        tags.append("credential-change")
    for tag, pattern in _COMMAND_RULES:
        if tag not in tags and pattern.search(command):
            tags.append(tag)
    return tags


def extract_urls(command: str) -> list[str]:
    seen: list[str] = []
    for url in URL_RE.findall(command):
        if url not in seen:
            seen.append(url)
    return seen


# -- HTTP requests -----------------------------------------------------------------------

_PATH_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("env-file", re.compile(r"/\.env(\.[\w-]+)?$|/\.env\b", re.I)),
    ("git-exposure", re.compile(r"/\.git(/|$)", re.I)),
    ("wordpress", re.compile(r"wp-(login|admin|content|includes|json|config)|xmlrpc\.php", re.I)),
    ("phpmyadmin", re.compile(r"phpmyadmin|/pma/|/myadmin|/mysqladmin", re.I)),
    ("router-exploit", re.compile(
        r"/boaform|/GponForm|/cgi-bin/luci|/HNAP1|/setup\.cgi|/goform/|/picsdesc\.xml|"
        r"/tmUnblock\.cgi|/shell\?|/cgi-bin/ViewLog\.asp|/apply\.cgi|/currentsetting\.htm|"
        r"/ctrlt/|/device\.rsp", re.I)),
    ("cgi-bin", re.compile(r"/cgi-bin/", re.I)),
    ("config-leak", re.compile(
        r"/config\.(json|ya?ml|php|js)|/\.aws/|/\.docker|/server-status|/actuator|"
        r"/\.DS_Store|/\.vscode|/\.ssh|/sftp-config\.json|/docker-compose\.ya?ml|"
        r"/\.npmrc|/\.htpasswd|/web\.config|/appsettings\.json|/phpinfo\.php|/info\.php|"
        r"/backup|\.sql$|\.bak$", re.I)),
    ("php-rce", re.compile(
        r"eval-stdin\.php|phpunit|invokefunction|allow_url_include|php://input|"
        r"think\\app|/vendor/", re.I)),
    ("admin-panel", re.compile(
        r"^/(admin|administrator|login|manager/html|console|solr|jenkins|druid|"
        r"user/login|dashboard)\b", re.I)),
]

_PAYLOAD_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("log4shell", re.compile(r"\$\{(jndi|\$\{|lower:|upper:|env:)", re.I)),
    ("shellshock", re.compile(r"\(\)\s*\{\s*:?\s*;\s*\}\s*;")),
    ("path-traversal", re.compile(r"\.\./|\.\.%2f|%2e%2e|\.%2e|%2e\.|\.\.\\", re.I)),
    ("sql-injection", re.compile(
        r"union(\s|\+|%20|/\*\*/)+(all(\s|\+|%20)+)?select|'\s*or\s*'?1'?\s*=\s*'?1|"
        r"sleep\(\d+\)|benchmark\(|information_schema|waitfor(\s|%20)+delay", re.I)),
    ("command-injection", re.compile(
        r"(;|\||`|\$\(|%3b|%7c|%60)\s*(wget|curl|cat|id|uname|sh|bash|busybox|echo|nc)\b",
        re.I)),
    ("xss", re.compile(r"<script|javascript:|onerror=|%3cscript", re.I)),
]

_SCANNER_UA = re.compile(
    r"zgrab|masscan|nmap|nuclei|censys|shodan|expanse|internet-measurement|paloalto|"
    r"nikto|sqlmap|gobuster|dirbuster|l9explore|l9tcpid|leakix|odin|modat|onyphe|"
    r"netcraft|httpx|fuzz|wpscan|criminalip|visionheight|keydrop|zmap|netsystemsresearch|"
    r"bitsight|abuse\.xyz|projectdiscovery", re.I)


def classify_http(
    method: str,
    path: str,
    query: str = "",
    body: str = "",
    user_agent: str | None = None,
    headers: dict[str, str] | None = None,
    absolute_target: bool = False,
) -> list[str]:
    tags: list[str] = []
    for tag, pattern in _PATH_RULES:
        if pattern.search(path) and tag not in tags:
            tags.append(tag)
    payload = "\n".join([path, query, body, *(headers or {}).values()])
    for tag, pattern in _PAYLOAD_RULES:
        if pattern.search(payload):
            tags.append(tag)
    if method.upper() == "CONNECT" or absolute_target:
        tags.append("proxy-probe")
    if not user_agent:
        tags.append("no-user-agent")
    elif _SCANNER_UA.search(user_agent):
        tags.append("scanner")
    return tags
