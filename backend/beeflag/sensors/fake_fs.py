"""An in-memory filesystem for the fake shell. Nothing here touches the real disk.

The filesystem has two layers. A large, read-only *system* layer (binaries, libraries,
man pages, /etc) is built once and shared by every session, so a ``find /`` looks like a
real Ubuntu install without each session paying for thousands of entries. Each
:class:`FakeFS` keeps only its own changes on top: files written, directories created and
paths deleted. That keeps one filesystem per attacker IP cheap enough to remember between
sessions.
"""

from __future__ import annotations

import posixpath
import random
import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..honeytokens import Honeytokens

KERNEL_RELEASE = "5.15.0-91-generic"
KERNEL_VERSION = "#101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023"
ARCH = "x86_64"


@dataclass(frozen=True)
class Machine:
    """The hardware the fake server claims to have."""

    cpu_model: str
    vendor: str
    sockets: int
    cores_per_socket: int
    threads_per_core: int
    mem_kb: int
    gpus: int = 0
    gpu_model: str = ""
    data_disk: bool = False

    @property
    def cpus(self) -> int:
        return self.sockets * self.cores_per_socket * self.threads_per_core


#: Troll mode: a box any cryptominer would love. 2 sockets x 32 cores x 2 threads.
DREAM = Machine("AMD EPYC 7543 32-Core Processor", "AuthenticAMD", 2, 32, 2, 528_279_552,
                gpus=4, gpu_model="NVIDIA A100-SXM4-80GB", data_disk=True)
#: Stealth mode: an ordinary small cloud VM, the kind that is really out there.
STEALTH = Machine("Intel(R) Xeon(R) Platinum 8358 CPU @ 2.60GHz", "GenuineIntel", 1, 2, 2,
                  8_130_616)

# Kept for code that still imports the troll-mode constants.
CPU_MODEL = DREAM.cpu_model
CPU_SOCKETS = DREAM.sockets
CPU_CORES_PER_SOCKET = DREAM.cores_per_socket
CPU_THREADS_PER_CORE = DREAM.threads_per_core
CPU_CORES = DREAM.cpus
MEM_TOTAL_KB = DREAM.mem_kb
GPU_MODEL = DREAM.gpu_model
GPU_COUNT = DREAM.gpus

BASE_DIRS = {
    "/", "/bin", "/boot", "/dev", "/dev/shm", "/etc", "/etc/ssh", "/etc/cron.d", "/home",
    "/lib", "/lib64", "/media", "/mnt", "/opt", "/proc", "/proc/net", "/proc/sys", "/root",
    "/root/.ssh", "/root/.cache", "/run", "/sbin", "/snap", "/srv", "/sys", "/tmp", "/usr",
    "/usr/bin", "/usr/lib", "/usr/local", "/usr/local/bin", "/usr/sbin", "/usr/share",
    "/var", "/var/backups", "/var/cache", "/var/lib", "/var/log", "/var/mail", "/var/run",
    "/var/spool", "/var/tmp", "/var/www", "/var/www/html", "/home/ubuntu", "/home/deploy",
    "/home/deploy/.ssh",
}

# -- the shared system layer ----------------------------------------------------------------

_USRMERGE = (("/bin", "/usr/bin"), ("/sbin", "/usr/sbin"), ("/lib", "/usr/lib"),
             ("/lib64", "/usr/lib64"))

_BIN = """
[ addpart apt apt-cache apt-config apt-get apt-key apt-mark arch awk b2sum base32 base64
basename bash bashbug bc bunzip2 busctl bzcat bzip2 c_rehash cal captoinfo cat chage chattr
chcon chfn chgrp chmod choom chown chrt chsh cksum clear cmp comm cp cpio crontab csplit
curl cut dash date dbus-daemon dd deb-systemd-helper debconf df diff diff3 dig dir
dircolors dirmngr dirname dmesg dnsdomainname do-release-upgrade dpkg dpkg-deb
dpkg-divert dpkg-query du echo ed egrep env expand expiry expr factor fallocate false
fgrep file find findmnt flock fmt fold free ftp fuser getconf getent getopt git
gpasswd gpg gpg-agent gpgconf gpgv grep groups gunzip gzexe gzip head hostid hostname
hostnamectl htop iconv id info install ionice ip ipcs join journalctl jq kill killall
kmod last lastb less lessecho lesspipe link ln locale localectl logger login loginctl
logname look ls lsattr lsblk lscpu lsipc lslocks lsmem lsns lsof lspci lsusb man mawk
mcookie md5sum mesg mkdir mkfifo mknod mktemp more mount mountpoint mv nano nc
nc.openbsd neofetch netstat networkctl newgrp nice nl nohup nproc nsenter nslookup numfmt
od openssl partx passwd paste pathchk perl pgrep pidof ping pinky pkill pldd pmap pr
printenv printf prlimit ps ptx pwd pwdx python3 python3.10 readlink realpath renice
rev rgrep rm rmdir rsync run-parts runcon savelog scp screen script sdiff sed seq setarch
setsid setterm sftp sg sh sha1sum sha224sum sha256sum sha384sum sha512sum shred shuf
sleep snap sort split ss ssh ssh-add ssh-agent ssh-copy-id ssh-keygen ssh-keyscan stat
stdbuf stty su sudo sum sync systemctl systemd-analyze systemd-cat systemd-run tabs tac
tail tar taskset tee telnet tempfile test timedatectl timeout tmux top touch tput tr
traceroute true truncate tset tsort tty tzselect ubuntu-advantage udevadm ufw umount
uname uncompress unexpand uniq unlink unshare unzip update-alternatives uptime users
vdir vi vim vim.basic vmstat w wall watch wc wget whatis whereis which who whoami
xargs xxd yes zcat php php8.1 mysql mysqldump lsb_release reset pro zcmp zdiff
zegrep zfgrep zforce zgrep zip zless zmore znew
"""
_SBIN = """
addgroup adduser agetty dmidecode php-fpm8.1 nginx mysqld arp blkid chpasswd chroot cron
depmod dhclient e2fsck
fdisk fsck groupadd groupdel grpck halt ifconfig init insmod ip6tables iptables
iptables-save ldconfig logrotate losetup lsmod mkfs mkfs.ext4 mkswap modinfo modprobe
netplan nologin pam_tally2 parted poweroff pwck reboot rmmod route rsyslogd runlevel
service sfdisk shutdown sshd sulogin swapoff swapon sysctl tcpdump tune2fs ufw
update-grub update-initramfs update-rc.d useradd userdel usermod visudo wipefs zic
"""
_PACKAGES = """
adduser apparmor apt apt-utils base-files base-passwd bash bash-completion bc bind9-host
bsdutils busybox-initramfs bzip2 ca-certificates cloud-init cloud-guest-utils
command-not-found console-setup coreutils cpio cron curl dash dbus debconf debianutils
diffutils dirmngr distro-info-data dmidecode dmsetup dnsutils dosfstools dpkg e2fsprogs
eject ethtool fdisk file findutils fonts-ubuntu-console fuse3 gawk gcc-12-base gdisk
gettext-base git git-man gnupg gpg gpgv grep groff-base grub-common grub-pc gzip
hostname htop info init init-system-helpers initramfs-tools iproute2 iptables iputils-ping
iputils-tracepath irqbalance isc-dhcp-client jq kbd keyboard-configuration kmod less
libacl1 libapparmor1 libapt-pkg6.0 libattr1 libaudit1 libblkid1 libbz2-1.0 libc-bin
libc6 libcap2 libcom-err2 libcrypt1 libcurl4 libdb5.3 libdebconfclient0 libexpat1
libext2fs2 libffi8 libgcc-s1 libgcrypt20 libgmp10 libgnutls30 libgpg-error0 libgssapi-krb5-2
libidn2-0 libjson-c5 libk5crypto3 libkeyutils1 libkrb5-3 libldap-2.5-0 liblz4-1 liblzma5
libmagic1 libmd0 libmount1 libncurses6 libnettle8 libnghttp2-14 libp11-kit0 libpam-modules
libpam0g libpcre2-8-0 libpcre3 libpopt0 libpsl5 libpython3.10 libreadline8 librtmp1
libsasl2-2 libseccomp2 libselinux1 libsemanage2 libsepol2 libslang2 libsmartcols1
libsqlite3-0 libss2 libssh-4 libssl3 libstdc++6 libsystemd0 libtasn1-6 libtinfo6
libudev1 libunistring2 libuuid1 libxml2 libxxhash0 libyaml-0-2 libzstd1 locales login
logrotate lsb-base lsb-release lshw lsof man-db manpages mawk mime-support mount
nano ncurses-base ncurses-bin net-tools netbase netcat-openbsd netplan.io networkd-dispatcher
open-iscsi openssh-client openssh-server openssh-sftp-server openssl parted passwd
pastebinit patch pciutils perl perl-base perl-modules-5.34 pollinate procps psmisc
python3 python3-apt python3-certifi python3-chardet python3-dbus python3-distro
python3-gi python3-idna python3-jinja2 python3-json-pointer python3-jsonpatch
python3-jsonschema python3-jwt python3-netifaces python3-oauthlib python3-pkg-resources
python3-requests python3-serial python3-six python3-urllib3 python3-yaml python3.10
readline-common rsync rsyslog screen sed sensible-utils shared-mime-info snapd
software-properties-common sosreport strace sudo systemd systemd-sysv systemd-timesyncd
tar tcpdump telnet time tmux tzdata ubuntu-advantage-tools ubuntu-keyring ubuntu-minimal
ubuntu-server ubuntu-standard ucf udev ufw unattended-upgrades unzip update-notifier-common
usbutils util-linux uuid-runtime vim vim-common vim-runtime vim-tiny wget whiptail
xauth xdg-user-dirs xfsprogs xxd xz-utils zip zlib1g zstd
"""
_LIBS = """
acl apparmor apt-pkg attr audit blkid bpf brotlicommon brotlidec bsd bz2 c cap cap-ng
com_err crypt crypto curl db-5.3 dbus-1 debconfclient device-mapper dl dw e2p edit elf
expat ext2fs fdisk ffi fido2 gcc_s gcrypt gdbm gio-2.0 glib-2.0 gmodule-2.0 gmp gnutls
gobject-2.0 gpg-error gpgme gssapi_krb5 hogweed icuuc idn2 ip4tc ip6tc jansson json-c
k5crypto keyutils kmod krb5 krb5support lber ldap lz4 lzma m magic md mnl mount mpfr
ncursesw nettle netfilter_conntrack newt nfnetlink nghttp2 nl-3 nl-genl-3 nss_files npth
p11-kit pam pam_misc pamc pcap pci pcre pcre2-8 popt procps2 psl pthread python3.10
readline resolv rt sasl2 seccomp selinux semanage sepol slang smartcols sqlite3 ss
ssh ssl stdc++ systemd tasn1 tinfo udev unistring usb-1.0 util uuid xml2 xtables
xxhash yaml-0.1 z zstd
"""
_ETC = """
adduser.conf bash.bashrc bindresvport.blacklist ca-certificates.conf debconf.conf
debian_version deluser.conf e2scrub.conf environment ethertypes fstab fuse.conf gai.conf
host.conf hosts.allow hosts.deny inputrc issue.net ld.so.cache ld.so.conf legal
libaudit.conf locale.alias locale.gen localtime login.defs logrotate.conf lsb-release
machine-id magic magic.mime mailcap manpath.config mime.types mke2fs.conf modules
networks nsswitch.conf overlayroot.conf pam.conf profile protocols rmt rpc rsyslog.conf
screenrc securetty services shells sudo.conf sudoers sudo_logsrvd.conf sysctl.conf
timezone ucf.conf updatedb.conf usb_modeswitch.conf vconsole.conf vimrc wgetrc xattr.conf
"""
_ETC_TREE = {
    "/etc/apt": "sources.list trusted.gpg",
    "/etc/apt/apt.conf.d": "01autoremove 10periodic 20auto-upgrades 50unattended-upgrades "
                           "70debconf",
    "/etc/apt/sources.list.d": "ubuntu-esm-apps.list ubuntu-esm-infra.list",
    "/etc/ssh": "moduli ssh_config ssh_host_ecdsa_key ssh_host_ecdsa_key.pub "
                "ssh_host_ed25519_key ssh_host_ed25519_key.pub ssh_host_rsa_key "
                "ssh_host_rsa_key.pub ssh_import_id",
    "/etc/ssh/sshd_config.d": "50-cloud-init.conf",
    "/etc/systemd": "journald.conf logind.conf networkd.conf resolved.conf system.conf "
                    "timesyncd.conf user.conf",
    "/etc/systemd/system": "dbus-org.freedesktop.resolve1.service sshd.service "
                           "syslog.service",
    "/etc/pam.d": "chfn chpasswd chsh common-account common-auth common-password "
                  "common-session common-session-noninteractive cron login newusers "
                  "other passwd runuser runuser-l sshd su su-l sudo sudo-i",
    "/etc/security": "access.conf faillock.conf group.conf limits.conf namespace.conf "
                     "pam_env.conf pwquality.conf time.conf",
    "/etc/logrotate.d": "alternatives apport apt bootlog btmp dpkg rsyslog ubuntu-advantage-"
                        "tools ufw unattended-upgrades wtmp nginx",
    "/etc/cron.daily": "apport apt-compat dpkg logrotate man-db",
    "/etc/cron.weekly": "man-db",
    "/etc/default": "cron grub keyboard locale rsyslog ssh ufw useradd",
    "/etc/netplan": "50-cloud-init.yaml",
    "/etc/cloud": "cloud.cfg",
    "/etc/cloud/cloud.cfg.d": "05_logging.cfg 90_dpkg.cfg README",
    "/etc/update-motd.d": "00-header 10-help-text 50-landscape-sysinfo 50-motd-news "
                          "85-fwupd 88-esm-announce 90-updates-available "
                          "91-release-upgrade 95-hwe-eol 98-reboot-required",
    "/etc/ufw": "after.rules after6.rules before.rules before6.rules sysctl.conf "
                "ufw.conf user.rules user6.rules",
    "/etc/nginx": "fastcgi.conf mime.types nginx.conf proxy_params uwsgi_params",
    "/etc/nginx/sites-available": "default",
    "/etc/nginx/sites-enabled": "default",
    "/etc/sudoers.d": "90-cloud-init-users README",
    "/etc/profile.d": "01-locale-fix.sh apps-bin-path.sh bash_completion.sh "
                      "Z97-byobu.sh Z99-cloud-locale-test.sh",
    "/etc/rsyslog.d": "20-ufw.conf 50-default.conf",
    "/etc/sysctl.d": "10-console-messages.conf 10-ipv6-privacy.conf 10-kernel-hardening.conf "
                     "10-network-security.conf 99-sysctl.conf README.sysctl",
}
_SHARE = {
    "/usr/share/i18n/charmaps": " ".join(
        [f"ISO-8859-{n}.gz" for n in range(1, 17) if n != 12]
        + [f"CP{n}.gz" for n in (437, 737, 775, 850, 852, 855, 857, 860, 861, 862, 863, 864,
                                 865, 866, 869, 874, 932, 936, 949, 950, 1125, 1129, 1250,
                                 1251, 1252, 1253, 1254, 1255, 1256, 1257, 1258)]
        + [f"IBM{n}.gz" for n in (37, 38, 273, 274, 275, 277, 278, 280, 281, 284, 285, 290,
                                  297, 420, 423, 424, 437, 500, 850, 851, 852, 855, 856,
                                  857, 860, 861, 862, 863, 864, 865, 866, 868, 869, 870,
                                  871, 874, 875, 880, 891, 903, 904, 905, 918, 922, 1004)]
        + ["UTF-8.gz", "ANSI_X3.4-1968.gz", "KOI8-R.gz", "KOI8-U.gz", "BIG5.gz", "EUC-JP.gz",
           "EUC-KR.gz", "GB18030.gz", "GBK.gz", "SHIFT_JIS.gz", "TIS-620.gz", "VISCII.gz"]),
    "/usr/share/zoneinfo": "UTC GMT Zulu Universal CET EET MET WET EST MST HST "
                           "Factory posixrules zone.tab zone1970.tab iso3166.tab leapseconds",
    "/usr/share/zoneinfo/Europe": "Amsterdam Andorra Athens Belgrade Berlin Bratislava "
                                  "Brussels Bucharest Budapest Chisinau Copenhagen Dublin "
                                  "Helsinki Istanbul Kiev Lisbon Ljubljana London Luxembourg "
                                  "Madrid Malta Minsk Monaco Moscow Oslo Paris Prague Riga "
                                  "Rome Sofia Stockholm Tallinn Vienna Vilnius Warsaw Zurich",
    "/usr/share/zoneinfo/America": "Bogota Chicago Denver Halifax Lima Los_Angeles "
                                   "Mexico_City New_York Phoenix Santiago Sao_Paulo Toronto "
                                   "Vancouver",
    "/usr/share/zoneinfo/Asia": "Bangkok Dubai Hong_Kong Jakarta Jerusalem Kolkata Manila "
                                "Seoul Shanghai Singapore Taipei Tehran Tokyo",
    "/usr/share/common-licenses": "Apache-2.0 Artistic BSD CC0-1.0 GFDL GFDL-1.2 GFDL-1.3 GPL "
                                  "GPL-1 GPL-2 GPL-3 LGPL LGPL-2 LGPL-2.1 LGPL-3 MPL-1.1 "
                                  "MPL-2.0",
    "/usr/share/keyrings": "ubuntu-archive-keyring.gpg ubuntu-archive-removed-keys.gpg "
                           "ubuntu-cloudimage-keyring.gpg ubuntu-master-keyring.gpg",
    "/usr/share/base-files": "dot.bashrc dot.profile dot.profile.md5sums info.dir motd "
                             "profile profile.md5sums staff-group-for-usr-local",
}


def _build_system_layer() -> tuple[dict[str, str], set[str]]:
    files: dict[str, str] = {}
    dirs: set[str] = set()

    def add(directory: str, names: str, content: str = "") -> None:
        dirs.add(directory)
        for name in names.split():
            files[f"{directory}/{name}"] = content

    add("/usr/bin", _BIN)
    add("/usr/sbin", _SBIN)
    add("/etc", _ETC)
    for directory, names in {**_ETC_TREE, **_SHARE}.items():
        add(directory, names)
    lib = "/usr/lib/x86_64-linux-gnu"
    dirs.add(lib)
    for base in _LIBS.split():
        version = (sum(map(ord, base)) % 5) + 1
        files[f"{lib}/lib{base}.so.{version}"] = ""
        files[f"{lib}/lib{base}.so.{version}.{sum(map(ord, base)) % 17}.0"] = ""
    for package in _PACKAGES.split():
        dirs.add(f"/usr/share/doc/{package}")
        files[f"/usr/share/doc/{package}/copyright"] = ""
        files[f"/usr/share/doc/{package}/changelog.Debian.gz"] = ""
        files[f"/var/lib/dpkg/info/{package}.list"] = ""
        files[f"/var/lib/dpkg/info/{package}.md5sums"] = ""
    dirs.add("/var/lib/dpkg/info")
    for name in _BIN.split()[:200]:
        files[f"/usr/share/man/man1/{name}.1.gz"] = ""
    dirs.add("/usr/share/man/man1")
    files.update({
        "/var/lib/dpkg/status": "", "/var/lib/dpkg/available": "",
        "/var/log/dpkg.log": "", "/var/log/kern.log": "", "/var/log/cloud-init.log": "",
        "/var/log/cloud-init-output.log": "", "/var/log/alternatives.log": "",
        "/var/log/ubuntu-advantage.log": "", "/var/log/lastlog": "", "/var/log/wtmp": "",
        "/var/log/btmp": "", "/var/log/faillog": "", "/var/log/apt/history.log": "",
        "/var/log/apt/term.log": "", "/var/log/nginx/access.log": "",
        "/var/log/nginx/error.log": "", "/var/www/html/index.nginx-debian.html": "",
        "/boot/vmlinuz-5.15.0-91-generic": "", "/boot/initrd.img-5.15.0-91-generic": "",
        "/boot/System.map-5.15.0-91-generic": "", "/boot/config-5.15.0-91-generic": "",
        "/boot/grub/grub.cfg": "", "/boot/grub/grubenv": "",
    })
    # every directory that holds something must exist, all the way up
    for path in list(files) + list(dirs):
        parent = posixpath.dirname(path)
        while parent and parent not in dirs:
            dirs.add(parent)
            parent = posixpath.dirname(parent)
    return files, dirs


SYSTEM_FILES, SYSTEM_DIRS = _build_system_layer()
SYSTEM_DIRS |= BASE_DIRS


def _children(files: dict[str, str], dirs: set[str]) -> dict[str, set[str]]:
    index: dict[str, set[str]] = {}
    for path in (*files, *dirs):
        if path != "/":
            index.setdefault(posixpath.dirname(path), set()).add(posixpath.basename(path))
    return index


# -- generated file contents ----------------------------------------------------------------


def _cpuinfo(m: Machine) -> str:
    blocks = []
    per_socket = m.cpus // m.sockets
    amd = m.vendor == "AuthenticAMD"
    for n in range(m.cpus):
        socket, core = n // per_socket, (n % per_socket) // m.threads_per_core
        blocks.append(
            f"processor\t: {n}\n"
            f"vendor_id\t: {m.vendor}\n"
            f"cpu family\t: {25 if amd else 6}\n"
            f"model\t\t: {1 if amd else 106}\n"
            f"model name\t: {m.cpu_model}\n"
            f"stepping\t: {1 if amd else 6}\n"
            f"cpu MHz\t\t: {2794.748 if amd else 2593.906}\n"
            f"cache size\t: {512 if amd else 49152} KB\n"
            f"physical id\t: {socket}\nsiblings\t: {per_socket}\ncore id\t\t: {core}\n"
            f"cpu cores\t: {m.cores_per_socket}\n"
            "flags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat "
            "pse36 clflush mmx fxsr sse sse2 ht syscall nx pdpe1gb rdtscp lm "
            "constant_tsc rep_good nopl xtopology cpuid pni pclmulqdq ssse3 fma cx16 pcid "
            "sse4_1 sse4_2 x2apic movbe popcnt aes xsave avx f16c rdrand hypervisor lahf_lm "
            "abm 3dnowprefetch bmi1 avx2 smep bmi2 erms invpcid rdseed adx smap "
            "clflushopt clwb sha_ni xsaveopt xsavec xgetbv1 xsaves vaes vpclmulqdq rdpid\n"
            f"bogomips\t: {5589.49 if amd else 5187.81}\n"
            "address sizes\t: 48 bits physical, 48 bits virtual\n"
        )
    return "\n".join(blocks) + "\n"


def _meminfo(m: Machine) -> str:
    used = min(m.mem_kb // 4, 9_412_096)
    free = m.mem_kb - used
    return (f"MemTotal:       {m.mem_kb} kB\nMemFree:        {free} kB\n"
            f"MemAvailable:   {free + used // 3} kB\nBuffers:          112188 kB\n"
            f"Cached:          {used // 2} kB\nSwapCached:            0 kB\n"
            "SwapTotal:             0 kB\nSwapFree:              0 kB\n"
            "HugePages_Total:       0\nHugePages_Free:        0\nHugepagesize:       2048 kB\n")


_HISTORY = """sudo apt update
sudo apt upgrade -y
df -h
free -m
cd /var/www/html
git pull origin main
ls -la
sudo systemctl restart nginx
sudo systemctl status nginx
tail -n 100 /var/log/nginx/error.log
htop
sudo ufw status
cat .env
vim .env
php artisan migrate --force
php artisan config:cache
sudo journalctl -u nginx --since today
du -sh /var/log/*
sudo apt autoremove -y
crontab -l
exit
"""

_PASSWD_EXTRA = (
    "sys:x:3:3:sys:/dev:/usr/sbin/nologin\nsync:x:4:65534:sync:/bin:/bin/sync\n"
    "games:x:5:60:games:/usr/games:/usr/sbin/nologin\nman:x:6:12:man:/var/cache/man:"
    "/usr/sbin/nologin\nlp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin\n"
    "mail:x:8:8:mail:/var/mail:/usr/sbin/nologin\nnews:x:9:9:news:/var/spool/news:"
    "/usr/sbin/nologin\nuucp:x:10:10:uucp:/var/spool/uucp:/usr/sbin/nologin\n"
    "proxy:x:13:13:proxy:/bin:/usr/sbin/nologin\n"
    "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
    "backup:x:34:34:backup:/var/backups:/usr/sbin/nologin\n"
    "list:x:38:38:Mailing List Manager:/var/list:/usr/sbin/nologin\n"
    "irc:x:39:39:ircd:/run/ircd:/usr/sbin/nologin\n"
    "gnats:x:41:41:Gnats Bug-Reporting System (admin):/var/lib/gnats:/usr/sbin/nologin\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
    "_apt:x:100:65534::/nonexistent:/usr/sbin/nologin\n"
    "systemd-network:x:101:102:systemd Network Management,,,:/run/systemd:"
    "/usr/sbin/nologin\n"
    "systemd-resolve:x:102:103:systemd Resolver,,,:/run/systemd:/usr/sbin/nologin\n"
    "messagebus:x:103:104::/nonexistent:/usr/sbin/nologin\n"
    "systemd-timesync:x:104:105:systemd Time Synchronization,,,:/run/systemd:"
    "/usr/sbin/nologin\n"
    "pollinate:x:105:1::/var/cache/pollinate:/bin/false\n"
    "sshd:x:106:65534::/run/sshd:/usr/sbin/nologin\n"
    "syslog:x:107:113::/home/syslog:/usr/sbin/nologin\n"
    "uuidd:x:108:114::/run/uuidd:/usr/sbin/nologin\n"
    "tcpdump:x:109:115::/nonexistent:/usr/sbin/nologin\n"
    "tss:x:110:116:TPM software stack,,,:/var/lib/tpm:/bin/false\n"
    "landscape:x:111:117::/var/lib/landscape:/usr/sbin/nologin\n"
    "fwupd-refresh:x:112:118:fwupd-refresh user,,,:/run/systemd:/usr/sbin/nologin\n"
    "usbmux:x:113:46:usbmux daemon,,,:/var/lib/usbmux:/usr/sbin/nologin\n"
    "lxd:x:999:100::/var/snap/lxd/common/lxd:/bin/false\n"
    "ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\n"
    "deploy:x:1001:1001:,,,:/home/deploy:/bin/bash\n"
)


#: users that bots try on blockchain nodes; logging in as one shows a node worth robbing
SOLANA_USERS = {"solana", "sol", "firedancer", "validator", "agave", "jito", "shredstream",
                "jito-relayer", "solv"}
EVM_USERS = {"blockscout", "geth", "eth", "ethereum", "erigon", "nethermind", "besu", "node",
             "bsc", "polygon", "avalanche", "eigen", "eigenlayer", "lighthouse", "prysm",
             "reth", "teku", "nimbus", "lodestar"}


#: service accounts left with a default password; each gets the config its service keeps
_SERVICE_FILES: dict[str, dict[str, str]] = {
    "kafka": {
        "kafka/config/server.properties":
            "broker.id=0\nlisteners=SASL_PLAINTEXT://0.0.0.0:9092\n"
            "sasl.enabled.mechanisms=PLAIN\nlog.dirs=/var/lib/kafka/logs\n"
            "zookeeper.connect=localhost:2181\n",
        "kafka/config/kafka_server_jaas.conf":
            "KafkaServer {\n  org.apache.kafka.common.security.plain.PlainLoginModule required\n"
            '  username="admin"\n  password="K@fka-admin-2025"\n'
            '  user_admin="K@fka-admin-2025"\n  user_producer="pr0ducer!";\n};\n',
    },
    "hadoop": {
        "hadoop/etc/hadoop/core-site.xml":
            "<configuration>\n  <property><name>fs.defaultFS</name>"
            "<value>hdfs://namenode:9000</value></property>\n  <property>"
            "<name>fs.s3a.access.key</name><value>AKIA4HADOOPBACKUP7Q2</value></property>\n"
            "</configuration>\n",
    },
    "elastic": {
        "elasticsearch/config/elasticsearch.yml":
            "cluster.name: prod-logs\nnetwork.host: 0.0.0.0\nhttp.port: 9200\n"
            "xpack.security.enabled: true\n",
        ".elastic_password": "elastic:Elast1c_Prod#2025\n",
    },
    "redis": {"redis.conf": "bind 0.0.0.0\nport 6379\nrequirepass R3dis_cache_2025\n"},
    "postgres": {".pgpass": "localhost:5432:*:postgres:Pg_Sup3r_2025\n"
                 "db-replica:5432:app:app_rw:appRW!2025\n"},
    "jenkins": {
        "secrets/initialAdminPassword": "3f9d2a7c1e8b4f6a9d0c5e2b7a1f4c8d\n",
        "credentials.xml": "<com.cloudbees.plugins.credentials.SystemCredentialsProvider>\n"
        "  <id>github-deploy</id><username>ci-bot</username>"
        "<password>{AQAAABAAAAAQx2Ff9v0Kz3}</password>\n"
        "</com.cloudbees.plugins.credentials.SystemCredentialsProvider>\n",
    },
    "tomcat": {"conf/tomcat-users.xml":
               '<tomcat-users>\n  <user username="admin" password="T0mcat!admin" '
               'roles="manager-gui,admin-gui"/>\n</tomcat-users>\n'},
    "odoo": {"odoo.conf": "[options]\nadmin_passwd = 0doo_master_2025\ndb_host = localhost\n"
             "db_user = odoo\ndb_password = odoo_db_pw\nhttp_port = 8069\n"},
    "erp": {"erp/.env": "DB_HOST=127.0.0.1\nDB_USER=erp\nDB_PASSWORD=Erp#Prod2025\n"
            "SMTP_PASSWORD=mail-erp-2025\n"},
    "zabbix": {"zabbix_server.conf": "DBHost=localhost\nDBName=zabbix\nDBUser=zabbix\n"
               "DBPassword=Zbx_db_2025\n"},
    "gitlab": {"gitlab-runner/config.toml":
               'concurrent = 4\n[[runners]]\n  name = "prod-runner"\n'
               '  url = "https://gitlab.internal/"\n  token = "glrt-'
               + "x8Fq2LmP9vRtY3sK6wZa"  # split so scanners do not take it for a real token
               + '"\n'
               '  executor = "shell"\n'},
    "minecraft": {"server.properties": "server-port=25565\nenable-rcon=true\n"
                  "rcon.password=mc-rcon-2025\nmotd=survival\n"},
    "ftp": {"ftp_accounts.txt": "backup:Backup2025!\nuploads:upl0ad\n"},
}
SERVICE_USERS = set(_SERVICE_FILES) | {
    "mapr", "msc", "hdfs", "yarn", "spark", "zookeeper", "es", "elasticsearch", "kibana",
    "logstash", "grafana", "prometheus", "nagios", "rabbitmq", "mongodb", "mongo", "mysql",
    "oracle", "sonar", "nexus", "teamcity", "steam", "ts3", "teamspeak", "nginx", "apache",
    "docker", "ansible", "terraform", "vagrant", "airflow", "superset", "metabase", "jira",
    "confluence", "bitbucket", "sftp", "backup", "svn", "squid", "asterisk", "openvpn",
}


def service_bait(username: str, home: str) -> dict[str, str]:
    """The config files the service behind ``username`` would leave in its home."""
    return {f"{home}/{path}": text for path, text in _SERVICE_FILES.get(username, {}).items()}


def crypto_bait(hostname: str, username: str, home: str) -> dict[str, str]:
    """Wallet and validator key files for the node a crypto-hunting bot expects to find.

    The keys are random bytes seeded by the hostname: they look real but control nothing.
    """
    rng = random.Random(f"{hostname}:{username}:keys")
    if username in SOLANA_USERS:
        def keypair() -> str:
            return "[" + ",".join(str(rng.randrange(256)) for _ in range(64)) + "]"
        return {
            f"{home}/validator-keypair.json": keypair(),
            f"{home}/vote-account-keypair.json": keypair(),
            f"{home}/authorized-withdrawer-keypair.json": keypair(),
            f"{home}/.config/solana/id.json": keypair(),
            f"{home}/.config/solana/cli/config.yml":
                "---\njson_rpc_url: https://api.mainnet-beta.solana.com\nwebsocket_url: ''\n"
                f"keypair_path: {home}/.config/solana/id.json\naddress_labels:\n"
                "  '11111111111111111111111111111111': System Program\ncommitment: confirmed\n",
            f"{home}/start-validator.sh":
                "#!/bin/bash\nexec agave-validator \\\n"
                f"  --identity {home}/validator-keypair.json \\\n"
                f"  --vote-account {home}/vote-account-keypair.json \\\n"
                "  --ledger /mnt/ledger --accounts /mnt/accounts \\\n"
                "  --rpc-port 8899 --dynamic-port-range 8000-8020 \\\n"
                "  --entrypoint entrypoint.mainnet-beta.solana.com:8001 \\\n"
                "  --expected-genesis-hash 5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d \\\n"
                "  --wal-recovery-mode skip_any_corrupted_record --limit-ledger-size\n",
        }
    if username in EVM_USERS:
        address = "".join(rng.choice("0123456789abcdef") for _ in range(40))
        cipher = "".join(rng.choice("0123456789abcdef") for _ in range(64))
        salt = "".join(rng.choice("0123456789abcdef") for _ in range(64))
        keystore = (
            '{"address":"' + address + '","crypto":{"cipher":"aes-128-ctr","ciphertext":"'
            + cipher + '","cipherparams":{"iv":"' + salt[:32] + '"},"kdf":"scrypt",'
            '"kdfparams":{"dklen":32,"n":262144,"p":1,"r":8,"salt":"' + salt + '"},'
            '"mac":"' + cipher[::-1] + '"},"id":"6f3a1c2e-8b9d-4e7f-a1b2-c3d4e5f60718",'
            '"version":3}'
        )
        return {
            f"{home}/.ethereum/keystore/UTC--2025-11-02T09-14-27.519843021Z--{address}":
                keystore,
            f"{home}/.ethereum/password.txt": "Validator2025!\n",
            f"{home}/blockscout/.env":
                "DATABASE_URL=postgresql://blockscout:Bsc0ut_db_2025@localhost:5432/blockscout\n"
                "ETHEREUM_JSONRPC_VARIANT=geth\n"
                "ETHEREUM_JSONRPC_HTTP_URL=http://127.0.0.1:8545/\n"
                "ETHEREUM_JSONRPC_TRACE_URL=http://127.0.0.1:8545/\n"
                f"SECRET_KEY_BASE={cipher}{salt}\nCOIN=ETH\nPORT=4000\n",
            f"{home}/start-geth.sh":
                "#!/bin/bash\nexec geth --mainnet --syncmode snap --http --http.addr 127.0.0.1 "
                "--http.api eth,net,web3 --authrpc.jwtsecret /secrets/jwt.hex "
                f"--keystore {home}/.ethereum/keystore\n",
        }
    return {}


def base_files(hostname: str, username: str, honeytokens: Honeytokens | None = None,
               machine: Machine = DREAM) -> dict[str, str]:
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
        "bin:x:2:2:bin:/bin:/usr/sbin/nologin\n" + _PASSWD_EXTRA,
        "/etc/shadow": "root:*:19676:0:99999:7:::\ndaemon:*:19676:0:99999:7:::\n"
        "bin:*:19676:0:99999:7:::\nwww-data:*:19676:0:99999:7:::\n"
        "sshd:*:19676:0:99999:7:::\nubuntu:!:19676:0:99999:7:::\n"
        "deploy:$6$Hs1.Qx0e$3oQe1v:19702:0:99999:7:::\n",
        "/etc/group": "root:x:0:\nadm:x:4:syslog,ubuntu\nsudo:x:27:ubuntu,deploy\n"
        "www-data:x:33:deploy\nubuntu:x:1000:\ndeploy:x:1001:\n",
        "/etc/resolv.conf": "nameserver 127.0.0.53\noptions edns0 trust-ad\nsearch .\n",
        "/etc/crontab": "SHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:"
        "/usr/sbin:/usr/bin\n\n17 *\t* * *\troot\tcd / && run-parts --report /etc/cron.hourly\n",
        "/etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\n"
        "PermitRootLogin yes\nPasswordAuthentication yes\nKbdInteractiveAuthentication no\n"
        "UsePAM yes\nX11Forwarding yes\nPrintMotd no\n"
        "Subsystem sftp /usr/lib/openssh/sftp-server\n",
        "/proc/cpuinfo": _cpuinfo(machine),
        "/proc/meminfo": _meminfo(machine),
        "/proc/version": f"Linux version {KERNEL_RELEASE} (buildd@lcy02-amd64-045) "
        "(gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0, GNU ld (GNU Binutils for Ubuntu) "
        f"2.38) {KERNEL_VERSION}\n",
        "/proc/mounts": "/dev/sda1 / ext4 rw,relatime,discard,errors=remount-ro 0 0\n"
        "proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n"
        "tmpfs /run tmpfs rw,nosuid,nodev,noexec,relatime,size=400512k,mode=755 0 0\n",
        "/proc/filesystems": "nodev\tsysfs\nnodev\ttmpfs\nnodev\tproc\nnodev\tcgroup2\n"
        "\text3\n\text4\n\txfs\n\tvfat\n",
        f"{home}/.bashrc": "# ~/.bashrc: executed by bash(1) for non-login shells.\n"
        "[ -z \"$PS1\" ] && return\nHISTCONTROL=ignoreboth\nshopt -s histappend\n"
        "HISTSIZE=1000\nHISTFILESIZE=2000\nalias ll='ls -alF'\nalias la='ls -A'\n",
        f"{home}/.profile": "# ~/.profile: executed by Bourne-compatible login shells.\n"
        'if [ "$BASH" ]; then\n  if [ -f ~/.bashrc ]; then\n    . ~/.bashrc\n  fi\nfi\n',
        f"{home}/.bash_history": _HISTORY,
        f"{home}/.ssh/authorized_keys": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq0b0Wl9xU"
        "1m9Kp2jzM6c0sYtQ1xR8n3vB7aL5eF2dH deploy@ci\n",
        "/home/deploy/.ssh/authorized_keys": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq0b0Wl"
        "9xU1m9Kp2jzM6c0sYtQ1xR8n3vB7aL5eF2dH deploy@ci\n",
        "/home/deploy/.bash_history": _HISTORY,
        "/var/www/html/index.html": "<html><body><h1>It works!</h1></body></html>\n",
        "/etc/fstab": "LABEL=cloudimg-rootfs\t/\text4\tdiscard,errors=remount-ro\t0 1\n"
        "LABEL=UEFI\t/boot/efi\tvfat\tumask=0077\t0 1\n"
        + ("/dev/nvme1n1\t/data\txfs\tdefaults,noatime\t0 2\n" if machine.data_disk else ""),
    }
    if username != "root" and f"\n{username}:" not in files["/etc/passwd"]:
        # whoever logged in has to exist, or "grep $USER /etc/passwd" gives us away
        files["/etc/passwd"] += f"{username}:x:1002:1002:,,,:{home}:/bin/bash\n"
        files["/etc/shadow"] += f"{username}:$6$Rk2.pVd1$Jq8Zw3:19790:0:99999:7:::\n"
        files["/etc/group"] += f"{username}:x:1002:\n"
    files.update(crypto_bait(hostname, username, home))
    files.update(service_bait(username, home))
    if honeytokens is not None:
        files[f"{home}/.aws/credentials"] = honeytokens.aws_credentials()
        files["/var/www/html/.env"] = honeytokens.env_file()
        files["/var/www/html/.git/config"] = honeytokens.git_config()
    return files


# -- logs that look like a real, constantly probed server -----------------------------------

_LOG_USERS = ["admin", "test", "user", "oracle", "postgres", "ubuntu", "guest", "ftpuser",
              "git", "pi", "support", "mysql", "dev", "deploy", "www"]


def _fake_ip(rng: random.Random) -> str:
    return f"{rng.choice([45, 61, 103, 115, 141, 159, 178, 185, 193, 218, 222])}." \
           f"{rng.randint(1, 254)}.{rng.randint(1, 254)}.{rng.randint(1, 254)}"


def auth_log(hostname: str, now: float | None = None, lines: int = 400) -> str:
    """A week of auth.log: scanners failing, cron, and the admin logging in by key."""
    now = now or time.time()
    rng = random.Random(f"{hostname}:auth")
    stamp = now - 7 * 86400
    out = []
    pid = 1200
    while len(out) < lines:
        stamp += rng.uniform(60, 3000)
        if stamp > now:
            break
        when = time.strftime("%b %e %H:%M:%S", time.gmtime(stamp))
        pid += rng.randint(1, 40)
        kind = rng.random()
        if kind < 0.55:
            ip, user = _fake_ip(rng), rng.choice(_LOG_USERS)
            out.append(f"{when} {hostname} sshd[{pid}]: Invalid user {user} from {ip} port "
                       f"{rng.randint(30000, 65000)}")
            out.append(f"{when} {hostname} sshd[{pid}]: Connection closed by invalid user "
                       f"{user} {ip} port {rng.randint(30000, 65000)} [preauth]")
        elif kind < 0.85:
            out.append(f"{when} {hostname} CRON[{pid}]: pam_unix(cron:session): session "
                       "opened for user root(uid=0) by (uid=0)")
            out.append(f"{when} {hostname} CRON[{pid}]: pam_unix(cron:session): session "
                       "closed for user root")
        elif kind < 0.95:
            out.append(f"{when} {hostname} sshd[{pid}]: Accepted publickey for deploy from "
                       f"10.0.0.2 port {rng.randint(40000, 60000)} ssh2: ED25519 SHA256:"
                       "q2Xr0lM8a7bN3pQ5vT1yZ6cK9dF4gH2jL0wE8uR3sA")
            out.append(f"{when} {hostname} sshd[{pid}]: pam_unix(sshd:session): session "
                       "opened for user deploy(uid=1001) by (uid=0)")
        else:
            out.append(f"{when} {hostname} sudo:   deploy : TTY=pts/0 ; PWD=/var/www/html ; "
                       "USER=root ; COMMAND=/usr/bin/systemctl restart nginx")
    return "\n".join(out) + "\n"


def syslog(hostname: str, now: float | None = None) -> str:
    now = now or time.time()
    rng = random.Random(f"{hostname}:syslog")
    stamp, out = now - 2 * 86400, []
    while stamp < now:
        stamp += rng.uniform(300, 3600)
        when = time.strftime("%b %e %H:%M:%S", time.gmtime(min(stamp, now)))
        out.append(rng.choice([
            f"{when} {hostname} systemd[1]: Starting Daily apt download activities...",
            f"{when} {hostname} systemd[1]: apt-daily.service: Deactivated successfully.",
            f"{when} {hostname} systemd-timesyncd[512]: Initial synchronization to time "
            "server 169.254.169.254:123 (169.254.169.254).",
            f"{when} {hostname} kernel: [UFW BLOCK] IN=eth0 OUT= MAC=02:00:17:02:c3:a1 "
            f"SRC={_fake_ip(rng)} DST=10.0.0.12 LEN=44 TTL=241 PROTO=TCP SPT="
            f"{rng.randint(1000, 65000)} DPT={rng.choice([23, 3389, 8080, 5900, 445])}",
            f"{when} {hostname} CRON[{rng.randint(2000, 40000)}]: (root) CMD (command -v "
            "debian-sa1 > /dev/null && debian-sa1 1 1)",
            f"{when} {hostname} systemd[1]: Started Session {rng.randint(100, 999)} of User "
            "deploy.",
        ]))
    return "\n".join(out) + "\n"


# -- the per-session view -------------------------------------------------------------------


_PLAIN_NAME = re.compile(r"[A-Za-z0-9%+,./:=@_^~-]+")


def shown(name: str) -> str:
    """A file name as GNU tools print it in errors: quoted when empty or unusual."""
    if _PLAIN_NAME.fullmatch(name):
        return name
    if "'" not in name:
        return f"'{name}'"
    return '"' + name.replace("\\", "\\\\").replace('"', '\\"') + '"'


def quoted(name: str) -> str:
    """A file name in messages that always quote it ("cannot open 'x' for reading")."""
    return f'"{name}"' if "'" in name else f"'{name}'"


class FakeFS:
    """One attacker's view of the disk: the shared system layer plus their own changes."""

    def __init__(self, hostname: str, username: str,
                 honeytokens: Honeytokens | None = None, machine: Machine = DREAM):
        self.machine = machine
        self.dirs: set[str] = set()
        if username != "root":
            self.dirs |= {f"/home/{username}", f"/home/{username}/.ssh"}
        if honeytokens is not None:
            home = "/root" if username == "root" else f"/home/{username}"
            self.dirs |= {f"{home}/.aws", "/var/www/html/.git"}
        if machine.data_disk:
            self.dirs.add("/data")
        self.files: dict[str, str] = base_files(hostname, username, honeytokens, machine)
        for path in self.files:
            parent = posixpath.dirname(path)
            while parent not in SYSTEM_DIRS and parent not in self.dirs:
                self.dirs.add(parent)
                parent = posixpath.dirname(parent)
        #: paths of the system layer this attacker deleted
        self.deleted: set[str] = set()
        #: files whose content is computed when read (/proc/uptime, logs, ...)
        self.dynamic: dict[str, Callable[[], str]] = {
            "/var/log/auth.log": lambda: auth_log(hostname),
            "/var/log/syslog": lambda: syslog(hostname),
        }
        self.modes: dict[str, str] = {}

    @staticmethod
    def resolve(cwd: str, path: str, home: str) -> str:
        if not path:  # "" names no file at all, not the current directory
            return ""
        if path == "~" or path.startswith("~/"):
            path = home + path[1:]
        path = posixpath.normpath(posixpath.join(cwd, path)).replace("//", "/")
        for link, target in _USRMERGE:  # Ubuntu: /bin -> usr/bin and friends
            if path == link or path.startswith(link + "/"):
                return target + path[len(link):]
        return path

    def _gone(self, path: str) -> bool:
        if not self.deleted:
            return False
        while True:
            if path in self.deleted:
                return True
            if path == "/":
                return False
            path = posixpath.dirname(path)

    def is_dir(self, path: str) -> bool:
        if path in self.dirs:
            return True
        return path in SYSTEM_DIRS and not self._gone(path)

    def is_file(self, path: str) -> bool:
        if path in self.files:
            return True
        return (path in SYSTEM_FILES or path in self.dynamic) and not self._gone(path)

    def exists(self, path: str) -> bool:
        return self.is_dir(path) or self.is_file(path)

    def listdir(self, path: str) -> list[str]:
        names = {
            posixpath.basename(p)
            for p in (*self.dirs, *self.files, *self.dynamic)
            if p != path and posixpath.dirname(p) == path
        }
        names |= _SYSTEM_CHILDREN.get(path, set())
        return sorted(n for n in names if self.exists(posixpath.join(path, n)))

    def read(self, path: str) -> str | None:
        if path in self.files:
            return self.files[path]
        if self._gone(path):
            return None
        if path in self.dynamic:
            return self.dynamic[path]()
        return SYSTEM_FILES.get(path)

    def write(self, path: str, content: str, append: bool = False) -> bool:
        if not self.is_dir(posixpath.dirname(path)) or self.is_dir(path):
            return False
        current = (self.read(path) or "") if append else ""
        self.files[path] = current + content
        self.deleted.discard(path)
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
        self.deleted.discard(path)
        return True

    def remove(self, path: str, recursive: bool = False) -> bool:
        if self.is_file(path):
            self.files.pop(path, None)
            if path in SYSTEM_FILES or path in self.dynamic:
                self.deleted.add(path)
            return True
        if self.is_dir(path) and path != "/":
            if self.listdir(path) and not recursive:
                return False
            prefix = path.rstrip("/") + "/"
            self.dirs = {d for d in self.dirs if d != path and not d.startswith(prefix)}
            self.files = {f: c for f, c in self.files.items() if not f.startswith(prefix)}
            if path in SYSTEM_DIRS:
                self.deleted.add(path)
            return True
        return False

    def walk(self, top: str, max_depth: int | None = None):
        """Yield ``(path, is_dir, depth)`` for everything under ``top``, like find."""
        stack = [(top, 0)]
        while stack:
            path, depth = stack.pop()
            is_dir = self.is_dir(path)
            yield path, is_dir, depth
            if is_dir and (max_depth is None or depth < max_depth):
                for name in reversed(self.listdir(path)):
                    stack.append((posixpath.join(path, name) if path != "/" else "/" + name,
                                  depth + 1))


_SYSTEM_CHILDREN = _children(SYSTEM_FILES, SYSTEM_DIRS)
