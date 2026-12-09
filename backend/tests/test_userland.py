"""Every program installed on the fake box answers like the real one would."""

import pytest

from beeflag.sensors.fake_fs import _BIN, _SBIN
from beeflag.sensors.fake_shell import FakeShell

INSTALLED = sorted(set(_BIN.split()) | set(_SBIN.split()))


@pytest.fixture
def sh() -> FakeShell:
    return FakeShell(username="user")


@pytest.mark.parametrize("name", INSTALLED)
def test_no_installed_program_is_missing(sh, name):
    for line in (f"{name}", f"{name} --version", f"{name} -x /tmp/a"):
        out, _ = sh.run(line + " 2>&1")
        assert "command not found" not in out, line
        assert "Segmentation fault" not in out, line


def test_root_only_tools_refuse_a_normal_user(sh):
    assert "Permission denied" in sh.run("fdisk -l")[0]
    assert "Operation not permitted" in sh.run("dmesg")[0]
    assert "you must be root" in sh.run("iptables -L")[0]


@pytest.mark.parametrize(("line", "expected"), [
    ("basename /a/b/c.sh .sh", "c\n"),
    ("dirname /a/b/c", "/a/b\n"),
    ("seq 3", "1\n2\n3\n"),
    ("seq -s, 1 3", "1,2,3\n"),
    ("expr 3 + 4", "7\n"),
    ("printf 'a\\nb\\n' | tac", "b\na\n"),
    ("echo abc | rev", "cba\n"),
    ("timeout 5 uname -m", "x86_64\n"),
    ("nice -n 10 echo x", "x\n"),
    ("git --version", "git version 2.34.1\n"),
    ("openssl version", "OpenSSL 3.0.2 15 Mar 2022 (Library: OpenSSL 3.0.2 15 Mar 2022)\n"),
    ("echo hi | xxd", "00000000: 6869 0a                                  hi.\n"),
    ("getent passwd root", "root:x:0:0:root:/root:/bin/bash\n"),
    ("sysctl -n kernel.randomize_va_space", "2\n"),
    ("echo hi | tee /tmp/t > /dev/null; cat /tmp/t", "hi\n"),
])
def test_tools(sh, line, expected):
    assert sh.run(line)[0] == expected


def test_scp_without_a_remote_shows_usage(sh):
    out, status = sh.run("scp")
    assert out.startswith("usage: scp") and status == 1


def test_pgrep_and_pidof_agree_with_ps(sh):
    pids = sh.run("pgrep sshd")[0].split()
    assert pids and sorted(sh.run("pidof sshd")[0].split()) == sorted(pids)


def test_mktemp_and_ssh_keygen_leave_files(sh):
    path = sh.run("mktemp")[0].strip()
    assert sh.fs.is_file(path)
    sh.run("ssh-keygen -t ed25519 -f /tmp/k -N ''")
    assert sh.fs.read("/tmp/k.pub").startswith("ssh-ed25519 ")
