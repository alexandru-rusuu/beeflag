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


def test_file_tools_name_files_and_report_missing_ones():
    # byte for byte what GNU coreutils 8.32 prints; a bot reading "wc -l file" expects the name
    sh = FakeShell()
    sh.run("mkdir -p /tmp/w/d; cd /tmp/w; printf 'a b\\nc\\n' > f1")
    sh.run("printf 'hello world foo\\n' > f2")

    def both(line: str) -> tuple[str, str]:
        sh._deadline = 0.0
        chunks, _ = sh._subshell(line, "bash", [], dash=False)
        return ("".join(t for fd, t in chunks if fd == 1),
                "".join(t for fd, t in chunks if fd == 2))

    assert both("wc -l f1") == ("2 f1\n", "")
    assert both("wc f1 f2")[0] == " 2  3  6 f1\n 1  3 16 f2\n 3  6 22 total\n"
    assert both("cat f1 | wc")[0] == "      2       3       6\n"
    assert both("cat f1 | wc -l")[0] == "2\n"
    assert both("wc -l f1 nope; echo $?") == ("2 f1\n2 total\n1\n",
                                              "wc: nope: No such file or directory\n")
    assert both("head nope; echo $?") == (
        "1\n", "head: cannot open 'nope' for reading: No such file or directory\n")
    assert both("head d")[1] == "head: error reading 'd': Is a directory\n"
    assert both("head -n1 f1 f2")[0] == "==> f1 <==\na b\n\n==> f2 <==\nhello world foo\n"
    assert both("tail -n +2 f1 f2")[0] == "==> f1 <==\nc\n\n==> f2 <==\n"
    assert both("cut -c1 f1 nope") == ("a\nc\n", "cut: nope: No such file or directory\n")
    assert both("cat '' 'a b'")[1] == ("cat: '': No such file or directory\n"
                                       "cat: 'a b': No such file or directory\n")
    assert both('cd ""; echo $?; pwd')[0] == "0\n/tmp/w\n"
