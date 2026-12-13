"""Stealth mode must survive the checks honeypot-detection bots run in the first seconds."""

from beeflag.sensors.fake_fs import STEALTH, FakeFS
from beeflag.sensors.fake_shell import FakeShell


def run(shell: FakeShell, line: str) -> str:
    return shell.run(line)[0]


def test_hardware_is_ordinary_and_consistent():
    shell = FakeShell("web-01", "root")
    assert run(shell, "nproc") == "4\n"
    assert run(shell, "grep -c processor /proc/cpuinfo") == "4\n"
    assert "Xeon" in run(shell, "lscpu")
    assert "128" not in run(shell, "nproc")
    out, status = shell.run("nvidia-smi")
    assert status == 127


def test_shell_control_flow():
    shell = FakeShell()
    assert run(shell, "for i in 1 2 3; do echo n$i; done") == "n1\nn2\nn3\n"
    assert run(shell, "x=0; while [ $x -lt 3 ]; do echo $x; x=$((x+1)); done") == "0\n1\n2\n"
    assert run(shell, "if [ -d /etc ]; then echo yes; else echo no; fi") == "yes\n"
    assert run(shell, "command -v find >/dev/null && echo ok") == "ok\n"
    assert run(shell, "echo $(( $(nproc) * 2 ))") == "8\n"
    assert run(shell, "echo $((2**99999))") == "0\n"  # no CPU bombs


def test_proc_agrees_with_ps():
    shell = FakeShell()
    pids = [p for p in run(shell, "ls /proc").split() if p.isdigit()]
    assert len(pids) > 50
    assert float(run(shell, "cat /proc/uptime").split()[0]) > 86400
    # /proc/self is whoever reads it: cat here, the shell itself for a redirection
    assert run(shell, "cat /proc/self/status").startswith("Name:\tcat\n")
    assert run(shell, "read -r line < /proc/self/status; echo $line") == "Name: bash\n"
    assert int(run(shell, "wc -l /proc/net/tcp | awk '{print $1}'")) > 1


def test_filesystem_looks_lived_in():
    shell = FakeShell()
    assert int(run(shell, "find / -maxdepth 4 -xdev -type f | wc -l")) > 500
    assert int(run(shell, "cat /etc/passwd | wc -l")) > 25
    assert run(shell, "ls -ld /bin").startswith("lrwxrwxrwx")
    assert "cowrie" not in run(shell, "ls -la /opt /home /var/lib")


def test_tools_ubuntu_does_not_ship_are_missing():
    shell = FakeShell()
    for tool in ("busybox", "tftp"):
        out, status = shell.run(tool)
        assert status == 127 and "command not found" in out


def test_files_persist_across_sessions_for_the_same_attacker():
    fs = FakeFS("web-01", "root", machine=STEALTH)
    first = FakeShell("web-01", "root", fs=fs)
    run(first, 'for d in /tmp /var/tmp /dev/shm; do echo ok > "$d/.c1"; done')
    second = FakeShell("web-01", "root", fs=fs)
    assert run(second, "cat /tmp/.c1 /dev/shm/.c1") == "ok\nok\n"
    assert len([p for p in run(second, "ls /proc").split() if p.isdigit()]) == len(
        [p for p in run(first, "ls /proc").split() if p.isdigit()])


def test_awk_handles_real_programs():
    shell = FakeShell()
    assert run(shell, "echo 'a b c' | awk '{print $2, NF}'") == "b 3\n"
    assert "ubuntu" in run(shell, "awk -F: '$3>=1000 {print $1}' /etc/passwd")
    assert run(shell, "awk 'BEGIN{for(i=0;i<3;i++) s+=i; print s}'") == "3\n"
