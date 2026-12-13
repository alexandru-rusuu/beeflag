"""What the differential tests cannot cover: limits, /proc, programs and the terminal."""

import time

import pytest

from beeflag.sensors.fake_shell import FakeShell
from beeflag.sensors.shell_parse import is_incomplete


def run(shell: FakeShell, line: str) -> str:
    return shell.run(line)[0]


def test_every_pid_source_agrees():
    """A container or a fake shell usually fails one of these."""
    shell = FakeShell()
    out = run(shell, """sh -c 'read -r pid rest < /proc/self/stat
while IFS=":" read -r key value; do
  case "$key" in Pid) p=$value;; NSpid) n=$value;; esac
done < /proc/self/status
set -- $p $n; echo "$$ $pid $1 $2 $#"'""").split()
    assert len(set(out[:4])) == 1 and out[4] == "2"
    assert run(shell, "cat /proc/self/stat").split()[0] != run(shell, "echo $$").strip()


def test_top_has_a_process_table():
    out = run(FakeShell(), "top -b -n 1")
    assert "PID USER      PR  NI" in out and "systemd" in out and len(out.splitlines()) > 60


@pytest.mark.parametrize("text", [
    "for i in 1 2; do", "if true; then echo a", "echo 'a", 'echo "a', "cat <<EOF\nx", "a |",
    "a &&", "f() {", "echo $(ls", "case x in", "echo \\", "(echo a", "while true"])
def test_unfinished_input_asks_for_more(text):
    assert is_incomplete(text)


@pytest.mark.parametrize("text", ["echo a", "fi", "echo )", "cat <<E\nx\nE", "echo 'a' # '", ""])
def test_finished_input_does_not(text):
    assert not is_incomplete(text)


@pytest.mark.parametrize("bomb", [
    "while true; do :; done", "x=aaaaaaaa; while true; do x=$x$x; done",
    "echo " + "{a,b}" * 40, "echo " + "$((" * 300, "(" * 5000, ":(){ :|:& };:",
    "case " + "a" * 3000 + " in " + "*a" * 40 + "*b) echo;; esac",
    "[[ " + "a" * 40 + "! =~ ^(a+)+$ ]]", "echo " + "a" * 40 + "! | grep -E '^(a+)+$'",
    "for i in {1..999999999}; do echo $i; done", "f() { f; }; f", "eval " * 300 + "ls",
    "echo $(" + "echo $(" * 80 + ")" * 81])
def test_bombs_end_quickly_and_the_session_survives(bomb):
    shell = FakeShell()
    start = time.monotonic()
    shell.run(bomb)
    assert time.monotonic() - start < 6  # the limit is 2 s; slow CI machines get some slack
    assert run(shell, "echo alive") == "alive\n"


def test_errors_look_like_the_shell_that_prints_them():
    shell = FakeShell()
    assert run(shell, "fi") == "-bash: syntax error near unexpected token `fi'\n"
    assert run(shell, "sh -c nosuch") == "sh: 1: nosuch: not found\n"
    assert run(shell, "bash -c nosuch") == "bash: line 1: nosuch: command not found\n"
    assert run(shell, "cat < /nope") == "-bash: /nope: No such file or directory\n"
    assert run(shell, "sh -c 'if'").startswith("sh: 1: Syntax error:")


def test_only_root_writes_to_etc():
    assert "Permission denied" in run(FakeShell(username="ubuntu"), "echo x > /etc/cron.d/x")
    assert run(FakeShell(), "echo x > /etc/cron.d/x; cat /etc/cron.d/x") == "x\n"


def test_dropped_script_runs_in_the_fake_shell():
    shell = FakeShell()
    run(shell, "printf '#!/bin/sh\\necho \"arg $1\"; exit 3\\n' > /tmp/x.sh; chmod +x /tmp/x.sh")
    assert run(shell, "/tmp/x.sh one; echo $?") == "arg one\n3\n"


def test_xargs_sort_grep_env():
    shell = FakeShell()
    assert run(shell, "echo 1 2 3 | xargs -n1 echo n") == "n 1\nn 2\nn 3\n"
    assert run(shell, "printf 'a\\nb\\n' | xargs -I{} echo '<{}>'") == "<a>\n<b>\n"
    assert run(shell, "printf '10\\n9\\n9\\n' | sort -nu") == "9\n10\n"
    assert run(shell, "printf 'a 2\\nb 1\\n' | sort -k2") == "b 1\na 2\n"
    assert run(shell, "printf 'a 9\\nb 10\\n' | sort -rnk2") == "b 10\na 9\n"
    assert run(shell, "printf 'ab\\ncd\\n' | grep 'a\\|x'") == "ab\n"
    assert run(shell, "printf 'a+b\\n' | grep a+b") == "a+b\n"
    assert run(shell, "grep -n root: /etc/passwd").startswith("1:root:x:0:0")
    assert "No such file" in run(shell, "grep x /nope")
    assert run(shell, "env -i A=1 sh -c 'echo $A$HOME'") == "1\n"


def test_exec_session_has_no_terminal():
    shell = FakeShell()
    shell.has_tty = False
    assert run(shell, "cd /; ls | wc -l") == f"{len(run(shell, 'ls').splitlines())}\n"
    assert run(shell, "tty") == "not a tty\n"
