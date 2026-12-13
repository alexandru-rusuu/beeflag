"""Positional parameters and shell functions: honeypot checkers probe both."""

from beeflag.sensors.fake_shell import FakeShell


def run(shell: FakeShell, line: str) -> str:
    return shell.run(line)[0]


def test_go_checker_probe_passes():
    # the exact checks a Go SSH bot runs before it trusts a shell (seen live, 2026-12-09)
    shell = FakeShell()
    tag = "check_b71578320c72cbe8361234d36e13ee73"
    positional = (f"sh -c 'set -- '\"'\"'{tag}_arg1'\"'\"' '\"'\"'{tag}_arg2'\"'\"'; "
                  f"printf '\"'\"'\\n%s|%s\\n'\"'\"' '\"'\"'{tag}_small_positional'\"'\"' "
                  f"\"$#|$1|$2\"'")
    assert run(shell, positional) == f"\n{tag}_small_positional|2|{tag}_arg1|{tag}_arg2\n"
    function = (f"sh -c 'f_{tag}() {{ printf '\"'\"'\\n%s|%s\\n'\"'\"' "
                f"'\"'\"'{tag}_small_function'\"'\"' \"$1|$#\"; }}; "
                f"f_{tag} '\"'\"'{tag}_function_value'\"'\"''")
    assert run(shell, function) == f"\n{tag}_small_function|{tag}_function_value|1\n"
    assert run(shell, "sh -c 'printf \"%s\\n\" \"$((11*50+19))\"'") == "569\n"


def test_set_and_shift():
    shell = FakeShell()
    assert run(shell, 'set -- a "b c"; echo $# "$1" "$2"') == "2 a b c\n"
    assert run(shell, "shift; echo $# $1") == "1 b c\n"
    assert run(shell, "set -e; echo $#") == "1\n"  # options leave $@ alone
    assert run(shell, "set x y z; echo $@") == "x y z\n"
    assert shell.run("shift 9")[1] == 1


def test_sh_c_arguments_and_isolation():
    shell = FakeShell()
    assert run(shell, "sh -c 'echo $0 $1 $#' zero one two") == "zero one 2\n"
    assert run(shell, "bash -c 'echo $0'") == "bash\n"
    assert run(shell, "echo $0 $#") == "-bash 0\n"
    run(shell, "sh -c 'h() { echo leaked; }'")
    assert "command not found" in run(shell, "h")
    assert run(shell, "sh -c 'exit 3'; echo $?") == "3\n"
    assert not shell.exited


def test_pid_is_stable_per_shell():
    shell = FakeShell()
    first, second = run(shell, "echo $$ $$").split()
    assert first == second == run(shell, "echo $$").strip()
    assert run(shell, "sh -c 'echo $$'").strip() != first


def test_functions():
    shell = FakeShell()
    assert run(shell, 'greet() { echo "hi $1"; }; greet bob') == "hi bob\n"
    assert run(shell, "function g { echo $# $@; }; g a b") == "2 a b\n"
    assert run(shell, "multi()\n{\n  echo one\n  echo two\n}\nmulti") == "one\ntwo\n"
    assert run(shell, "f() { if true; then echo y; fi; }; f") == "y\n"
    assert run(shell, "f() { return 3; echo no; }; f; echo $?") == "3\n"
    assert run(shell, "set -- outer; f() { echo $1; }; f inner; echo $1") == "inner\nouter\n"
    assert run(shell, "type greet") == "greet is a function\n"
    run(shell, "unset -f greet")
    assert "command not found" in run(shell, "greet")


def test_runaway_function_and_bad_return():
    shell = FakeShell()
    out, status = shell.run("f() { f; }; f")
    assert status == 139 and "Segmentation fault" in out  # what endless recursion gives in bash
    assert "can only `return'" in run(shell, "return 1")
