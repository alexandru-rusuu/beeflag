"""The same script in the fake shell and in a real one must print the same thing.

Bots probe honeypots with small scripts whose answer only a real shell gets right, so the
reference here is bash and dash themselves, not our idea of them. Every snippet sticks to
builtins and runs in an empty temporary directory. Without the real shell the test is skipped.
"""

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from beeflag.sensors.fake_shell import FakeShell

SNIPPETS = Path(__file__).with_name("shell_snippets.txt").read_text(encoding="utf-8")
CASES = [part.strip("\n") for part in SNIPPETS.split("\n----\n") if part.strip()]


def _find(name: str) -> str | None:
    git = Path(r"C:\Program Files\Git\usr\bin") / f"{name}.exe"
    if os.name == "nt":  # never WSL's bash.exe, which is first on PATH
        return str(git) if git.exists() else None
    return shutil.which(name)


def _real(program: str, script: str, tmp_path: Path) -> tuple[str, int]:
    env = {"PATH": "/nonexistent", "HOME": "/root", "LC_ALL": "C.UTF-8"}
    if os.name == "nt":
        env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
    source = tmp_path / "script"  # a file: Windows mangles backslashes in arguments
    source.write_bytes(script.encode())
    work = tmp_path / "empty"
    work.mkdir()
    done = subprocess.run([program, str(source)], capture_output=True, cwd=work, env=env,
                          timeout=20, stdin=subprocess.DEVNULL, check=False)
    return done.stdout.decode("utf-8", "replace"), done.returncode


def _fake(script: str, dash: bool) -> tuple[str, int]:
    shell = FakeShell()
    shell.run("mkdir -p /tmp/empty; cd /tmp/empty")
    shell._deadline = 0.0
    chunks, status = shell._subshell(script, "sh" if dash else "bash", [], dash=dash)
    return "".join(text for fd, text in chunks if fd == 1), status


@pytest.mark.parametrize("script", CASES, ids=lambda s: s.split("\n")[0][:50])
def test_same_answer_as_the_real_shell(script, tmp_path):
    dash = script.startswith("# dash")
    program = _find("dash" if dash else "bash")
    if program is None:
        pytest.skip("no real shell to compare with")
    assert _fake(script, dash) == _real(program, script, tmp_path)
