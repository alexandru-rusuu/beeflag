"""Walks the syntax tree from :mod:`shell_parse` the way bash would.

``Interpreter`` is the half of the fake shell that knows the *language*: expansion, word
splitting, pipes, redirections, loops, functions. What a program prints is decided by the
other half, :class:`~beeflag.sensors.fake_shell.FakeShell`, which subclasses it. Output is a
list of ``(fd, text)`` chunks, so stdout and stderr stay in order and can be redirected
separately. Files only ever exist in the in-memory ``FakeFS``.
"""

from __future__ import annotations

import logging
import posixpath
import random
import re
import time
from collections.abc import Iterator
from contextlib import contextmanager

from .fake_sed import compile_regex
from .shell_arith import ArithError, evaluate
from .shell_parse import (
    Arith,
    ArithCommand,
    Assign,
    Case,
    For,
    ForArith,
    Function,
    Group,
    If,
    Lit,
    Loop,
    Parser,
    Pipeline,
    Proc,
    Redir,
    Redirected,
    ShellSyntaxError,
    Simple,
    Sub,
    Subshell,
    Test,
    Var,
    Word,
)

log = logging.getLogger("beeflag.shell")

Chunks = list[tuple[int, str]]
Outcome = tuple[Chunks, int]
Segment = tuple[str, bool]  # text, quoted

MAX_LOOP = 1000  # iterations per loop, so "while true" cannot hang the session
MAX_STEPS = 8000  # commands per line typed
MAX_SECONDS = 2.0  # wall clock per line typed
MAX_OUTPUT = 1 << 20  # characters kept from one line typed
MAX_VALUE = 1 << 20  # characters in one variable ("x=$x$x" in a loop)
MAX_DEPTH = 12  # nested sh -c, eval, source, $(...)
MAX_CALLS = 24  # nested function calls
MAX_GLOB = 2000

_CLASSES = {"alpha": "a-zA-Z", "digit": "0-9", "alnum": "a-zA-Z0-9", "upper": "A-Z",
            "lower": "a-z", "space": r"\s", "blank": r" \t", "xdigit": "0-9a-fA-F",
            "punct": r"!-/:-@\[-`{-~", "print": " -~", "graph": "!-~", "cntrl": r"\x00-\x1f"}
_WRITABLE = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/lock/")
#: programs that read standard input when no file is named; inside "while read" they eat
#: the rest of the loop's input, exactly as on a real system
_READERS = {"cat", "grep", "egrep", "fgrep", "sed", "awk", "gawk", "mawk", "head", "tail", "wc",
            "sort", "uniq", "tr", "cut", "base64", "md5sum", "sha1sum", "sha256sum", "sha512sum",
            "xargs", "tee", "sh", "bash", "dash", "python", "python3", "perl", "od", "xxd",
            "gzip", "gunzip", "zcat", "tac", "rev", "nl", "ssh", "busybox", "dd"}
_WRAPPERS = {"sudo", "nohup", "time", "command", "builtin"}


class ExpansionError(Exception):
    """${x:?message}, a bad arithmetic expression...: the rest of the line is not run."""

    def __init__(self, message: str, fatal: bool = False):
        super().__init__(message)
        self.fatal = fatal  # a script ends; an interactive shell only drops the line


class Stdin:
    """Standard input shared by every command of a list, so ``read`` can take one line."""

    __slots__ = ("text", "pos")

    def __init__(self, text: str = ""):
        self.text, self.pos = text, 0

    def peek(self) -> str:
        return self.text[self.pos:] if self.pos else self.text

    def take(self) -> str:
        rest, self.pos = self.peek(), len(self.text)
        return rest

    def line(self, delimiter: str = "\n") -> tuple[str, bool]:
        """The next line without its delimiter, and whether the delimiter was there."""
        end = self.text.find(delimiter, self.pos) if delimiter else -1
        if end < 0:
            return self.take(), False
        line, self.pos = self.text[self.pos:end], end + 1
        return line, True


def pattern(segments: list[Segment]) -> str:
    """A shell glob as a Python regex; quoted characters match themselves."""
    out: list[str] = []
    chars = [(c, quoted) for text, quoted in segments for c in text]
    i = 0
    while i < len(chars):
        c, quoted = chars[i]
        i += 1
        if quoted or c not in "*?[\\":
            out.append(re.escape(c))
        elif c == "*":
            if out[-1:] != ["*"]:
                out.append("*")
        elif c == "?":
            out.append(".")
        elif c == "\\":
            if i < len(chars):
                out.append(re.escape(chars[i][0]))
                i += 1
        else:
            end = i
            while end < len(chars) and (chars[end][0] != "]" or chars[end][1] or end == i
                                        or (end == i + 1 and chars[i][0] in "!^")):
                if chars[end][0] == "[" and end + 1 < len(chars) and chars[end + 1][0] == ":":
                    close = end + 2
                    while close + 1 < len(chars) and (chars[close][0] != ":"
                                                      or chars[close + 1][0] != "]"):
                        close += 1
                    end = close + 1
                end += 1
            if end >= len(chars):
                out.append(r"\[")
                continue
            body = "".join(ch for ch, _ in chars[i:end])
            i = end + 1
            negate = body[:1] in {"!", "^"}
            body = body[negate:]
            named = re.sub(r"\[:(\w+):\]", lambda m: "\0" + m[1] + "\0", body)
            named = re.sub(r"([\\\[\]^&~|])", r"\\\1", named)
            named = re.sub("\0(\\w+)\0", lambda m: _CLASSES.get(m[1], ""), named)
            try:
                re.compile(f"[{named}]")
            except re.error:
                named = re.escape(body)
            out.append(f"[{'^' if negate else ''}{named}]" if named else r"\[\]")
    # every "*" but the last takes the shortest match and never backtracks (what fnmatch
    # does too), so "*a*a*a*a*a*b" cannot keep the sensor busy for minutes
    stars = [i for i, piece in enumerate(out) if piece == "*"]
    for start, end in zip(stars, stars[1:], strict=False):
        out[start] = "(?>.*?"
        out[end - 1] += ")"
    if stars:
        out[stars[-1]] = ".*"
    return "".join(out)


def matches(value: str, segments: list[Segment]) -> bool:
    return re.fullmatch(pattern(segments), value, re.S) is not None


def split_fields(value: str, ifs: str, limit: int = 0) -> list[str]:
    """IFS word splitting; with ``limit``, the last field keeps the rest (``read a b``)."""
    if not ifs:
        return [value] if value else []
    blank = "".join(c for c in ifs if c in " \t\n")
    hard = "".join(c for c in ifs if c not in " \t\n")
    value = value.lstrip(blank) if blank else value
    fields: list[str] = []
    i = start = 0
    while i < len(value):
        if value[i] not in ifs:
            i += 1
            continue
        if limit and len(fields) == limit - 1:
            break
        fields.append(value[start:i])
        while i < len(value) and value[i] in blank:
            i += 1
        if i < len(value) and value[i] in hard:
            i += 1
            while i < len(value) and value[i] in blank:
                i += 1
        start = i
    rest = value[start:]
    if limit and len(fields) == limit - 1:
        rest = rest.rstrip(blank) if blank else rest
        if len(rest) > 1 and hard and rest[-1] in hard and not any(c in ifs for c in rest[:-1]):
            rest = rest[:-1]  # "a:" with one variable: the final delimiter is dropped
        elif len(rest) == 1 and rest in hard:
            rest = ""
        fields.append(rest)
    elif rest:
        fields.append(rest)
    return fields


def expand_braces(word: Word) -> list[Word]:
    """a{b,c}d -> abd acd, {1..3} -> 1 2 3 (only braces typed without quotes)."""
    for index, part in enumerate(word.parts):
        if not isinstance(part, Lit) or part.quoted or "{" not in part.text:
            continue
        for start in (m.start() for m in re.finditer("{", part.text)):
            depth, commas, end = 0, [], -1
            for i in range(start, len(part.text)):
                c = part.text[i]
                if c == "{":
                    depth += 1
                elif c == "}":
                    depth -= 1
                    if depth == 0:
                        end = i
                        break
                elif c == "," and depth == 1:
                    commas.append(i)
            if end < 0:
                continue
            body = part.text[start + 1:end]
            if commas:
                cuts = [start, *commas, end]
                options = [part.text[a + 1:b] for a, b in zip(cuts, cuts[1:], strict=False)]
            elif not (options := _brace_range(body)):
                continue
            out: list[Word] = []
            for option in options:
                parts = [*word.parts[:index],
                         Lit(part.text[:start] + option + part.text[end + 1:]),
                         *word.parts[index + 1:]]
                out += expand_braces(Word(parts))
                if len(out) >= MAX_LOOP:  # "{a,b}{a,b}{a,b}..." doubles every time
                    return out[:MAX_LOOP]
            return out
    return [word]


def _brace_range(body: str) -> list[str]:
    match = re.fullmatch(r"(-?\d{1,9}|[a-zA-Z])\.\.(-?\d{1,9}|[a-zA-Z])(?:\.\.(-?\d{1,6}))?", body)
    if match is None or match[1].isalpha() != match[2].isalpha():
        return []
    letters = match[1].isalpha()
    first, last = (ord(match[1]), ord(match[2])) if letters else (int(match[1]), int(match[2]))
    step = abs(int(match[3] or 1)) or 1
    values = range(first, last + 1, step) if first <= last else range(first, last - 1, -step)
    padded = any(re.match(r"-?0\d", match[k]) for k in (1, 2))
    width = max(len(match[1]), len(match[2])) if padded else 0
    return [chr(v) if letters else str(v).zfill(width) for v in values[:MAX_LOOP]]


class Interpreter:
    """Language core. The subclass provides ``fs``, ``cwd``, ``home``, ``_path``,
    ``_run_program`` and ``_test_expr``."""

    def _init_interpreter(self, pid: int) -> None:
        #: $$ of the shell running right now; "sh -c" gets a fresh one
        self.pid = pid
        self._next_pid = pid + 40
        self._last_bg = ""
        #: $0 and $1.. ("set --", "sh -c cmd a b", function arguments)
        self.arg0 = "-bash"
        #: /bin/sh is dash on Ubuntu: other error messages, no arrays, no brace expansion
        self.dash = False
        self._inline = False  # running "sh -c '...'", not a script file
        self.positional: list[str] = []
        self.functions: dict[str, object] = {}
        self.arrays: dict[str, dict[int, str]] = {}
        self.exported: set[str] = set(self.env)
        self.flags: set[str] = set()  # "set -eux", plus "pipefail"
        self.traps: dict[str, str] = {}
        self._guard = 0  # inside a condition, where "set -e" does not apply
        self._locals: list[dict[str, tuple[str | None, dict[int, str] | None]]] = []
        self.history: list[str] = []
        self.exited = False
        self.last_status = 0
        #: exit status given to "return", until the function call unwinds
        self._returning: int | None = None
        self._breaking: tuple[str, int] | None = None
        self._loops = 0
        self._calls = 0
        self._depth = 0
        self._steps = 0
        self._size = 0
        self._aborted = False
        self._discard = False
        self._leaked: Chunks = []  # stderr of $(...), shown before the command's output
        self._deadline = 0.0
        self._line = 1
        self._subst_status: int | None = None
        self._stdin = Stdin()
        self._terminal = True  # is stdout the terminal (not a pipe or $(...))
        #: False for "ssh host command": ls prints one name per line, tty says "not a tty"
        self.has_tty = True
        self._tty = True
        self._fds: dict[int, object] = {}  # exec 3<file
        self._persist: dict[int, object] | None = None  # exec >/dev/null
        self._optind = self._optchar = 1  # where getopts stopped inside "-abc"
        self._procsubs = 0
        #: stdin of an exec request ("cat > x" with a file piped in), used once
        self.pending_stdin: str | None = None

    # -- public API ------------------------------------------------------------------------

    def run(self, line: str) -> tuple[str, int]:
        """Run some shell source; return what the terminal shows and the exit status."""
        if self._depth == 0:
            if line.strip():
                self.history.append(line)
            self._steps = self._size = self._loops = self._calls = self._guard = 0
            self._aborted = False
            self._returning = self._breaking = None
            self._leaked = []
            self._deadline = time.monotonic() + MAX_SECONDS
            self._stdin = Stdin(self.pending_stdin or "")
            self.pending_stdin = None
        try:
            chunks, status = self.run_chunks(line)
            if self._depth == 0 and (self.exited or not self.arg0.startswith("-")):
                chunks += self._exit_trap()
        except RecursionError:
            return "Segmentation fault (core dumped)\n", 139
        except Exception:  # our bug, not the attacker's problem: keep the session going
            log.exception("fake shell failed on %r", line[:200])
            return "", 1
        return "".join(text for _, text in chunks), status

    def run_chunks(self, source: str) -> Outcome:
        chunks: Chunks = []
        if self._depth >= MAX_DEPTH:
            return chunks, 1
        self._depth += 1
        status = 0 if self._depth > 1 else self.last_status
        outer_line = self._line
        parser = Parser(source)
        try:
            while not self._stopped():
                try:
                    items = parser.next_command()
                except ShellSyntaxError as exc:
                    chunks.append((2, self._syntax_message(exc, source)))
                    status = self.last_status = 2
                    break
                if items is None:
                    break
                more, status = self._list(items)
                chunks += more
                self._discard = False
        finally:
            self._depth -= 1
            self._line = outer_line
        return chunks, status

    def _exit_trap(self) -> Chunks:
        """Run what "trap '...' EXIT" left for the end of this shell."""
        action = self.traps.pop("EXIT", "")
        if not action:
            return []
        exited, self.exited = self.exited, False
        chunks, _ = self.run_chunks(action)
        self.exited = exited
        return chunks

    # -- messages --------------------------------------------------------------------------

    def _prefix(self) -> str:
        """How this shell starts its error messages."""
        if self.arg0.startswith("-"):
            return f"{self.arg0}: "
        return f"{self.arg0}: {'' if self.dash else 'line '}{self._line}: "

    def _syntax_message(self, exc: ShellSyntaxError, source: str) -> str:
        if self.dash:
            what = "end of file unexpected" if exc.incomplete else f"\"{exc.token}\" unexpected"
            if exc.quote:
                what = "Unterminated quoted string"
            return f"{self.arg0}: {exc.line}: Syntax error: {what}\n"
        prefix = "-bash: " if self.arg0.startswith("-") else \
            f"{self.arg0}: {'-c: ' if self._inline else ''}line {exc.line}: "
        if exc.quote:
            return (f"{prefix}unexpected EOF while looking for matching `{exc.quote}'\n")
        if exc.incomplete:
            return f"{prefix}syntax error: unexpected end of file\n"
        message = f"{prefix}syntax error near unexpected token `{exc.token}'\n"
        if not self.arg0.startswith("-"):
            lines = source.split("\n")
            message += f"{prefix}`{lines[min(exc.line, len(lines)) - 1]}'\n"
        return message

    # -- control flow ----------------------------------------------------------------------

    def _stopped(self) -> bool:
        return (self.exited or self._aborted or self._discard or self._returning is not None
                or self._breaking is not None)

    def _list(self, items: list) -> Outcome:
        chunks: Chunks = []
        status = self.last_status
        for index, (op, node, background) in enumerate(items):
            if self._stopped():
                break
            if (op == "&&" and status != 0) or (op == "||" and status == 0):
                continue
            if background:
                with self._isolated():
                    more, _ = self._node(node)
                self._next_pid += random.randint(1, 4)
                self._last_bg, status = str(self._next_pid), 0
            else:
                tested = index + 1 < len(items) and items[index + 1][0] in {"&&", "||"}
                self._guard += tested
                more, status = self._node(node)
                self._guard -= tested
                if status and "e" in self.flags and not tested and not self._guard \
                        and not (isinstance(node, Pipeline) and node.negate):
                    self.exited = True
            self.last_status = status
            if self._persist:
                more = self._deliver(more, self._persist)
            chunks += more
            self._size += sum(len(text) for _, text in more)
            if self._size > MAX_OUTPUT:
                self._aborted = True
        return chunks, status

    def _node(self, node: object) -> Outcome:
        self._steps += 1
        if self._steps > MAX_STEPS or time.monotonic() > self._deadline > 0:
            self._aborted = True
            return [], 1
        try:
            chunks, status = getattr(self, f"_do_{type(node).__name__.lower()}")(node)
        except ExpansionError as exc:
            chunks, status = [(2, f"{self._prefix()}{exc}\n")], 1
            self._discard = True
            if (exc.fatal or self.dash) and not self.arg0.startswith("-"):
                self.exited = True
                status = 2 if self.dash else 127 if exc.fatal and self._inline else 1
        if self._leaked:
            chunks, self._leaked = self._leaked + chunks, []
        return chunks, status

    @contextmanager
    def _isolated(self) -> Iterator[None]:
        """Run as a forked child: variables, directory, functions and exit do not leak."""
        saved = (self.env, self.arrays, self.exported, self.functions, self.positional, self.cwd,
                 self.exited, self._returning, self._breaking, self._loops, self._persist,
                 self._fds, self._locals, self._discard, self.flags, self.traps, self._guard)
        self.env, self.arrays = dict(self.env), {k: dict(v) for k, v in self.arrays.items()}
        self.exported, self.functions = set(self.exported), dict(self.functions)
        self.positional, self._fds = list(self.positional), dict(self._fds)
        self._locals = [dict(frame) for frame in self._locals]
        self.flags, self.traps = set(self.flags), {}
        self._loops = 0
        try:
            yield
        finally:
            (self.env, self.arrays, self.exported, self.functions, self.positional, self.cwd,
             self.exited, self._returning, self._breaking, self._loops, self._persist,
             self._fds, self._locals, self._discard, self.flags, self.traps,
             self._guard) = saved

    def _do_pipeline(self, node: Pipeline) -> Outcome:
        if len(node.stages) == 1:
            self._guard += node.negate
            chunks, status = self._node(node.stages[0])
            self._guard -= node.negate
            return chunks, int(not status) if node.negate else status
        chunks: Chunks = []
        outer, terminal = self._stdin, self._terminal
        status = failed = 0
        for index, stage in enumerate(node.stages):
            last = index == len(node.stages) - 1
            self._terminal = terminal and last
            with self._isolated():
                more, status = self._node(stage)
            failed = status or failed
            if last:
                chunks += more
            else:
                piped = {1, 2} if node.merge[index] else {1}
                chunks += [c for c in more if c[0] not in piped]
                self._stdin = Stdin("".join(text for fd, text in more if fd in piped))
        self._stdin, self._terminal = outer, terminal
        status = failed if "pipefail" in self.flags else status
        return chunks, int(not status) if node.negate else status

    def _condition(self, items: list) -> Outcome:
        self._guard += 1
        chunks, status = self._list(items)
        self._guard -= 1
        return chunks, status

    def _do_if(self, node: If) -> Outcome:
        chunks: Chunks = []
        for cond, body in node.branches:
            more, status = self._condition(cond)
            chunks += more
            if self._stopped():
                return chunks, status
            if status == 0:
                more, status = self._list(body)
                return chunks + more, status
        if node.other:
            more, status = self._list(node.other)
            return chunks + more, status
        return chunks, 0

    def _turn(self, body: list, chunks: Chunks) -> tuple[int, bool]:
        """One loop iteration; returns its status and whether the loop goes on."""
        more, status = self._list(body)
        chunks += more
        if self._breaking is not None:
            kind, levels = self._breaking
            if levels > 1 and self._loops > 1:
                self._breaking = (kind, levels - 1)
                return 0, False
            self._breaking = None
            return 0, kind == "continue"
        return status, not self._stopped()

    def _do_loop(self, node: Loop) -> Outcome:
        chunks: Chunks = []
        result = 0
        self._loops += 1
        for _ in range(MAX_LOOP):
            more, status = self._condition(node.cond)
            chunks += more
            if (status == 0) == node.until or self._stopped():
                break
            result, again = self._turn(node.body, chunks)
            if not again:
                break
        self._loops -= 1
        return chunks, result

    def _do_for(self, node: For) -> Outcome:
        if node.words is None:
            values = list(self.positional)
        else:
            values = [v for word in node.words for v in self._fields(word)]
        chunks: Chunks = []
        status = 0
        self._loops += 1
        for value in values[:MAX_LOOP]:
            self.env[node.var] = value
            status, again = self._turn(node.body, chunks)
            if not again:
                break
        self._loops -= 1
        return chunks, status

    def _do_forarith(self, node: ForArith) -> Outcome:
        chunks: Chunks = []
        status = 0
        self._loops += 1
        try:
            self._arith(node.init)
            for _ in range(MAX_LOOP):
                if self._text(node.cond).strip() and not self._arith(node.cond):
                    break
                status, again = self._turn(node.body, chunks)
                if not again:
                    break
                self._arith(node.step)
        except ExpansionError as exc:
            chunks.append((2, f"{self._prefix()}((: {exc}\n"))
            status = 1
        finally:
            self._loops -= 1
        return chunks, status

    def _do_case(self, node: Case) -> Outcome:
        value = self._text(node.word)
        chunks: Chunks = []
        status, fall = 0, False
        for patterns, body, end in node.arms:
            if not fall and not any(matches(value, self._segments(p)) for p in patterns):
                continue
            more, status = self._list(body) if body else ([], 0)
            chunks += more
            fall = end == ";&"
            if end == ";;" or self._stopped():
                break
        return chunks, status

    def _do_group(self, node: Group) -> Outcome:
        return self._list(node.body)

    def _do_subshell(self, node: Subshell) -> Outcome:
        with self._isolated():
            chunks, status = self._list(node.body)
            return chunks + self._exit_trap(), status

    def _do_function(self, node: Function) -> Outcome:
        self.functions[node.name] = node.body
        return [], 0

    def _do_arithcommand(self, node: ArithCommand) -> Outcome:
        try:
            return [], int(self._arith(node.expr) == 0)
        except ExpansionError as exc:
            return [(2, f"{self._prefix()}((: {exc}\n")], 1

    def _do_redirected(self, node: Redirected) -> Outcome:
        fds, error = self._open(node.redirs)
        if error:
            return [(2, error)], 1
        outer, terminal = self._stdin, self._terminal
        self._stdin = fds[0]
        self._terminal = terminal and fds[1] == 1
        try:
            chunks, status = self._node(node.node)
        finally:
            self._stdin, self._terminal = outer, terminal
        return self._deliver(chunks, fds), status

    # -- [[ ... ]] -------------------------------------------------------------------------

    def _do_test(self, node: Test) -> Outcome:
        try:
            return [], int(not self._test_tree(node.expr))
        except ExpansionError as exc:
            return [(2, f"{self._prefix()}[[: {exc}\n")], 1

    def _test_tree(self, expr: tuple) -> bool:
        kind = expr[0]
        if kind == "or":
            return self._test_tree(expr[1]) or self._test_tree(expr[2])
        if kind == "and":
            return self._test_tree(expr[1]) and self._test_tree(expr[2])
        if kind == "not":
            return not self._test_tree(expr[1])
        if kind == "word":
            return self._text(expr[1]) != ""
        if kind == "unary":
            return self._test_expr([expr[1], self._text(expr[2])])
        _, op, left, right = expr
        value = self._text(left)
        if op in {"=", "==", "!="}:
            return matches(value, self._segments(right)) == (op != "!=")
        if op == "=~":
            regex = "".join(re.escape(text) if quoted else text
                            for text, quoted in self._segments(right))
            regex = re.sub(r"\[:(\w+):\]", lambda m: _CLASSES.get(m[1], ""), regex)
            try:
                found = compile_regex(regex).search(value[:10_000])
            except re.error:
                return False
            if found:
                self.arrays["BASH_REMATCH"] = {
                    i: g or "" for i, g in enumerate([found.group(0), *found.groups()])}
            return found is not None
        if op in {"<", ">"}:
            return value < self._text(right) if op == "<" else value > self._text(right)
        if op in {"-nt", "-ot", "-ef"}:
            return self._test_expr([value, op, self._text(right)])
        a, b = self._arith_text(value), self._arith_text(self._text(right))
        return {"-eq": a == b, "-ne": a != b, "-lt": a < b, "-le": a <= b, "-gt": a > b,
                "-ge": a >= b}[op]

    # -- simple commands -------------------------------------------------------------------

    def _do_simple(self, node: Simple) -> Outcome:
        self._line = node.line
        self._subst_status = None
        args = [v for word in node.words for v in self._fields(word)]
        if not args:
            self._subst_status = None
            for assign in node.assigns:  # left to right: "a=1 b=$a"
                self._store(assign, self._assigned(assign))
            _, error = self._open(node.redirs)
            return ([(2, error)], 1) if error else ([], self._subst_status or 0)
        values = [(a, self._assigned(a)) for a in node.assigns]
        fds, error = self._open(node.redirs)
        if error:
            return [(2, error)], 1

        declaring = args[0] in {"export", "local", "declare", "typeset", "readonly"}
        if declaring:
            args += [a.name for a, _ in values]
        before = {a.name: (self.env.get(a.name), a.name in self.exported) for a, _ in values}
        for assign, value in values:
            if declaring and args[0] != "export":
                self._make_local(assign.name)
            self._store(assign, value)
            if not declaring:
                self.exported.add(assign.name)

        outer, terminal = self._stdin, self._terminal
        self._stdin = fds[0]
        self._terminal = terminal and fds[1] == 1
        self._tty = self.has_tty and self._terminal and self._depth <= 1
        try:
            chunks, status = self._dispatch(args, fds)
            if "x" in self.flags and args[0] != "set":
                chunks.insert(0, (2, "+ " + " ".join(_quote(a) for a in args) + "\n"))
        finally:
            self._stdin, self._terminal = outer, terminal
            if not declaring:
                for name, (value, exported) in before.items():
                    if value is None:
                        self.env.pop(name, None)
                    else:
                        self.env[name] = value
                    if not exported:
                        self.exported.discard(name)
        return self._deliver(chunks, fds), status

    def _dispatch(self, args: list[str], fds: dict) -> Outcome:
        if args[0] == "exec":
            if len(args) == 1:
                self._keep_open(fds)
                return [], 0
            chunks, status = self._dispatch(args[1:], fds)
            self.exited = self.exited or not self.arg0.startswith("-")
            return chunks, status
        while args and args[0] in _WRAPPERS:
            if args[0] == "command" and len(args) > 1 and args[1] in {"-v", "-V"}:
                break
            args = args[1:]
            while args and args[0].startswith("-") and args[0] != "-v":
                args = args[2:] if args[0] in {"-u", "-g", "-a"} else args[1:]
        if not args:
            return [], 0
        name, rest = args[0], args[1:]
        if name in self.functions:
            return self._call(name, rest)
        builtin = _BUILTINS.get(name)
        if builtin is not None:
            return builtin(self, rest)
        program = name.rsplit("/", 1)[-1]
        files = any(a for a in rest if not a.startswith("-") and self.fs.is_file(self._path(a)))
        reads = program in _READERS and not files
        out, err, status = self._run_program(
            name, program, rest, self._stdin.take() if reads else self._stdin.peek())
        chunks: Chunks = []
        if err:
            if err.startswith("-bash: "):
                err = self._prefix() + err[7:]
            chunks.append((2, err))
        if isinstance(out, list):
            chunks += out
        elif out:
            chunks.append((1, out))
        return chunks, status

    def _call(self, name: str, args: list[str]) -> Outcome:
        """Run a shell function with its own $1.. ; "return" ends it early."""
        if self._calls >= MAX_CALLS:  # "f() { f; }; f" crashes a real bash too
            self._aborted = True
            return [(2, "Segmentation fault (core dumped)\n")], 139
        saved, self.positional = self.positional, list(args)
        loops, self._loops = self._loops, 0
        self._calls += 1
        self._locals.append({})
        try:
            chunks, status = self._node(self.functions[name])
        finally:
            self._calls -= 1
            self.positional, self._loops = saved, loops
            for var, (value, array) in self._locals.pop().items():
                self.env.pop(var, None)
                self.arrays.pop(var, None)
                if value is not None:
                    self.env[var] = value
                if array is not None:
                    self.arrays[var] = array
        if self._returning is not None:
            status, self._returning = self._returning, None
        return chunks, status

    def _subshell(self, script: str, arg0: str, args: list[str], *, dash: bool = False,
                  inline: bool = False) -> Outcome:
        """A new shell process ("sh -c", "bash x.sh"): sees only exported variables."""
        saved = (self.pid, self.arg0, self._calls, self.dash, self._inline, self.last_status)
        self._next_pid += random.randint(1, 4)
        with self._isolated():
            self.env = {k: v for k, v in self.env.items() if k in self.exported}
            self.arrays, self.functions = {}, {}
            self.positional, self._persist = list(args), None
            self.pid, self.arg0, self._calls = self._next_pid, arg0, 0
            self.dash, self._inline, self.last_status = dash, inline, 0
            self._reader = (self.pid, "sh" if dash else "bash")
            self.flags, self._guard = set(), 0
            try:
                chunks, status = self.run_chunks(script)
                return chunks + self._exit_trap(), status
            finally:
                (self.pid, self.arg0, self._calls, self.dash, self._inline,
                 self.last_status) = saved
                self._reader = (self.pid, "sh" if self.dash else "bash")

    # -- redirections ----------------------------------------------------------------------

    def _open(self, redirs: list[Redir]) -> tuple[dict, str]:
        """Resolve redirections left to right: {0: Stdin, 1: sink, 2: sink}, error text."""
        fds: dict[int, object] = {**self._fds, 0: self._stdin, 1: 1, 2: 2}
        for redir in redirs:
            op = redir.op
            if op in {"<<", "<<-"}:
                fds[redir.fd or 0] = Stdin(self._text(redir.body or Word()))
                continue
            target = self._text(redir.target)
            if op == "<<<":
                fds[redir.fd or 0] = Stdin(target + "\n")
                continue
            if op in {">&", "<&"} and (target.isdigit() or target == "-"):
                fd = redir.fd if redir.fd is not None else (1 if op == ">&" else 0)
                if target == "-":
                    fds[fd] = "/dev/null" if fd else Stdin()
                elif int(target) in fds:
                    fds[fd] = fds[int(target)]
                else:
                    return fds, f"{self._prefix()}{target}: Bad file descriptor\n"
                continue
            if target.startswith(("/dev/tcp/", "/dev/udp/")) and not self.dash:
                return fds, (f"{self._prefix()}connect: Connection refused\n"
                             f"{self._prefix()}{target}: Connection refused\n")
            path = self._path(target)
            if op == "<":
                if self.fs.is_dir(path):
                    return fds, f"{self._prefix()}{target}: Is a directory\n"
                text = "" if path == "/dev/null" else self.fs.read(path)
                if text is None:
                    return fds, f"{self._prefix()}{target}: No such file or directory\n"
                fds[redir.fd or 0] = Stdin(text)
                continue
            sink, error = self._sink(target, path, append=op.endswith(">>") or op == "<>")
            if error:
                return fds, error
            if op.startswith("&") or op == ">&":
                fds[1] = fds[2] = sink
            else:
                fds[redir.fd if redir.fd is not None else int(op != "<>")] = sink
        return fds, ""

    def _sink(self, target: str, path: str, append: bool) -> tuple[object, str]:
        special = {"/dev/stdout": 1, "/dev/stderr": 2, "/dev/tty": 1, "/dev/fd/1": 1,
                   "/dev/fd/2": 2, "/dev/null": "/dev/null"}
        if path in special:
            return special[path], ""
        error = ""
        if self.fs.is_dir(path):
            error = "Is a directory"
        elif not self.fs.is_dir(posixpath.dirname(path)):
            error = "No such file or directory"
        elif not self._may_write(path):
            error = "Permission denied"
        if error:
            verb = "cannot create " if self.dash else ""
            error = error.replace("No such file or directory",
                                  "Directory nonexistent") if self.dash else error
            return None, f"{self._prefix()}{verb}{target}: {error}\n"
        if not append or not self.fs.is_file(path):
            self.fs.write(path, "")
        return path, ""

    def _may_write(self, path: str) -> bool:
        return self.username == "root" or path.startswith((self.home + "/", *_WRITABLE))

    def _deliver(self, chunks: Chunks, fds: dict) -> Chunks:
        """Send each chunk where its file descriptor points."""
        if fds.get(1, 1) == 1 and fds.get(2, 2) == 2:
            return chunks
        kept: Chunks = []
        for fd, text in chunks:
            sink = fds.get(fd, fd)
            if isinstance(sink, int):
                kept.append((sink, text))
            elif isinstance(sink, str) and sink != "/dev/null":
                self.fs.write(sink, text, append=True)
        return kept

    def _keep_open(self, fds: dict) -> None:
        """``exec 3<file``, ``exec >/dev/null``: redirections that outlive the command."""
        self._fds = {fd: sink for fd, sink in fds.items() if fd > 2}
        if fds[1] != 1 or fds[2] != 2:
            self._persist = {1: fds[1], 2: fds[2]}

    # -- variables -------------------------------------------------------------------------

    def _lookup(self, name: str) -> str | None:
        if name.isdigit():
            index = int(name)
            if index == 0:
                return self.arg0
            return self.positional[index - 1] if index <= len(self.positional) else None
        if name in self.env:
            return self.env[name]
        if name in self.arrays:
            return self.arrays[name].get(0)
        special = {
            "?": lambda: str(self.last_status), "$": lambda: str(self.pid),
            "#": lambda: str(len(self.positional)), "!": lambda: self._last_bg,
            "-": lambda: "himBHs" if self.arg0.startswith("-") else "hBc",
            "@": lambda: " ".join(self.positional), "*": lambda: " ".join(self.positional),
            "PPID": lambda: str(self.pid - 1),
        }
        if not self.dash:
            special |= {
                "RANDOM": lambda: str(random.randrange(32768)),
                "UID": lambda: "0" if self.username == "root" else "1000",
                "EUID": lambda: "0" if self.username == "root" else "1000",
                "BASH_VERSION": lambda: "5.1.16(1)-release", "BASH": lambda: "/bin/bash",
                "BASHPID": lambda: str(self.pid), "OSTYPE": lambda: "linux-gnu",
                "HOSTTYPE": lambda: "x86_64", "MACHTYPE": lambda: "x86_64-pc-linux-gnu",
                "SECONDS": lambda: str(random.randrange(1, 40)),
                "EPOCHSECONDS": lambda: str(int(time.time())),
                "LINENO": lambda: str(self._line),
            }
        return special[name]() if name in special else None

    def _set_var(self, name: str, value: str) -> None:
        if name in self.arrays:
            self.arrays[name][0] = value[:MAX_VALUE]
        else:
            self.env[name] = value[:MAX_VALUE]

    def _assigned(self, assign: Assign) -> str | list[str]:
        if isinstance(assign.value, list):
            return [v for word in assign.value for v in self._fields(word)]
        return self._text(assign.value, tilde=True)

    def _store(self, assign: Assign, value: str | list[str]) -> None:
        name = assign.name
        if isinstance(value, list):
            old = self.arrays.get(name, {}) if assign.append else {}
            start = max(old, default=-1) + 1
            self.env.pop(name, None)
            self.arrays[name] = {**old, **{start + i: v for i, v in enumerate(value[:MAX_LOOP])}}
        elif assign.index is not None:
            array = self.arrays.setdefault(name, {})
            if name in self.env:
                array[0] = self.env.pop(name)
            index = self._arith(assign.index)
            array[index] = (array.get(index, "") if assign.append else "") + value
        else:
            self._set_var(name, ((self._lookup(name) or "") if assign.append else "") + value)

    def _make_local(self, name: str) -> None:
        if self._locals and name not in self._locals[-1]:
            self._locals[-1][name] = (self.env.pop(name, None), self.arrays.pop(name, None))

    # -- expansion -------------------------------------------------------------------------

    def _arith(self, word: Word) -> int:
        return self._arith_text(self._text(word))

    def _arith_text(self, text: str) -> int:
        try:
            return evaluate(text, lambda n: self._lookup(n) or "", self._set_var)
        except ArithError as exc:
            raise ExpansionError(str(exc)) from None

    def _capture(self, items: list) -> str:
        """$(...): run in a child, keep stdout, drop trailing newlines."""
        if self._depth >= MAX_DEPTH:
            return ""
        node = items[0][1] if len(items) == 1 else None
        if isinstance(node, Simple) and not node.words and not node.assigns \
                and [r.op for r in node.redirs] == ["<"]:  # $(< file)
            fds, error = self._open(node.redirs)
            self._subst_status = int(bool(error))
            self._leaked += [(2, error)] if error else []
            return "" if error else fds[0].take().rstrip("\n")
        self._depth += 1
        terminal, self._terminal = self._terminal, False
        try:
            with self._isolated():
                self.flags.discard("e")
                chunks, self._subst_status = self._list(items)
                chunks += self._exit_trap()
        finally:
            self._depth -= 1
            self._terminal = terminal
        self._leaked += [c for c in chunks if c[0] == 2]
        self.last_status = self._subst_status
        return "".join(text for fd, text in chunks if fd == 1).replace("\0", "").rstrip("\n")

    def _values(self, var: Var) -> tuple[list[str], bool] | None:
        """The elements of $@, $* or ${a[@]}, and whether "..." keeps them apart."""
        if var.name in {"@", "*"} and var.index is None:
            return list(self.positional), var.name == "@"
        if var.index is not None:
            key = self._text(var.index)
            if key in {"@", "*"}:
                array = self.arrays.get(var.name)
                if array is None:
                    value = self.env.get(var.name)
                    return ([value] if value is not None else []), key == "@"
                return [array[i] for i in sorted(array)], key == "@"
        return None

    def _parameter(self, var: Var) -> str | list[str]:
        """$x and every ${x...} form; a list for "$@" and "${a[@]}"."""
        many = self._values(var)
        if many is not None:
            values, apart = many
            if var.length:
                return str(len(values))
            if var.op == ":" and var.arg is not None:
                offset = self._arith(var.arg)
                source = [self.arg0, *values] if var.name in "@*" else values
                count = self._arith(var.arg2) if var.arg2 is not None else len(source)
                values = source[offset:][:count]
            elif var.op and (values or var.op not in {"-", ":-", "+", ":+"}):
                values = [self._transform(var, v) for v in values]
            elif var.op in {"-", ":-"} and var.arg is not None:
                return self._text(var.arg)
            return values if apart else (self.env.get("IFS", " ")[:1] or "").join(values)
        if var.index is not None:
            array = self.arrays.get(var.name)
            if array is None:
                value = self.env.get(var.name) if self._arith(var.index) == 0 else None
            else:
                index = self._arith(var.index)
                value = array.get(index if index >= 0 else max(array, default=0) + 1 + index)
        else:
            value = self._lookup(var.name)
        if var.indirect:
            value = self._lookup(value) if value else None
        if var.length:
            return str(len(value or ""))
        if not var.op:
            if value is None and "u" in self.flags:
                raise ExpansionError(f"{var.name}: unbound variable", fatal=True)
            return value or ""
        missing = value is None or (value == "" and var.op.startswith(":") and len(var.op) == 2)
        if var.op in {"-", ":-"}:
            return self._text(var.arg) if missing else value or ""
        if var.op in {"+", ":+"}:
            return "" if missing else self._text(var.arg)
        if var.op in {"=", ":="}:
            if missing:
                value = self._text(var.arg)
                self._set_var(var.name, value)
            return value or ""
        if var.op in {"?", ":?"}:
            if missing:
                raise ExpansionError(f"{var.name}: "
                                     f"{self._text(var.arg) or 'parameter null or not set'}",
                                     fatal=True)
            return value or ""
        return self._transform(var, value or "")

    def _transform(self, var: Var, value: str) -> str:
        op, arg = var.op, var.arg or Word()
        if op == ":":
            offset = self._arith(arg)
            offset = max(len(value) + offset, 0) if offset < 0 else offset
            if var.arg2 is None:
                return value[offset:]
            count = self._arith(var.arg2)
            return value[offset:offset + count] if count >= 0 else value[offset:count]
        if op == "@":
            return "'" + value.replace("'", "'\\''") + "'" if self._text(arg) == "Q" else value
        segments = self._segments(arg)
        regex = re.compile(pattern(segments), re.S)
        if op in {"#", "##"}:
            ends = range(len(value) + 1) if op == "#" else range(len(value), -1, -1)
            return next((value[e:] for e in list(ends)[:8192] if regex.fullmatch(value, 0, e)),
                        value)
        if op in {"%", "%%"}:
            starts = range(len(value), -1, -1) if op == "%" else range(len(value) + 1)
            return next((value[:b] for b in list(starts)[:8192] if regex.fullmatch(value, b)),
                        value)
        if op.startswith("/"):
            if not any(text for text, _ in segments):
                return value
            new = self._text(var.arg2) if var.arg2 is not None else ""
            if op == "/#":
                found = regex.match(value)
                return new + value[found.end():] if found else value
            if op == "/%":
                found = re.search(f"(?:{regex.pattern})\\Z", value, re.S)
                return value[:found.start()] + new if found else value
            return regex.sub(lambda _: new, value, count=0 if op == "//" else 1)
        change = str.upper if op[0] == "^" else str.lower
        return change(value) if len(op) == 2 else change(value[:1]) + value[1:]

    def _part(self, part: object) -> str | list[str]:
        if isinstance(part, Lit):
            return part.text
        if isinstance(part, Var):
            return self._parameter(part)
        if isinstance(part, Sub):
            return self._capture(part.items)
        if isinstance(part, Arith):
            return str(self._arith(part.expr))
        if isinstance(part, Proc):
            text = self._capture(part.items)
            self._procsubs += 1
            path = f"/dev/fd/{63 - self._procsubs % 32}"
            self.fs.dynamic[path] = lambda: text + "\n" if text else ""
            return path
        raise TypeError(part)

    def _flat(self, word: Word) -> list[tuple[object, bool]]:
        """Parts of a word with ${x:-"a b"} replaced by its default, which keeps its quotes.

        The flag says whether a literal came from such a default and is still to be split.
        """
        out: list[tuple[object, bool]] = []
        for part in word.parts:
            if isinstance(part, Var) and not part.quoted and part.arg is not None \
                    and part.op in {"-", ":-", "+", ":+"} and part.index is None \
                    and not part.indirect and part.name not in "@*":
                value = self._lookup(part.name)
                missing = value is None or (not value and part.op[0] == ":")
                if missing == (part.op[-1] == "-"):
                    out += [(inner, True) for inner, _ in self._flat(part.arg)]
                    continue
            out.append((part, False))
        return out

    def _tilde(self, text: str) -> str:
        if text == "~" or text.startswith("~/"):
            return self.home + text[1:]
        if text == "~root" or text.startswith("~root/"):
            return "/root" + text[5:]
        return text

    def _segments(self, word: Word, tilde: bool = False) -> list[Segment]:
        """Expand without splitting, remembering which characters were quoted."""
        out: list[Segment] = []
        for index, part in enumerate(word.parts):
            value = self._part(part)
            if isinstance(value, list):
                value = " ".join(value)
            if isinstance(part, Lit) and not part.quoted:
                if index == 0:
                    value = self._tilde(value)
                if tilde and ":~" in value:
                    value = ":".join(self._tilde(v) for v in value.split(":"))
            out.append((value, getattr(part, "quoted", False)))
        return out

    def _text(self, word: Word, tilde: bool = False) -> str:
        return "".join(text for text, _ in self._segments(word, tilde))[:MAX_VALUE]

    def _fields(self, word: Word) -> list[str]:
        """Full expansion of one word: braces, variables, splitting, globs."""
        if word.assign:
            return [self._text(word, tilde=True)]
        words = [word] if self.dash else expand_braces(word)
        return [field for w in words for field in self._split(w)]

    def _split(self, word: Word) -> list[str]:
        fields: list[list[Segment]] = []
        current: list[Segment] | None = None
        ifs = self.env.get("IFS", " \t\n")

        def close() -> None:
            nonlocal current
            if current is not None:
                fields.append(current)
            current = None

        for index, (part, split) in enumerate(self._flat(word)):
            value = self._part(part)
            if isinstance(part, Lit) and (part.quoted or not split):
                if index == 0 and not part.quoted:
                    value = self._tilde(value)
                current = [*(current or []), (value, part.quoted)]
                continue
            if getattr(part, "quoted", False) or isinstance(part, Proc):
                values = value if isinstance(value, list) else [value]
                for i, item in enumerate(values):
                    if i:
                        close()
                    current = [*(current or []), (item, True)]
                continue
            for i, item in enumerate(value if isinstance(value, list) else [value]):
                if i:
                    close()
                if not item:
                    continue
                if item[0] in ifs and item[0] in " \t\n":
                    close()
                pieces = split_fields(item, ifs)
                for j, piece in enumerate(pieces):
                    if j:
                        close()
                    current = [*(current or []), (piece, False)]
                if pieces and ifs and item[-1] in ifs:
                    close()
        close()
        return [value for field in fields for value in self._glob(field)]

    def _glob(self, segments: list[Segment]) -> list[str]:
        text = "".join(t for t, _ in segments)
        if not any(not quoted and any(c in t for c in "*?[") for t, quoted in segments):
            return [text]
        parts: list[list[Segment]] = [[]]
        for chunk, quoted in segments:
            for i, piece in enumerate(chunk.split("/")):
                if i:
                    parts.append([])
                if piece:
                    parts[-1].append((piece, quoted))
        absolute = text.startswith("/")
        found = ["/"] if absolute else [""]
        for depth, part in enumerate(parts[1:] if absolute else parts):
            literal = "".join(t for t, _ in part)
            wild = any(not q and any(c in t for c in "*?[") for t, q in part)
            rest = len(parts) - 1 - absolute - depth
            matched: list[str] = []
            for base in found:
                if not wild:
                    path = base + literal
                    if not literal or self.fs.exists(self._path(path)):
                        matched.append(path + ("/" if rest else ""))
                    continue
                regex = re.compile(pattern(part), re.S)
                for name in sorted(self.fs.listdir(self._path(base or "."))):
                    name = name.rstrip("/")
                    if (name.startswith(".") and not literal.startswith(".")) \
                            or not regex.fullmatch(name):
                        continue
                    if rest and not self.fs.is_dir(self._path(base + name)):
                        continue
                    matched.append(base + name + ("/" if rest else ""))
            found = matched[:MAX_GLOB]
        return found or [text]


# -- builtins that need the interpreter itself ------------------------------------------------


def _read(sh: Interpreter, args: list[str]) -> Outcome:
    raw, array, delimiter, source, count = False, "", "\n", sh._stdin, 0
    names = []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg.startswith("-") and len(arg) > 1 and not names:
            for j, flag in enumerate(arg[1:], 2):
                if flag == "r":
                    raw = True
                elif flag in "adnNptui":
                    value = arg[j:] or (args[i + 1] if i + 1 < len(args) else "")
                    i += not arg[j:]
                    if flag == "a":
                        array = value
                    elif flag == "d":
                        delimiter = value[:1] or "\0"
                    elif flag in "nN" and value.isdigit():
                        count = int(value)
                    elif flag == "u" and value.isdigit():
                        source = sh._fds.get(int(value), source)
                    break
        else:
            names.append(arg)
        i += 1
    if not isinstance(source, Stdin):
        return [], 1
    if count:
        line = source.peek()[:count]
        source.pos += len(line)
        complete = len(line) == count
    else:
        line, complete = source.line(delimiter)
        while not raw and complete and line.endswith("\\"):
            more, complete = source.line(delimiter)
            line = line[:-1] + more
    if not raw:
        line = re.sub(r"\\(.)", r"\1", line)
    ifs = sh.env.get("IFS", " \t\n")
    if array:
        sh.env.pop(array, None)
        sh.arrays[array] = dict(enumerate(split_fields(line, ifs)))
    elif not names:
        sh._set_var("REPLY", line)
    else:
        fields = split_fields(line, ifs, len(names)) if ifs else [line]
        for index, name in enumerate(names):
            sh._set_var(name, fields[index] if index < len(fields) else "")
    return [], int(not complete)


def _mapfile(sh: Interpreter, args: list[str]) -> Outcome:
    strip = any(a.startswith("-") and "t" in a for a in args)
    names = [a for a in args if not a.startswith("-")]
    lines = sh._stdin.take().splitlines(keepends=not strip)
    sh.arrays[names[-1] if names else "MAPFILE"] = dict(enumerate(lines[:MAX_LOOP]))
    return [], 0


def _eval(sh: Interpreter, args: list[str]) -> Outcome:
    return sh.run_chunks(" ".join(args)) if args else ([], 0)


def _source(sh: Interpreter, args: list[str]) -> Outcome:
    if not args:
        return [(2, f"{sh._prefix()}source: filename argument required\n")], 2
    text = sh.fs.read(sh._path(args[0]))
    if text is None:
        return [(2, f"{sh._prefix()}{args[0]}: No such file or directory\n")], 1
    saved = sh.positional
    if args[1:]:
        sh.positional = args[1:]
    sh._calls += 1
    try:
        chunks, status = sh.run_chunks(text)
    finally:
        sh._calls -= 1
        sh.positional = saved
    if sh._returning is not None:
        status, sh._returning = sh._returning, None
    return chunks, status


def _leave_loop(kind: str):
    def run(sh: Interpreter, args: list[str]) -> Outcome:
        if not sh._loops:
            return [(2, f"{sh._prefix()}{kind}: only meaningful in a `for', `while', or "
                        "`until' loop\n")], 0
        sh._breaking = (kind, int(args[0]) if args and args[0].isdigit() else 1)
        return [], 0
    return run


def _return(sh: Interpreter, args: list[str]) -> Outcome:
    if not sh._calls:
        return [(2, f"{sh._prefix()}return: can only `return' from a function or sourced "
                    "script\n")], 1
    if args and not re.fullmatch(r"-?\d+", args[0]):
        sh._returning = 2
        return [(2, f"{sh._prefix()}return: {args[0]}: numeric argument required\n")], 2
    sh._returning = int(args[0]) & 255 if args else sh.last_status
    return [], sh._returning


def _exit(sh: Interpreter, args: list[str]) -> Outcome:
    sh.exited = True
    if args and not re.fullmatch(r"-?\d+", args[0]):
        return [(2, f"{sh._prefix()}exit: {args[0]}: numeric argument required\n")], 2
    return [], int(args[0]) & 255 if args else sh.last_status


def _let(sh: Interpreter, args: list[str]) -> Outcome:
    value = 0
    try:
        for arg in args:
            value = sh._arith_text(arg)
    except ExpansionError as exc:
        return [(2, f"{sh._prefix()}let: {exc}\n")], 1
    return [], int(value == 0)


def _set(sh: Interpreter, args: list[str]) -> Outcome:
    if not args:
        names = sorted({**sh.env, **{k: "" for k in sh.arrays}})
        return [(1, "".join(f"{k}={_quote(sh._lookup(k) or '')}\n" for k in names))], 0
    i = 0
    while i < len(args):
        if args[i] == "--":
            sh.positional = args[i + 1:]
            break
        if args[i][:1] not in {"-", "+"} or args[i] in {"-", "+"}:
            sh.positional = args[i:]
            break
        enable, names = args[i][0] == "-", set(args[i][1:]) - {"o"}
        if args[i].endswith("o") and i + 1 < len(args):  # "-o pipefail", "-euo pipefail"
            i += 1
            names.add({"errexit": "e", "nounset": "u", "xtrace": "x"}.get(args[i], args[i]))
        sh.flags = sh.flags | names if enable else sh.flags - names
        i += 1
    return [], 0


def _trap(sh: Interpreter, args: list[str]) -> Outcome:
    args = [a for a in args if a != "--"]
    if len(args) > 1 and not args[0].startswith("-l"):
        for name in args[1:]:
            name = "EXIT" if name == "0" else name.upper().removeprefix("SIG")
            sh.traps.pop(name, None)
            if args[0] != "-":
                sh.traps[name] = args[0]
    elif not args:
        return [(1, "".join(f"trap -- {_quote(v)} {k if k == 'EXIT' else 'SIG' + k}\n"
                            for k, v in sh.traps.items()))], 0
    return [], 0


def _getopts(sh: Interpreter, args: list[str]) -> Outcome:
    if len(args) < 2:
        return [(2, f"{sh._prefix()}getopts: usage: getopts optstring name [arg ...]\n")], 2
    spec, name, words = args[0], args[1], args[2:] or sh.positional
    silent = spec.startswith(":")
    index = int(sh.env.get("OPTIND", "1") or 1)
    offset = sh._optchar if sh._optind == index else 1
    sh.env.pop("OPTARG", None)
    if index > len(words) or not re.match(r"-[^-]", words[index - 1]):
        if index <= len(words) and words[index - 1] == "--":
            sh._set_var("OPTIND", str(index + 1))
        sh._set_var(name, "?")
        return [], 1
    word = words[index - 1]
    letter, rest = word[offset], word[offset + 1:]
    known = letter != ":" and letter in spec
    takes = known and spec[spec.index(letter) + 1:][:1] == ":"
    chunks: Chunks = []
    value = letter
    if takes:
        index += 1
        if rest:
            sh._set_var("OPTARG", rest)
        elif index <= len(words):
            sh._set_var("OPTARG", words[index - 1])
            index += 1
        else:
            value = ":" if silent else "?"
            if silent:
                sh._set_var("OPTARG", letter)
            else:
                chunks.append((2, f"{sh.arg0}: option requires an argument -- {letter}\n"))
        offset = 1
    else:
        if not known:
            value = "?"
            if silent:
                sh._set_var("OPTARG", letter)
            else:
                chunks.append((2, f"{sh.arg0}: illegal option -- {letter}\n"))
        index, offset = (index, offset + 1) if rest else (index + 1, 1)
    sh._set_var(name, value)
    sh._set_var("OPTIND", str(index))
    sh._optind, sh._optchar = index, offset
    return chunks, 0


def _shift(sh: Interpreter, args: list[str]) -> Outcome:
    count = int(args[0]) if args and args[0].isdigit() else 1
    if count > len(sh.positional):
        return [], 1
    sh.positional = sh.positional[count:]
    return [], 0


def _declare(local: bool):
    def run(sh: Interpreter, args: list[str]) -> Outcome:
        flags = "".join(a[1:] for a in args if a.startswith("-"))
        for arg in (a for a in args if not a.startswith("-")):
            name, eq, value = arg.partition("=")
            if not re.fullmatch(r"[A-Za-z_]\w*", name):
                continue
            declared = sh._locals and name in sh._locals[-1]
            if local and not declared and (eq or name not in sh.env):
                sh._make_local(name)
            if eq:
                sh._set_var(name, str(sh._arith_text(value)) if "i" in flags else value)
            if ("a" in flags or "A" in flags) and name not in sh.arrays:
                sh.arrays[name] = {}
            if "x" in flags:
                sh.exported.add(name)
        return [], 0
    return run


def _export(sh: Interpreter, args: list[str]) -> Outcome:
    names = [a for a in args if not a.startswith("-")]
    if not names:
        known = sorted(k for k in sh.env if k in sh.exported)
        return [(1, "".join(f'declare -x {k}="{sh.env[k]}"\n' for k in known))], 0
    chunks: Chunks = []
    for arg in names:
        name, eq, value = arg.partition("=")
        if not re.fullmatch(r"[A-Za-z_]\w*", name):
            chunks.append((2, f"{sh._prefix()}export: `{arg}': not a valid identifier\n"))
            continue
        if eq:
            sh._set_var(name, value)
        if "-n" in args:
            sh.exported.discard(name)
        else:
            sh.exported.add(name)
    return chunks, int(bool(chunks))


def _unset(sh: Interpreter, args: list[str]) -> Outcome:
    for name in (a for a in args if not a.startswith("-")):
        known = name in sh.env or name in sh.arrays
        if "-f" in args or not known:
            sh.functions.pop(name, None)
        if "-f" not in args:
            sh.env.pop(name, None)
            sh.arrays.pop(name, None)
            sh.exported.discard(name)
    return [], 0


def _echo(sh: Interpreter, args: list[str]) -> Outcome:
    newline, escapes = True, sh.dash
    if sh.dash:
        if args[:1] == ["-n"]:
            newline, args = False, args[1:]
    else:
        while args and re.fullmatch(r"-[neE]+", args[0]):
            newline = newline and "n" not in args[0]
            escapes = "e" in args[0] or (escapes and "E" not in args[0])
            args = args[1:]
    text = " ".join(args)
    if escapes:
        text, stop = unescape_echo(text)
        newline = newline and not stop
    return [(1, text + ("\n" if newline else ""))], 0


def unescape_echo(text: str) -> tuple[str, bool]:
    """Backslash escapes of ``echo -e`` and ``%b``; True when \\c cut the output."""
    stop = False

    def replace(match: re.Match[str]) -> str:
        code = match.group(1)
        if code[0] == "x":
            return chr(int(code[1:], 16))
        if code[0] == "0":
            return chr(int(code, 8) & 255)
        return {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "e": "\x1b", "f": "\f",
                "v": "\v", "\\": "\\"}[code]

    head, cut, _ = re.sub(r"(?<!\\)((?:\\\\)*)\\c", lambda m: m[1] + "\0\0", text, count=1
                          ).partition("\0\0")
    stop = bool(cut)
    return re.sub(r"\\(x[0-9a-fA-F]{1,2}|0[0-7]{0,3}|[ntrabefv\\])", replace, head), stop


def _quote(value: str) -> str:
    if re.fullmatch(r"[\w@%+=:,./-]+", value):
        return value
    return "'" + value.replace("'", "'\\''") + "'"


def _backslash_quote(value: str) -> str:
    if not value:
        return "''"
    if "\n" in value:
        return "$'" + value.replace("\\", "\\\\").replace("'", "\\'").replace("\n", "\\n") + "'"
    return re.sub(r"([^\w@%+=:,./-])", r"\\\1", value)


def _integer(text: str) -> tuple[int, bool]:
    text = text.strip()
    if text[:1] in {"'", '"'}:
        return ord(text[1]) if len(text) > 1 else 0, True
    match = re.match(r"[+-]?(?:0[xX][0-9a-fA-F]+|\d+)", text)
    if match is None:
        return 0, not text
    digits = match.group(0)
    octal = re.fullmatch(r"[+-]?0[0-7]+", digits)
    value = int(digits, 8) if octal else int(digits, 0 if "x" in digits.lower() else 10)
    return value, match.end() == len(text)


def format_printf(fmt: str, args: list[str], prefix: str = "") -> Outcome:
    """printf, including reusing the format until the arguments run out."""
    out: list[str] = []
    errors: Chunks = []
    rest, status, stop = list(args), 0, False
    spec = re.compile(r"%(?:%|([-+ 0#]*)(\*|\d+)?(?:\.(\*|\d+)?)?([a-zA-Z]))|"
                      r"\\(x[0-9a-fA-F]{1,2}|[0-7]{1,3}|.)|[^%\\]+|.", re.S)
    pieces = list(spec.finditer(fmt))
    consumes = any(m[4] for m in pieces)
    for _ in range(MAX_LOOP):
        for match in pieces:
            text, kind = match.group(0), match[4]
            if text == "%%":
                out.append("%")
            elif match[5]:
                code = match[5]
                if code == "c":
                    stop = True
                    break
                if code[0] == "x" and len(code) > 1:
                    out.append(chr(int(code[1:], 16)))
                elif code[0] in "01234567":
                    out.append(chr(int(code, 8) & 255))
                else:
                    out.append({"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b",
                                "e": "\x1b", "f": "\f", "v": "\v", "\\": "\\", '"': '"',
                                "'": "'"}.get(code, "\\" + code))
            elif not kind:
                out.append(text)
            else:
                flags = match[1] or ""
                width = (match[2] or "")[:4]
                if width == "*":
                    size = _integer(rest.pop(0) if rest else "0")[0]
                    flags += "-" if size < 0 else ""
                    width = str(abs(size))[:4]
                precision = match[3]
                if precision == "*":
                    precision = str(max(_integer(rest.pop(0) if rest else "0")[0], 0))
                if "." in text and precision is None:
                    precision = "0"
                precision = precision[:4] if precision else precision
                value = rest.pop(0) if rest else None
                if kind in "sbqc":
                    value = value or ""
                    if kind == "b":
                        value, stop = unescape_echo(value)
                    elif kind == "q":
                        value = _backslash_quote(value)
                    elif kind == "c":
                        value = value[:1]
                    if precision is not None:
                        value = value[:int(precision)]
                    size = int(width or 0)
                    out.append(value.ljust(size) if "-" in flags else value.rjust(size))
                    if stop:
                        break
                elif kind in "diuxXo":
                    number, good = _integer(value or "0")
                    if not good:
                        errors.append((2, f"{prefix}printf: {value}: invalid number\n"))
                        status = 1
                    if kind in "uxXo" and number < 0:
                        number += 1 << 64
                    spec_text = f"%{flags}{width}" + (f".{precision}" if precision else "")
                    out.append((spec_text + {"i": "d", "u": "d"}.get(kind, kind)) % number)
                elif kind in "feEgG":
                    try:
                        number_f = float(value or 0)
                    except ValueError:
                        errors.append((2, f"{prefix}printf: {value}: invalid number\n"))
                        number_f, status = 0.0, 1
                    spec_text = f"%{flags}{width}" + (f".{precision}" if precision else "")
                    out.append((spec_text + kind) % number_f)
                else:
                    errors.append((2, f"{prefix}printf: `{kind}': invalid format character\n"))
                    return [(1, "".join(out)), *errors], 1
        if stop or not rest or not consumes:
            break
    return [*errors, (1, "".join(out))], status


def _printf(sh: Interpreter, args: list[str]) -> Outcome:
    target = ""
    if args[:1] == ["-v"] and len(args) > 2:
        target, args = args[1], args[2:]
    if args[:1] == ["--"]:
        args = args[1:]
    if not args:
        return [(2, f"{sh._prefix()}printf: usage: printf [-v var] format [arguments]\n"
                 if not sh.dash else "sh: 1: printf: usage: printf format [arg ...]\n")], 2
    chunks, status = format_printf(args[0], args[1:], sh._prefix())
    if target:
        sh._set_var(target, "".join(t for fd, t in chunks if fd == 1))
        chunks = [c for c in chunks if c[0] == 2]
    return [c for c in chunks if c[1]], status


_BUILTINS = {
    "read": _read, "mapfile": _mapfile, "readarray": _mapfile, "eval": _eval,
    "source": _source, ".": _source, "break": _leave_loop("break"),
    "continue": _leave_loop("continue"), "return": _return, "exit": _exit, "logout": _exit,
    "let": _let, "set": _set, "shift": _shift, "local": _declare(True),
    "declare": _declare(True), "typeset": _declare(True), "readonly": _declare(False),
    "export": _export, "unset": _unset, "echo": _echo, "printf": _printf,
    "wait": lambda sh, args: ([], 0), "trap": _trap, "getopts": _getopts,
}
