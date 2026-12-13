"""A small GNU sed for the fake shell.

It covers what attack scripts use: ``s///`` with flags, ``d``, ``p``, ``q``, ``=``,
``a``/``i``/``c``, line and regex addresses and ranges, ``-n``, ``-e``, ``-E`` and ``-i``.
Nothing is executed; it only rewrites text.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_CLASSES = {
    "alpha": "a-zA-Z", "digit": "0-9", "alnum": "a-zA-Z0-9", "upper": "A-Z", "lower": "a-z",
    "space": r" \t\n\r\f\v", "blank": r" \t", "xdigit": "0-9A-Fa-f",
    "punct": r"!-/:-@\[-`{-~", "print": r" -~", "graph": r"!-~", "cntrl": r"\x00-\x1f\x7f",
}


class SedError(Exception):
    pass


def _bracket(pattern: str, i: int) -> tuple[str, int]:
    """Translate the POSIX bracket expression starting at ``pattern[i] == '['``."""
    j = i + 1
    out = ["["]
    if j < len(pattern) and pattern[j] == "^":
        out.append("^")
        j += 1
    if j < len(pattern) and pattern[j] == "]":
        out.append(r"\]")
        j += 1
    while j < len(pattern) and pattern[j] != "]":
        if pattern.startswith("[:", j):
            end = pattern.find(":]", j)
            if end != -1:
                out.append(_CLASSES.get(pattern[j + 2:end], ""))
                j = end + 2
                continue
        c = pattern[j]
        out.append("\\" + c if c in "\\[" else c)
        j += 1
    if j >= len(pattern):
        raise SedError("unterminated address regex")
    out.append("]")
    return "".join(out), j + 1


def to_python_regex(pattern: str, extended: bool) -> str:
    """Translate a POSIX basic (or extended) regex into Python syntax."""
    out: list[str] = []
    i = 0
    while i < len(pattern):
        c = pattern[i]
        if c == "\\" and i + 1 < len(pattern):
            n = pattern[i + 1]
            i += 2
            if not extended and n in "(){}+?|":
                out.append(n)
            elif n == "n":
                out.append("\n")
            elif n == "t":
                out.append("\t")
            else:
                out.append("\\" + n)
            continue
        if c == "[":
            text, i = _bracket(pattern, i)
            out.append(text)
            continue
        if not extended and c in "(){}+?|":
            out.append("\\" + c)
        elif c == "*" and (not out or out[-1] in {"^", "("}):
            out.append(r"\*")
        else:
            out.append(c)
        i += 1
    return "".join(out)


#: a group repeated many times: "(...)*", "(...)+", "(...){2,}"
_REPEATED = re.compile(r"\((?:\?:)?((?:[^()\\]|\\.)*)\)(?:[*+]|\{(?:\d*,|\d\d))")


def _explosive(source: str) -> bool:
    """"(a+)+" or "(a|a)*": can keep Python's matcher busy for minutes on a short line."""
    for group in _REPEATED.finditer(source):
        body = group[1]
        if re.search(r"(?<!\\)[*+?}]$", body):
            return True
        starts = [option[:1] for option in body.split("|")]
        unique = set(starts)
        if len(starts) > 1 and (len(unique) < len(starts) or unique & {".", "[", "\\", ""}):
            return True
    return False


def compile_regex(source: str, flags: int = 0) -> re.Pattern[str]:
    """Compile an attacker's regex, refusing the ones that could hang the sensor."""
    if len(source) > 2000 or _explosive(source):
        raise re.error("pattern too complex")
    return re.compile(source, flags)


def _replacement(text: str) -> list[str | int]:
    parts: list[str | int] = []
    buf: list[str] = []
    i = 0
    while i < len(text):
        c = text[i]
        if c == "\\" and i + 1 < len(text):
            n = text[i + 1]
            i += 2
            if n.isdigit():
                parts.append("".join(buf))
                buf = []
                parts.append(int(n))
            else:
                buf.append({"n": "\n", "t": "\t", "r": "\r"}.get(n, n))
            continue
        if c == "&":
            parts.append("".join(buf))
            buf = []
            parts.append(0)
        else:
            buf.append(c)
        i += 1
    parts.append("".join(buf))
    return [p for p in parts if p != ""]


@dataclass
class _Address:
    line: int | None = None
    last: bool = False
    regex: re.Pattern[str] | None = None

    def matches(self, number: int, text: str, last: bool) -> bool:
        if self.last:
            return last
        if self.regex is not None:
            return self.regex.search(text) is not None
        return number == self.line


@dataclass
class _Command:
    name: str
    first: _Address | None = None
    second: _Address | None = None
    negate: bool = False
    regex: re.Pattern[str] | None = None
    replacement: list[str | int] = field(default_factory=list)
    count: int = 1  # which match to replace; 0 means all (g)
    print_after: bool = False
    text: str = ""
    active: bool = False

    def selects(self, number: int, text: str, last: bool) -> bool:
        if self.first is None:
            hit = True
        elif self.second is None:
            hit = self.first.matches(number, text, last)
        elif self.active:
            hit = True
            end = self.second
            if end.regex is not None or end.last:
                self.active = not end.matches(number, text, last)
            else:
                self.active = end.line is not None and number < end.line
        else:
            start = self.first.line == 0 or self.first.matches(number, text, last)
            hit = start
            if start:
                end = self.second
                if end.line is not None and end.regex is None and not end.last:
                    self.active = number < end.line
                elif self.first.line == 0:
                    self.active = not end.matches(number, text, last)
                else:
                    self.active = True
        return hit != self.negate


class _Parser:
    def __init__(self, script: str, extended: bool):
        self.s = script
        self.i = 0
        self.extended = extended

    def error(self, message: str) -> SedError:
        return SedError(f"-e expression #1, char {self.i}: {message}")

    def peek(self) -> str:
        return self.s[self.i] if self.i < len(self.s) else ""

    def skip(self, chars: str = " \t") -> None:
        while self.peek() and self.peek() in chars:
            self.i += 1

    def delimited(self, delim: str) -> str:
        buf: list[str] = []
        while True:
            c = self.peek()
            if not c:
                raise self.error("unterminated `s' command")
            self.i += 1
            if c == "\\" and self.peek() == delim:
                buf.append(delim)
                self.i += 1
            elif c == "\\" and self.peek():
                buf.append(c + self.peek())
                self.i += 1
            elif c == delim:
                return "".join(buf)
            else:
                buf.append(c)

    def compile(self, pattern: str, flags: int = 0) -> re.Pattern[str]:
        try:
            return compile_regex(to_python_regex(pattern, self.extended), flags)
        except re.error as exc:
            raise self.error("Invalid preceding regular expression") from exc

    def address(self) -> _Address | None:
        c = self.peek()
        if c.isdigit():
            start = self.i
            while self.peek().isdigit():
                self.i += 1
            return _Address(line=int(self.s[start:self.i]))
        if c == "$":
            self.i += 1
            return _Address(last=True)
        if c in {"/", "\\"}:
            self.i += 1
            delim = "/"
            if c == "\\":
                delim = self.peek()
                self.i += 1
            pattern = self.delimited(delim)
            flags = 0
            if self.peek() == "I":
                flags, self.i = re.I, self.i + 1
            return _Address(regex=self.compile(pattern, flags))
        return None

    def commands(self) -> list[_Command]:
        out: list[_Command] = []
        while True:
            self.skip(" \t\n;")
            if not self.peek():
                return out
            first = self.address()
            second = None
            if first is not None and self.peek() == ",":
                self.i += 1
                second = self.address()
                if second is None:
                    raise self.error("unexpected `,'")
            self.skip()
            negate = False
            if self.peek() == "!":
                negate, self.i = True, self.i + 1
                self.skip()
            name = self.peek()
            if not name:
                raise self.error("missing command")
            self.i += 1
            cmd = _Command(name, first, second, negate)
            if name == "s":
                self.substitution(cmd)
            elif name in "aic":
                self.skip()
                if self.peek() == "\\":
                    self.i += 1
                    self.skip(" \t\n")
                end = self.s.find("\n", self.i)
                end = len(self.s) if end == -1 else end
                cmd.text = self.s[self.i:end]
                self.i = end
            elif name in "y":
                raise self.error("unknown command: `y'")
            elif name not in "dDpPqQ=hHgGxnNl":
                raise self.error(f"unknown command: `{name}'")
            out.append(cmd)

    def substitution(self, cmd: _Command) -> None:
        delim = self.peek()
        if not delim or delim in "\n\\":
            raise self.error("unterminated `s' command")
        self.i += 1
        pattern = self.delimited(delim)
        cmd.replacement = _replacement(self.delimited(delim))
        flags = 0
        while self.peek() and self.peek() not in " \t\n;}":
            f = self.peek()
            self.i += 1
            if f == "g":
                cmd.count = 0
            elif f == "p":
                cmd.print_after = True
            elif f in "iI":
                flags |= re.I
            elif f in "mM":
                flags |= re.M
            elif f.isdigit():
                cmd.count = int(f)
            elif f == "w":
                self.i = len(self.s)
            else:
                raise self.error("unknown option to `s'")
        cmd.regex = self.compile(pattern, flags)


def _substitute(cmd: _Command, text: str) -> tuple[str, bool]:
    assert cmd.regex is not None
    seen = 0
    changed = False

    def repl(match: re.Match[str]) -> str:
        nonlocal seen, changed
        seen += 1
        if cmd.count and seen != cmd.count:
            return match.group(0)
        changed = True
        return "".join(p if isinstance(p, str) else (match.group(p) or "")
                       for p in cmd.replacement)

    try:
        result = cmd.regex.sub(repl, text)
    except (IndexError, re.error) as exc:
        raise SedError("-e expression #1, char 0: invalid reference on `s' command's RHS") from exc
    return result, changed


def run_sed(script: str, text: str, quiet: bool = False, extended: bool = False) -> str:
    """Run ``script`` over ``text`` and return the output. Raises :class:`SedError`."""
    commands = _Parser(script, extended).commands()
    lines = text.split("\n")
    trailing = text.endswith("\n")
    if trailing:
        lines.pop()
    out: list[str] = []
    for index, line in enumerate(lines):
        number, last = index + 1, index == len(lines) - 1
        space, deleted, after = line, False, []
        stop = None
        for cmd in commands:
            if not cmd.selects(number, space, last):
                continue
            if cmd.name == "s":
                space, changed = _substitute(cmd, space)
                if changed and cmd.print_after:
                    out.append(space)
            elif cmd.name in "dD":
                deleted = True
                break
            elif cmd.name in "pP":
                out.append(space)
            elif cmd.name == "=":
                out.append(str(number))
            elif cmd.name == "a":
                after.append(cmd.text)
            elif cmd.name == "i":
                out.append(cmd.text)
            elif cmd.name == "c":
                if cmd.second is None or not cmd.active:
                    out.append(cmd.text)
                deleted = True
                break
            elif cmd.name in "qQ":
                stop = cmd.name
                break
        if not deleted and not quiet and stop != "Q":
            out.append(space)
        out.extend(after)
        if stop:
            break
    if not out:
        return ""
    return "\n".join(out) + ("\n" if trailing else "")
