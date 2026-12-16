"""Parser for the bash the fake shell understands: source text in, syntax tree out.

Pure text processing. Nothing here touches the disk, the network or a real shell; the tree
is walked by :mod:`beeflag.sensors.shell_eval` against the fake filesystem.

A word is a list of parts, so quoting survives until expansion:

* ``Lit(text, quoted)``: literal text
* ``Var(...)``: ``$x``, ``${x:-y}``, ``${#x}``, ``${a[0]}``
* ``Sub(items, quoted)``: ``$(...)`` and backquotes
* ``Arith(word, quoted)``: ``$((...))``
* ``Proc(items)``: ``<(...)``
"""

from __future__ import annotations

import re
from bisect import bisect_left
from dataclasses import dataclass, field

MAX_NESTING = 60  # "((((((…" must not exhaust the Python stack
MAX_WORK = 50_000  # constructs opened: "$(($(($((…" is ambiguous and gets parsed twice

_META = frozenset(" \t\n;&|<>()")
_NAME = re.compile(r"[A-Za-z_]\w*")
_ASSIGN = re.compile(r"([A-Za-z_]\w*)(?:\[([^\]\n]*)\])?(\+?)=")
_FUNC = re.compile(r"([^\s;&|<>()$'\"`={}\\]+)[ \t]*\([ \t]*\)")
_RESERVED = re.compile(r"(?:[a-z]+|\[\[|[{}!])(?=[\s;&|<>()]|$)")
_REDIR = re.compile(r"(\d*)(&>>|&>|<<<|<<-|<<|<&|<>|<(?!\()|>>|>&|>\||>(?!\())")
_OPERATORS = (";;&", ";;", ";&", "&&", "||", "|&", "|", "&", ";", "(", ")", "\n", "<", ">")
_STRAY = frozenset({"then", "do", "done", "fi", "esac", "elif", "else", "}", "in"})
_DECLARE = frozenset({"export", "local", "declare", "typeset", "readonly"})
_PARAM_OPS = (":-", ":=", ":?", ":+", "##", "#", "%%", "%", "//", "/#", "/%", "/", "^^", "^",
              ",,", ",", "-", "=", "?", "+", ":", "@")
_ANSI = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b",
         "f": "\f", "v": "\v", "\\": "\\", "'": "'", '"': '"', "?": "?"}


class ShellSyntaxError(Exception):
    """``incomplete`` means an interactive shell would show "> " and wait for more."""

    def __init__(self, token: str, *, incomplete: bool = False, quote: str = "", line: int = 1):
        super().__init__(token)
        self.token, self.incomplete, self.quote, self.line = token, incomplete, quote, line


@dataclass(slots=True)
class Lit:
    text: str
    quoted: bool = False


@dataclass(slots=True)
class Var:
    name: str
    quoted: bool = False
    op: str = ""
    arg: Word | None = None
    arg2: Word | None = None
    index: Word | None = None
    length: bool = False
    indirect: bool = False


@dataclass(slots=True)
class Sub:
    items: list
    quoted: bool = False


@dataclass(slots=True)
class Arith:
    expr: Word
    quoted: bool = False


@dataclass(slots=True)
class Proc:
    items: list


@dataclass(slots=True)
class Word:
    parts: list = field(default_factory=list)
    assign: bool = False  # "export A=$x": no word splitting


@dataclass(slots=True)
class Assign:
    name: str
    value: Word | list[Word]  # a list is an array: a=(x y)
    append: bool = False
    index: Word | None = None


@dataclass(slots=True)
class Redir:
    fd: int | None
    op: str
    target: Word
    body: Word | None = None  # here-document


@dataclass(slots=True)
class Simple:
    assigns: list[Assign]
    words: list[Word]
    redirs: list[Redir]
    line: int = 1


@dataclass(slots=True)
class Pipeline:
    stages: list
    negate: bool = False
    merge: list[bool] = field(default_factory=list)  # "|&" after stage i


@dataclass(slots=True)
class If:
    branches: list[tuple[list, list]]
    other: list


@dataclass(slots=True)
class Loop:
    cond: list
    body: list
    until: bool


@dataclass(slots=True)
class For:
    var: str
    words: list[Word] | None  # None: "for x; do" walks "$@"
    body: list


@dataclass(slots=True)
class ForArith:
    init: Word
    cond: Word
    step: Word
    body: list


@dataclass(slots=True)
class Case:
    word: Word
    arms: list[tuple[list[Word], list, str]]


@dataclass(slots=True)
class Group:
    body: list


@dataclass(slots=True)
class Subshell:
    body: list


@dataclass(slots=True)
class Function:
    name: str
    body: object


@dataclass(slots=True)
class Test:
    expr: tuple


@dataclass(slots=True)
class ArithCommand:
    expr: Word


@dataclass(slots=True)
class Redirected:
    node: object
    redirs: list[Redir]


#: one entry of a command list: operator before it, the node, run in the background or not
Item = tuple[str, object, bool]


class Parser:
    def __init__(self, text: str):
        self.s = text
        self.n = len(text)
        self.i = 0
        self.depth = 0
        self.work = 0
        self.unclosed = False
        #: "$((" that turned out to be a command: not tried as arithmetic again, or every
        #: nesting level would double the work
        self.not_arith: set[int] = set()
        self.ends = [m.start() for m in re.finditer("\n", text)]
        self.heredocs: list[tuple[Redir, str, bool, bool]] = []

    # -- entry point -----------------------------------------------------------------------

    def next_command(self) -> list[Item] | None:
        """The next complete command line, or None at the end of the text.

        bash runs a script line by line, so a syntax error on line 5 still lets lines 1-4
        run; parsing lazily gives the same behaviour.
        """
        self._newlines()
        if self.i >= self.n:
            return None
        return self._list(frozenset(), one_line=True)

    # -- errors ----------------------------------------------------------------------------

    @property
    def line(self) -> int:
        return bisect_left(self.ends, self.i) + 1

    def _unexpected(self) -> ShellSyntaxError:
        self._blank()
        if self.i >= self.n:
            return ShellSyntaxError("", incomplete=True, line=self.line)
        op = self._peek_op()
        token = "newline" if op == "\n" else op
        if not token:
            end = self.i
            while end < self.n and self.s[end] not in _META:
                end += 1
            token = self.s[self.i:end]
        return ShellSyntaxError(token, line=self.line)

    def _enter(self) -> None:
        self.depth += 1
        self.work += 1
        if self.depth > MAX_NESTING or self.work > MAX_WORK:
            raise ShellSyntaxError("(", line=self.line)

    # -- whitespace and operators ----------------------------------------------------------

    def _blank(self) -> None:
        s, n = self.s, self.n
        while self.i < n:
            c = s[self.i]
            if c in " \t\r":
                self.i += 1
            elif s.startswith("\\\n", self.i):
                self.i += 2
            elif c == "#":
                end = s.find("\n", self.i)
                self.i = n if end < 0 else end
            else:
                return

    def _newlines(self) -> None:
        while True:
            self._blank()
            if self.i < self.n and self.s[self.i] == "\n":
                self._newline()
            else:
                return

    def _newline(self) -> None:
        self.i += 1
        pending, self.heredocs = self.heredocs, []
        for redir, delimiter, strip, literal in pending:
            lines = []
            while self.i < self.n:
                end = self.s.find("\n", self.i)
                end = self.n if end < 0 else end
                text = self.s[self.i:end]
                self.i = min(end + 1, self.n)
                if strip:
                    text = text.lstrip("\t")
                if text == delimiter:
                    break
                lines.append(text + "\n")
            else:
                self.unclosed = True  # bash runs it anyway; a terminal would still wait
            body = "".join(lines)
            redir.body = Word([Lit(body, True)]) if literal else Parser(body)._text_word()

    def _peek_op(self) -> str:
        return next((op for op in _OPERATORS if self.s.startswith(op, self.i)), "")

    def _peek_reserved(self) -> str:
        match = _RESERVED.match(self.s, self.i)
        return match.group(0) if match else ""

    def _expect(self, token: str) -> None:
        self._newlines()
        if token.isalpha() or token in {"{", "}"}:
            found = self._peek_reserved() == token
        else:
            found = self.s.startswith(token, self.i)
        if not found:
            raise self._unexpected()
        self.i += len(token)

    # -- lists and pipelines ---------------------------------------------------------------

    def _at(self, stops: frozenset[str]) -> bool:
        self._blank()
        if self.i >= self.n:
            if stops:
                raise ShellSyntaxError("", incomplete=True, line=self.line)
            return True
        if ")" in stops and self.s[self.i] == ")":
            return True
        if ";;" in stops and self._peek_op() in {";;", ";&", ";;&"}:
            return True
        return bool(stops) and self._peek_reserved() in stops

    def _list(self, stops: frozenset[str], one_line: bool = False) -> list[Item]:
        self._enter()
        items: list[Item] = []
        op = ";"
        if not one_line:
            self._newlines()
        while not self._at(stops):
            node = self._pipeline()
            self._blank()
            tok = self._peek_op()
            items.append((op, node, tok == "&"))
            op = ";"
            if tok in {"&&", "||"}:
                self.i += 2
                self._newlines()
                if self.i >= self.n:
                    raise ShellSyntaxError("", incomplete=True, line=self.line)
                op = tok
            elif tok == "\n":
                self._newline()
                if one_line:
                    break
                self._newlines()
            elif tok in {";", "&"}:
                self.i += 1
                if not one_line:
                    self._newlines()
            elif tok == ")" and ")" not in stops:
                raise self._unexpected()
        if not items and stops:
            raise self._unexpected()
        self.depth -= 1
        return items

    def _pipeline(self) -> object:
        negate = False
        while self._peek_reserved() in {"!", "time"}:
            if self._peek_reserved() == "!":
                negate = not negate
                self.i += 1
            else:
                self.i += 4
                self._blank()
                if self.s.startswith("-p", self.i):
                    self.i += 2
            self._blank()
        stages, merge = [self._command()], []
        while True:
            self._blank()
            tok = self._peek_op()
            if tok not in {"|", "|&"}:
                break
            self.i += len(tok)
            merge.append(tok == "|&")
            self._newlines()
            stages.append(self._command())
        if len(stages) == 1 and not negate:
            return stages[0]
        return Pipeline(stages, negate, merge + [False])

    # -- commands --------------------------------------------------------------------------

    def _command(self) -> object:
        self._blank()
        if self.i >= self.n:
            raise self._unexpected()
        compound = {"if": self._if, "while": self._while, "until": self._while,
                    "for": self._for, "case": self._case, "{": self._group, "[[": self._test,
                    "function": self._function}
        reserved = self._peek_reserved()
        if reserved in compound:
            node = compound[reserved]()
        elif reserved in _STRAY:
            raise self._unexpected()
        elif self.s[self.i] == "(":
            node = self._paren()
        elif match := _FUNC.match(self.s, self.i):
            self.i = match.end()
            self._newlines()
            return Function(match.group(1), self._command())
        else:
            return self._simple()
        redirs = []
        while redir := self._redirect():
            redirs.append(redir)
        return Redirected(node, redirs) if redirs else node

    def _simple(self) -> Simple:
        assigns: list[Assign] = []
        words: list[Word] = []
        redirs: list[Redir] = []
        line, declares = self.line, False
        while True:
            self._blank()
            if self.i >= self.n:
                break
            if redir := self._redirect():
                redirs.append(redir)
                continue
            match = _ASSIGN.match(self.s, self.i)
            if match and (not words or declares):
                array = self.s.startswith("(", match.end())
                if not words or array:
                    assigns.append(self._assignment(match))
                    continue
            word = self._word()
            if word is None:
                if self.s[self.i] == "(":
                    raise self._unexpected()
                break
            word.assign = bool(match) and declares
            if not words and len(word.parts) == 1 and isinstance(word.parts[0], Lit):
                declares = word.parts[0].text in _DECLARE
            words.append(word)
        if not (assigns or words or redirs):
            raise self._unexpected()
        return Simple(assigns, words, redirs, line)

    def _assignment(self, match: re.Match[str]) -> Assign:
        self.i = match.end()
        index = Parser(match.group(2))._text_word() if match.group(2) is not None else None
        if not self.s.startswith("(", self.i):
            return Assign(match.group(1), self._word() or Word(), bool(match.group(3)), index)
        self.i += 1
        values = []
        while True:
            self._newlines()
            if self.i >= self.n:
                raise ShellSyntaxError("", incomplete=True, line=self.line)
            if self.s[self.i] == ")":
                self.i += 1
                return Assign(match.group(1), values, bool(match.group(3)))
            word = self._word()
            if word is None:
                raise self._unexpected()
            values.append(word)

    def _redirect(self) -> Redir | None:
        self._blank()
        match = _REDIR.match(self.s, self.i)
        if match is None:
            return None
        self.i = match.end()
        op = match.group(2)
        fd = int(match.group(1)[:4]) if match.group(1) else None
        self._blank()
        start = self.i
        target = self._word()
        if target is None:
            raise self._unexpected()
        redir = Redir(fd, op, target)
        if op in {"<<", "<<-"}:
            raw = self.s[start:self.i]
            delimiter = "".join(p.text for p in target.parts if isinstance(p, Lit))
            self.heredocs.append((redir, delimiter, op == "<<-",
                                  any(c in raw for c in "'\"\\")))
            redir.body = Word()
        return redir

    def _if(self) -> If:
        self.i += 2
        branches, other = [], []
        while True:
            cond = self._list(frozenset({"then"}))
            self._expect("then")
            branches.append((cond, self._list(frozenset({"elif", "else", "fi"}))))
            word = self._peek_reserved()
            self.i += len(word)
            if word == "else":
                other = self._list(frozenset({"fi"}))
                self._expect("fi")
            if word != "elif":
                return If(branches, other)

    def _while(self) -> Loop:
        until = self._peek_reserved() == "until"
        self.i += 5
        cond = self._list(frozenset({"do"}))
        return Loop(cond, self._do(), until)

    def _do(self) -> list:
        self._expect("do")
        body = self._list(frozenset({"done"}))
        self._expect("done")
        return body

    def _for(self) -> For | ForArith:
        self.i += 3
        self._blank()
        if self.s.startswith("((", self.i):
            self.i += 2
            parts = [self._arith_until(";"), self._arith_until(";"), self._arith_until("))")]
            self._blank()
            if self.s.startswith(";", self.i):
                self.i += 1
            return ForArith(*parts, self._do())
        match = _NAME.match(self.s, self.i)
        if match is None:
            raise self._unexpected()
        self.i = match.end()
        self._newlines()
        words: list[Word] | None = None
        if self._peek_reserved() == "in":
            self.i += 2
            words = []
            while True:
                self._blank()
                word = self._word()
                if word is None:
                    break
                words.append(word)
        self._blank()
        if self.s.startswith(";", self.i) and self._peek_op() == ";":
            self.i += 1
        return For(match.group(0), words, self._do())

    def _case(self) -> Case:
        self.i += 4
        self._blank()
        word = self._word()
        if word is None:
            raise self._unexpected()
        self._expect("in")
        arms = []
        while True:
            self._newlines()
            if self._peek_reserved() == "esac":
                self.i += 4
                return Case(word, arms)
            if self.s.startswith("(", self.i):
                self.i += 1
            patterns = []
            while True:
                self._blank()
                pattern = self._word()
                if pattern is None:
                    raise self._unexpected()
                patterns.append(pattern)
                self._blank()
                if not self.s.startswith("|", self.i):
                    break
                self.i += 1
            self._expect(")")
            self._newlines()
            body: list = []
            if self._peek_op() not in {";;", ";&", ";;&"} and self._peek_reserved() != "esac":
                body = self._list(frozenset({";;", "esac"}))
            self._newlines()
            end = self._peek_op()
            if end in {";;", ";&", ";;&"}:
                self.i += len(end)
            else:
                end = ";;"
            arms.append((patterns, body, end))

    def _group(self) -> Group:
        self.i += 1
        body = self._list(frozenset({"}"}))
        self._expect("}")
        return Group(body)

    def _paren(self) -> Subshell | ArithCommand:
        if self.s.startswith("((", self.i) and self.i not in self.not_arith:
            start, depth = self.i, self.depth
            try:
                self.i += 2
                return ArithCommand(self._arith_until("))"))
            except ShellSyntaxError:
                self.i, self.depth = start, depth  # "((cmd); cmd2)": nested subshells
                self.not_arith.add(start)
        self.i += 1
        body = self._list(frozenset({")"}))
        self._expect(")")
        return Subshell(body)

    def _function(self) -> Function:
        self.i += 8
        self._blank()
        match = re.compile(r"[^\s;&|<>()$'\"`]+").match(self.s, self.i)
        if match is None:
            raise self._unexpected()
        self.i = match.end()
        self._blank()
        if self.s.startswith("(", self.i):
            self.i += 1
            self._expect(")")
        self._newlines()
        return Function(match.group(0), self._command())

    # -- [[ ... ]] -------------------------------------------------------------------------

    def _test(self) -> Test:
        self.i += 2
        expr = self._test_or()
        self._newlines()
        if not self.s.startswith("]]", self.i):
            raise self._unexpected()
        self.i += 2
        return Test(expr)

    def _test_or(self) -> tuple:
        self._enter()
        left = self._test_and()
        self._newlines()
        while self.s.startswith("||", self.i):
            self.i += 2
            left = ("or", left, self._test_and())
            self._newlines()
        self.depth -= 1
        return left

    def _test_and(self) -> tuple:
        left = self._test_primary()
        self._newlines()
        while self.s.startswith("&&", self.i):
            self.i += 2
            left = ("and", left, self._test_primary())
            self._newlines()
        return left

    def _test_primary(self) -> tuple:
        self._newlines()
        if self._peek_reserved() == "!":
            self.i += 1
            self._enter()
            inner = self._test_primary()
            self.depth -= 1
            return ("not", inner)
        if self.s.startswith("(", self.i):
            self.i += 1
            inner = self._test_or()
            self._expect(")")
            return inner
        unary = re.compile(r"-[a-zA-Z](?=\s)").match(self.s, self.i)
        if unary:
            self.i = unary.end()
            self._blank()
            word = self._word()
            if word is None:
                raise self._unexpected()
            return ("unary", unary.group(0), word)
        left = self._word()
        if left is None:
            raise self._unexpected()
        self._blank()
        binary = re.compile(r"=~|==|!=|=|<|>|-(?:eq|ne|lt|le|gt|ge|nt|ot|ef)(?=\s)").match(
            self.s, self.i)
        if binary is None:
            return ("word", left)
        self.i = binary.end()
        self._blank()
        op = binary.group(0)
        right = self._regex_word() if op == "=~" else self._word()
        if right is None:
            raise self._unexpected()
        return ("binary", op, left, right)

    def _regex_word(self) -> Word:
        """The right side of =~, where ( ) | are part of the pattern."""
        word, depth = Word(), 0
        while self.i < self.n:
            c = self.s[self.i]
            if c.isspace() and depth == 0:
                break
            depth += (c == "(") - (c == ")")
            if c in "()|<>;& \t":
                word.parts.append(Lit(c))
                self.i += 1
            elif c == "\\" and self.i + 1 < self.n:
                word.parts.append(Lit(self.s[self.i:self.i + 2]))
                self.i += 2
            else:
                self._piece(word.parts)
        return word

    # -- words -----------------------------------------------------------------------------

    def _word(self) -> Word | None:
        start, parts = self.i, []
        while self.i < self.n:
            c = self.s[self.i]
            if c in _META:
                if c in "<>" and self.s.startswith("(", self.i + 1):
                    self.i += 2
                    parts.append(Proc(self._list(frozenset({")"}))))
                    self._expect(")")
                    continue
                break
            self._piece(parts)
        return Word(parts) if self.i > start else None

    def _piece(self, parts: list) -> None:
        """Consume one quoted string, expansion or run of plain characters."""
        s, c = self.s, self.s[self.i]
        if c == "'":
            end = s.find("'", self.i + 1)
            if end < 0:
                raise ShellSyntaxError("", incomplete=True, quote="'", line=self.line)
            parts.append(Lit(s[self.i + 1:end], True))
            self.i = end + 1
        elif c == '"':
            self.i += 1
            self._double_quoted(parts)
        elif c == "\\":
            if self.i + 1 < self.n and s[self.i + 1] != "\n":
                parts.append(Lit(s[self.i + 1], True))
            elif self.i + 1 >= self.n:
                parts.append(Lit("\\", True))
            self.i += 2
            self.i = min(self.i, self.n)
        elif c == "$":
            self._dollar(parts, False)
        elif c == "`":
            self._backquote(parts, False)
        else:
            start = self.i
            self.i += 1
            while self.i < self.n and s[self.i] not in _META and s[self.i] not in "'\"\\$`":
                self.i += 1
            parts.append(Lit(s[start:self.i]))

    def _double_quoted(self, parts: list) -> None:
        """A "..." string. Only an empty one needs a marker to stay an (empty) argument:
        anything inside makes its own, and "$@" with no parameters must vanish."""
        start = len(parts)
        self._quoted(parts, '"')
        if len(parts) == start:
            parts.append(Lit("", True))

    def _quoted(self, parts: list, stop: str) -> None:
        """Double-quoted text up to ``stop`` ('' reads to the end: a here-document)."""
        s, buf = self.s, []

        def flush() -> None:
            if buf:
                parts.append(Lit("".join(buf), True))
                buf.clear()

        while self.i < self.n:
            c = s[self.i]
            if stop and c == stop:
                self.i += 1
                flush()
                return
            if c == "\\" and self.i + 1 < self.n:
                following = s[self.i + 1]
                if following == "\n":
                    pass
                elif following in "$`\\" or following == stop:
                    buf.append(following)
                else:
                    buf.append(c + following)
                self.i += 2
            elif c == "$":
                flush()
                self._dollar(parts, True)
            elif c == "`":
                flush()
                self._backquote(parts, True)
            else:
                buf.append(c)
                self.i += 1
        flush()
        if stop:
            raise ShellSyntaxError("", incomplete=True, quote=stop, line=self.line)

    def _text_word(self) -> Word:
        word = Word()
        self._quoted(word.parts, "")
        return word

    def _backquote(self, parts: list, quoted: bool) -> None:
        self.i += 1
        buf = []
        while self.i < self.n and self.s[self.i] != "`":
            if self.s[self.i] == "\\" and self.i + 1 < self.n \
                    and self.s[self.i + 1] in "$`\\" + ('"' if quoted else ""):
                self.i += 1
            buf.append(self.s[self.i])
            self.i += 1
        if self.i >= self.n:
            raise ShellSyntaxError("", incomplete=True, quote="`", line=self.line)
        self.i += 1
        self._enter()
        inner = Parser("".join(buf))
        inner.depth, inner.work = self.depth, self.work
        parts.append(Sub(inner._all(), quoted))
        self.work = inner.work
        self.depth -= 1

    def _all(self) -> list[Item]:
        items: list[Item] = []
        while (more := self.next_command()) is not None:
            items += more
        return items

    def _dollar(self, parts: list, quoted: bool) -> None:
        s = self.s
        following = s[self.i + 1:self.i + 2]
        if following == "(":
            if s.startswith("$((", self.i) and self.i not in self.not_arith:
                start, depth = self.i, self.depth
                try:
                    self.i += 3
                    parts.append(Arith(self._arith_until("))"), quoted))
                    return
                except ShellSyntaxError:
                    self.i, self.depth = start, depth  # "$((cmd) | cmd)": not arithmetic
                    self.not_arith.add(start)
            self.i += 2
            self._newlines()
            items = [] if s.startswith(")", self.i) else self._list(frozenset({")"}))
            self._expect(")")
            parts.append(Sub(items, quoted))
        elif following == "{":
            self.i += 2
            parts.append(self._braced(quoted))
        elif following == "'" and not quoted:
            self.i += 2
            parts.append(Lit(self._ansi_string(), True))
        elif following == '"' and not quoted:
            self.i += 2
            self._double_quoted(parts)
        elif match := _NAME.match(s, self.i + 1):
            self.i = match.end()
            parts.append(Var(match.group(0), quoted))
        elif following and (following.isdigit() or following in "?$#@*!-"):
            self.i += 2
            parts.append(Var(following, quoted))
        else:
            self.i += 1
            parts.append(Lit("$", quoted))

    def _ansi_string(self) -> str:
        out = []
        while self.i < self.n:
            c = self.s[self.i]
            self.i += 1
            if c == "'":
                return "".join(out)
            if c != "\\" or self.i >= self.n:
                out.append(c)
                continue
            number = re.compile(r"x([0-9a-fA-F]{1,2})|([0-7]{1,3})|u([0-9a-fA-F]{1,4})").match(
                self.s, self.i)
            if number:
                self.i = number.end()
                digits, octal, wide = number.groups()
                out.append(chr(int(octal, 8) & 255 if octal else int(digits or wide, 16)))
                continue
            out.append(_ANSI.get(self.s[self.i], "\\" + self.s[self.i]))
            self.i += 1
        raise ShellSyntaxError("", incomplete=True, quote="'", line=self.line)

    def _braced(self, quoted: bool) -> Var:
        s = self.s
        self._enter()
        length = s.startswith("#", self.i) and not re.compile(r"#(?:\}|[-:%/+=?#])").match(
            s, self.i)
        indirect = s.startswith("!", self.i) and not s.startswith("!}", self.i)
        if length or indirect:
            self.i += 1
        match = re.compile(r"[A-Za-z_]\w*|\d+|[@*#?$!-]").match(s, self.i)
        if match is None:
            raise ShellSyntaxError("${", line=self.line)
        self.i = match.end()
        var = Var(match.group(0), quoted, length=length, indirect=indirect)
        if s.startswith("[", self.i):
            end = s.find("]", self.i)
            if end < 0:
                raise ShellSyntaxError("", incomplete=True, quote="}", line=self.line)
            var.index = Parser(s[self.i + 1:end])._text_word()
            self.i = end + 1
        if not s.startswith("}", self.i):
            var.op = next((op for op in _PARAM_OPS if s.startswith(op, self.i)), "")
            self.i += len(var.op)
            split = {"/": "/", "//": "/", "/#": "/", "/%": "/", ":": ":"}.get(var.op, "")
            var.arg, stopped = self._brace_arg(split, quoted)
            if stopped:
                var.arg2, _ = self._brace_arg("", quoted)
        if not s.startswith("}", self.i):
            raise ShellSyntaxError("", incomplete=True, quote="}", line=self.line)
        self.i += 1
        self.depth -= 1
        return var

    def _brace_arg(self, split: str, quoted: bool) -> tuple[Word, bool]:
        word = Word()
        while self.i < self.n:
            c = self.s[self.i]
            if c == "}":
                return word, False
            if split and c == split:
                self.i += 1
                return word, True
            if c == "'" and quoted:
                word.parts.append(Lit(c, True))
                self.i += 1
            elif c in _META:
                word.parts.append(Lit(c, quoted))
                self.i += 1
            elif c in "'\"\\$`":
                self._piece(word.parts) if c != "$" else self._dollar(word.parts, quoted)
            else:
                word.parts.append(Lit(c))
                self.i += 1
        raise ShellSyntaxError("", incomplete=True, quote="}", line=self.line)

    def _arith_until(self, stop: str) -> Word:
        """Arithmetic text up to an unnested ``stop``; $x and $(...) inside still expand."""
        word, depth = Word(), 0
        self._enter()
        while self.i < self.n:
            if depth == 0 and self.s.startswith(stop, self.i):
                self.i += len(stop)
                self.depth -= 1
                return word
            c = self.s[self.i]
            if c == "$":
                self._dollar(word.parts, True)
                continue
            if c == "`":
                self._backquote(word.parts, True)
                continue
            depth += (c == "(") - (c == ")")
            if depth < 0:
                break
            if c != '"':
                word.parts.append(Lit(c, True))
            self.i += 1
        raise ShellSyntaxError("", incomplete=self.i >= self.n, line=self.line)


def is_incomplete(text: str) -> bool:
    """Would an interactive shell show "> " and wait for the rest of this command?"""
    if re.search(r"(?<!\\)(?:\\\\)*\\\n?$", text):
        return True
    parser = Parser(text)
    try:
        while parser.next_command() is not None:
            pass
    except ShellSyntaxError as exc:
        return exc.incomplete
    return parser.unclosed or bool(parser.heredocs)
