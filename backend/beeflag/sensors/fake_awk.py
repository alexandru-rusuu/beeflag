"""A small awk interpreter for the fake shell.

Bots pipe recon output through awk all the time (``awk '{print $4,$5,$6}'``,
``awk 'NR>2 {c++} END {print c+0}'``). A real-looking answer needs a real awk, so this
covers the common subset: BEGIN/END, regex and expression patterns, fields, NR/NF,
variables, associative arrays, ``for (k in a)``, ``if``, print and printf. Nothing is ever
executed outside the interpreter: there is no system(), getline from commands or file
output.
"""

from __future__ import annotations

import re

from .fake_sed import compile_regex

MAX_STEPS = 200_000


class AwkError(Exception):
    pass


_TOKEN = re.compile(r"""
    (?P<ws>[ \t]+|\\\n)
  | (?P<nl>[\n;])
  | (?P<num>\d+\.\d*|\.\d+|\d+)
  | (?P<str>"(?:[^"\\]|\\.)*")
  | (?P<name>[A-Za-z_]\w*)
  | (?P<op>\+\+|--|\+=|-=|\*=|%=|==|!=|<=|>=|&&|\|\||!~|[-+*%<>!=~$(){}\[\],?:])
  | (?P<re>/)
""", re.X)


def _tokens(src: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    i = 0
    while i < len(src):
        m = _TOKEN.match(src, i)
        if not m:
            raise AwkError(f"syntax error at or near {src[i]}")
        kind = m.lastgroup
        if kind == "re":
            # a slash starts a regex unless it follows something that ends a value
            prev = out[-1] if out else ("op", "(")
            if prev[0] in {"num", "str", "name"} or prev[1] in {")", "]", "$"}:
                op = "/=" if src.startswith("/=", i) else "/"
                out.append(("op", op))
                i += len(op)
                continue
            j = i + 1
            while j < len(src) and src[j] != "/":
                j += 2 if src[j] == "\\" else 1
            out.append(("regex", src[i + 1 : j]))
            i = j + 1
            continue
        if kind != "ws":
            out.append((kind, m.group(kind)))
        i = m.end()
    out.append(("eof", ""))
    return out


class _Parser:
    def __init__(self, src: str):
        self.t = _tokens(src)
        self.i = 0

    def peek(self, offset: int = 0) -> tuple[str, str]:
        return self.t[min(self.i + offset, len(self.t) - 1)]

    def next(self) -> tuple[str, str]:
        tok = self.t[self.i]
        self.i += 1
        return tok

    def accept(self, value: str) -> bool:
        if self.peek()[1] == value and self.peek()[0] in {"op", "name", "nl"}:
            self.i += 1
            return True
        return False

    def expect(self, value: str) -> None:
        if not self.accept(value):
            raise AwkError(f"syntax error at or near {self.peek()[1] or 'end of file'}")

    def skip_nl(self) -> None:
        while self.peek()[0] == "nl":
            self.i += 1

    # program := { pattern [action] | BEGIN action | END action }
    def program(self) -> list[tuple]:
        rules = []
        self.skip_nl()
        while self.peek()[0] != "eof":
            if self.peek() == ("name", "BEGIN"):
                self.next()
                rules.append(("BEGIN", None, self.block()))
            elif self.peek() == ("name", "END"):
                self.next()
                rules.append(("END", None, self.block()))
            else:
                pattern = None if self.peek()[1] == "{" else self.expr()
                action = self.block() if self.peek()[1] == "{" else None
                rules.append(("MAIN", pattern, action))
            self.skip_nl()
        return rules

    def block(self) -> list:
        self.skip_nl()
        self.expect("{")
        stmts = []
        self.skip_nl()
        while not self.accept("}"):
            if self.peek()[0] == "eof":
                raise AwkError("syntax error at or near end of file")
            stmts.append(self.statement())
            self.skip_nl()
        return stmts

    def statement(self) -> tuple:
        kind, value = self.peek()
        if value == "{":
            return ("block", self.block())
        if kind == "name" and value in {"print", "printf"}:
            self.next()
            args = []
            if self.peek()[0] not in {"nl", "eof"} and self.peek()[1] not in {"}", ">"}:
                args.append(self.expr(no_gt=True))
                while self.accept(","):
                    args.append(self.expr(no_gt=True))
            if self.accept(">") or self.accept(">>"):
                self.expr()  # output redirection is ignored
            return (value, args)
        if kind == "name" and value == "if":
            self.next()
            self.expect("(")
            cond = self.expr()
            self.expect(")")
            self.skip_nl()
            body = self.statement()
            self.skip_semi()
            other = None
            if self.peek() == ("name", "else"):
                self.next()
                self.skip_nl()
                other = self.statement()
            return ("if", cond, body, other)
        if kind == "name" and value == "for":
            self.next()
            self.expect("(")
            if self.peek(1) == ("name", "in"):
                var = self.next()[1]
                self.next()
                array = self.next()[1]
                self.expect(")")
                self.skip_nl()
                return ("forin", var, array, self.statement())
            init = None if self.peek()[1] == ";" else self.expr()
            self.expect(";")
            cond = None if self.peek()[1] == ";" else self.expr()
            self.expect(";")
            step = None if self.peek()[1] == ")" else self.expr()
            self.expect(")")
            self.skip_nl()
            return ("for", init, cond, step, self.statement())
        if kind == "name" and value in {"next", "exit"}:
            self.next()
            return (value,)
        return ("expr", self.expr())

    def skip_semi(self) -> None:
        if self.peek()[0] == "nl" and self.peek(1) == ("name", "else"):
            self.next()

    # expressions, lowest precedence first
    def expr(self, no_gt: bool = False) -> tuple:
        return self.assign(no_gt)

    def assign(self, no_gt: bool) -> tuple:
        left = self.ternary(no_gt)
        if self.peek()[1] in {"=", "+=", "-=", "*=", "/=", "%="} and left[0] in {"var",
                                                                               "field", "idx"}:
            op = self.next()[1]
            return ("assign", op, left, self.assign(no_gt))
        return left

    def ternary(self, no_gt: bool) -> tuple:
        cond = self.or_(no_gt)
        if self.accept("?"):
            a = self.ternary(no_gt)
            self.expect(":")
            return ("cond", cond, a, self.ternary(no_gt))
        return cond

    def or_(self, no_gt: bool) -> tuple:
        left = self.and_(no_gt)
        while self.accept("||"):
            left = ("or", left, self.and_(no_gt))
        return left

    def and_(self, no_gt: bool) -> tuple:
        left = self.match(no_gt)
        while self.accept("&&"):
            left = ("and", left, self.match(no_gt))
        return left

    def match(self, no_gt: bool) -> tuple:
        left = self.compare(no_gt)
        while self.peek()[1] in {"~", "!~"}:
            op = self.next()[1]
            left = ("match", op, left, self.compare(no_gt))
        return left

    def compare(self, no_gt: bool) -> tuple:
        left = self.concat(no_gt)
        ops = {"<", "<=", "==", "!=", ">="} | (set() if no_gt else {">"})
        while self.peek()[0] == "op" and self.peek()[1] in ops:
            op = self.next()[1]
            left = ("cmp", op, left, self.concat(no_gt))
        return left

    def concat(self, no_gt: bool) -> tuple:
        left = self.additive()
        while self._starts_value():
            left = ("concat", left, self.additive())
        return left

    def _starts_value(self) -> bool:
        kind, value = self.peek()
        if kind in {"num", "str", "regex"}:
            return True
        if kind == "name" and value not in {"in", "else"}:
            return True
        return kind == "op" and value in {"$", "(", "!", "-", "++", "--"} and value != "-"

    def additive(self) -> tuple:
        left = self.term()
        while self.peek()[0] == "op" and self.peek()[1] in {"+", "-"}:
            op = self.next()[1]
            left = ("bin", op, left, self.term())
        return left

    def term(self) -> tuple:
        left = self.unary()
        while self.peek()[0] == "op" and self.peek()[1] in {"*", "/", "%"}:
            op = self.next()[1]
            left = ("bin", op, left, self.unary())
        return left

    def unary(self) -> tuple:
        if self.accept("!"):
            return ("not", self.unary())
        if self.peek() == ("op", "-"):
            self.next()
            return ("neg", self.unary())
        if self.peek() == ("op", "+"):
            self.next()
            return ("num", self.unary())
        if self.peek()[1] in {"++", "--"}:
            op = self.next()[1]
            return ("preinc", op, self.postfix())
        return self.postfix()

    def postfix(self) -> tuple:
        node = self.primary()
        if self.peek()[1] in {"++", "--"} and node[0] in {"var", "field", "idx"}:
            return ("postinc", self.next()[1], node)
        return node

    def primary(self) -> tuple:
        kind, value = self.next()
        if kind == "num":
            return ("lit", float(value))
        if kind == "str":
            return ("lit", _unescape(value[1:-1]))
        if kind == "regex":
            return ("regex", value)
        if value == "$":
            return ("field", self.primary_for_field())
        if value == "(":
            inner = self.expr()
            self.expect(")")
            return inner
        if kind == "name":
            if self.peek() == ("op", "(") and value in _FUNCS:
                self.next()
                args = []
                if not self.accept(")"):
                    args.append(self.expr())
                    while self.accept(","):
                        args.append(self.expr())
                    self.expect(")")
                return ("call", value, args)
            if value in _FUNCS:  # bare "length"
                return ("call", value, [])
            if self.accept("["):
                key = self.expr()
                while self.accept(","):
                    key = ("concat", ("concat", key, ("lit", "\x1c")), self.expr())
                self.expect("]")
                return ("idx", value, key)
            return ("var", value)
        raise AwkError(f"syntax error at or near {value or 'end of file'}")

    def primary_for_field(self) -> tuple:
        kind, value = self.peek()
        if value == "(":
            self.next()
            inner = self.expr()
            self.expect(")")
            return inner
        if kind == "num":
            self.next()
            return ("lit", float(value))
        if kind == "name":
            self.next()
            return ("var", value)
        raise AwkError(f"syntax error at or near {value}")


_FUNCS = {"length", "substr", "index", "split", "tolower", "toupper", "int", "sprintf",
          "gsub", "sub", "match"}


def _unescape(s: str) -> str:
    return (s.replace("\\n", "\n").replace("\\t", "\t").replace('\\"', '"')
            .replace("\\/", "/").replace("\\\\", "\\"))


def _num(v) -> float:
    if isinstance(v, float):
        return v
    m = re.match(r"\s*[-+]?(\d+\.?\d*|\.\d+)([eE][-+]?\d+)?", str(v))
    return float(m.group(0)) if m else 0.0


def _str(v) -> str:
    if isinstance(v, float):
        return str(int(v)) if v == int(v) and abs(v) < 1e16 else f"{v:.6g}"
    return v


class _Next(Exception):
    pass


class _Exit(Exception):
    pass


class Awk:
    def __init__(self, program: str, fs: str | None = None, assigns: dict | None = None):
        self.rules = _Parser(program).program()
        self.vars: dict = {"FS": fs or " ", "OFS": " ", "ORS": "\n", "NR": 0.0, "NF": 0.0,
                           "SUBSEP": "\x1c", **(assigns or {})}
        self.arrays: dict[str, dict] = {}
        self.fields: list[str] = [""]
        self.out: list[str] = []
        self.steps = 0

    def run(self, text: str) -> str:
        try:
            for kind, _, action in self.rules:
                if kind == "BEGIN":
                    self.exec_block(action)
            if any(k != "BEGIN" for k, _, _ in self.rules):
                for line in text.splitlines():
                    self.vars["NR"] = self.vars["NR"] + 1
                    self.set_record(line)
                    try:
                        for kind, pattern, action in self.rules:
                            if kind != "MAIN":
                                continue
                            if pattern is None or self.truth(self.eval(pattern)):
                                if action is None:
                                    self.out.append(self.fields[0] + self.vars["ORS"])
                                else:
                                    self.exec_block(action)
                    except _Next:
                        continue
        except _Exit:
            pass
        try:
            for kind, _, action in self.rules:
                if kind == "END":
                    self.exec_block(action)
        except _Exit:
            pass
        return "".join(self.out)

    def set_record(self, line: str) -> None:
        fs = self.vars["FS"]
        if fs == " ":
            parts = line.split()
        elif len(fs) == 1:
            parts = line.split(fs)
        else:
            parts = compile_regex(fs).split(line)
        self.fields = [line, *parts]
        self.vars["NF"] = float(len(parts))

    def tick(self) -> None:
        self.steps += 1
        if self.steps > MAX_STEPS:
            raise _Exit

    def exec_block(self, stmts: list) -> None:
        for stmt in stmts:
            self.exec(stmt)

    def exec(self, stmt: tuple) -> None:
        self.tick()
        kind = stmt[0]
        if kind == "block":
            self.exec_block(stmt[1])
        elif kind == "print":
            args = stmt[1] or [("field", ("lit", 0.0))]
            self.out.append(self.vars["OFS"].join(_str(self.eval(a)) for a in args)
                            + self.vars["ORS"])
        elif kind == "printf":
            if stmt[1]:
                values = [self.eval(a) for a in stmt[1]]
                self.out.append(_sprintf(_str(values[0]), values[1:]))
        elif kind == "if":
            if self.truth(self.eval(stmt[1])):
                self.exec(stmt[2])
            elif stmt[3] is not None:
                self.exec(stmt[3])
        elif kind == "forin":
            _, var, array, body = stmt
            for key in list(self.arrays.get(array, {})):
                self.vars[var] = key
                self.exec(body)
        elif kind == "for":
            _, init, cond, step, body = stmt
            if init:
                self.eval(init)
            while cond is None or self.truth(self.eval(cond)):
                self.exec(body)
                if step:
                    self.eval(step)
                self.tick()
        elif kind == "next":
            raise _Next
        elif kind == "exit":
            raise _Exit
        elif kind == "expr":
            self.eval(stmt[1])

    @staticmethod
    def truth(v) -> bool:
        return v != 0.0 if isinstance(v, float) else v != ""

    def get(self, node: tuple):
        if node[0] == "var":
            return self.vars.get(node[1], "")
        if node[0] == "field":
            n = int(_num(self.eval(node[1])))
            return self.fields[n] if 0 <= n < len(self.fields) else ""
        key = _str(self.eval(node[2]))
        return self.arrays.setdefault(node[1], {}).get(key, "")

    def put(self, node: tuple, value) -> None:
        if node[0] == "var":
            self.vars[node[1]] = value
        elif node[0] == "field":
            n = int(_num(self.eval(node[1])))
            if n == 0:
                self.set_record(_str(value))
                return
            while len(self.fields) <= n:
                self.fields.append("")
            self.fields[n] = _str(value)
            self.fields[0] = self.vars["OFS"].join(self.fields[1:])
            self.vars["NF"] = float(len(self.fields) - 1)
        else:
            self.arrays.setdefault(node[1], {})[_str(self.eval(node[2]))] = value

    def eval(self, node: tuple):  # noqa: C901 - one dispatch table is the clearest here
        self.tick()
        kind = node[0]
        if kind == "lit":
            return node[1]
        if kind in {"var", "field", "idx"}:
            return self.get(node)
        if kind == "regex":
            return 1.0 if compile_regex(node[1]).search(self.fields[0]) else 0.0
        if kind == "assign":
            _, op, target, value = node
            v = self.eval(value)
            if op != "=":
                a, b = _num(self.get(target)), _num(v)
                v = {"+=": a + b, "-=": a - b, "*=": a * b,
                     "/=": a / b if b else 0.0, "%=": a % b if b else 0.0}[op]
            self.put(target, v)
            return v
        if kind in {"postinc", "preinc"}:
            _, op, target = node
            old = _num(self.get(target))
            new = old + (1 if op == "++" else -1)
            self.put(target, new)
            return old if kind == "postinc" else new
        if kind == "cond":
            return self.eval(node[2]) if self.truth(self.eval(node[1])) else self.eval(node[3])
        if kind == "or":
            return 1.0 if self.truth(self.eval(node[1])) or self.truth(self.eval(node[2])) \
                else 0.0
        if kind == "and":
            return 1.0 if self.truth(self.eval(node[1])) and self.truth(self.eval(node[2])) \
                else 0.0
        if kind == "not":
            return 0.0 if self.truth(self.eval(node[1])) else 1.0
        if kind == "neg":
            return -_num(self.eval(node[1]))
        if kind == "num":
            return _num(self.eval(node[1]))
        if kind == "match":
            _, op, left, right = node
            pattern = right[1] if right[0] == "regex" else _str(self.eval(right))
            hit = bool(compile_regex(pattern).search(_str(self.eval(left))))
            return 1.0 if hit == (op == "~") else 0.0
        if kind == "cmp":
            _, op, left, right = node
            a, b = self.eval(left), self.eval(right)
            if _numeric(a) and _numeric(b):
                a, b = _num(a), _num(b)
            else:
                a, b = _str(a), _str(b)
            return 1.0 if {"<": a < b, "<=": a <= b, "==": a == b, "!=": a != b,
                           ">": a > b, ">=": a >= b}[op] else 0.0
        if kind == "concat":
            return _str(self.eval(node[1])) + _str(self.eval(node[2]))
        if kind == "bin":
            _, op, left, right = node
            a, b = _num(self.eval(left)), _num(self.eval(right))
            if op in {"/", "%"} and b == 0:
                raise AwkError("division by zero")
            return {"+": a + b, "-": a - b, "*": a * b, "/": a / b if b else 0.0,
                    "%": a % b if b else 0.0}[op]
        if kind == "call":
            return self.call(node[1], node[2])
        raise AwkError("syntax error")

    def call(self, name: str, args: list):
        values = [self.eval(a) if a[0] != "regex" else a[1] for a in args]
        if name == "length":
            if args and args[0][0] == "var" and args[0][1] in self.arrays:
                return float(len(self.arrays[args[0][1]]))
            return float(len(_str(values[0]) if values else self.fields[0]))
        if name == "substr":
            s = _str(values[0])
            start = int(_num(values[1])) if len(values) > 1 else 1
            length = int(_num(values[2])) if len(values) > 2 else len(s)
            begin = max(start, 1)
            end = start + length
            return s[begin - 1 : max(end - 1, begin - 1)]
        if name == "index":
            return float(_str(values[0]).find(_str(values[1])) + 1)
        if name == "tolower":
            return _str(values[0]).lower()
        if name == "toupper":
            return _str(values[0]).upper()
        if name == "int":
            return float(int(_num(values[0])))
        if name == "sprintf":
            return _sprintf(_str(values[0]), values[1:]) if values else ""
        if name == "split":
            sep = _str(values[2]) if len(values) > 2 else self.vars["FS"]
            text = _str(values[0])
            parts = text.split() if sep == " " else compile_regex(sep).split(text)
            target = args[1][1]
            self.arrays[target] = {str(i): p for i, p in enumerate(parts, 1)}
            return float(len(parts))
        if name in {"sub", "gsub"}:
            pattern, repl = _str(values[0]), _str(values[1])
            target = args[2] if len(args) > 2 else ("field", ("lit", 0.0))
            text = _str(self.get(target))
            new, n = compile_regex(pattern).subn(repl.replace("&", r"\g<0>"), text,
                             count=0 if name == "gsub" else 1)
            self.put(target, new)
            return float(n)
        if name == "match":
            m = compile_regex(_str(values[1])).search(_str(values[0]))
            self.vars["RSTART"] = float(m.start() + 1) if m else 0.0
            self.vars["RLENGTH"] = float(len(m.group(0))) if m else -1.0
            return self.vars["RSTART"]
        return ""


def _numeric(v) -> bool:
    return isinstance(v, float) or bool(re.fullmatch(r"\s*[-+]?(\d+\.?\d*|\.\d+)\s*", v))


def _sprintf(fmt: str, values: list) -> str:
    values = list(values)

    def fill(m: re.Match[str]) -> str:
        spec = m.group(0)
        if spec == "%%":
            return "%"
        v = values.pop(0) if values else ""
        conv = spec[-1]
        try:
            if conv in "di":
                return (spec[:-1] + "d") % int(_num(v))
            if conv in "eEfgG":
                return spec % _num(v)
            if conv in "xXoc":
                return spec % (int(_num(v)) if conv != "c" else _str(v)[:1])
            return spec % _str(v)
        except (TypeError, ValueError):
            return _str(v)

    return re.sub(r"%%|%[-+ 0#]*\d*(?:\.\d+)?[diouxXeEfgGcs]", fill, fmt)


def run_awk(program: str, text: str, fs: str | None = None,
            assigns: dict | None = None) -> tuple[str, str, int]:
    """Run an awk program; return (stdout, stderr, status) the way mawk would."""
    try:
        return Awk(program, fs, assigns).run(text), "", 0
    except AwkError as exc:
        return "", f"awk: line 1: {exc}\n", 2
    except (RecursionError, IndexError, KeyError, ValueError, ZeroDivisionError):
        return "", "awk: line 1: syntax error\n", 2
