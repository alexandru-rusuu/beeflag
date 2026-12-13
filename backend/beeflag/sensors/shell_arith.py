"""bash integer arithmetic ($((...)), ((...)), let) as a small precedence-climbing evaluator.

Attackers control the expression, so it is never handed to Python's ``eval``.
"""

from __future__ import annotations

import re
from collections.abc import Callable

_TOKEN = re.compile(
    r"\s*(?:(\d+#\w+|0[xX][0-9a-fA-F]+|\d+)|([A-Za-z_]\w*)|"
    r"(<<=|>>=|\*\*|\+\+|--|<<|>>|<=|>=|==|!=|&&|\|\||[-+*/%&|^]=|[-+*/%<>=!&|^~?:(),]))")
_ASSIGN_OPS = {"=", "+=", "-=", "*=", "/=", "%=", "<<=", ">>=", "&=", "|=", "^="}
_LEVELS = {"||": 1, "&&": 2, "|": 3, "^": 4, "&": 5, "==": 6, "!=": 6, "<": 7, ">": 7,
           "<=": 7, ">=": 7, "<<": 8, ">>": 8, "+": 9, "-": 9, "*": 10, "/": 10, "%": 10,
           "**": 11}
MAX_DEPTH = 40


class ArithError(Exception):
    pass


def _wrap(value: int) -> int:
    """64-bit two's complement, like bash."""
    value &= (1 << 64) - 1
    return value - (1 << 64) if value >> 63 else value


def _number(text: str) -> int:
    if "#" in text:
        base, _, digits = text.partition("#")
        try:
            return int(digits, int(base))
        except ValueError:
            raise ArithError(f"{text}: value too great for base (error token is \"{text}\")") \
                from None
    if text[:2].lower() == "0x":
        return int(text, 16)
    if len(text) > 1 and text[0] == "0":
        try:
            return int(text, 8)
        except ValueError:
            raise ArithError(f"{text}: value too great for base (error token is \"{text}\")") \
                from None
    return int(text[:40])


class _Evaluator:
    def __init__(self, text: str, get: Callable[[str], str], put: Callable[[str, str], None],
                 depth: int):
        self.text, self.get, self.put, self.depth = text.strip(), get, put, depth
        self.tokens: list[tuple[str, str]] = []
        self.i = 0
        pos = 0
        while pos < len(self.text):
            match = _TOKEN.match(self.text, pos)
            if match is None:
                if not self.text[pos:].strip():
                    break
                raise ArithError(f"{self.text}: syntax error: operand expected "
                                 f"(error token is \"{self.text[pos:].strip()}\")")
            number, name, op = match.groups()
            self.tokens.append(("n", number) if number else ("v", name) if name else ("o", op))
            pos = match.end()

    def peek(self) -> str:
        if self.i < len(self.tokens) and self.tokens[self.i][0] == "o":
            return self.tokens[self.i][1]
        return ""

    def fail(self) -> ArithError:
        rest = " ".join(t for _, t in self.tokens[self.i:])
        return ArithError(f"{self.text}: syntax error in expression (error token is \"{rest}\")"
                          if rest else f"{self.text}: syntax error: operand expected "
                          f"(error token is \"{self.text[-1:]}\")")

    def value(self, name: str) -> int:
        text = self.get(name).strip()
        if not text:
            return 0
        if re.fullmatch(r"-?[1-9]\d{0,18}|0", text):
            return int(text)
        return evaluate(text, self.get, self.put, self.depth + 1)

    def run(self) -> int:
        if not self.tokens:
            return 0
        result = self.comma(True)
        if self.i < len(self.tokens):
            raise self.fail()
        return result

    def comma(self, live: bool) -> int:
        result = self.assign(live)
        while self.peek() == ",":
            self.i += 1
            result = self.assign(live)
        return result

    def assign(self, live: bool) -> int:
        if self.i + 1 < len(self.tokens) and self.tokens[self.i][0] == "v" \
                and self.tokens[self.i + 1][0] == "o" \
                and self.tokens[self.i + 1][1] in _ASSIGN_OPS:
            name, op = self.tokens[self.i][1], self.tokens[self.i + 1][1]
            self.i += 2
            right = self.assign(live)
            if live:
                if op != "=":
                    right = self.apply(op[:-1], self.value(name), right)
                self.put(name, str(right))
            return right
        return self.ternary(live)

    def ternary(self, live: bool) -> int:
        cond = self.binary(1, live)
        if self.peek() != "?":
            return cond
        self.i += 1
        yes = self.assign(live and cond != 0)
        if self.peek() != ":":
            raise self.fail()
        self.i += 1
        no = self.assign(live and cond == 0)
        return yes if cond else no

    def binary(self, level: int, live: bool) -> int:
        left = self.unary(live)
        while (op := self.peek()) in _LEVELS and _LEVELS[op] >= level:
            self.i += 1
            here = live and not (op == "&&" and not left) and not (op == "||" and left)
            right = self.binary(_LEVELS[op] + (op != "**"), here)
            if op == "&&":
                left = int(bool(left) and bool(right))
            elif op == "||":
                left = int(bool(left) or bool(right))
            else:
                left = self.apply(op, left, right) if here else 0
        return left

    def unary(self, live: bool) -> int:
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise ArithError(f"{self.text[:40]}: expression recursion level exceeded")
        try:
            op = self.peek()
            if op in {"++", "--"}:
                self.i += 1
                if self.i >= len(self.tokens) or self.tokens[self.i][0] != "v":
                    raise self.fail()
                name = self.tokens[self.i][1]
                self.i += 1
                result = _wrap(self.value(name) + (1 if op == "++" else -1))
                if live:
                    self.put(name, str(result))
                return result
            if op in {"+", "-", "!", "~"}:
                self.i += 1
                value = self.unary(live)
                return {"+": value, "-": _wrap(-value), "!": int(not value),
                        "~": ~value}[op]
            if op == "(":
                self.i += 1
                value = self.comma(live)
                if self.peek() != ")":
                    raise self.fail()
                self.i += 1
                return value
            if self.i >= len(self.tokens) or op:
                raise self.fail()
            kind, text = self.tokens[self.i]
            self.i += 1
            if kind == "n":
                return _wrap(_number(text))
            value = self.value(text) if live else 0
            if self.peek() in {"++", "--"}:
                step = 1 if self.peek() == "++" else -1
                self.i += 1
                if live:
                    self.put(text, str(_wrap(value + step)))
            return value
        finally:
            self.depth -= 1

    def apply(self, op: str, a: int, b: int) -> int:
        if op in {"/", "%"}:
            if b == 0:
                raise ArithError(f"{self.text}: division by 0 (error token is \"{b}\")")
            quotient = abs(a) // abs(b) * (1 if (a < 0) == (b < 0) else -1)
            return _wrap(quotient if op == "/" else a - quotient * b)
        if op == "**":
            if b < 0:
                raise ArithError(f"{self.text}: exponent less than 0 (error token is \"{b}\")")
            return _wrap(pow(a, b, 1 << 64))
        return _wrap({
            "+": lambda: a + b, "-": lambda: a - b, "*": lambda: a * b,
            "<<": lambda: a << (b & 63), ">>": lambda: a >> (b & 63),
            "&": lambda: a & b, "|": lambda: a | b, "^": lambda: a ^ b,
            "==": lambda: int(a == b), "!=": lambda: int(a != b), "<": lambda: int(a < b),
            ">": lambda: int(a > b), "<=": lambda: int(a <= b), ">=": lambda: int(a >= b),
        }[op]())


def evaluate(text: str, get: Callable[[str], str], put: Callable[[str, str], None],
             depth: int = 0) -> int:
    if depth > MAX_DEPTH // 4:
        raise ArithError(f"{text[:40]}: expression recursion level exceeded "
                         f"(error token is \"{text[:40]}\")")
    return _Evaluator(text[:4096], get, put, depth).run()
