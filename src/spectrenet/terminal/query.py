"""The little language that picks parts out of JSON (JMESPath), as the --query option of ``aws`` uses it."""
from __future__ import annotations

import json
import re
from typing import Any, Callable

_TOKEN = re.compile(r"""\s*(?:(?P<quoted>"(?:[^"\\]|\\.)*")|(?P<raw>'(?:[^'\\]|\\.)*')|(?P<json>`(?:[^`\\]|\\.)*`)|(?P<name>[A-Za-z_][A-Za-z0-9_]*)
    |(?P<number>-?\d+)|(?P<sign>\[\]|\[\?|\|\||&&|==|!=|<=|>=|[][(){}.,:*|!<>&@]))""", re.X)


class QueryError(ValueError):
    """The text makes no sense. ``at`` is where."""

    def __init__(self, text: str, at: int) -> None:
        super().__init__(text)
        self.at = at


class _Many(list):  # type: ignore[type-arg]
    """What is left of a list after [*]: everything that follows is done to each thing in it."""


def _true(value: Any) -> bool:
    return not (value is None or value is False or value == "" or value == [] or value == {})


def _same(a: Any, b: Any) -> bool:
    return type(a) is type(b) and a == b or a == b and not isinstance(a, bool) and not isinstance(b, bool)


def _less(a: Any, b: Any) -> bool:
    return all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in (a, b))


class Query:
    """``Query("Vpcs[].VpcId").find(data)``."""

    def __init__(self, text: str) -> None:
        self.text, self.tokens, at = text, [], 0  # type: ignore[var-annotated]
        while at < len(text.rstrip()):
            found = _TOKEN.match(text, at)
            if not found:
                raise QueryError(f"Bad jmespath expression: Unknown token {text[at:].strip()[:1]}", at)
            kind = found.lastgroup or ""
            self.tokens.append((kind, found[kind], found.start(kind)))
            at = found.end()
        self.tokens.append(("end", "", len(text)))
        self.at = 0
        self._work = self._pipe()
        if self._now[0] != "end":
            self._wrong()

    def find(self, data: Any) -> Any:
        return _plain(self._work(data))

    # --- reading -------------------------------------------------------------------------------------------
    @property
    def _now(self) -> "tuple[str, str, int]":
        return self.tokens[self.at]  # type: ignore[no-any-return]

    def _take(self, sign: str = "") -> str:
        kind, text, _ = self._now
        if sign and (kind != "sign" or text != sign):
            self._wrong()
        self.at += 1
        return text

    def _is(self, *signs: str) -> bool:
        return self._now[0] == "sign" and self._now[1] in signs

    def _wrong(self) -> None:
        kind, text, at = self._now
        if kind == "end":
            raise QueryError("Invalid jmespath expression: Incomplete expression:", at)
        raise QueryError(f"Invalid token: {text}", at)

    def _pipe(self) -> "Callable[[Any], Any]":
        left = self._or()
        while self._is("|"):
            self._take()
            left = (lambda a, b: lambda d: b(_plain(a(d))))(left, self._or())
        return left

    def _or(self) -> "Callable[[Any], Any]":
        left = self._and()
        while self._is("||"):
            self._take()
            left = (lambda a, b: lambda d: x if _true(x := a(d)) else b(d))(left, self._and())
        return left

    def _and(self) -> "Callable[[Any], Any]":
        left = self._not()
        while self._is("&&"):
            self._take()
            left = (lambda a, b: lambda d: b(d) if _true(x := a(d)) else x)(left, self._not())
        return left

    def _not(self) -> "Callable[[Any], Any]":
        if self._is("!"):
            self._take()
            inner = self._not()
            return lambda d: not _true(inner(d))
        left = self._chain()
        if self._is("==", "!=", "<", ">", "<=", ">="):
            sign, right = self._take(), self._chain()

            def compare(d: Any) -> Any:
                a, b = _plain(left(d)), _plain(right(d))
                if sign in ("==", "!="):
                    return _same(a, b) == (sign == "==")
                if not _less(a, b):
                    return None
                return {"<": a < b, ">": a > b, "<=": a <= b, ">=": a >= b}[sign]
            return compare
        return left

    def _chain(self) -> "Callable[[Any], Any]":
        work = self._first()
        while True:
            if self._is("."):
                self._take()
                work = self._then(work, self._after_dot())
            elif self._is("[", "[]", "[?"):
                work = self._brackets(work)
            else:
                return work

    @staticmethod
    def _then(work: "Callable[[Any], Any]", step: "Callable[[Any], Any]") -> "Callable[[Any], Any]":
        def go(d: Any) -> Any:
            x = work(d)
            if isinstance(x, _Many):
                return _Many(y for v in x if (y := step(v)) is not None)
            return None if x is None else step(x)
        return go

    def _after_dot(self) -> "Callable[[Any], Any]":
        if self._is("*"):
            self._take()
            return lambda d: _Many(v for v in d.values() if v is not None) if isinstance(d, dict) else None
        if self._is("["):
            self._take()
            return self._list()
        if self._is("{"):
            return self._first()
        if self._now[0] in ("name", "quoted"):
            return self._first()
        self._wrong()
        raise AssertionError

    def _first(self) -> "Callable[[Any], Any]":
        kind, text, _ = self._now
        if kind == "name" and self.tokens[self.at + 1][1] == "(" and self.tokens[self.at + 1][0] == "sign":
            return self._call()
        if kind in ("name", "quoted"):
            self._take()
            name = json.loads(text) if kind == "quoted" else text
            return lambda d: d.get(name) if isinstance(d, dict) else None
        if kind == "raw":
            self._take()
            return lambda d, v=text[1:-1].replace("\\'", "'"): v  # type: ignore[misc]
        if kind == "json":
            self._take()
            inner = text[1:-1].replace("\\`", "`").strip()
            try:
                value = json.loads(inner)
            except ValueError:
                value = inner
            return lambda d: value
        if self._is("@"):
            self._take()
            return lambda d: d
        if self._is("*"):
            self._take()
            return lambda d: _Many(v for v in d.values() if v is not None) if isinstance(d, dict) else None
        if self._is("("):
            self._take()
            group = self._pipe()
            self._take(")")
            return lambda d: _plain(group(d))
        if self._is("{"):
            self._take()
            parts = []
            while True:
                if self._now[0] not in ("name", "quoted"):
                    self._wrong()
                word = self._take()
                name = json.loads(word) if word.startswith('"') else word
                self._take(":")
                parts.append((name, self._pipe()))
                if not self._is(","):
                    break
                self._take()
            self._take("}")
            return lambda d: None if d is None else {n: _plain(w(d)) for n, w in parts}
        if self._is("[", "[]", "[?"):
            if self._is("[") and not (self.tokens[self.at + 1][0] == "number" or self.tokens[self.at + 1][1] == ":" or
                                      self.tokens[self.at + 1][1] == "*" and self.tokens[self.at + 2][1] == "]"):
                self._take()
                return self._list()
            return self._brackets(lambda d: d)
        self._wrong()
        raise AssertionError

    def _list(self) -> "Callable[[Any], Any]":
        parts = [self._pipe()]
        while self._is(","):
            self._take()
            parts.append(self._pipe())
        self._take("]")
        return lambda d: None if d is None else [_plain(w(d)) for w in parts]

    def _brackets(self, work: "Callable[[Any], Any]") -> "Callable[[Any], Any]":
        sign = self._take()
        if sign == "[]":
            def flat(d: Any) -> Any:
                x = work(d)
                if not isinstance(x, list):
                    return None
                return _Many(z for y in x for z in (y if isinstance(y, list) else [y]) if z is not None)
            return flat
        if sign == "[?":
            test = self._pipe()
            self._take("]")
            return self._then(work, lambda d: _Many(x for x in d if _true(test(x))) if isinstance(d, list) else None)
        if self._is("*"):
            self._take()
            self._take("]")
            return self._then(work, lambda d: _Many(x for x in d if x is not None) if isinstance(d, list) else None)
        numbers: "list[int | None]" = [None]
        while not self._is("]"):
            if self._is(":"):
                self._take()
                numbers.append(None)
            elif self._now[0] == "number":
                numbers[-1] = int(self._take())
            else:
                self._wrong()
        self._take("]")
        if len(numbers) == 1:
            at = numbers[0]
            return self._then(work, lambda d: d[at] if isinstance(d, list) and -len(d) <= at < len(d) else None)  # type: ignore[index, operator]
        return self._then(work, lambda d: _Many(d[slice(*numbers)]) if isinstance(d, list) else None)

    def _call(self) -> "Callable[[Any], Any]":
        where = self._now[2]
        name = self._take()
        self._take("(")
        args: "list[Callable[[Any], Any]]" = []
        while not self._is(")"):
            if self._is("&"):
                self._take()
                args.append((lambda w: lambda d: w)(self._pipe()))
            else:
                args.append(self._pipe())
            if self._is(","):
                self._take()
            elif not self._is(")"):
                self._wrong()
        self._take(")")
        work = FUNCTIONS.get(name)
        if not work:
            raise QueryError(f"Unknown function: {name}()", where)
        return lambda d: work(*(_plain(a(d)) for a in args))  # type: ignore[misc]


def _plain(value: Any) -> Any:
    return list(value) if isinstance(value, _Many) else value


def _text(value: Any) -> str:
    return value if isinstance(value, str) else json.dumps(value, separators=(",", ":"))


def _number(value: Any) -> Any:
    try:
        return value if isinstance(value, (int, float)) and not isinstance(value, bool) else float(value) if "." in str(value) else int(value)
    except (TypeError, ValueError):
        return None


FUNCTIONS: "dict[str, Callable[..., Any]]" = {
    "length": len, "keys": lambda d: list(d), "values": lambda d: list(d.values()), "sort": sorted, "reverse": lambda v: v[::-1],
    "sort_by": lambda v, by: sorted(v, key=by), "max_by": lambda v, by: max(v, key=by, default=None), "min_by": lambda v, by: min(v, key=by, default=None),
    "max": lambda v: max(v, default=None), "min": lambda v: min(v, default=None), "sum": sum, "avg": lambda v: sum(v) / len(v) if v else None,
    "join": lambda glue, v: glue.join(v), "contains": lambda v, x: x in v, "starts_with": lambda v, x: v.startswith(x), "ends_with": lambda v, x: v.endswith(x),
    "to_string": _text, "to_number": _number, "to_array": lambda v: v if isinstance(v, list) else [v], "not_null": lambda *v: next((x for x in v if x is not None), None),
    "type": lambda v: "null" if v is None else "boolean" if isinstance(v, bool) else "number" if isinstance(v, (int, float)) else
    {str: "string", list: "array", dict: "object"}[type(v)], "map": lambda by, v: [by(x) for x in v], "merge": lambda *v: {k: x for d in v for k, x in d.items()},
    "abs": abs, "ceil": lambda v: -int(-v // 1), "floor": lambda v: int(v // 1),
}

__all__ = ["Query", "QueryError"]
