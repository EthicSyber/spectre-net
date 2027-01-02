"""Other names for things, for a world where a switch is not called a switch.

Only what a person types and reads changes. ``device.kind``, event names, error codes, packets and
configurations keep their own words, so code and saved labs work the same in every world.
"""
from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any

from .errors import ConfigurationError

# how the simulator writes each kind of device in a sentence
KIND_WORDS: dict[str, str] = {
    "pc": "PC", "laptop": "laptop", "smartphone": "smartphone", "router": "router", "switch": "switch",
    "layer3switch": "layer 3 switch", "hub": "hub", "unmanaged": "unmanaged switch", "converter": "media converter",
    "injector": "power injector", "printer": "printer", "camera": "camera", "phone": "phone", "firewall": "firewall",
    "homerouter": "home router", "microwave": "microwave oven", "ap": "access point", "wlc": "wireless controller",
    "loadbalancer": "load balancer", "proxy": "proxy server", "storage": "storage box", "monitor": "monitor",
    "modem": "modem", "headend": "head end", "tower": "cell tower", "mobilemodem": "mobile modem",
    "vpn": "VPN gateway", "internet": "internet", "cloud": "cloud",
}
_SHORTER = {"microwave": "microwave", "tower": "tower"}  # other ways it writes them
_LEADS = ("do", "no", "sudo", "run")  # words that may stand before a command


def _squash(text: str) -> str:
    return re.sub(r"[\s_-]+", "", text).lower()


_KINDS = {_squash(word): kind for kind, word in KIND_WORDS.items()} | {kind: kind for kind in KIND_WORDS}


def _plural(word: str) -> str:
    if re.search(r"(s|x|z|ch|sh)$", word, re.I):
        return word + "es"
    return word[:-1] + "ies" if re.search(r"[^aeiou]y$", word, re.I) else word + "s"


def _like(found: str, old: str, new: str) -> str:
    """The new word with a capital where the old one had to get one."""
    if len(found) > 1 and found.isupper() and not old.isupper():
        return new.upper()
    return new[0].upper() + new[1:] if found[0].isupper() and old[0].islower() else new


def _swap(text: str, words: Mapping[str, str], keep: Iterable[str]) -> str:
    """Replace whole words, all at once, so that two names can change places. Columns stay in line if they can."""
    if not words or not text:
        return text
    forms = {_plural(old).lower(): (old, _plural(new)) for old, new in words.items()}
    forms.update({old.lower(): (old, new) for old, new in words.items()})
    choices = "|".join(re.escape(form) for form in sorted(forms, key=len, reverse=True))
    kept = set(keep)

    def change(m: "re.Match[str]") -> str:
        article, found, space = m.group("article") or "", m.group("word"), m.group("space")
        old, new = forms[found.lower()]
        if found in kept or old == new or old.lower() == new.lower():
            return m.group()
        new = _like(found, old, new)
        if article:
            article = article[0] + "n" * (new[0].lower() in "aeiou") + article[-1]
        return article + new + (" " * max(1, len(found) + len(space) - len(new)) if len(space) > 1 else space)

    return re.sub(rf"(?P<article>\b[Aa]n? )?(?<![\w@/.-])(?P<word>{choices})(?![\w@/-]|[.:]\w)(?P<space> *)", change,
                  text, flags=re.I)


class Names:
    """What the people in your world call things. Everything you leave out keeps its usual name.

    ``devices`` renames kinds of device: ``{"switch": "junction"}``. ``commands`` renames what is typed, at every
    prompt: ``{"ping": "knock", "show ip route": "show paths"}``; the usual command still works too. ``words``
    changes any other word on the screen, including what device terminals print.

    A network has one as ``net.names``.
    """

    def __init__(self, devices: "Mapping[Any, str] | None" = None, commands: "Mapping[str, str] | None" = None,
                 words: "Mapping[str, str] | None" = None) -> None:
        self._devices: dict[str, str] = {}
        self._commands: dict[str, str] = {}
        self._words: dict[str, str] = {}
        self._keep: Iterable[str] = ()  # names of single devices, which are never translated
        self.rename(devices, commands, words)

    @property
    def devices(self) -> dict[str, str]:
        """A copy: the built-in kind, and what it is called. Use ``rename`` to change it."""
        return dict(self._devices)

    @property
    def commands(self) -> dict[str, str]:
        """A copy: the usual command, and what it is called."""
        return dict(self._commands)

    @property
    def words(self) -> dict[str, str]:
        """A copy: the usual word, and the one shown instead."""
        return dict(self._words)

    def rename(self, devices: "Mapping[Any, str | None] | None" = None,
               commands: "Mapping[str, str | None] | None" = None,
               words: "Mapping[str, str | None] | None" = None) -> None:
        """Add or change names, also while the network runs. ``None`` as the new name brings the usual one back.

        If one of them cannot be used, nothing changes.
        """
        kinds = self._merge(self._devices, {self._built_in(k): v for k, v in (devices or {}).items()})
        typed = self._merge(self._commands, {_spaced(k).lower(): v for k, v in (commands or {}).items()})
        shown = self._merge(self._words, words or {})
        owner: dict[str, str] = {}
        for kind in KIND_WORDS:
            for name in {_squash(kinds[kind])} if kind in kinds else {_squash(KIND_WORDS[kind]), kind}:
                if name in owner:
                    raise ConfigurationError(f"{kinds.get(kind) or kinds[owner[name]]!r} would mean two kinds of device: "
                                             f"{owner[name]} and {kind}", hint="Give each kind a name of its own.")
                owner[name] = kind
        seen: dict[str, str] = {}
        for old, new in typed.items():
            if new.lower() in seen:
                raise ConfigurationError(f"{new!r} would mean two commands: {seen[new.lower()]!r} and {old!r}")
            seen[new.lower()] = old
        self._devices, self._commands, self._words = kinds, typed, shown

    @staticmethod
    def _merge(now: Mapping[str, str], more: "Mapping[str, str | None]") -> dict[str, str]:
        out = dict(now)
        for old, new in more.items():
            if new is None:
                out.pop(old, None)
            elif not all(isinstance(x, str) and x.strip() and x.isprintable() for x in (old, new)):
                raise ConfigurationError(f"{new!r} cannot be a name for {old!r}", hint="A name is one line of text.")
            else:
                out[old] = _spaced(new)
        return out

    @staticmethod
    def _built_in(kind: Any) -> str:
        text = getattr(kind, "kind", kind)
        found = _KINDS.get(_squash(text)) if isinstance(text, str) else None
        if not found:
            raise ConfigurationError(f"There is no kind of device called {text!r}",
                                     hint=f"There are: {', '.join(KIND_WORDS)}")
        return found

    # --- looking up --------------------------------------------------------
    def of(self, thing: Any) -> str:
        """What a device, a class such as ``Switch``, or a kind such as "switch" is called here."""
        kind = getattr(thing, "kind", thing)
        return self._devices.get(kind) or self._devices.get(_KINDS.get(_squash(kind), ""), kind)

    def kind(self, name: str) -> str:
        """The built-in kind behind a name: "switch" for whatever a switch is called here."""
        wanted = _squash(name)
        renamed = next((kind for kind, new in self._devices.items() if _squash(new) == wanted), None)
        if renamed or wanted in _KINDS:
            return renamed or _KINDS[wanted]
        raise ConfigurationError(f"There is no kind of device called {name!r}",
                                 hint=f"There are: {', '.join(self.of(kind) for kind in KIND_WORDS)}")

    # --- translating -------------------------------------------------------
    def text(self, text: str) -> str:
        """Put a message of the simulator, such as ``error.message`` or ``device.status()``, in this world's words."""
        for old, new in sorted(self._commands.items(), key=lambda c: -len(c[0])):
            text = re.sub(rf'"{re.escape(old)}(?=[ "])', lambda m, new=new: f'"\0{new}\0', text)
        words = {}
        if self._devices:
            words = {word: self._devices.get(kind, word) for kind, word in KIND_WORDS.items()}
            words |= {word: self._devices.get(kind, word) for kind, word in _SHORTER.items()}
        pieces = text.split("\0")  # every second one is a new command, which is ready
        pieces[::2] = [_swap(piece, words | self._words, self._keep) for piece in pieces[::2]]
        return "".join(pieces)

    def printed(self, text: str) -> str:
        """What a device's own terminal shows. That is its maker's text, so only ``words`` change it."""
        return _swap(text, self._words, self._keep)

    def typed(self, line: str) -> str:
        """The usual command for a typed line."""
        return self._read(line)[0]

    def _read(self, line: str) -> "tuple[str, tuple[str, str, int] | None]":
        """The usual command, and which one was used: its usual name, its name here, and where it starts."""
        at = len(line) - len(line.lstrip())
        while self._commands:
            for old, new in sorted(self._commands.items(), key=lambda c: -len(c[1])):
                found = _pattern(old, new).match(line, at)
                if found:
                    return line[:at] + old + line[found.end():], (old, found.group(), at)
            lead = re.compile(r"(\w+)\s+(?=\S)").match(line, at)
            if not lead or lead.group(1).lower() not in _LEADS:
                break
            at = lead.end()
        return line, None

    # --- saving ------------------------------------------------------------
    def to_dict(self) -> dict[str, dict[str, str]]:
        """The names as plain data, to keep in a file of your own. ``Names(**data)`` reads it back."""
        return {"devices": self.devices, "commands": self.commands, "words": self.words}

    def __bool__(self) -> bool:
        return bool(self._devices or self._commands or self._words)

    def __repr__(self) -> str:
        return f"<Names {len(self._devices)} devices, {len(self._commands)} commands, {len(self._words)} words>"


def _pattern(old: str, new: str) -> "re.Pattern[str]":
    """A new command. Words it shares with the usual one can be shortened as ever: "sh paths" for "show paths"."""
    usual, out, same = old.split(), [], True
    for n, word in enumerate(new.split()):
        same = same and usual[n:n + 1] == [word.lower()]
        out.append(word[:2] + "".join(f"(?:{re.escape(c)}" for c in word[2:]) + ")?" * len(word[2:])
                   if same and word.isalpha() and " " in new else re.escape(word))
    return re.compile(r"\s+".join(out) + r"(?=[\s?]|$)", re.I)


def _spaced(text: Any) -> Any:
    return " ".join(text.split()) if isinstance(text, str) and text.isprintable() else text
