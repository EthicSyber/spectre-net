"""Telnet (RFC 854, 855, 857 and 858): text over a connection, with a few agreements about how to show it."""
from __future__ import annotations

from typing import Callable

TELNET_PORT = 23
IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240
ECHO, GO_AHEAD = 1, 3


class Telnet:
    """One end. The server repeats what is typed, unless it asks for a password."""

    def __init__(self, send: "Callable[[bytes], None]", server: bool) -> None:
        self._send, self.server = send, server
        self.on_data: "Callable[[bytes], None]" = lambda data: None
        self.mine: set[int] = set()  # what this end does
        self.theirs: set[int] = set()  # what the other end does
        self._asked: set[tuple[int, int]] = set()
        self._part = b""
        self._able = {ECHO, GO_AHEAD} if server else {GO_AHEAD}
        self._liked = {GO_AHEAD} if server else {ECHO, GO_AHEAD}

    def start(self) -> None:
        """Only servers begin, so that this can also talk to things that are no Telnet server."""
        for option in (ECHO, GO_AHEAD):
            self._ask(WILL, option)
        self._ask(DO, GO_AHEAD)

    def _ask(self, verb: int, option: int) -> None:
        self._asked.add((verb, option))
        self._send(bytes([IAC, verb, option]))

    def data(self, data: bytes) -> None:
        self._send(data.replace(b"\xff", b"\xff\xff"))

    def receive(self, data: bytes) -> None:
        data, out, at = self._part + data, bytearray(), 0
        self._part = b""
        while at < len(data):
            if data[at] != IAC:
                out.append(data[at])
                at += 1
                continue
            word = data[at + 1] if at + 1 < len(data) else None
            if word == IAC:
                out.append(IAC)
                at += 2
            elif word == SB:
                end = data.find(bytes([IAC, SE]), at)
                if end < 0:
                    break
                at = end + 2
            elif word is not None and word >= WILL:
                if at + 2 >= len(data):
                    break
                self._agree(word, data[at + 2])
                at += 3
            elif word is None:
                break
            else:
                at += 2
        self._part = data[at:]
        if out:
            self.on_data(bytes(out))

    def _agree(self, verb: int, option: int) -> None:
        about, able = (self.theirs, self._liked) if verb in (WILL, WONT) else (self.mine, self._able)
        yes, no = (DO, DONT) if verb in (WILL, WONT) else (WILL, WONT)
        asked = (yes, option) in self._asked
        self._asked.discard((yes, option))
        if verb in (WILL, DO):
            if option in about:
                return
            if option in able:
                about.add(option)
            if not asked:
                self._send(bytes([IAC, yes if option in able else no, option]))
        elif option in about:
            about.discard(option)
            self._send(bytes([IAC, no, option]))
