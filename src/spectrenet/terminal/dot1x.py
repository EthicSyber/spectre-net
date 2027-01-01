"""Commands for logins on switch ports (802.1X and MAB)."""
from __future__ import annotations

from typing import TYPE_CHECKING, Any

from ..errors import InvalidInputError, TerminalError
from ..interfaces import Port
from ..port_access import CONTROLS, HOST_MODES, PASSED, VIOLATIONS, WAITING, PortAccess, PortSession
from .base import table
from .parser import Command

if TYPE_CHECKING:
    from ..devices import CiscoDevice
    from .cisco import CiscoTerminal

_TIMERS = (("authentication timer reauthenticate", "again_every", 3600), ("authentication timer restart", "restart", 60),
           ("dot1x timeout quiet-period", "quiet", 60), ("dot1x timeout tx-period", "ask_every", 30),
           ("dot1x max-reauth-req", "ask_again", 2))
_VLANS = (("no-response", "guest_vlan"), ("server dead", "dead_vlan"))
_FLAGS = (("authentication open", "open"), ("authentication periodic", "periodic"), ("mab", "mab"),
          ("dot1x pae authenticator", "authenticator"), ("authentication event fail action next-method", "fail_next"))


def commands(t: "CiscoTerminal") -> "dict[str, list[Command]]":
    d = t.device
    if d.like not in ("switch", "layer3switch") or d.os != "ios":
        return {}
    dot1x = d.bridge.dot1x

    def put(**settings: Any) -> "str | None":
        new = [v for k, v in settings.items() if k.endswith("_vlan") and v and v not in d.bridge.vlans]
        for port in t._switch_ports():
            port.access.set(**settings)
        return f"% VLAN {new[0]} does not exist yet" if new else None

    def order(text: str) -> None:
        words = tuple(text.lower().split())
        if not words or not set(words) <= {"dot1x", "mab"} or len(set(words)) != len(words):
            raise InvalidInputError(t._line, column=t._line.lower().find(text.lower()), position=99)
        put(order=words)

    def again(name: str, fresh: bool) -> None:
        for session in list(_port(d, name).access.sessions.values()):
            dot1x.end(session, "somebody cleared it") if fresh else dot1x.again(session)

    def clear(name: str = "") -> None:
        for port in [_port(d, name)] if name else d.ports:
            if port.access.active:
                dot1x.begin(port)

    config = [Command("dot1x system-auth-control", lambda: dot1x.set_on(True)),
              Command("no dot1x system-auth-control", lambda: dot1x.set_on(False))]
    port = [
        *(Command(f"authentication port-control {word}", lambda word=word: put(control=word)) for word in CONTROLS),
        Command("no authentication port-control", lambda: put(control="force-authorized")),
        *(Command(f"authentication host-mode {word}", lambda word=word: put(host_mode=word)) for word in HOST_MODES),
        Command("no authentication host-mode", lambda: put(host_mode="single-host")),
        *(Command(f"authentication violation {word}", lambda word=word: put(violation=word)) for word in VIOLATIONS),
        Command("no authentication violation", lambda: put(violation="shutdown")),
        Command("authentication order <line>", order), Command("no authentication order", lambda: put(order=("dot1x", "mab"))),
        *(Command(no + text, lambda name=name, on=not no: put(**{name: on})) for text, name in _FLAGS for no in ("", "no ")),
        *(Command(f"{text} <number>", lambda n, name=name: put(**{name: n})) for text, name, _ in _TIMERS),
        *(Command(f"no {text}", lambda name=name, usual=usual: put(**{name: usual})) for text, name, usual in _TIMERS),
        *(Command(f"authentication event {text} action authorize vlan <vlan>", lambda vlan, name=name: put(**{name: vlan}))
          for text, name in _VLANS),
        *(Command(f"no authentication event {text}", lambda name=name: put(**{name: None})) for text, name in _VLANS),
        Command("authentication event fail action authorize vlan <vlan>", lambda vlan: put(fail_vlan=vlan)),
        Command("authentication event fail retry <byte> action authorize vlan <vlan>",
                lambda n, vlan: put(retries=n, fail_vlan=vlan)),
        Command("no authentication event fail", lambda: put(fail_vlan=None, fail_next=False, retries=2)),
    ]
    everyone = [
        Command("show authentication sessions", lambda: sessions(d)),
        Command("show authentication sessions interface <iface>", lambda name: details(d, name)),
        Command("show authentication sessions interface <iface> details", lambda name: details(d, name)),
        Command("show dot1x", lambda: _header(d)), Command("show dot1x all", lambda: everything(d)),
        Command("show dot1x all summary", lambda: summary(d)),
        Command("show dot1x interface <iface>", lambda name: _about(_port(d, name))),
    ]
    enabled = [*everyone, Command("clear authentication sessions", clear),
               Command("clear authentication sessions interface <iface>", clear),
               Command("dot1x initialize interface <iface>", lambda name: again(name, True)),
               Command("dot1x re-authenticate interface <iface>", lambda name: again(name, False))]
    return {"user": everyone, "exec": enabled, "config": config, "if": port, "range": port}


def _port(d: "CiscoDevice", name: str) -> Port:
    found = d.interface(name)
    if not isinstance(found, Port) or not found.switched:
        raise TerminalError("Command rejected: not a switching port.")
    return found


# --- the running configuration -----------------------------------------------------------------------
def running_port(port: Port) -> "list[str]":
    a: PortAccess = port.access
    if a.is_default:
        return []
    out = []
    if a.fail_vlan:
        retry = f"retry {a.retries} " if a.retries != 2 else ""
        out.append(f"authentication event fail {retry}action authorize vlan {a.fail_vlan}")
    out += [f"authentication event {text} action authorize vlan {getattr(a, name)}" for text, name in reversed(_VLANS)
            if getattr(a, name)]
    out += [f"authentication host-mode {a.host_mode}"] if a.host_mode != "single-host" else []
    out += [f"authentication order {' '.join(a.order)}"] if a.order != ("dot1x", "mab") else []
    out += [f"authentication violation {a.violation}"] if a.violation != "shutdown" else []
    out += [f"{text} {getattr(a, name)}" for text, name, usual in _TIMERS if getattr(a, name) != usual]
    out += [text for text, name in _FLAGS if getattr(a, name)]
    return out + ([f"authentication port-control {a.control}"] if a.control != "force-authorized" else [])


# --- looking -------------------------------------------------------------------------------------------
def _all(d: "CiscoDevice") -> "list[PortSession]":
    return [s for p in d.ports for s in p.access.sessions.values()]


def _id(d: "CiscoDevice", session: PortSession) -> str:
    own = next((i.ip for i in d.stack.interfaces if i.ip), None)
    return f"{int(own or 0):08X}{session.number:08X}{int(session.began * 1000):08X}"


def _status(session: PortSession) -> str:
    return "Running" if session.state == WAITING and not session.open else \
        "Authz Success" if session.open else "Authz Failed"


def sessions(d: "CiscoDevice") -> str:
    found = _all(d)
    if not found:
        return "No sessions currently exist"
    rows = [("Interface", "MAC Address", "Method", "Domain", "Status", "Session ID")]
    rows += [(s.port.short, s.mac.cisco, s.method if s.method in ("dot1x", "mab") else "N/A", _domain(s), _status(s), _id(d, s))
             for s in found]
    return table(rows, (11, 16, 9, 9, 15, 24))


def _domain(session: PortSession) -> str:
    return "VOICE" if session.voice else "DATA" if session.open else "UNKNOWN"


def details(d: "CiscoDevice", name: str) -> str:
    port = _port(d, name)
    if not port.access.sessions:
        return "No sessions match supplied criteria."
    return "\n\n----------------------------------------\n".join(_session(d, s) for s in port.access.sessions.values())


def _session(d: "CiscoDevice", s: PortSession) -> str:
    access = s.port.access
    known = next((str(e.ip) for e in d.bridge.snooping.bindings() if e.mac == s.mac), "Unknown")
    by = {"fail": "Auth Fail Vlan", "no-response": "Guest Vlan", "dead": "Critical Auth"}.get(s.method, "Authentication Server")
    rows = [("Interface", s.port.name), ("MAC Address", s.mac.cisco), ("IP Address", known)]
    if s.user:
        rows.append(("User-Name", s.user))
    rows += [("Status", _status(s)), ("Domain", _domain(s)), ("Security Policy", "Should Secure"),
             ("Security Status", "Unsecure"), ("Oper host mode", access.host_mode), ("Oper control dir", "both")]
    if s.open:
        rows += [("Authorized By", by), ("Vlan Policy" if s.vlan else "Vlan Group", str(s.vlan or "N/A"))]
    rows += [("Session timeout", f"{access.again_every}s (local)" if access.periodic else "N/A"), ("Idle timeout", "N/A"),
             ("Common Session ID", _id(d, s)), ("Acct Session ID", f"0x{s.number:08X}"), ("Handle", f"0x{0x7B000000 + s.number:08X}")]
    words = {"right": "Authc Success", "wrong": "Authc Failed", "no answer": "Failed over", "no server": "Failed over"}
    methods = [m for m in access.order if (access.authenticator if m == "dot1x" else access.mab)]
    lines = [f"       {m:<8} {'Running' if s.method == m and s.state == WAITING else words.get(s.tried.get(m, ''), 'Not run')}"
             for m in methods]
    return "\n".join([*(f"{label:>21}:  {value}" for label, value in rows), "", "Runnable methods list:",
                      "       Method   State", *lines])


def _header(d: "CiscoDevice") -> str:
    return f"Sysauthcontrol              {'Enabled' if d.bridge.dot1x.on else 'Disabled'}\nDot1x Protocol Version            3"


def _about(port: Port) -> str:
    a = port.access
    title = f"Dot1x Info for {port.name}"
    rows = (("PAE", "AUTHENTICATOR" if a.authenticator else "NONE"), ("QuietPeriod", a.quiet), ("ServerTimeout", 0),
            ("SuppTimeout", 30), ("ReAuthMax", a.ask_again), ("MaxReq", 2), ("TxPeriod", a.ask_every))
    return "\n".join([title, "-" * 35, *(f"{label:<26}= {value}" for label, value in rows)])


def everything(d: "CiscoDevice") -> str:
    return "\n\n".join([_header(d), *(_about(p) for p in d.ports if p.switched and p.access.authenticator)])


def summary(d: "CiscoDevice") -> str:
    rows = [("Interface", "PAE", "Client", "Status"), "-" * 56]
    for p in d.ports:
        if p.switched and p.access.authenticator:
            found = [s for s in p.access.sessions.values() if s.method == "dot1x"]
            rows += [(p.short, "AUTH", s.mac.cisco, "AUTHORIZED" if s.state == PASSED else "UNAUTHORIZED") for s in found] or \
                [(p.short, "AUTH", "none", "UNAUTHORIZED")]
    return "\n".join(r if isinstance(r, str) else table([r], (16, 8, 16, 16)) for r in rows)
