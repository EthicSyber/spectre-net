"""Every exception spectre-net raises, as one single-inheritance tree.

Each class has exactly one parent, so catching a branch catches everything
below it and nothing else::

    SpectreError
    ├── ConfigurationError   you described something impossible
    ├── PacketError          bytes on the wire could not be built or read
    ├── SimulationError      the simulated clock was misused or ran away
    ├── NetworkError         a packet could not be sent
    ├── TransportError       a TCP connection failed
    ├── ServiceError         DNS, DHCP, Wi-Fi or a phone call failed
    └── TerminalError        a typed command was not understood

Every error carries a stable ``code``, a ``details`` dict and an optional
``hint``, so a front end can react to it without parsing the message.
"""
from __future__ import annotations

from typing import Any


class SpectreError(Exception):
    """Root of the tree."""

    code = "spectrenet"
    default_hint: str | None = None

    def __init__(self, message: str = "", *, hint: str | None = None, **details: Any) -> None:
        self.message = message or (type(self).__doc__ or self.code).strip().splitlines()[0]
        self.hint = hint or self.default_hint
        self.details = details
        super().__init__(self.message)

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": type(self).__name__,
            "code": self.code,
            "message": self.message,
            "hint": self.hint,
            "details": {k: str(v) for k, v in self.details.items()},
        }


# --- configuration ---------------------------------------------------------
class ConfigurationError(SpectreError):
    """The network was configured in a way that cannot work."""
    code = "config"


class AddressError(ConfigurationError):
    """An address is not usable."""
    code = "config.address"


class InvalidIPError(AddressError):
    """Not a valid IPv4 address, interface or network."""
    code = "config.address.ip"


class InvalidMacError(AddressError):
    """Not a valid MAC address."""
    code = "config.address.mac"


class AddressOverlapError(AddressError):
    """The subnet overlaps one already configured on this device."""
    code = "config.address.overlap"


class UnknownAddressError(AddressError):
    """The interface does not have this address."""
    code = "config.address.unknown"


class DeviceError(ConfigurationError):
    """A device is missing, duplicated or unattached."""
    code = "config.device"


class DuplicateDeviceError(DeviceError):
    """A device with this name already exists."""
    code = "config.device.duplicate"


class UnknownDeviceError(DeviceError):
    """No device has this name."""
    code = "config.device.unknown"


class DeviceNotAttachedError(DeviceError):
    """The device has not been added to a network."""
    code = "config.device.unattached"
    default_hint = "Call network.add(device) first."


class InterfaceError(ConfigurationError):
    """An interface cannot be used this way."""
    code = "config.interface"


class UnknownInterfaceError(InterfaceError):
    """The device has no such interface."""
    code = "config.interface.unknown"


class InterfaceInUseError(InterfaceError):
    """The interface already has a cable in it."""
    code = "config.interface.in_use"


class NoFreeInterfaceError(InterfaceError):
    """Every port on the device is already cabled."""
    code = "config.interface.none_free"


class VlanError(ConfigurationError):
    """A VLAN is invalid or missing."""
    code = "config.vlan"


class RouteError(ConfigurationError):
    """A route is invalid or missing."""
    code = "config.route"


class LinkError(ConfigurationError):
    """A cable has impossible properties or does not exist."""
    code = "config.link"


# --- packets ---------------------------------------------------------------
class PacketError(SpectreError):
    """A packet could not be built or read."""
    code = "packet"


class PacketEncodeError(PacketError):
    """A field does not fit in the packet."""
    code = "packet.encode"


class PacketDecodeError(PacketError):
    """The bytes are not a valid packet."""
    code = "packet.decode"


class TruncatedPacketError(PacketDecodeError):
    """The packet ends before its header says it should."""
    code = "packet.decode.truncated"


class ChecksumError(PacketDecodeError):
    """The checksum does not match the contents."""
    code = "packet.decode.checksum"


class MalformedPacketError(PacketDecodeError):
    """A header field has an impossible value."""
    code = "packet.decode.malformed"


# --- simulation ------------------------------------------------------------
class SimulationError(SpectreError):
    """The simulator was misused or could not continue."""
    code = "sim"


class SchedulingError(SimulationError):
    """An event was scheduled at an impossible time."""
    code = "sim.schedule"


class ReentrantRunError(SimulationError):
    """The clock was started from inside a running event."""
    code = "sim.reentrant"
    default_hint = "Use the callback form of the call inside event handlers."


class EventLimitError(SimulationError):
    """The simulation passed its event limit."""
    code = "sim.limit"
    default_hint = ("This usually means a switching loop: two paths between the same switches. "
                    "Remove or shut down one of the links.")


# --- sending ---------------------------------------------------------------
class NetworkError(SpectreError):
    """A packet could not be sent."""
    code = "net"


class NoRouteError(NetworkError):
    """Network is unreachable."""
    code = "net.no_route"


class NoSourceAddressError(NetworkError):
    """The outgoing interface has no IP address."""
    code = "net.no_source"


class InterfaceDownError(NetworkError):
    """The interface is down."""
    code = "net.interface_down"


class PortInUseError(NetworkError):
    """The UDP or TCP port is already in use."""
    code = "net.port_in_use"


class MessageTooLongError(NetworkError):
    """The message is larger than an IPv4 packet can hold."""
    code = "net.too_long"


# --- TCP -------------------------------------------------------------------
class TransportError(SpectreError):
    """A TCP connection failed."""
    code = "tcp"


class TcpRefusedError(TransportError):
    """Connection refused."""
    code = "tcp.refused"


class TcpResetError(TransportError):
    """Connection reset by peer."""
    code = "tcp.reset"


class TcpTimeoutError(TransportError):
    """Connection timed out."""
    code = "tcp.timeout"


class TcpUnreachableError(TransportError):
    """No route to host."""
    code = "tcp.unreachable"


class TcpStateError(TransportError):
    """The connection is not in a state that allows this."""
    code = "tcp.state"


# --- services --------------------------------------------------------------
class ServiceError(SpectreError):
    """A network service failed."""
    code = "service"


class TlsError(ServiceError):
    """An encrypted connection could not be set up."""
    code = "service.tls"


class CertificateError(TlsError):
    """The server could not prove that it is who it says."""
    code = "service.tls.certificate"


class DnsError(ServiceError):
    """A name could not be resolved."""
    code = "service.dns"


class DnsNotConfiguredError(DnsError):
    """No DNS server is configured."""
    code = "service.dns.unconfigured"


class NameNotFoundError(DnsError):
    """The name does not exist."""
    code = "service.dns.not_found"


class DnsTimeoutError(DnsError):
    """No DNS server answered."""
    code = "service.dns.timeout"


class DnsServerError(DnsError):
    """The DNS server reported a failure."""
    code = "service.dns.server"


class DhcpError(ServiceError):
    """An address could not be leased."""
    code = "service.dhcp"


class DhcpTimeoutError(DhcpError):
    """No DHCP server answered."""
    code = "service.dhcp.timeout"


class WirelessError(ServiceError):
    """A wireless connection could not be made."""
    code = "service.wifi"


class NetworkNotHeardError(WirelessError):
    """No network with that name is in range."""
    code = "service.wifi.not_heard"


class SignInError(WirelessError):
    """The network refused the password or login."""
    code = "service.wifi.sign_in"


class PortLoginError(ServiceError):
    """A switch port did not let a computer in (802.1X)."""
    code = "service.dot1x"


class SnmpError(ServiceError):
    """A device did not answer a monitoring question."""
    code = "service.snmp"


class ProxyError(ServiceError):
    """A proxy refused or could not fetch a page."""
    code = "service.proxy"


class FileError(ServiceError):
    """A file could not be read or written."""
    code = "service.file"


class NoFileError(FileError):
    """No such file or directory."""
    code = "service.file.missing"


class VirtualizationError(ServiceError):
    """A virtual machine, or what it needs, did not do what it should."""
    code = "service.vm"


class CloudError(ServiceError):
    """The cloud said no. ``details["name"]`` is its own name for that, such as UnauthorizedOperation."""
    code = "service.cloud"


class DeniedError(FileError):
    """Permission denied: the file belongs to somebody else."""
    code = "service.file.denied"


class StorageError(FileError):
    """Input/output error."""
    code = "service.file.io"


class VoiceError(ServiceError):
    """A phone cannot make that call."""
    code = "service.voice"


# --- terminals -------------------------------------------------------------
class TerminalError(SpectreError):
    """A command could not be run."""
    code = "terminal"


class UnknownCommandError(TerminalError):
    """The command does not exist."""
    code = "terminal.unknown"


class InvalidInputError(TerminalError):
    """Part of the command is wrong."""
    code = "terminal.invalid"


class AmbiguousCommandError(TerminalError):
    """The abbreviation matches several commands."""
    code = "terminal.ambiguous"


class IncompleteCommandError(TerminalError):
    """The command needs more words."""
    code = "terminal.incomplete"
