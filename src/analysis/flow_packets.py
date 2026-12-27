"""
Test connection and packet sequence for Test Flow (Flow Tester 2.0).

UI-free. Describes the connection the user enters and builds the packets the
simulation walks through, in both directions, with each packet's own
addresses, TCP flags, flow state and application data.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


# The 20 protocols offered by the Test Flow dialog.
PROTOCOLS = (
    "ip", "icmp", "udp", "tcp", "dns", "dhcp", "ntp", "tftp",
    "http", "http2", "tls", "ssh", "smtp", "ftp", "imap",
    "dcerpc", "smb", "krb5", "msn", "ikev2",
)

# Protocols simulated over a TCP connection.
TCP_PROTOCOLS = frozenset({
    "tcp", "http", "tls", "ssh", "smtp", "ftp", "imap",
    "dcerpc", "smb", "krb5", "msn", "http2",
})

# Protocols simulated as one UDP datagram and its reply. IKEv2 runs over
# UDP (ports 500 and 4500), so it is simulated here, not as TCP.
UDP_PROTOCOLS = frozenset({"udp", "dns", "ntp", "dhcp", "tftp", "ikev2"})

# TCP-based protocols where the server speaks first after the handshake.
SERVER_FIRST_PROTOCOLS = frozenset({"smtp", "ftp", "imap", "ssh"})

# Protocols whose application-layer keywords are not modeled.
NOT_MODELED_PROTOCOLS = frozenset({
    "ssh", "smtp", "ftp", "imap", "dcerpc", "smb", "krb5", "msn",
    "ikev2", "http2", "ntp", "dhcp", "tftp",
})

# IP protocol number used for the "ip" test (an IP protocol other than
# TCP, UDP or ICMP).
OTHER_IP_PROTOCOL = 253

HTTP_METHODS = ("GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT")

DEFAULT_NONE = "none"
DEFAULT_DROP_ESTABLISHED_APP = "aws:drop_established_app_layer_to_server"

# Buffers whose value is a fingerprint. The simulation has no real
# fingerprint, so these buffers are present (the hello carries them) but
# hold no bytes; the matcher handles them separately.
HASH_BUFFERS = ("ja3.hash", "ja3s.hash", "ja4.hash")


@dataclass
class TestConnection:
    """The connection the user describes. Source = the side that opens it."""
    __test__ = False  # not a pytest test class

    src_ip: str
    src_port: Optional[int]
    dst_ip: str
    dst_port: Optional[int]
    protocol: str
    app_value: str = ""
    http_method: str = "GET"
    default_action: str = DEFAULT_NONE


@dataclass
class Packet:
    """One simulated packet of the connection."""
    index: int
    label: str
    to_server: bool
    src_ip: str
    src_port: Optional[int]
    dst_ip: str
    dst_port: Optional[int]
    transport: int
    tcp_flags: str = ""
    icmp_type: Optional[int] = None
    icmp_code: Optional[int] = None
    established: bool = False
    first_in_direction: bool = False
    count_in_direction: int = 1
    app_proto: Optional[str] = None
    buffers: Dict[str, bytes] = field(default_factory=dict)
    ssl_state: Optional[str] = None
    has_payload: bool = False
    first_payload_in_direction: bool = False
    pkts_to_server: int = 0
    pkts_to_client: int = 0

    @property
    def short_label(self) -> str:
        """The label without its parenthesized detail ("ClientHello")."""
        return self.label.split(" (")[0]


def is_ip_literal(value: str) -> bool:
    """True when ``value`` is an IPv4 or IPv6 address (brackets allowed)."""
    text = (value or "").strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def parse_app_value(protocol: str, value: str) -> Tuple[str, str, bool]:
    """Split the URL/Domain (or Query Name) field.

    Returns ``(host, path, is_ip)``. For http and tls a URL is split into host
    and path (default path ``/``); a scheme is ignored. For dns the value is
    the query name (a trailing dot is removed) and the path is empty.
    ``is_ip`` is True when the host is an IP literal, which means no SNI for
    TLS and Host = that IP for HTTP.
    """
    text = (value or "").strip()
    proto = (protocol or "").lower()
    if proto == "dns":
        name = text.rstrip(".")
        return name, "", is_ip_literal(name)
    lowered = text.lower()
    for scheme in ("http://", "https://"):
        if lowered.startswith(scheme):
            text = text[len(scheme):]
            break
    if "/" in text:
        host, rest = text.split("/", 1)
        path = "/" + rest
    else:
        host, path = text, "/"
    return host, path, is_ip_literal(host)


def build_packet_sequence(conn: TestConnection) -> List[Packet]:
    """Build the packets of ``conn`` in order (design section 1)."""
    proto = (conn.protocol or "tcp").lower()
    if proto == "https":
        proto = "tls"
    builder = _SequenceBuilder(conn)

    if proto in TCP_PROTOCOLS:
        builder.add("SYN", True, 6, tcp_flags="S")
        builder.add("SYN-ACK", False, 6, tcp_flags="SA")
        builder.add("ACK", True, 6, tcp_flags="A")
        if proto == "tls":
            host, _path, is_ip = parse_app_value("tls", conn.app_value)
            buffers = {"ja3.hash": b"", "ja4.hash": b""}
            if host and not is_ip:
                buffers["tls.sni"] = host.encode("utf-8", "replace")
                label = "ClientHello (SNI %s)" % host
            else:
                label = "ClientHello (no SNI)"
            builder.add(label, True, 6, tcp_flags="PA", established=True, app_proto="tls",
                        buffers=buffers, ssl_state="client_hello", has_payload=True)
            builder.add("ServerHello", False, 6, tcp_flags="PA", established=True,
                        app_proto="tls", buffers={"ja3s.hash": b""},
                        ssl_state="server_hello", has_payload=True)
            builder.add("Application data", True, 6, tcp_flags="PA", established=True,
                        app_proto="tls", has_payload=True)
        elif proto == "http":
            host, path, _is_ip = parse_app_value("http", conn.app_value)
            method = (conn.http_method or "GET").upper()
            request = "%s %s HTTP/1.1\r\nHost: %s\r\n\r\n" % (method, path, host)
            builder.add("%s %s (Host %s)" % (method, path, host), True, 6, tcp_flags="PA",
                        established=True, app_proto="http",
                        buffers={
                            "http.method": method.encode("utf-8", "replace"),
                            "http.host": host.encode("utf-8", "replace"),
                            "http.uri": path.encode("utf-8", "replace"),
                            "payload": request.encode("utf-8", "replace"),
                        },
                        has_payload=True)
            builder.add("HTTP response", False, 6, tcp_flags="PA", established=True,
                        app_proto="http", buffers={"payload": b"HTTP/1.1 200 OK\r\n"},
                        has_payload=True)
            builder.add("Next data", True, 6, tcp_flags="PA", established=True,
                        app_proto="http", has_payload=True)
        elif proto in SERVER_FIRST_PROTOCOLS:
            builder.add("Server greeting", False, 6, tcp_flags="PA", established=True,
                        app_proto=proto, has_payload=True)
            builder.add("Client command", True, 6, tcp_flags="PA", established=True,
                        app_proto=proto, has_payload=True)
            builder.add("Server response", False, 6, tcp_flags="PA", established=True,
                        app_proto=proto, has_payload=True)
        else:
            app = None if proto == "tcp" else proto
            builder.add("Data", True, 6, tcp_flags="PA", established=True,
                        app_proto=app, has_payload=True)
            builder.add("Data", False, 6, tcp_flags="PA", established=True,
                        app_proto=app, has_payload=True)
            builder.add("Data", True, 6, tcp_flags="PA", established=True,
                        app_proto=app, has_payload=True)
    elif proto == "dns":
        name, _path, _is_ip = parse_app_value("dns", conn.app_value)
        builder.add("Query (%s)" % name if name else "Query", True, 17, app_proto="dns",
                    buffers={"dns.query": name.encode("utf-8", "replace")}, has_payload=True)
        builder.add("Response", False, 17, established=True, app_proto="dns",
                    has_payload=True)
    elif proto in UDP_PROTOCOLS:
        app = None if proto == "udp" else proto
        builder.add("Datagram", True, 17, app_proto=app, has_payload=True)
        builder.add("Reply", False, 17, established=True, app_proto=app, has_payload=True)
    elif proto == "icmp":
        builder.add("Echo request", True, 1, icmp_type=8, icmp_code=0)
        builder.add("Echo reply", False, 1, icmp_type=0, icmp_code=0, established=True)
    else:  # "ip"
        builder.add("Packet", True, OTHER_IP_PROTOCOL)
        builder.add("Packet", False, OTHER_IP_PROTOCOL, established=True)
    return builder.packets


class _SequenceBuilder:
    """Adds packets with their orientation and per-direction counts."""

    def __init__(self, conn: TestConnection):
        self.conn = conn
        self.packets = []  # type: List[Packet]
        self.counts = {True: 0, False: 0}
        self.payload_seen = {True: False, False: False}

    def add(self, label, to_server, transport, tcp_flags="", icmp_type=None, icmp_code=None,
            established=False, app_proto=None, buffers=None, ssl_state=None,
            has_payload=False):
        conn = self.conn
        if transport in (6, 17):
            client_port, server_port = conn.src_port, conn.dst_port
        else:
            client_port, server_port = None, None
        if to_server:
            src_ip, src_port, dst_ip, dst_port = conn.src_ip, client_port, conn.dst_ip, server_port
        else:
            src_ip, src_port, dst_ip, dst_port = conn.dst_ip, server_port, conn.src_ip, client_port
        self.counts[to_server] += 1
        first_payload = bool(has_payload and not self.payload_seen[to_server])
        if has_payload:
            self.payload_seen[to_server] = True
        packet = Packet(
            index=len(self.packets) + 1,
            label=label,
            to_server=to_server,
            src_ip=src_ip, src_port=src_port, dst_ip=dst_ip, dst_port=dst_port,
            transport=transport,
            tcp_flags=tcp_flags,
            icmp_type=icmp_type,
            icmp_code=icmp_code,
            established=established,
            first_in_direction=self.counts[to_server] == 1,
            count_in_direction=self.counts[to_server],
            app_proto=app_proto,
            buffers=dict(buffers or {}),
            ssl_state=ssl_state,
            has_payload=has_payload,
            first_payload_in_direction=first_payload,
            pkts_to_server=self.counts[True],
            pkts_to_client=self.counts[False],
        )
        self.packets.append(packet)
        return packet
