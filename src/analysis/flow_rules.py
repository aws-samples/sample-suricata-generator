"""
Rule reader for Test Flow (Flow Tester 2.0).

UI-free. Parses each rule's options once into keywords and values, and
matches the compiled rule against one simulated packet. A rule with a
condition Test Flow can't decide offline is "unevaluable": the rest of it is
still matched, and the engine treats it as not matching. A rule AWS Network
Firewall would not deploy (or skips at runtime) is "not loaded".
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Set, Tuple

from src.core.aws_rule_constraints import is_reject_allowed, is_syn_only_without_direction
from src.core.rule_options import split_option_statements


# ---------------------------------------------------------------------------
# Keyword sets
# ---------------------------------------------------------------------------

# Keywords that don't affect matching (Requirement 4.12).
IGNORED_KEYWORDS = frozenset({
    "msg", "sid", "rev", "gid", "classtype", "priority", "metadata",
    "reference", "target", "alert", "noalert",
})

# Sticky buffers Test Flow models. http.uri.raw is read as http.uri.
BUFFER_KEYWORDS = {
    "tls.sni": "tls.sni",
    "http.host": "http.host",
    "http.uri": "http.uri",
    "http.uri.raw": "http.uri",
    "http.method": "http.method",
    "dns.query": "dns.query",
    "ja3.hash": "ja3.hash",
    "ja3s.hash": "ja3s.hash",
    "ja4.hash": "ja4.hash",
}

HASH_BUFFERS = frozenset({"ja3.hash", "ja3s.hash", "ja4.hash"})

CONTENT_FLAG_MODIFIERS = frozenset({"nocase", "startswith", "endswith", "fast_pattern"})
CONTENT_VALUE_MODIFIERS = frozenset({"depth", "offset", "distance", "within"})

# Unevaluable keywords whose data only some packets carry: the rule is
# recorded as "not evaluated" only on packets that carry one of these buffers.
KEYWORD_NEEDS = {
    "aws_domain_category": ("tls.sni", "http.host"),
    "aws_url_category": ("http.uri",),
}

IP_PROTO_NAMES = {
    "icmp": 1, "igmp": 2, "ipip": 4, "tcp": 6, "egp": 8, "udp": 17, "ipv6": 41,
    "gre": 47, "esp": 50, "ah": 51, "ipv6-icmp": 58, "icmpv6": 58, "ospf": 89,
    "pim": 103, "vrrp": 112, "sctp": 132,
}

SSL_STATES = frozenset({"client_hello", "server_hello", "client_keyx", "server_keyx", "unknown"})
SIMULATED_SSL_STATES = frozenset({"client_hello", "server_hello"})

TCP_FLAG_LETTERS = {"F": "F", "S": "S", "R": "R", "P": "P", "A": "A", "U": "U",
                    "C": "C", "E": "E", "1": "C", "2": "E", "0": "0"}

# Not-loaded reasons (warning texts).
NOT_LOADED_SYN_ONLY = ("AWS Network Firewall rejects flags:S to specific destination ports "
                       "without a flow direction.")
NOT_LOADED_BOTH_DIRECTIONS = ("AWS Network Firewall skips a rule that has both to_server "
                              "and to_client.")

READ_ERROR_PREFIX = "could not read: "
REASON_FINGERPRINT = "the real JA3/JA4 fingerprint"
REASON_PAYLOAD = "the real packet payload"


class RuleReadError(Exception):
    """A rule option Test Flow can't parse."""


class Unevaluable(object):
    """Match result for a rule Test Flow can't decide. Falsy."""

    __slots__ = ("reason",)

    def __init__(self, reason: str):
        self.reason = reason

    def __bool__(self):
        return False

    __nonzero__ = __bool__

    def __repr__(self):
        return "Unevaluable(%r)" % self.reason


# ---------------------------------------------------------------------------
# Variables
# ---------------------------------------------------------------------------

def variable_definitions(variables) -> Dict[str, str]:
    """Normalize the app's variables (string or {"definition": ...}) to strings."""
    out = {}
    for name, data in (variables or {}).items():
        if isinstance(data, dict):
            value = data.get("definition", "") or ""
        else:
            value = data or ""
        out[name] = str(value).strip()
    return out


class VariableMap(object):
    """Resolves $ variables. $EXTERNAL_NET defaults to !$HOME_NET."""

    MAX_DEPTH = 12

    def __init__(self, variables):
        self.defs = variable_definitions(variables)

    def definition(self, name: str) -> Optional[str]:
        value = self.defs.get(name, "")
        return value if value else None

    def address(self, name, reasons, depth):
        if depth > self.MAX_DEPTH:
            raise RuleReadError("variable %s refers to itself" % name)
        value = self.definition(name)
        if value is None and name == "$EXTERNAL_NET":
            home = self.address("$HOME_NET", reasons, depth + 1)
            return ("not", home)
        if value is None:
            _add_reason(reasons, "a value for %s" % name)
            return ("unknown",)
        return parse_address(value, self, reasons, depth + 1)

    def port(self, name, reasons, depth):
        if depth > self.MAX_DEPTH:
            raise RuleReadError("variable %s refers to itself" % name)
        value = self.definition(name)
        if value is None:
            _add_reason(reasons, "a value for %s" % name)
            return ("unknown",)
        return parse_port(value, self, reasons, depth + 1)

    def home_net(self):
        """(node, definition) for $HOME_NET, or (None, None) when it has no value."""
        value = self.definition("$HOME_NET")
        if value is None:
            return None, None
        reasons = []  # type: List[str]
        try:
            node = parse_address(value, self, reasons, 1)
        except (RuleReadError, ValueError):
            return None, None
        if reasons:
            return None, None
        return node, value


def _add_reason(reasons, reason):
    if reason not in reasons:
        reasons.append(reason)


def _split_top_level(inner: str) -> List[str]:
    parts, depth, current = [], 0, []
    for ch in inner:
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(current))
            current = []
        else:
            current.append(ch)
    parts.append("".join(current))
    return [p.strip() for p in parts if p.strip()]


# ---------------------------------------------------------------------------
# Addresses and ports
# ---------------------------------------------------------------------------

ANY = ("any",)


def parse_address(text, variables, reasons, depth=0):
    """Parse an address spec into a small tree."""
    t = (text or "").strip()
    if not t:
        raise RuleReadError("empty address")
    if t.startswith("!"):
        return ("not", parse_address(t[1:], variables, reasons, depth))
    if t.startswith("["):
        if not t.endswith("]"):
            raise RuleReadError("unbalanced brackets in %s" % t)
        return ("group", [parse_address(p, variables, reasons, depth)
                          for p in _split_top_level(t[1:-1])])
    if t.lower() == "any":
        return ANY
    if t.startswith("$"):
        return variables.address(t, reasons, depth)
    if t.startswith("@"):
        _add_reason(reasons, "the IP set reference %s" % t)
        return ("unknown",)
    if "-" in t and "/" not in t:
        lo, hi = t.split("-", 1)
        return ("range", ipaddress.ip_address(lo.strip()), ipaddress.ip_address(hi.strip()))
    return ("net", ipaddress.ip_network(t, strict=False))


def match_address(node, ip) -> Optional[bool]:
    """True / False, or None when an unknown part decides it."""
    kind = node[0]
    if kind == "any":
        return True
    if kind == "unknown":
        return None
    if kind == "net":
        return ip.version == node[1].version and ip in node[1]
    if kind == "range":
        if ip.version != node[1].version:
            return False
        return node[1] <= ip <= node[2]
    if kind == "not":
        inner = match_address(node[1], ip)
        return None if inner is None else not inner
    if kind == "group":
        return _match_group(node[1], lambda child: match_address(child, ip))
    return False


def _match_group(children, matcher) -> Optional[bool]:
    positives = [c for c in children if c[0] != "not"]
    negatives = [c[1] for c in children if c[0] == "not"]
    pos_result = True  # type: Optional[bool]
    if positives:
        results = [matcher(c) for c in positives]
        if True in results:
            pos_result = True
        elif None in results:
            pos_result = None
        else:
            pos_result = False
    neg_results = [matcher(c) for c in negatives]
    if pos_result is False or True in neg_results:
        return False
    if pos_result is None or None in neg_results:
        return None
    return True


def parse_port(text, variables, reasons, depth=0):
    """Parse a port spec into a small tree."""
    t = (text or "").strip()
    if not t:
        raise RuleReadError("empty port")
    if t.startswith("!"):
        return ("not", parse_port(t[1:], variables, reasons, depth))
    if t.startswith("["):
        if not t.endswith("]"):
            raise RuleReadError("unbalanced brackets in %s" % t)
        return ("group", [parse_port(p, variables, reasons, depth)
                          for p in _split_top_level(t[1:-1])])
    if t.lower() == "any":
        return ANY
    if t.startswith("$"):
        return variables.port(t, reasons, depth)
    if ":" in t:
        lo, hi = t.split(":", 1)
        lo_n = int(lo) if lo.strip() else 0
        hi_n = int(hi) if hi.strip() else 65535
        return ("range", lo_n, hi_n)
    value = int(t)
    return ("range", value, value)


def match_port(node, port) -> Optional[bool]:
    kind = node[0]
    if kind == "any":
        return True
    if kind == "unknown":
        return None
    if port is None:
        return False
    if kind == "range":
        return node[1] <= port <= node[2]
    if kind == "not":
        inner = match_port(node[1], port)
        return None if inner is None else not inner
    if kind == "group":
        return _match_group(node[1], lambda child: match_port(child, port))
    return False


# ---------------------------------------------------------------------------
# Content and buffers
# ---------------------------------------------------------------------------

def decode_content(value: str) -> Tuple[bool, bytes]:
    """Decode a content value (``"a|41 42|b"``, ``!"x"``) to (negated, bytes)."""
    v = (value or "").strip()
    negated = v.startswith("!")
    if negated:
        v = v[1:].strip()
    if len(v) < 2 or not (v.startswith('"') and v.endswith('"')):
        raise RuleReadError("content value must be quoted")
    body = v[1:-1]
    out = bytearray()
    in_hex = False
    hex_digits = []  # type: List[str]
    i = 0
    while i < len(body):
        ch = body[i]
        if in_hex:
            if ch == "|":
                digits = "".join(hex_digits).replace(" ", "")
                try:
                    out += bytes.fromhex(digits)
                except ValueError:
                    raise RuleReadError("bad hex in content")
                in_hex = False
                hex_digits = []
            else:
                hex_digits.append(ch)
        elif ch == "\\" and i + 1 < len(body):
            out += body[i + 1].encode("utf-8")
            i += 2
            continue
        elif ch == "|":
            in_hex = True
        else:
            out += ch.encode("utf-8")
        i += 1
    if in_hex:
        raise RuleReadError("unclosed hex in content")
    return negated, bytes(out)


@dataclass
class ContentSpec:
    pattern: bytes
    negated: bool = False
    nocase: bool = False
    startswith: bool = False
    endswith: bool = False
    depth: Optional[int] = None
    offset: Optional[int] = None
    distance: Optional[int] = None
    within: Optional[int] = None

    @property
    def relative(self) -> bool:
        return self.distance is not None or self.within is not None


@dataclass
class PcreSpec:
    regex: object
    negated: bool = False


@dataclass
class BufferSpec:
    name: str
    contents: List[ContentSpec] = field(default_factory=list)
    pcres: List[PcreSpec] = field(default_factory=list)
    dotprefix: bool = False
    bsize: Optional[Tuple[str, int, int]] = None
    any_hello: bool = False      # hash buffer that matches any hello
    unevaluable: bool = False    # hash value Test Flow can't check
    ja4_sni: List[Tuple[bool, bytes]] = field(default_factory=list)  # (negated, b"d"|b"i") checks


def _candidates(data, c, prev_end):
    """Start positions where content ``c`` fits its position constraints."""
    pat = c.pattern
    length = len(pat)
    if c.relative and prev_end is not None:
        start = prev_end + (c.distance or 0)
        limit = start + c.within if c.within is not None else len(data)
    else:
        start = c.offset or 0
        limit = start + c.depth if c.depth is not None else len(data)
    if c.startswith:
        start, limit = 0, length
    start = max(start, 0)
    limit = min(limit, len(data))
    found = []
    pos = data.find(pat, start)
    while pos != -1 and pos + length <= limit:
        if not c.endswith or pos + length == len(data):
            found.append(pos)
        pos = data.find(pat, pos + 1)
    return found


def match_contents(data: bytes, contents: List[ContentSpec], index: int = 0,
                   prev_end: Optional[int] = None) -> bool:
    """Suricata-style content list matching with relative positions."""
    if index == len(contents):
        return True
    c = contents[index]
    if c.nocase:
        hay = data.lower()
        c = ContentSpec(c.pattern.lower(), c.negated, c.nocase, c.startswith, c.endswith,
                        c.depth, c.offset, c.distance, c.within)
    else:
        hay = data
    positions = _candidates(hay, c, prev_end)
    if c.negated:
        if positions:
            return False
        return match_contents(data, contents, index + 1, prev_end)
    for pos in positions:
        if match_contents(data, contents, index + 1, pos + len(c.pattern)):
            return True
    return False


def _parse_bsize(value: str) -> Tuple[str, int, int]:
    v = value.replace(" ", "")
    m = re.match(r"^(\d+)<>(\d+)$", v)
    if m:
        return ("range", int(m.group(1)), int(m.group(2)))
    m = re.match(r"^(<=|>=|<|>|=)?(\d+)$", v)
    if m:
        return (m.group(1) or "=", int(m.group(2)), 0)
    raise RuleReadError("bad bsize value %s" % value)


def _check_size(spec: Tuple[str, int, int], size: int) -> bool:
    op, a, b = spec
    if op == "range":
        return a < size < b
    return _compare(op, size, a)


def _compare(op: str, left: int, right: int) -> bool:
    if op in ("=", ""):
        return left == right
    if op == "<":
        return left < right
    if op == ">":
        return left > right
    if op == "<=":
        return left <= right
    if op == ">=":
        return left >= right
    return False


def _parse_pcre(value: str, reasons: List[str]) -> Optional[PcreSpec]:
    v = value.strip()
    negated = v.startswith("!")
    if negated:
        v = v[1:].strip()
    if len(v) < 2 or not (v.startswith('"') and v.endswith('"')):
        raise RuleReadError("pcre value must be quoted")
    body = v[1:-1]
    if not body.startswith("/") or body.rfind("/") == 0:
        raise RuleReadError("pcre must look like /pattern/flags")
    end = body.rfind("/")
    pattern, flags = body[1:end], body[end + 1:]
    re_flags = 0
    for flag in flags:
        if flag == "i":
            re_flags |= re.IGNORECASE
        elif flag == "s":
            re_flags |= re.DOTALL
        elif flag == "m":
            re_flags |= re.MULTILINE
        elif flag == "x":
            re_flags |= re.VERBOSE
        else:
            _add_reason(reasons, "the pcre flag %s" % flag)
            return None
    try:
        regex = re.compile(pattern, re_flags)
    except (re.error, OverflowError, RecursionError):
        _add_reason(reasons, "a pcre pattern Python can compile")
        return None
    return PcreSpec(regex, negated)


# ---------------------------------------------------------------------------
# Other keywords
# ---------------------------------------------------------------------------

def _parse_number_test(value: str) -> Tuple[str, int, int]:
    v = value.replace(" ", "")
    m = re.match(r"^(\d+)<>(\d+)$", v)
    if m:
        return ("range", int(m.group(1)), int(m.group(2)))
    m = re.match(r"^(\d+)-(\d+)$", v)
    if m:
        return ("incl", int(m.group(1)), int(m.group(2)))
    m = re.match(r"^(<=|>=|<|>)?(\d+)$", v)
    if m:
        return (m.group(1) or "=", int(m.group(2)), 0)
    raise RuleReadError("bad numeric value %s" % value)


def _number_test(spec: Tuple[str, int, int], value: Optional[int]) -> bool:
    if value is None:
        return False
    op, a, b = spec
    if op == "range":
        return a < value < b
    if op == "incl":
        return a <= value <= b
    return _compare(op, value, a)


def _parse_flags(value: str) -> Tuple[str, Set[str], Set[str]]:
    parts = value.split(",", 1)
    test, mask = parts[0], parts[1] if len(parts) > 1 else ""
    modifier = ""
    letters = set()
    for ch in test.strip():
        if ch in "+*!":
            modifier = ch
        elif ch.upper() in TCP_FLAG_LETTERS:
            letters.add(TCP_FLAG_LETTERS[ch.upper()])
        elif ch.isspace():
            continue
        else:
            raise RuleReadError("unknown TCP flag %s" % ch)
    ignored = set()
    for ch in mask.strip():
        if ch.upper() in TCP_FLAG_LETTERS:
            ignored.add(TCP_FLAG_LETTERS[ch.upper()])
        elif not ch.isspace():
            raise RuleReadError("unknown TCP flag %s" % ch)
    if not letters:
        raise RuleReadError("flags without a flag")
    return modifier, letters, ignored


def _flags_match(spec, packet) -> bool:
    if packet.transport != 6:
        return False
    modifier, letters, ignored = spec
    pkt = set(packet.tcp_flags) - ignored
    want = letters - {"0"}
    if "0" in letters and not want:
        return not pkt if modifier != "!" else bool(pkt)
    if modifier == "+":
        return want <= pkt
    if modifier == "*":
        return bool(want & pkt)
    if modifier == "!":
        return not want <= pkt
    return pkt == want


def _parse_ip_proto(value: str) -> Tuple[bool, str, int]:
    v = value.strip()
    negated = v.startswith("!")
    if negated:
        v = v[1:].strip()
    op = "="
    m = re.match(r"^(<|>)\s*(.+)$", v)
    if m:
        op, v = m.group(1), m.group(2).strip()
    if v.isdigit():
        number = int(v)
    elif v.lower() in IP_PROTO_NAMES:
        number = IP_PROTO_NAMES[v.lower()]
    else:
        raise RuleReadError("unknown ip_proto %s" % value)
    return negated, op, number


def _parse_flowbits(value: str):
    parts = [p.strip() for p in value.split(",", 1)]
    command = parts[0].lower()
    names_text = parts[1] if len(parts) > 1 else ""
    if command == "noalert":
        return command, [], "or"
    if command not in ("set", "unset", "toggle", "isset", "isnotset"):
        raise RuleReadError("unknown flowbits command %s" % command)
    op = "and" if "&" in names_text else "or"
    names = [n.strip() for n in re.split(r"[|&]", names_text) if n.strip()]
    if not names:
        raise RuleReadError("flowbits without a name")
    return command, names, op


# ---------------------------------------------------------------------------
# Rule type
# ---------------------------------------------------------------------------

def _statements(rule) -> List[Tuple[str, str]]:
    pairs = []
    for statement in split_option_statements(getattr(rule, "content", "") or ""):
        if ":" in statement:
            keyword, value = statement.split(":", 1)
        else:
            keyword, value = statement, ""
        pairs.append((keyword.strip().lower(), value.strip()))
    return pairs


def nfw_rule_type(analyzer, rule) -> str:
    """The rule's SIG type on AWS Network Firewall (the shared classifier)."""
    return analyzer.get_detailed_suricata_rule_type(rule)


# When a rule type is checked, and how far its action reaches (design §3).
# "every"/"packet" (SIG_TYPE_PKT) is a packet rule per the shared classifier.
_TYPE_BEHAVIOR = {
    "SIG_TYPE_IPONLY": ("first_in_direction", "flow"),
    "SIG_TYPE_LIKE_IPONLY": ("every", "flow"),
    "SIG_TYPE_PDONLY": ("first_data", "flow"),
    "SIG_TYPE_APPLAYER": ("app", "flow"),
    "SIG_TYPE_APP_TX": ("app", "flow"),
    "SIG_TYPE_PKT_STREAM": ("payload", "flow"),
    "SIG_TYPE_STREAM": ("payload", "flow"),
    "SIG_TYPE_PKT": ("every", "packet"),
    "SIG_TYPE_DEONLY": ("never", "packet"),
}


def type_behavior(rule_type: str) -> Tuple[str, str]:
    """Return (checked_on, scope) for a detailed rule type."""
    return _TYPE_BEHAVIOR.get(rule_type, ("every", "packet"))


_TYPE_LABELS = {
    "SIG_TYPE_DEONLY": "DEONLY", "SIG_TYPE_IPONLY": "IPONLY",
    "SIG_TYPE_LIKE_IPONLY": "LIKE_IPONLY", "SIG_TYPE_PDONLY": "PDONLY",
    "SIG_TYPE_PKT": "PKT", "SIG_TYPE_PKT_STREAM": "PKT_STREAM",
    "SIG_TYPE_STREAM": "STREAM", "SIG_TYPE_APPLAYER": "APPLAYER",
    "SIG_TYPE_APP_TX": "APP_TX",
}


def type_label(rule_type: str) -> str:
    return _TYPE_LABELS.get(rule_type, "(unset)")


# ---------------------------------------------------------------------------
# Compiled rule
# ---------------------------------------------------------------------------

@dataclass
class CompiledRule:
    line: int
    rule: object
    sid: str
    action: str
    protocol: str
    rule_type: str = "SIG_TYPE_NOT_SET"
    checked_on: str = "every"
    scope: str = "packet"
    not_loaded: Optional[str] = None
    read_error: Optional[str] = None
    reasons: List[str] = field(default_factory=list)
    needs: Tuple[str, ...] = ()
    bidirectional: bool = False
    src: tuple = ANY
    src_port: tuple = ANY
    dst: tuple = ANY
    dst_port: tuple = ANY
    flow_dir: Optional[str] = None          # "to_server" | "to_client"
    flow_established: Optional[bool] = None
    flowbits_conditions: List[Tuple[str, List[str], str]] = field(default_factory=list)
    flowbits_effects: List[Tuple[str, List[str]]] = field(default_factory=list)
    flags: List[tuple] = field(default_factory=list)
    itypes: List[tuple] = field(default_factory=list)
    icodes: List[tuple] = field(default_factory=list)
    ip_protos: List[tuple] = field(default_factory=list)
    app_layer: List[Tuple[bool, str]] = field(default_factory=list)
    ssl_states: List[List[Tuple[bool, str]]] = field(default_factory=list)
    flow_pkts: List[Tuple[str, Tuple[str, int, int]]] = field(default_factory=list)
    buffers: List[BufferSpec] = field(default_factory=list)

    @property
    def unevaluable_reason(self) -> Optional[str]:
        if self.read_error:
            return self.read_error
        return self.reasons[0] if self.reasons else None

    @property
    def details(self) -> str:
        rule = self.rule
        text = "%s %s %s %s %s" % (rule.src_net, rule.src_port, rule.direction,
                                   rule.dst_net, rule.dst_port)
        if getattr(rule, "content", ""):
            content = rule.content
            if len(content) > 80:
                content = content[:80] + "..."
            text += " (%s)" % content
        return text

    # -- when the rule is looked at -------------------------------------
    def checked_on_packet(self, packet) -> bool:
        kind = self.checked_on
        if kind == "first_in_direction":
            return packet.first_in_direction
        if kind == "every":
            return True
        if kind == "first_data":
            return packet.first_payload_in_direction
        if kind == "app":
            return packet.app_proto is not None
        if kind == "payload":
            return packet.has_payload
        return False

    # -- matching ---------------------------------------------------------
    def match(self, packet, flowbits: Set[str]):
        """True, False, or Unevaluable(reason) for one packet."""
        if not _protocol_matches(self.protocol, packet):
            return False
        if self.read_error:
            return Unevaluable(self.read_error)
        if not self._header_matches(packet):
            return False
        if not self._keywords_match(packet, flowbits):
            return False
        packet_reason = None
        for spec in self.buffers:
            result = _buffer_matches(spec, packet)
            if result is False:
                return False
            if isinstance(result, Unevaluable) and packet_reason is None:
                packet_reason = result.reason
        if self.needs and not any(name in packet.buffers for name in self.needs):
            return False
        if self.reasons:
            return Unevaluable(self.reasons[0])
        if packet_reason:
            return Unevaluable(packet_reason)
        return True

    def _header_matches(self, packet) -> bool:
        src_ip = ipaddress.ip_address(packet.src_ip)
        dst_ip = ipaddress.ip_address(packet.dst_ip)

        def oriented(a_ip, a_port, b_ip, b_port):
            for result in (match_address(self.src, a_ip), match_port(self.src_port, a_port),
                           match_address(self.dst, b_ip), match_port(self.dst_port, b_port)):
                if result is False:
                    return False
            return True

        if oriented(src_ip, packet.src_port, dst_ip, packet.dst_port):
            return True
        if self.bidirectional:
            return oriented(dst_ip, packet.dst_port, src_ip, packet.src_port)
        return False

    def _keywords_match(self, packet, flowbits) -> bool:
        if self.flow_dir == "to_server" and not packet.to_server:
            return False
        if self.flow_dir == "to_client" and packet.to_server:
            return False
        if self.flow_established is True and not packet.established:
            return False
        if self.flow_established is False and packet.established:
            return False
        for spec in self.flags:
            if not _flags_match(spec, packet):
                return False
        for spec in self.itypes:
            if packet.transport != 1 or not _number_test(spec, packet.icmp_type):
                return False
        for spec in self.icodes:
            if packet.transport != 1 or not _number_test(spec, packet.icmp_code):
                return False
        for negated, op, number in self.ip_protos:
            result = _compare(op, packet.transport, number)
            if result == negated:
                return False
        for negated, name in self.app_layer:
            if name == "failed":
                result = bool(packet.has_payload and packet.app_proto is None)
            else:
                result = packet.app_proto == name
            if result == negated:
                return False
        for alternatives in self.ssl_states:
            if packet.app_proto != "tls":
                return False
            ok = False
            for negated, state in alternatives:
                hit = packet.ssl_state == state
                if hit != negated:
                    ok = True
            if not ok:
                return False
        for direction, spec in self.flow_pkts:
            if direction == "toserver":
                count = packet.pkts_to_server
            elif direction == "toclient":
                count = packet.pkts_to_client
            else:
                count = packet.pkts_to_server + packet.pkts_to_client
            if not _number_test(spec, count):
                return False
        for command, names, op in self.flowbits_conditions:
            if command == "isset":
                states = [n in flowbits for n in names]
            else:  # isnotset
                states = [n not in flowbits for n in names]
            if op == "and" and not all(states):
                return False
            if op == "or" and not any(states):
                return False
        return True

    def apply_flowbits(self, flowbits: Set[str]) -> List[str]:
        """Apply set/unset/toggle; return descriptions such as 'set blocked'."""
        done = []
        for command, names in self.flowbits_effects:
            for name in names:
                if command == "set":
                    flowbits.add(name)
                elif command == "unset":
                    flowbits.discard(name)
                elif command == "toggle":
                    if name in flowbits:
                        flowbits.discard(name)
                    else:
                        flowbits.add(name)
                done.append("%s %s" % (command, name))
        return done


def _protocol_matches(rule_protocol: str, packet) -> bool:
    proto = (rule_protocol or "").lower()
    if proto == "https":
        proto = "tls"
    if proto == "ip":
        return True
    if proto == "tcp":
        return packet.transport == 6
    if proto == "udp":
        return packet.transport == 17
    if proto == "icmp":
        return packet.transport == 1
    return packet.app_proto is not None and packet.app_proto == proto


def _buffer_matches(spec: BufferSpec, packet):
    if spec.name == "payload":
        if not packet.has_payload:
            return False
        if "payload" not in packet.buffers:
            return Unevaluable(REASON_PAYLOAD)
    elif spec.name not in packet.buffers:
        return False
    if spec.name in HASH_BUFFERS:
        # any_hello, or unevaluable (the rule carries the reason); JA4's fourth character
        # is "d" with an SNI and "i" without one
        sni_char = b"d" if "tls.sni" in packet.buffers else b"i"
        for negated, char in spec.ja4_sni:
            if (char == sni_char) == negated:
                return False
        return True
    data = packet.buffers[spec.name]
    if spec.bsize is not None and not _check_size(spec.bsize, len(data)):
        return False
    if spec.dotprefix:
        data = b"." + data
    if not match_contents(data, spec.contents):
        return False
    if spec.pcres:
        text = data.decode("latin-1")
        for pcre in spec.pcres:
            found = pcre.regex.search(text) is not None
            if found == pcre.negated:
                return False
    return True


# ---------------------------------------------------------------------------
# Compiling
# ---------------------------------------------------------------------------

def _not_loaded_reason(rule, statements) -> Optional[str]:
    if not is_reject_allowed(rule.action, rule.protocol):
        return "AWS Network Firewall rejects reject on %s rules." % (rule.protocol or "").lower()
    if is_syn_only_without_direction(rule):
        return NOT_LOADED_SYN_ONLY
    directions = set()
    for keyword, value in statements:
        if keyword == "flow":
            for token in value.split(","):
                token = token.strip().lower()
                if token in ("to_server", "from_client"):
                    directions.add("to_server")
                elif token in ("to_client", "from_server"):
                    directions.add("to_client")
    if len(directions) == 2:
        return NOT_LOADED_BOTH_DIRECTIONS
    return None


def compile_rule(rule, line: int, variables, analyzer=None) -> CompiledRule:
    """Compile one active rule. Never raises."""
    if not isinstance(variables, VariableMap):
        variables = VariableMap(variables)
    compiled = CompiledRule(line=line, rule=rule, sid=str(getattr(rule, "sid", "")),
                            action=(getattr(rule, "action", "") or "").lower(),
                            protocol=(getattr(rule, "protocol", "") or "").lower())
    try:
        statements = _statements(rule)
        compiled.not_loaded = _not_loaded_reason(rule, statements)
    except Exception as exc:  # pragma: no cover - defensive
        statements = []
        compiled.read_error = READ_ERROR_PREFIX + str(exc)
    if analyzer is not None:
        try:
            compiled.rule_type = nfw_rule_type(analyzer, rule)
        except Exception:
            compiled.rule_type = "SIG_TYPE_NOT_SET"
    compiled.checked_on, compiled.scope = type_behavior(compiled.rule_type)
    if compiled.read_error:
        return compiled
    try:
        _compile_into(compiled, rule, statements, variables)
    except Exception as exc:
        compiled.read_error = READ_ERROR_PREFIX + (str(exc) or exc.__class__.__name__)
    return compiled


def _compile_into(compiled, rule, statements, variables):
    reasons = compiled.reasons
    compiled.bidirectional = (rule.direction or "").strip() == "<>"
    compiled.src = parse_address(rule.src_net, variables, reasons)
    compiled.dst = parse_address(rule.dst_net, variables, reasons)
    compiled.src_port = parse_port(rule.src_port, variables, reasons)
    compiled.dst_port = parse_port(rule.dst_port, variables, reasons)

    current = None  # type: Optional[BufferSpec]
    last_content = None  # type: Optional[ContentSpec]
    needs = []  # type: List[str]
    for keyword, value in statements:
        if keyword in IGNORED_KEYWORDS:
            continue
        if keyword in BUFFER_KEYWORDS:
            current = BufferSpec(BUFFER_KEYWORDS[keyword])
            compiled.buffers.append(current)
            last_content = None
            continue
        if keyword in ("content", "pcre"):
            if current is None:
                current = BufferSpec("payload")
                compiled.buffers.append(current)
            if keyword == "content":
                negated, pattern = decode_content(value)
                last_content = ContentSpec(pattern, negated)
                current.contents.append(last_content)
            else:
                pcre = _parse_pcre(value, reasons)
                if pcre is not None:
                    current.pcres.append(pcre)
                last_content = None
            continue
        if keyword in CONTENT_FLAG_MODIFIERS:
            if keyword == "fast_pattern":
                continue
            if last_content is None:
                raise RuleReadError("%s without a content" % keyword)
            setattr(last_content, keyword, True)
            continue
        if keyword in CONTENT_VALUE_MODIFIERS:
            if last_content is None:
                raise RuleReadError("%s without a content" % keyword)
            setattr(last_content, keyword, int(value.strip()))
            continue
        if keyword == "dotprefix":
            if current is None:
                raise RuleReadError("dotprefix without a buffer")
            current.dotprefix = True
            continue
        if keyword == "bsize":
            if current is None:
                raise RuleReadError("bsize without a buffer")
            current.bsize = _parse_bsize(value)
            continue
        if keyword == "flow":
            _compile_flow(compiled, value, reasons)
            continue
        if keyword == "flowbits":
            command, names, op = _parse_flowbits(value)
            if command in ("isset", "isnotset"):
                compiled.flowbits_conditions.append((command, names, op))
            elif command in ("set", "unset", "toggle"):
                compiled.flowbits_effects.append((command, names))
            continue
        if keyword == "flags":
            compiled.flags.append(_parse_flags(value))
            continue
        if keyword == "itype":
            compiled.itypes.append(_parse_number_test(value))
            continue
        if keyword == "icode":
            compiled.icodes.append(_parse_number_test(value))
            continue
        if keyword == "ip_proto":
            compiled.ip_protos.append(_parse_ip_proto(value))
            continue
        if keyword == "app-layer-protocol":
            name = value.split(",", 1)[0].strip().lower()
            negated = name.startswith("!")
            if negated:
                name = name[1:].strip()
            if name == "https":
                name = "tls"
            if not name:
                raise RuleReadError("app-layer-protocol without a protocol")
            compiled.app_layer.append((negated, name))
            continue
        if keyword == "ssl_state":
            alternatives = []
            for token in value.split("|"):
                token = token.strip().lower()
                negated = token.startswith("!")
                if negated:
                    token = token[1:].strip()
                if token not in SSL_STATES:
                    raise RuleReadError("unknown ssl_state %s" % token)
                if token not in SIMULATED_SSL_STATES:
                    _add_reason(reasons, "ssl_state:%s" % token)
                alternatives.append((negated, token))
            compiled.ssl_states.append(alternatives)
            continue
        if keyword == "flow.pkts":
            parts = [p.strip().lower() for p in value.split(",", 1)]
            if len(parts) != 2 or parts[0] not in ("toserver", "toclient", "either"):
                raise RuleReadError("bad flow.pkts value %s" % value)
            compiled.flow_pkts.append((parts[0], _parse_number_test(parts[1])))
            continue
        # Anything else: unevaluable, with the keyword named.
        _add_reason(reasons, keyword)
        for name in KEYWORD_NEEDS.get(keyword, ()):
            if name not in needs:
                needs.append(name)

    for spec in compiled.buffers:
        if spec.name in HASH_BUFFERS:
            _classify_hash_buffer(spec, reasons)
    compiled.needs = tuple(needs)


def _compile_flow(compiled, value, reasons):
    for token in value.split(","):
        token = token.strip().lower()
        if not token:
            continue
        if token in ("to_server", "from_client"):
            compiled.flow_dir = compiled.flow_dir or "to_server"
        elif token in ("to_client", "from_server"):
            compiled.flow_dir = compiled.flow_dir or "to_client"
        elif token == "established":
            compiled.flow_established = True
        elif token == "not_established":
            compiled.flow_established = False
        elif token == "stateless":
            continue
        elif token in ("only_stream", "no_stream", "only_frag", "no_frag"):
            _add_reason(reasons, "flow:%s" % token)
        else:
            raise RuleReadError("unknown flow option %s" % token)


def _ja4_sni_check(c: ContentSpec) -> bool:
    """True for a content that tests JA4's SNI character: "d" or "i" at offset 3, depth 1.

    The fourth character of a JA4 fingerprint is "d" when the ClientHello carries an SNI
    and "i" when it doesn't, so Test Flow can decide this check.
    """
    return (c.pattern.lower() in (b"d", b"i") and c.offset == 3 and c.depth == 1
            and c.distance is None and c.within is None and not c.startswith and not c.endswith)


def _classify_hash_buffer(spec: BufferSpec, reasons: List[str]):
    if spec.pcres:
        spec.unevaluable = True
    elif not spec.contents:
        spec.any_hello = True
    elif spec.name == "ja4.hash":
        ok = all(((not c.negated) and c.pattern == b"_") or _ja4_sni_check(c) for c in spec.contents)
        if ok:
            spec.any_hello = True
            spec.ja4_sni = [(c.negated, c.pattern.lower()) for c in spec.contents if _ja4_sni_check(c)]
    else:
        spec.any_hello = all(c.negated and c.pattern and set(c.pattern) == {ord("0")}
                             for c in spec.contents)
    if not spec.any_hello:
        spec.unevaluable = True
        _add_reason(reasons, REASON_FINGERPRINT)


def is_active_rule(rule) -> bool:
    return not (getattr(rule, "is_comment", False) or getattr(rule, "is_blank", False))


def compile_rules(rules, variables, analyzer) -> List[CompiledRule]:
    """Compile every active rule once, with its editor line number."""
    variable_map = variables if isinstance(variables, VariableMap) else VariableMap(variables)
    compiled = []
    for index, rule in enumerate(rules or []):
        if not is_active_rule(rule):
            continue
        compiled.append(compile_rule(rule, index + 1, variable_map, analyzer))
    return compiled


# ---------------------------------------------------------------------------
# Undefined variables (Requirement 1A)
# ---------------------------------------------------------------------------

_VAR_RE = re.compile(r"\$[A-Za-z0-9_]+")


def find_undefined_variables(rules: Iterable, variables) -> List[str]:
    """$ variables used by active rules that are missing or empty.

    Includes $HOME_NET. Never includes $EXTERNAL_NET: when it has no value it
    is the negation of $HOME_NET, so $HOME_NET is asked for instead. Variables
    referenced inside other variables' definitions are followed.
    """
    defs = variable_definitions(variables)
    used = []  # type: List[str]
    for rule in rules or []:
        if not is_active_rule(rule):
            continue
        for text in (rule.src_net, rule.src_port, rule.dst_net, rule.dst_port):
            for name in _VAR_RE.findall(text or ""):
                if name not in used:
                    used.append(name)
    missing = []  # type: List[str]
    seen = set()  # type: Set[str]
    queue = list(used)
    while queue:
        name = queue.pop(0)
        if name in seen:
            continue
        seen.add(name)
        value = defs.get(name, "")
        if value:
            for inner in _VAR_RE.findall(value):
                if inner not in seen:
                    queue.append(inner)
            continue
        if name == "$EXTERNAL_NET":
            if "$HOME_NET" not in seen:
                queue.append("$HOME_NET")
            continue
        missing.append(name)
    return sorted(missing)
