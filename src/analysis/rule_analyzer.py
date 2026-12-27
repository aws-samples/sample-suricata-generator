"""
Suricata Rule Analyzer

This module provides comprehensive analysis capabilities for Suricata rules,
including conflict detection, shadowing analysis, and rule validation.
Extracted from the main application for better modularity and testability.

Version: See version.py for current version information
"""

import collections
import copy
import functools
import html as html_module
import re
import ipaddress
from typing import List, Dict, Optional, Set, Tuple
from src.core.suricata_rule import SuricataRule
from src.core.rule_options import split_option_statements as _split_option_statements, mask_quoted_values as _mask_quoted_values
from src.core.version import get_analyzer_version
from src.analysis.finding_model import Category, Severity, tag_finding
from src.core.aws_rule_constraints import (
    is_reject_allowed, is_syn_only_without_direction, reject_allowlist_text)


# Option-statement prefixes that SuricataRule.from_string leaves out of
# SuricataRule.content (msg, sid and rev).
_NON_CONTENT_PREFIXES = ('msg:', 'sid:', 'rev:')


def _from_string_content(options):
    # type: (str) -> str
    """The pre-fix (naive ``str.split(';')``) derivation of ``content``.

    SuricataRule.from_string derives ``content`` with a quote-aware split
    (src.core.rule_options.content_from_options). This mirror is kept naive
    on purpose: _option_views uses it only to detect "content was derived by
    from_string from these options", and keeping it unchanged keeps the
    branch selection, and so analyzer results, identical for every rule
    without a ``;`` inside a quoted value. For a rule with a quoted ``;`` the
    two derivations can differ; _option_views then uses ``content`` as is.
    """
    if not options:
        return ''
    parts = []
    for part in options.split(';'):
        part = part.strip()
        if part and not part.startswith(_NON_CONTENT_PREFIXES):
            parts.append(part)
    return '; '.join(parts)


@functools.lru_cache(maxsize=65536)
def _option_views(original_options, content):
    # type: (str, str) -> Tuple[str, str, str]
    """Return ``(option_content, keyword_content, keyword_text)`` for a rule.

    * ``keyword_text``: the rule's options (``original_options``, else
      ``content``) with quoted values masked. Used where a check scanned
      ``content + ' ' + original_options``.
    * ``option_content``: the rule's ``content`` (options other than
      msg/sid/rev). When ``content`` was derived from ``original_options`` by
      SuricataRule.from_string (a loaded rule), it is rebuilt with the
      quote-aware split so a ``;`` inside msg or another quoted value no longer
      leaks a fragment of that value into it; otherwise (editor-, template- or
      constructor-built rules) it is ``content`` unchanged.
    * ``keyword_content``: ``option_content`` with quoted values masked. Used
      where a check scanned ``content`` for keywords.

    Cached because the pairwise checks ask for the same rule many times.
    """
    original_options = original_options or ''
    content = content or ''
    if original_options and _from_string_content(original_options) == content:
        option_content = '; '.join(
            s for s in _split_option_statements(original_options)
            if not s.startswith(_NON_CONTENT_PREFIXES))
    else:
        option_content = content
    keyword_content = _mask_quoted_values(option_content)
    keyword_text = _mask_quoted_values(original_options or content)
    return option_content, keyword_content, keyword_text


# flowbits option statement ("flowbits:set,a", "flowbits: isset , a|b").
_FLOWBITS_STMT_RE = re.compile(r'^\s*flowbits\s*:\s*([A-Za-z]+)\s*(?:,\s*(.*))?$', re.IGNORECASE)
# flowbits operations that are match conditions.
_FLOWBITS_CONDITION_OPS = frozenset({'isset', 'isnotset'})
# flowbits operations that set a bit (for "is this bit ever set?").
_FLOWBITS_SETTING_OPS = frozenset({'set', 'toggle'})


def _bracket_network_list(value):
    """A variable's network definition as Suricata syntax: an unbracketed
    comma-separated list ("10.0.0.0/8,!172.16.0.0/12", as AWS IPSet
    definitions and imported .var values store it) becomes a bracketed group.
    Anything else is returned unchanged."""
    if isinstance(value, str):
        stripped = value.strip()
        if ',' in stripped and '[' not in stripped:
            return '[' + stripped + ']'
    return value


def _rule_options_text(rule):
    """The rule's option statements text (original options, else content)."""
    return (getattr(rule, 'original_options', None) or getattr(rule, 'content', None) or '')


def flowbits_ops(rule):
    # type: (...) -> List[Tuple[str, List[str]]]
    """Return the rule's flowbits operations as ``[(op, [names])]``.

    Quote-aware: a ``flowbits:`` inside a quoted value is ignored. ``op`` is
    lowercased; names split on ``|`` and ``&``. Whitespace around ``:`` and
    ``,`` is allowed.
    """
    return _flowbits_ops_text(_rule_options_text(rule))


# Option keywords that never change which traffic a rule matches (logging,
# metadata and state only). Ignored when comparing two rules for shadowing.
_NON_MATCHING_OPTION_RE = re.compile(
    r'^\s*(alert|noalert|classtype|priority|metadata|reference|target)\s*(:|$)', re.IGNORECASE)


def _comparison_statement(statement):
    # type: (str) -> bool
    return not (_FLOWBITS_STMT_RE.match(statement) or _NON_MATCHING_OPTION_RE.match(statement))


_KEYWORD_PREFIX_RE = re.compile(r'^\s*([A-Za-z_][A-Za-z0-9_.\-]*)\s*:\s*')


def _normalize_statement(statement):
    # type: (str) -> str
    """Remove optional spaces after a keyword ("flow: to_server" ->
    "flow:to_server") and, for flow, around its commas. Quoted values are
    untouched."""
    m = _KEYWORD_PREFIX_RE.match(statement)
    if not m:
        return statement.strip()
    name = m.group(1)
    value = statement[m.end():]
    if name.lower() == 'flow':
        value = ','.join(v.strip() for v in value.split(','))
    return '{0}:{1}'.format(name, value.strip())


def _strip_non_matching(text):
    # type: (str) -> str
    """Option text for comparing what two rules match: without flowbits and
    other non-matching statements, with keyword spacing normalized
    (quote-aware)."""
    if not text:
        return text
    statements = _split_option_statements(text)
    kept = [_normalize_statement(s) for s in statements if _comparison_statement(s)]
    if kept == [s.strip() for s in statements]:
        return text
    return '; '.join(kept) + (';' if kept else '')


# ---------------------------------------------------------------------------
# SIG type classification (the shared classifier)
# ---------------------------------------------------------------------------

# Matching keywords that keep an otherwise IP-only rule IP-only: the keywords
# the public Suricata 8 source marks IP-only compatible, plus ip_proto (folded
# into the rule header). flowbits is decided by its operation (set only keeps
# a rule IP-only), and iprep stays a packet rule (AWS Network Firewall does not
# support it). Every other matching keyword makes a packet rule. Live-verified
# on AWS Network Firewall: ip_proto and flowbits:set keep a rule IP-only;
# flags, itype, icode, ttl, dsize, geoip and flowbits:unset make it a packet
# rule.
IPONLY_COMPATIBLE = frozenset({'ip_proto', 'hostbits', 'xbits', 'tag', 'threshold', 'detection_filter'})

# Option keywords that never affect which traffic a rule matches.
_NON_MATCHING_NAMES = frozenset((
    'msg', 'sid', 'rev', 'gid', 'classtype', 'priority', 'reference',
    'metadata', 'target', 'alert', 'noalert',
))

# Sticky buffers that make a rule an application transaction rule (APP_TX).
_APP_LAYER_BUFFERS = (
    'http.accept', 'http.accept_enc', 'http.accept_lang', 'http.connection',
    'http.content_len', 'http.content_type', 'http.cookie', 'http.header',
    'http.header_names', 'http.host', 'http.method', 'http.protocol',
    'http.referer', 'http.request_body', 'http.request_header', 'http.request_line',
    'http.response_body', 'http.response_header', 'http.response_line',
    'http.server', 'http.start', 'http.stat_code', 'http.stat_msg',
    'http.uri', 'http.uri.raw', 'http.user_agent',
    'tls.cert_fingerprint', 'tls.cert_issuer', 'tls.cert_serial',
    'tls.cert_subject', 'tls.certs', 'tls.sni', 'tls.version',
    'dns.query', 'dns.answer',
    'ssh.proto', 'ssh.software', 'ssh.protoversion', 'ssh.softwareversion',
    'ja3.hash', 'ja3.string', 'ja3s.hash', 'ja3s.string',
    'ja4.hash', 'ja4.string',
    'file.data', 'file.name',
    'smb.named_pipe', 'smb.share',
    'krb5.cname', 'krb5.sname',
    'dcerpc.iface', 'dcerpc.stub_data',
    'ftp.command', 'ftp.command_line',
    'frame:', 'modbus.', 'nfs3.', 'sip.', 'snmp.'
)

# Application protocols in the protocol field (APPLAYER without a buffer).
_APP_LAYER_PROTOCOLS = frozenset((
    'dcerpc', 'dhcp', 'dns', 'ftp', 'http', 'http2',
    'https', 'ikev2', 'imap', 'krb5', 'msn', 'ntp',
    'pop3', 'quic', 'rdp', 'smb', 'smtp', 'ssh', 'tftp', 'tls'))

# Protocol_Table: the transports each application protocol runs over (public
# Suricata 8 parser registrations; dns verified live on both transports). Used
# by the overlap test, the containment test and the traditional layering check.
_TCP_ONLY_APPS = frozenset(('http', 'http2', 'https', 'tls', 'ssh', 'smtp', 'ftp', 'imap', 'pop3',
                            'smb', 'msn', 'rdp'))
_UDP_ONLY_APPS = frozenset(('dhcp', 'ntp', 'tftp', 'snmp', 'quic', 'ikev2'))
_DUAL_APPS = frozenset(('dns', 'krb5', 'nfs', 'dcerpc'))
# The transport whose rules contain a dual-transport protocol in the containment
# test; also its usual transport for partial coverage, so the two can't disagree.
_USUAL_TRANSPORT = {'dns': 'udp', 'nfs': 'udp', 'krb5': 'tcp', 'dcerpc': 'tcp'}
_TCP_ONLY = frozenset(('tcp',))
_UDP_ONLY = frozenset(('udp',))
_TCP_AND_UDP = frozenset(('tcp', 'udp'))

# Well-known ports of each application protocol (partial coverage). 465, 993
# and 995 carry TLS, so that traffic is matched as tls, not as the mail protocol.
_STANDARD_PORTS = {
    'http': (80,), 'http2': (80,), 'https': (443,), 'tls': (443,), 'ssh': (22,),
    'smtp': (25, 587), 'ftp': (21,), 'imap': (143,), 'pop3': (110,), 'smb': (139, 445),
    'msn': (1863,), 'rdp': (3389,), 'dns': (53,), 'dhcp': (67, 68), 'ntp': (123,),
    'tftp': (69,), 'snmp': (161, 162), 'quic': (443,), 'ikev2': (500, 4500),
    'krb5': (88,), 'nfs': (2049,), 'dcerpc': (135,),
}


def _join_names(names):
    # type: (List[str]) -> str
    """'HTTP', 'HTTP and SSH', 'HTTP, SSH and TLS'."""
    names = list(names)
    if len(names) <= 1:
        return "".join(names)
    return "{0} and {1}".format(", ".join(names[:-1]), names[-1])


# Well-known alternate ports: traffic on them is common, so a note about
# them gets no uncommon-port sentence (the sentence still names only the
# standard ports).
_ALTERNATE_PORTS = {
    'http': (8080, 8000, 8008, 8888),
    'tls': (8443,), 'https': (8443,),
}


def _uncommon_port_sentence(protocols, port):
    # type: (List[str], Optional[str]) -> str
    """'HTTP normally uses port 80, not 443, so this affects only uncommon
    traffic.' when ``port`` is one port number that is none of the usual
    ports of ``protocols``; '' otherwise (port lists, ranges, variables, a
    usual or well-known alternate port, or a protocol without usual ports)."""
    text = (port or '').strip()
    if not text.isdigit() or not protocols:
        return ""
    number = int(text)
    usual = []
    for proto in protocols:
        ports = _STANDARD_PORTS.get((proto or '').lower())
        if not ports or number in ports or number in _ALTERNATE_PORTS.get((proto or '').lower(), ()):
            return ""
        for p in ports:
            if p not in usual:
                usual.append(p)
    verb = "uses" if len(protocols) == 1 else "use"
    word = "port" if len(usual) == 1 else "ports"
    return "{0} normally {1} {2} {3}, not {4}, so this affects only uncommon traffic.".format(
        _join_names(protocols), verb, word, _join_names([str(p) for p in usual]), number)

# A positive app-layer-protocol statement (the negated form starts with '!').
_POSITIVE_ALP_RE = re.compile(r'(?:^|;)\s*app-layer-protocol\s*:\s*([a-z0-9_-]+)')


def _app_transports(proto):
    # type: (str) -> Optional[frozenset]
    """The transports ``proto`` runs over, or None when it is not in the table."""
    proto = (proto or '').lower()
    if proto in _TCP_ONLY_APPS:
        return _TCP_ONLY
    if proto in _UDP_ONLY_APPS:
        return _UDP_ONLY
    if proto in _DUAL_APPS:
        return _TCP_AND_UDP
    return None


# ---------------------------------------------------------------------------
# Port reader (one reader for the overlap and the containment test). A port
# specification is read into a sorted tuple of merged (low, high) ranges; no
# set of port numbers is built, so open-ended ranges cost nothing.
# ---------------------------------------------------------------------------
_PORT_ALL = ((0, 65535),)
_PORT_VAR_RE = re.compile(r'[$@][A-Za-z_][A-Za-z0-9_]*')
_PORT_VAR_DEPTH = 8


def _expand_port_variables(spec, variables, depth=0):
    # type: (str, Optional[Dict], int) -> Optional[str]
    """``spec`` with every $NAME replaced by its definition (recursively), or
    None for an undefined variable or a definition loop. A .var dict value is
    read from its 'definition'."""
    if spec is None:
        return None
    text = str(spec).strip()
    if '$' not in text and '@' not in text:
        return text
    if depth >= _PORT_VAR_DEPTH:
        return None
    missing = []

    def _value(match):
        value = (variables or {}).get(match.group(0))
        if isinstance(value, dict):
            value = value.get('definition')
        if not isinstance(value, str) or not value.strip():
            missing.append(match.group(0))
            return ''
        return value.strip()

    expanded = _PORT_VAR_RE.sub(_value, text)
    if missing:
        return None
    return _expand_port_variables(expanded, variables, depth + 1)


def _split_port_list(text):
    # type: (str) -> Optional[List[str]]
    """Top-level comma parts of ``text`` (brackets nest), or None if malformed."""
    parts = []
    depth = 0
    current = []
    for ch in text:
        if ch == '[':
            depth += 1
        elif ch == ']':
            depth -= 1
            if depth < 0:
                return None
        if ch == ',' and depth == 0:
            parts.append(''.join(current).strip())
            current = []
        else:
            current.append(ch)
    if depth != 0:
        return None
    parts.append(''.join(current).strip())
    if any(not part for part in parts):
        return None
    return parts


def _merge_port_ranges(ranges):
    # type: (List[Tuple[int, int]]) -> List[Tuple[int, int]]
    merged = []
    for low, high in sorted(ranges):
        if merged and low <= merged[-1][1] + 1:
            if high > merged[-1][1]:
                merged[-1] = (merged[-1][0], high)
        else:
            merged.append((low, high))
    return merged


def _subtract_port_ranges(base, minus):
    # type: (List[Tuple[int, int]], List[Tuple[int, int]]) -> List[Tuple[int, int]]
    result = []
    for low, high in base:
        pieces = [(low, high)]
        for m_low, m_high in minus:
            kept = []
            for p_low, p_high in pieces:
                if m_high < p_low or m_low > p_high:
                    kept.append((p_low, p_high))
                    continue
                if p_low < m_low:
                    kept.append((p_low, m_low - 1))
                if p_high > m_high:
                    kept.append((m_high + 1, p_high))
            pieces = kept
        result.extend(pieces)
    return _merge_port_ranges(result)


def _port_list_ranges(parts, depth):
    # type: (List[str], int) -> Optional[List[Tuple[int, int]]]
    """A list's ranges: its positive parts (or every port when there are none)
    minus its negated parts."""
    positive = []
    negative = []
    for part in parts:
        negated = part.startswith('!')
        ranges = _parse_port_ranges(part[1:] if negated else part, depth + 1)
        if ranges is None:
            return None
        (negative if negated else positive).extend(ranges)
    base = _merge_port_ranges(positive) if positive else list(_PORT_ALL)
    return _subtract_port_ranges(base, _merge_port_ranges(negative))


def _parse_port_ranges(text, depth):
    # type: (str, int) -> Optional[List[Tuple[int, int]]]
    if depth > 32:
        return None
    text = text.strip()
    if not text:
        return None
    parts = _split_port_list(text)
    if parts is None:
        return None
    if len(parts) > 1:
        return _port_list_ranges(parts, depth)
    item = parts[0]
    if item.startswith('!'):
        inner = _parse_port_ranges(item[1:], depth + 1)
        if inner is None:
            return None
        return _subtract_port_ranges(list(_PORT_ALL), inner)
    if item.startswith('['):
        if not item.endswith(']'):
            return None
        inner_parts = _split_port_list(item[1:-1])
        if inner_parts is None:
            return None
        return _port_list_ranges(inner_parts, depth + 1)
    if item.lower() == 'any':
        return list(_PORT_ALL)
    if ':' in item:
        low, _sep, high = item.partition(':')
        low = low.strip()
        high = high.strip()
        if not low and not high:
            return None
        if (low and not low.isdigit()) or (high and not high.isdigit()):
            return None
        first = int(low) if low else 0
        last = int(high) if high else 65535
        if first > last or last > 65535:
            return None
        return [(first, last)]
    if item.isdigit():
        port = int(item)
        if port > 65535:
            return None
        return [(port, port)]
    return None


@functools.lru_cache(maxsize=4096)
def _port_ranges(text):
    # type: (str) -> Optional[Tuple[Tuple[int, int], ...]]
    """Merged (low, high) ranges of an expanded port specification, or None
    when it can't be read or matches no port. Handles any, single ports,
    a:b, a: and :b, [...] lists (nested), !x inside a list and a negated
    port, range or list."""
    try:
        ranges = _parse_port_ranges(text or '', 0)
    except (ValueError, TypeError):
        return None
    if not ranges:
        return None
    return tuple(ranges)


def _port_ranges_intersect(first, second):
    # type: (Tuple, Tuple) -> bool
    i = j = 0
    while i < len(first) and j < len(second):
        a_low, a_high = first[i]
        b_low, b_high = second[j]
        if a_low <= b_high and b_low <= a_high:
            return True
        if a_high < b_high:
            i += 1
        else:
            j += 1
    return False


def _port_ranges_contain(broader, narrower):
    # type: (Tuple, Tuple) -> bool
    """True when every range of ``narrower`` lies inside one of ``broader``
    (both merged, so a covered range lies inside a single broader range)."""
    for low, high in narrower:
        if not any(b_low <= low and high <= b_high for b_low, b_high in broader):
            return False
    return True


def _port_in_ranges(port, ranges):
    # type: (int, Tuple) -> bool
    return any(low <= port <= high for low, high in ranges)


# Protocol-detection rules keep flow scope only with these flow options.
_DIRECTION_FLOW_TOKENS = frozenset(('to_server', 'to_client', 'from_client', 'from_server'))

_LOW_LEVEL_PROTOCOLS = frozenset(('ip', 'tcp', 'udp', 'icmp'))

# Application-layer drop types a packet pass can pre-empt (design 3.1a).
_APP_DROP_TYPES = frozenset(('SIG_TYPE_APPLAYER', 'SIG_TYPE_APP_TX', 'SIG_TYPE_PDONLY'))

# TCP-based application protocols (not_established never matches on them).
_TCP_APP_PROTOCOLS = frozenset(('tls', 'https', 'http', 'http2', 'ssh', 'smtp', 'ftp', 'imap',
                                'pop3', 'smb', 'dcerpc', 'msn', 'rdp'))

# Types whose action covers the whole flow (asymmetric-flow table, design 3.4).
_FLOW_SCOPE_TYPES = frozenset(('SIG_TYPE_APPLAYER', 'SIG_TYPE_APP_TX', 'SIG_TYPE_PDONLY',
                               'SIG_TYPE_STREAM', 'SIG_TYPE_PKT_STREAM'))

# Protocols whose server speaks first (greeting or banner).
_SERVER_FIRST_PROTOCOLS = ('ssh', 'smtp', 'ftp', 'imap', 'pop3')

# Server-first protocols whose clients wait for the server's greeting before
# they send anything (live M6, I5, O5, F5); ssh clients send their banner at once.
_GREETING_WAIT_PROTOCOLS = ('smtp', 'ftp', 'imap', 'pop3')

# Buffers only the server sends (a client-side packet pass never covers them).
_SERVER_BUFFERS = ('tls.cert_fingerprint', 'tls.cert_issuer', 'tls.cert_serial', 'tls.cert_subject',
                   'tls.certs', 'ja3s.hash', 'ja3s.string', 'http.response_body', 'http.response_header',
                   'http.response_line', 'http.server', 'http.stat_code', 'http.stat_msg', 'dns.answer')

# xbits / hostbits conditions (isset / isnotset).
_STATE_CONDITION_RE = re.compile(r'(^|;)\s*(xbits|hostbits)\s*:\s*(isset|isnotset)\b')

# The client data an application-layer rule inspects, for finding text.
_APP_DATA_NAMES = {'tls': 'TLS ClientHello', 'http': 'HTTP request', 'dns': 'DNS query'}

# Per-rule facts shared by the classifier and the type-dependent checks.
#   names         matching keyword names (lower case, quoted values masked)
#   ordered_names the same names in statement order (first occurrence)
#   flow_tokens   the values of every flow option, as a set
#   flowbits_ops  ((op, (names...)), ...)
#   sig_type      the detailed SIG type
#   address_level a geoip packet rule without a flow keyword: it matches every
#                 packet whose addresses and ports fit its header, with packet
#                 scope (live-verified)
#   conditional   flowbits isset/isnotset make the rule match conditionally
RuleFacts = collections.namedtuple('RuleFacts', (
    'names', 'ordered_names', 'flow_tokens', 'flowbits_ops', 'sig_type',
    'address_level', 'conditional'))


def _negated_address(src_net, dst_net):
    # type: (str, str) -> bool
    """True when either address contains a negation (![..], [a,!b], !a)."""
    for net in (src_net, dst_net):
        if not net or net.lower() == 'any':
            continue
        if net.startswith('!'):
            return True
        if '!' in net and '[' in net:
            return True
    return False


def _flowbits_ops_text(text):
    # type: (str) -> List[Tuple[str, List[str]]]
    ops = []
    for statement in _split_option_statements(text or ''):
        m = _FLOWBITS_STMT_RE.match(statement)
        if not m:
            continue
        names = [n.strip() for n in re.split(r'[|&]', m.group(2) or '') if n.strip()]
        ops.append((m.group(1).lower(), names))
    return ops


def _keyword_names_and_flow(keyword_content):
    # type: (str) -> Tuple[List[str], frozenset]
    """(ordered matching keyword names, flow tokens) from masked option text."""
    try:
        statements = _split_option_statements(keyword_content)
    except Exception:
        statements = keyword_content.split(';')
    ordered = []
    tokens = set()
    for part in statements:
        part = part.strip()
        if not part:
            continue
        name, _, value = part.partition(':')
        name = name.strip().lower()
        if not name or name in _NON_MATCHING_NAMES:
            continue
        if name not in ordered:
            ordered.append(name)
        if name == 'flow':
            for token in value.split(','):
                token = token.strip().lower()
                if token:
                    tokens.add(token)
    return ordered, frozenset(tokens)


def _classify(protocol, names, flow_tokens, ops, content, src_net, dst_net):
    # type: (...) -> str
    """The detailed SIG type, as AWS Network Firewall acts on it.

    ``content`` is the lower-cased option text (msg/sid/rev excluded) with
    quoted values masked; ``names`` the matching keyword names.
    """
    # 1. Decoder events only.
    if 'decode-event:' in content or protocol == 'pkthdr':
        return 'SIG_TYPE_DEONLY'
    # 2. Application transaction: a sticky buffer.
    if any(buffer in content for buffer in _APP_LAYER_BUFFERS):
        return 'SIG_TYPE_APP_TX'
    set_only = all(op == 'set' for op, _names in ops)
    payload = bool(names & {'content', 'byte_test', 'byte_extract'})
    # 3. Protocol detection (app-layer-protocol). With a flow option other
    #    than a direction (for example flow:established) it is a packet rule.
    if 'app-layer-protocol' in names:
        if protocol in _APP_LAYER_PROTOCOLS:
            return 'SIG_TYPE_PDONLY'
        if not payload:
            if (flow_tokens <= _DIRECTION_FLOW_TOKENS and set_only
                    and names - {'app-layer-protocol', 'flow', 'flowbits'} <= IPONLY_COMPATIBLE):
                return 'SIG_TYPE_PDONLY'
            return 'SIG_TYPE_PKT'
    # 4. Payload: anchored content is packet-stream, other content stream.
    if 'content:' in content:
        if 'startswith' in content or 'depth:' in content:
            return 'SIG_TYPE_PKT_STREAM'
    if 'content:' in content or 'byte_extract:' in content or 'byte_test:' in content:
        return 'SIG_TYPE_STREAM'
    if protocol == 'tcp-stream':
        return 'SIG_TYPE_STREAM'
    # 5. Application protocol in the protocol field: flow scope whatever its
    #    flow options, flowbits or other keywords (live-verified).
    if protocol in _APP_LAYER_PROTOCOLS:
        if 'pcre' in names or 'isdataat' in names:
            return 'SIG_TYPE_STREAM'
        return 'SIG_TYPE_APPLAYER'
    # 6. tcp-pkt.
    if protocol == 'tcp-pkt':
        return 'SIG_TYPE_PKT'
    # 7. IP-only only with no flow keyword and IP-only compatible keywords.
    if 'flow' in names:
        return 'SIG_TYPE_PKT'
    if 'iprep' in names or 'flowint' in names:
        return 'SIG_TYPE_PKT'
    if not set_only:
        return 'SIG_TYPE_PKT'
    if not (names - {'flowbits'}) <= IPONLY_COMPATIBLE:
        return 'SIG_TYPE_PKT'
    if _negated_address(src_net, dst_net):
        return 'SIG_TYPE_LIKE_IPONLY'
    return 'SIG_TYPE_IPONLY'


@functools.lru_cache(maxsize=65536)
def _static_rule_facts(protocol, src_net, dst_net, original_options, content):
    # type: (str, str, str, str, str) -> RuleFacts
    """Facts that depend only on the rule text (cached; see RuleFacts)."""
    protocol = (protocol or '').lower()
    keyword_content = _option_views(original_options or '', content or '')[1]
    ordered, flow_tokens = _keyword_names_and_flow(keyword_content)
    names = frozenset(ordered)
    ops = tuple((op, tuple(n)) for op, n in _flowbits_ops_text(original_options or content or ''))
    sig_type = _classify(protocol, names, flow_tokens, ops, keyword_content.lower(),
                         src_net or '', dst_net or '')
    rest = names - {'flowbits'}
    address_level = (sig_type == 'SIG_TYPE_PKT'
                     and protocol in _LOW_LEVEL_PROTOCOLS
                     and 'flow' not in names
                     and 'geoip' in rest
                     and rest <= (IPONLY_COMPATIBLE | {'geoip'})
                     and all(op == 'set' for op, _n in ops))
    return RuleFacts(names, tuple(ordered), flow_tokens, ops, sig_type, address_level, None)


class RuleAnalyzer:
    """Analyzes Suricata rules for conflicts, shadowing, and optimization opportunities"""
    
    def __init__(self):
        """Initialize the rule analyzer"""
        # Multi-rule-group line labels for message text (set per run by
        # analyze_rule_conflicts; None in single-group mode).
        self._line_labels = None
        # True while building text for a pair whose rules are in different
        # rule groups (group names are then added to line references).
        self._qualify_groups = False
        # flowbits names some analyzed rule sets (None: not known for this
        # run, so a flowbits:isnotset is always treated as a real condition).
        self._flowbits_set_names = None
        self._flowbits_free = {}
    
    def analyze_rule_conflicts(self, rules: List[SuricataRule], variables: Dict[str, str], progress_bar=None, progress_text=None, progress_dialog=None, cancel_requested=None, line_labels=None, flowbits_complete=True) -> Dict[str, List[Dict]]:
        """Analyze rules for conflicts and shadowing issues with bidirectional analysis
        
        Args:
            rules: List of SuricataRule objects to analyze
            variables: Dictionary of network variable definitions for analysis
            progress_bar: Optional progress bar widget to update
            progress_text: Optional progress text label to update
            progress_dialog: Optional progress dialog to update
            cancel_requested: Optional list with boolean flag for cancellation
            line_labels: Optional multi-rule-group map of 1-based analyzed line
                -> (group_name, in_group_line). When given, every line
                reference in finding text names the rule's own group and
                in-group line, and ordering advice is group-aware. None (the
                default) keeps single-group text byte-for-byte unchanged.
            flowbits_complete: True when ``rules`` holds every rule that could
                set a flowbit, so a flowbits:isnotset on a bit no rule sets is
                known to be always true. Pass False when other, unanalyzed
                rule groups are evaluated in the same policy.
            
        Returns:
            Dictionary with conflict categories: {'critical': [], 'warning': [], 'info': [], 'protocol_layering': [], 'sticky_buffer_order': [], 'udp_flow_established': [], 'protocol_keyword_mismatch': []}
        """
        conflicts = {'critical': [], 'warning': [], 'info': [], 'protocol_layering': [], 'sticky_buffer_order': [], 'udp_flow_established': [], 'protocol_keyword_mismatch': [], 'asymmetric_flow': [], 'reject_unsupported_protocol': [], 'unsupported_keywords': [], 'pcre_restrictions': [], 'priority_strict_order': []}
        self._handshake_drop_findings = {}
        self._packet_pass_findings = set()
        self._partial_notes = {}
        self._line_labels = line_labels or None
        self._qualify_groups = False
        
        # Filter out comments and blank lines for analysis
        actual_rules = [r for r in rules if not getattr(r, 'is_comment', False) and not getattr(r, 'is_blank', False)]

        # flowbits names set anywhere in the analyzed rules (for isnotset).
        self._flowbits_free = {}
        self._flowbits_ops_cache = {}
        if flowbits_complete:
            self._flowbits_set_names = {
                name for r in actual_rules for op, names in flowbits_ops(r)
                if op in _FLOWBITS_SETTING_OPS for name in names}
        else:
            self._flowbits_set_names = None
        
        # Calculate total operations for progress tracking
        # Main conflict detection: n*(n-1)/2 pairs
        total_pairs = len(actual_rules) * (len(actual_rules) - 1) // 2
        # Additional checks: sticky buffer, UDP flow, protocol mismatch, etc. (count as 5% of total)
        total_operations = total_pairs + max(1, int(total_pairs * 0.05))
        current_operation = 0
        
        # Track progress updates to reduce GUI refresh frequency
        last_progress_update = -1
        update_interval = max(1, total_pairs // 100)  # Update roughly every 1% of total pairs
        
        # Check each pair of rules for conflicts in both directions
        for i in range(len(actual_rules)):
            # Check for cancellation request
            if cancel_requested is not None and cancel_requested[0]:
                return conflicts  # Return partial results and exit early
            
            for j in range(i + 1, len(actual_rules)):
                current_operation += 1
                
                # Update progress bar if provided - but only periodically to reduce overhead
                if progress_bar is not None and progress_text is not None and progress_dialog is not None:
                    # Update at intervals or when reaching a new rule (i changes)
                    if current_operation % update_interval == 0 or current_operation == total_operations:
                        progress = (current_operation / total_operations) * 100
                        progress_bar['value'] = progress
                        progress_text.config(text=f"{int(progress)}% (Analyzing rule {i+1}/{len(actual_rules)})")
                        progress_dialog.update()
                        last_progress_update = current_operation
                
                rule_a = actual_rules[i]
                rule_b = actual_rules[j]
                line_a = rules.index(rule_a) + 1
                line_b = rules.index(rule_b) + 1
                self._qualify_groups = self._cross_group(line_a, line_b)
                
                # Forward check: Does rule A shadow rule B?
                conflict = self.check_rule_conflict(rule_a, rule_b, line_a, line_b, variables)
                if conflict:
                    conflicts[conflict['severity']].append(conflict)
                
                # NOTE: check_reverse_shadowing() is DISABLED for strict order mode
                # In strict order (file order), only earlier rules can shadow later rules
                # Later rules cannot make earlier rules "unreachable" - they process after
                # This function was designed for Suricata's internal rule type processing order
                # where different rule types process in a different order than file position
                # For AWS Network Firewall strict order mode, we only need forward shadowing checks
                
                # Protocol layering check: Only check forward direction for intra-type conflicts
                # For inter-type conflicts, check both directions since protocol layering affects processing regardless of rule order
                # Protocol layering is detected on the forward pairwise call
                # only. check_rule_type_conflict assigns higher/lower processing
                # priority independent of argument order, so the forward call
                # yields the same interaction content for the unordered pair as a
                # reverse call would. The previous reverse call
                # (check_protocol_layering_conflict(rule_b, rule_a, line_b,
                # line_a)) was removed to collapse the forward/reverse
                # double-report to ONE finding per unordered pair
                # (Requirement 9, investigation NEW ITEM A).
                protocol_conflict = self.check_protocol_layering_conflict(rule_a, rule_b, line_a, line_b, variables)
                if protocol_conflict:
                    conflicts['protocol_layering'].append(protocol_conflict)
        
        self._qualify_groups = False

        # Handshake-drop findings are pairwise; drop the ones an earlier pass
        # rule in the file makes moot (needs the whole rule list).
        self._drop_shielded_handshake_findings(rules, conflicts, variables)

        # Remove critical/warning conflicts that are covered by protocol layering conflicts
        self._deduplicate_protocol_layering_conflicts(conflicts)

        # One finding per rule that two or more partial-coverage notes name.
        self._group_partial_coverage_findings(conflicts)
        
        # Check for sticky buffer ordering issues (separate from conflict detection)
        sticky_buffer_issues = self.check_sticky_buffer_ordering(rules)
        conflicts['sticky_buffer_order'] = sticky_buffer_issues
        
        # Check for UDP flow:established issues
        udp_flow_issues = self.check_udp_flow_established_issues(rules)
        conflicts['udp_flow_established'] = udp_flow_issues
        
        # Check for protocol/keyword mismatches
        protocol_keyword_issues = self.check_protocol_keyword_mismatch(rules)
        conflicts['protocol_keyword_mismatch'] = protocol_keyword_issues
        
        # Check for port/protocol mismatches
        port_protocol_issues = self.check_port_protocol_mismatch(rules)
        conflicts['port_protocol_mismatch'] = port_protocol_issues
        
        # Check for contradictory flow keywords
        contradictory_flow_issues = self.check_contradictory_flow_keywords(rules)
        conflicts['contradictory_flow'] = contradictory_flow_issues
        
        # Check for a packet-level drop/reject placed before an application-
        # layer pass that matches the same traffic
        packet_flow_conflicts = self.check_packet_drop_flow_pass_conflict(rules, variables)
        conflicts['packet_drop_flow_pass'] = packet_flow_conflicts
        
        # Check for asymmetric flow policies (one direction allowed, other blocked)
        asymmetric_flow_issues = self.check_asymmetric_flow_policies(rules, variables)
        # A packet pass without a flow keyword whose replies are dropped.
        asymmetric_flow_issues.extend(self.check_packet_pass_reply_drop(rules, variables))
        conflicts['asymmetric_flow'] = asymmetric_flow_issues
        
        # Check for reject actions on protocols outside the AWS reject allowlist
        # (AWS Network Firewall restriction; one finding per offending rule)
        reject_issues = self.check_reject_on_unsupported_protocol(rules)
        conflicts['reject_unsupported_protocol'] = reject_issues
        
        # AWS Network Firewall: Check for unsupported keywords
        unsupported_keyword_issues = self.check_unsupported_keywords(rules)
        conflicts['unsupported_keywords'] = unsupported_keyword_issues
        
        # AWS Network Firewall: Check for PCRE restrictions
        pcre_restriction_issues = self.check_pcre_restrictions(rules)
        conflicts['pcre_restrictions'] = pcre_restriction_issues
        
        # AWS Network Firewall: Check for threshold keyword (limited support)
        threshold_issues = self.check_threshold_keyword(rules)
        conflicts['threshold_limited'] = threshold_issues
        
        # AWS Network Firewall: Check for priority keyword in strict order mode
        priority_strict_issues = self.check_priority_strict_order(rules)
        conflicts['priority_strict_order'] = priority_strict_issues
        
        # Tag every specialized-check finding with its Category and today's
        # Severity (Requirement 1.6, 2.1, 2.4, 2.5). The Rule_Shadowing findings
        # (critical/warning/info) and the Protocol_Layering findings are already
        # tagged at their source return sites; only the specialized categories
        # are tagged here.
        self._tag_specialized_findings(conflicts)
        
        return conflicts
    
    def _tag_specialized_findings(self, conflicts: Dict[str, List[Dict]]) -> None:
        """Attach Category + Severity to every specialized-check finding in
        ``conflicts`` (Requirement 1.6, 2.1). The per-category Severity follows
        Requirement 2's inventory; the two mixed categories
        (``protocol_keyword_mismatch``, ``asymmetric_flow``) map their per-item
        legacy ``severity`` string to the Severity enum. Rule_Shadowing
        (``critical``/``warning``/``info``) and ``protocol_layering`` are tagged
        at their source and skipped here."""
        # Fixed-severity specialized categories (category key -> Severity).
        fixed = {
            'sticky_buffer_order': Severity.WARNING,
            'udp_flow_established': Severity.WARNING,
            'port_protocol_mismatch': Severity.INFORMATIONAL,
            'contradictory_flow': Severity.WARNING,
            'packet_drop_flow_pass': Severity.WARNING,
            'reject_unsupported_protocol': Severity.CRITICAL,
            'unsupported_keywords': Severity.CRITICAL,
            'pcre_restrictions': Severity.CRITICAL,
            'threshold_limited': Severity.WARNING,
            'priority_strict_order': Severity.WARNING,
        }
        for key, sev in fixed.items():
            for finding in (conflicts.get(key) or []):
                # A packet-level drop that covers only part of the pass's
                # traffic is Informational (Partial_Coverage).
                if (key == 'packet_drop_flow_pass' and hasattr(finding, 'get')
                        and finding.get('severity') == 'info'):
                    tag_finding(finding, key, Severity.INFORMATIONAL)
                    continue
                tag_finding(finding, key, sev)
        
        # Mixed-severity categories: map the per-item legacy 'severity' string.
        per_item_map = {
            'critical': Severity.CRITICAL,
            'warning': Severity.WARNING,
            'info': Severity.INFORMATIONAL,
            'informational': Severity.INFORMATIONAL,
        }
        for key in ('protocol_keyword_mismatch', 'asymmetric_flow'):
            for finding in (conflicts.get(key) or []):
                legacy = finding.get('severity') if hasattr(finding, 'get') else None
                sev = per_item_map.get(legacy, Severity.INFORMATIONAL)
                tag_finding(finding, key, sev)
        
        # Protocol_Layering findings from check_rule_type_conflict are already
        # tagged at their source (with Informational/Warning per the reframe).
        # Findings from the traditional-layering fallback path
        # (check_traditional_protocol_layering) are not reframed and carry no
        # 'sev' yet — tag any untagged protocol_layering finding Warning by
        # default (Requirement 6.1). This is defensive and never overrides an
        # existing sev.
        for finding in (conflicts.get('protocol_layering') or []):
            if hasattr(finding, 'get') and finding.get('sev') is None:
                tag_finding(finding, Category.PROTOCOL_LAYERING, Severity.WARNING)
    
    # ------------------------------------------------------------------
    # Line references and ordering advice in finding text
    # ------------------------------------------------------------------
    def _ln(self, line, qualify=None) -> str:
        """Render a line number for finding text.

        Single-group (no labels): the bare number, exactly as before. Multi-
        group: the rule's line within its own rule group (never the combined
        analysis position). When the finding's two rules are in different
        rule groups, the group name is added ("2 in egress.suricata"); for a
        same-group finding the report heading already names the group.
        """
        labels = self._line_labels
        if labels:
            entry = labels.get(line)
            if entry is not None:
                group, in_group_line = entry
                if self._qualify_groups if qualify is None else qualify:
                    return "{0} in {1}".format(in_group_line, group)
                return str(in_group_line)
        return str(line)

    def _group_of(self, line):
        labels = self._line_labels
        if not labels:
            return None
        entry = labels.get(line)
        return entry[0] if entry is not None else None

    def _cross_group(self, line_a, line_b) -> bool:
        """True when the two lines come from different rule groups."""
        ga = self._group_of(line_a)
        gb = self._group_of(line_b)
        return ga is not None and gb is not None and ga != gb

    def _move_advice(self, move_line, before_line) -> str:
        """'Move line X above line Y', made group-aware across rule groups.

        Across groups (strict order evaluates the groups in policy order), the
        rule at ``move_line`` is evaluated before the rule at ``before_line``
        by placing its rule group earlier, or by moving the rule into the other
        group above that line.
        """
        if self._cross_group(move_line, before_line):
            return ("Make line {m} evaluate before line {b}: place rule group "
                    "{gm} before rule group {gb} in the policy, or move the rule at "
                    "line {m} into {gb} above line {b2}").format(
                        m=self._ln(move_line, True), b=self._ln(before_line, True),
                        gm=self._group_of(move_line), gb=self._group_of(before_line),
                        b2=self._labels_in_group_line(before_line))
        return "Move line {m} above line {b}".format(m=self._ln(move_line), b=self._ln(before_line))

    def _labels_in_group_line(self, line):
        entry = (self._line_labels or {}).get(line)
        return entry[1] if entry is not None else line

    def _no_reorder(self, line_a, line_b) -> str:
        """'Reordering the rules will not change this', covering rule groups
        when the two rules are in different groups."""
        if self._cross_group(line_a, line_b):
            return "Reordering the rules or the rule groups will not change this"
        return "Reordering the rules will not change this"

    def _earlier(self, line_a, line_b) -> str:
        """Position phrase for 'rule A is <phrase> than rule B'."""
        if self._cross_group(line_a, line_b):
            return "in an earlier rule group"
        return "earlier in the file"

    def check_rule_conflict(self, upper_rule: SuricataRule, lower_rule: SuricataRule, 
                           upper_line: int, lower_line: int, variables: Dict[str, str]) -> Optional[Dict]:
        """Check if upper rule conflicts with lower rule
        
        Args:
            upper_rule: Rule that appears first in the list
            lower_rule: Rule that appears later in the list
            upper_line: Line number of upper rule
            lower_line: Line number of lower rule
            variables: Dictionary of network variable definitions
            
        Returns:
            Conflict dictionary if conflict exists, None otherwise
        """
        # flowbits (observed on AWS Network Firewall, strict order):
        # * The UPPER rule's flowbits:isset / isnotset are match conditions, so
        #   it may not match the traffic: the pair is skipped. Exception: an
        #   isnotset on a bit no analyzed rule sets is always true.
        # * The upper rule's set / unset / toggle only change state; the rule
        #   still matches and decides the traffic.
        # * The LOWER rule's flowbits only narrow what it matches, so they
        #   never protect it from an earlier pass/drop/reject that covers its
        #   other conditions.
        # The comparison below therefore ignores flowbits on both rules.
        if self._flowbits_conditional(upper_rule):
            return None
        upper_cmp = self._without_flowbits(upper_rule)
        lower_cmp = self._without_flowbits(lower_rule)

        # Skip if rules don't overlap in basic parameters
        if not self.rules_overlap(upper_cmp, lower_cmp, variables):
            return None
        
        if self.is_intentional_layered_pattern(upper_cmp, lower_cmp):
            return None
        
        # Determine conflict severity based on actions
        if upper_rule.action == 'pass' and lower_rule.action in ['drop', 'reject']:
            severity = 'critical'
            issue = f"PASS rule prevents {lower_rule.action.upper()} rule from executing (security bypass)"
            suggestion = self._move_advice(lower_line, upper_line) + " to ensure blocking occurs"
        elif upper_rule.action in ['drop', 'reject'] and lower_rule.action == 'pass':
            severity = 'critical'
            issue = f"{upper_rule.action.upper()} rule prevents PASS rule from executing (security policy violation)"
            suggestion = self._move_advice(lower_line, upper_line) + " to ensure traffic is allowed as intended"
        elif upper_rule.action == 'pass' and lower_rule.action == 'alert':
            severity = 'warning'
            if self._has_noalert(lower_rule) and any(
                    op in ('set', 'unset', 'toggle') for op, _ in self._cached_flowbits_ops(lower_rule)):
                issue = (f"PASS rule prevents the ALERT rule at line {self._ln(lower_line)} from running, "
                         f"so the flowbits it sets or clears are never changed for this traffic")
                suggestion = (self._move_advice(lower_line, upper_line)
                              + " so its flowbits are updated before the PASS rule decides the traffic")
            else:
                issue = f"{upper_rule.action.upper()} rule prevents ALERT rule from logging (missing alerts)"
                suggestion = self._move_advice(lower_line, upper_line) + " to ensure logging occurs"
        elif upper_rule.action in ['drop', 'reject'] and lower_rule.action == 'alert':
            # Observed on AWS Network Firewall: a drop or reject does not stop
            # later rules from logging on the same packets.
            severity = 'info'
            act = upper_rule.action.upper()
            issue = (f"The ALERT rule at line {self._ln(lower_line)} still logs this traffic while the "
                     f"{act} rule at line {self._ln(upper_line)} blocks it: in strict order a drop or "
                     f"reject does not stop later rules from logging on the same packets, so each "
                     f"blocked connection is logged by both rules")
            suggestion = (f"No change is needed if you want both log entries. Otherwise remove line "
                          f"{self._ln(lower_line)}; the {act} rule already logs the blocked traffic.")
        elif upper_rule.action == lower_rule.action:
            # An alert does not stop later rules, so two alert rules are not
            # redundant when one only sets state (flowbits) or is silent
            # (noalert).
            if (upper_rule.action == 'alert'
                    and (self._cached_flowbits_ops(upper_rule) or self._cached_flowbits_ops(lower_rule)
                         or self._has_state_keywords(upper_rule) or self._has_state_keywords(lower_rule)
                         or self._has_noalert(upper_rule) or self._has_noalert(lower_rule))):
                return None
            severity = 'info'
            # Apex+subdomain consolidation: before emitting the generic
            # "redundant" advice, check whether this same-action pair is a
            # TLS/HTTP apex+subdomain domain-allow pair whose two rules match
            # disjoint SNI/host sets. If so, replace the issue/suggestion with
            # a corrected explanation and a single dotprefix consolidation rule;
            # otherwise emit today's generic redundant finding unchanged. A
            # strict pair keeps severity 'info'; a loose unanchored-apex pair
            # elevates to 'warning'. The result dict shape, bucketing, and the
            # final tag_finding(... RULE_SHADOWING, shadow_sev) are untouched
            # (shadow_sev already maps 'warning'->WARNING).
            consolidation = self._apex_subdomain_consolidation(
                upper_rule, lower_rule, upper_line, lower_line, variables)
            if consolidation is not None:
                # The helper supplies the per-finding severity: 'info' for a
                # strict apex+subdomain pair (unchanged), 'warning' for a loose
                # unanchored-apex pair. The pre-call severity='info' default is
                # kept for the generic (None) case below.
                issue, suggestion, severity = consolidation
            else:
                issue = f"Redundant {upper_rule.action.upper()} rule (same action, overlapping conditions)"
                suggestion = f"Consider removing line {self._ln(lower_line)} or making it more specific"
        else:
            return None
        
        result = {
            'upper_rule': upper_rule,
            'lower_rule': lower_rule,
            'upper_line': upper_line,
            'lower_line': lower_line,
            'severity': severity,
            'issue': issue,
            'suggestion': suggestion
        }
        # Rule_Shadowing Category; map the legacy severity string to the
        # three-member Severity (Requirement 1.4). The finding is still
        # appended to the critical/warning/info dict list by its legacy
        # 'severity' string in analyze_rule_conflicts (unchanged).
        shadow_sev = {
            'critical': Severity.CRITICAL,
            'warning': Severity.WARNING,
            'info': Severity.INFORMATIONAL,
        }.get(severity, Severity.INFORMATIONAL)
        return tag_finding(result, Category.RULE_SHADOWING, shadow_sev)

    # ------------------------------------------------------------------
    # Domain apex/subdomain consolidation (dotprefix suggestion)
    #
    # These helpers positively detect the specific same-action overlap where
    # two TLS/HTTP `pass` rules together cover a domain apex and its
    # subdomains. For such a pair the generic "redundant / remove line X"
    # advice is wrong (the two rules match disjoint SNI/host sets), so a
    # corrected issue + a single `dotprefix` consolidation rule is suggested
    # instead. All methods are UI-free and read only the parsed SuricataRule
    # fields; any uncertainty or error degrades to None so the generic
    # redundant finding stands.
    # ------------------------------------------------------------------

    def _apex_subdomain_consolidation(self, upper_rule, lower_rule, upper_line, lower_line, variables=None):
        # type: (...) -> Optional[Tuple[str, str, str]]
        """Return (issue, suggestion, severity) for a positively-detected
        apex+subdomain pass-rule pair, or None otherwise (and None on any
        internal error, so the generic redundant finding is emitted).

        The pair may be a Strict_Apex_Subdomain_Pair (role set
        {'apex','subdomain'} -> severity 'info', unchanged behavior) or a
        Loose_Apex_Subdomain_Pair (role set {'loose_apex','subdomain'} ->
        severity 'warning': the unanchored apex rule silently over-matches
        look-alike domains, a likely mistake worth a more prominent flag). The
        suggested dotprefix rule TEXT is identical for both variants; only the
        issue text and the suggestion lead-in differ. Called from the
        same-action branch of check_rule_conflict.

        The optional `variables` dict (default None) is the same network/port
        variable map `check_rule_conflict` already resolves with. It lets the
        four header fields be compared by RESOLVED traffic rather than by
        literal token, so a cross-group apex+subdomain pair whose namespaced
        tokens ($g0__WORKSPACES vs $g1__WORKSPACES) resolve to the SAME CIDR
        still consolidates, while two groups resolving to DIFFERENT CIDRs do
        not. When `variables` is None/empty (single-group direct calls), the
        resolution helpers short-circuit on literal equality, so behavior is
        identical to the previous literal compare."""
        try:
            # Header fields must describe the SAME resolved traffic for this
            # finding: the only thing reasoned about between the two rules is
            # the parentheses Body_Keywords. Require equality (not merely
            # overlap) of action, protocol, and the four network/port header
            # fields. Action and protocol are not namespaced, so compare them
            # literally. The four network/port fields may carry per-group
            # namespaced $VARIABLES in multi-group mode, so compare them by
            # RESOLUTION (broader-both-ways == equal) using the analyzer's
            # existing helpers; literal-equal tokens short-circuit True in
            # those helpers, preserving single-group behavior exactly.
            if not (upper_rule.action == lower_rule.action == 'pass'):
                return None
            if (upper_rule.protocol or '').lower() != (lower_rule.protocol or '').lower():
                return None
            vars_for_resolve = variables or {}
            un = (getattr(upper_rule, 'src_net', '') or '').strip()
            ln = (getattr(lower_rule, 'src_net', '') or '').strip()
            if not (self.is_network_equal_or_broader(un, ln, vars_for_resolve)
                    and self.is_network_equal_or_broader(ln, un, vars_for_resolve)):
                return None
            ud = (getattr(upper_rule, 'dst_net', '') or '').strip()
            ld = (getattr(lower_rule, 'dst_net', '') or '').strip()
            if not (self.is_network_equal_or_broader(ud, ld, vars_for_resolve)
                    and self.is_network_equal_or_broader(ld, ud, vars_for_resolve)):
                return None
            usp = (getattr(upper_rule, 'src_port', '') or '').strip()
            lsp = (getattr(lower_rule, 'src_port', '') or '').strip()
            if not (self.is_port_equal_or_broader(usp, lsp, vars_for_resolve)
                    and self.is_port_equal_or_broader(lsp, usp, vars_for_resolve)):
                return None
            udp = (getattr(upper_rule, 'dst_port', '') or '').strip()
            ldp = (getattr(lower_rule, 'dst_port', '') or '').strip()
            if not (self.is_port_equal_or_broader(udp, ldp, vars_for_resolve)
                    and self.is_port_equal_or_broader(ldp, udp, vars_for_resolve)):
                return None

            upper_cls = self._classify_domain_matcher(upper_rule)
            lower_cls = self._classify_domain_matcher(lower_rule)
            if upper_cls is None or lower_cls is None:
                return None

            upper_role, upper_buf, upper_domain = upper_cls
            lower_role, lower_buf, lower_domain = lower_cls

            # Same host-buffer family, one apex + one subdomain, same domain.
            if upper_buf != lower_buf:
                return None
            if upper_domain != lower_domain:
                return None
            # Accept exactly one of two role shapes; anything else (both-apex,
            # both-subdomain, both-loose, loose_apex+apex, ...) is not a pair.
            roles = {upper_role, lower_role}
            if roles == {'apex', 'subdomain'}:
                variant = 'strict'
            elif roles == {'loose_apex', 'subdomain'}:
                variant = 'loose'
            else:
                return None

            host_buffer = upper_buf
            base_domain = upper_domain
            if not base_domain:
                return None

            # The apex-side rule is whichever rule is the (strict) 'apex' or the
            # 'loose_apex'; the other is the 'subdomain'.
            apex_is_upper = upper_role in ('apex', 'loose_apex')
            apex_rule = upper_rule if apex_is_upper else lower_rule
            sub_rule = lower_rule if apex_is_upper else upper_rule

            # The suggested consolidation rule text is variant-agnostic.
            if self._body_keywords_agree(apex_rule, sub_rule, host_buffer):
                rule_text = self._synthesize_tailored(apex_rule, sub_rule, host_buffer, base_domain)
            else:
                rule_text = self._synthesize_fallback(apex_rule, host_buffer, base_domain)

            if not rule_text:
                return None

            # Only the issue text, lead-in, and severity differ by variant.
            if variant == 'loose':
                severity = 'warning'
                issue = self._build_loose_consolidation_issue(
                    upper_line, lower_line, base_domain, apex_is_upper)
                lead_in = (
                    "The following rule matches the intended apex and "
                    "subdomains precisely, without allowing look-alike "
                    "domains:\n"
                )
            else:
                severity = 'info'
                issue = self._build_consolidation_issue(
                    upper_line, lower_line, base_domain, apex_is_upper)
                lead_in = (
                    "The following rule achieves the same result as the two "
                    "rules above:\n"
                )

            suggestion = lead_in + rule_text
            return (issue, suggestion, severity)
        except Exception:
            return None

    def _classify_domain_matcher(self, rule):
        # type: (...) -> Optional[Tuple[str, str, str]]
        """Classify a rule as an apex, subdomain, or loose-apex domain matcher.

        Returns (role, host_buffer, base_domain) with role in
        {'apex','subdomain','loose_apex'} and host_buffer the canonical dotted
        form ('tls.sni' or 'http.host'), or None when the rule is not a clean
        matcher on a supported host buffer.

        The three roles partition on (startswith?, leading-dot?):
          * startswith + no dot  -> 'apex'       (exact-equality apex)
          * no startswith + dot   -> 'subdomain'  (leading-dot subdomains)
          * no startswith + no dot -> 'loose_apex' (unanchored endswith; the
                over-matching shape that also admits look-alike domains)
          * startswith + dot       -> None (not a defined idiom)
        All other conservative gates (protocol, Excluded_Host_Buffer, endswith,
        extractable domain, exactly one content token) are identical for every
        role.
        """
        try:
            full = ((getattr(rule, 'content', '') or '').lower()
                    + ' ' + (getattr(rule, 'original_options', '') or '').lower())
            # Normalize the underscore host-buffer spellings to the dotted form
            # BEFORE any token test/helper call (the reused helpers only
            # recognize the dotted spelling). Rewrite the .raw form first so it
            # is not partially rewritten.
            full = full.replace('http_host.raw', 'http.host.raw')
            full = full.replace('http_host', 'http.host')
            # Keyword tests read the options with quoted values masked, so
            # text inside msg/content/pcre never counts as a keyword; the
            # content VALUE (domain, leading dot) is still read from `full`.
            kw = self._keyword_text(rule).lower()
            kw = kw.replace('http_host.raw', 'http.host.raw')
            kw = kw.replace('http_host', 'http.host')

            protocol = (getattr(rule, 'protocol', '') or '').lower()
            if protocol not in ('tls', 'http'):
                return None

            # Host_Buffer determination with the Excluded_Host_Buffer gate
            # FIRST (ordering is load-bearing because 'http.host' is a substring
            # of 'http.host.raw').
            has_raw_host = 'http.host.raw' in kw
            # A non-.raw http.host token is an occurrence of 'http.host' that is
            # not immediately followed by '.raw'.
            has_plain_http_host = bool(
                re.search(r'http\.host(?!\.raw)', kw))

            if has_raw_host and not has_plain_http_host:
                # The only host token is http.host.raw (Excluded_Host_Buffer).
                return None

            if protocol == 'tls':
                if 'tls.sni' not in kw:
                    return None
                host_buffer = 'tls.sni'
            else:  # http
                if not has_plain_http_host:
                    return None
                host_buffer = 'http.host'

            # Require endswith + an extractable domain.
            if 'endswith' not in kw:
                return None
            domain = (self.extract_endswith_domain(full)
                      if self.has_endswith_pattern(kw) else None)
            if not domain:
                return None

            # Exactly one content: token (the leading-dot discriminator reads
            # only the first content:"..." via re.search). Count on the raw
            # original_options alone; the combined `full` duplicates the
            # content keyword (SuricataRule.content is a subset of
            # original_options), so counting on `full` would double-count.
            raw_options = _mask_quoted_values(
                getattr(rule, 'original_options', '') or '').lower()
            raw_options = raw_options.replace('http_host.raw', 'http.host.raw')
            raw_options = raw_options.replace('http_host', 'http.host')
            if raw_options.count('content:') != 1:
                return None

            content_match = re.search(r'content:\s*"([^"]*)"', full)
            if not content_match:
                content_match = re.search(r"content:\s*'([^']*)'", full)
            if not content_match:
                return None
            raw_value = content_match.group(1)

            has_startswith = 'startswith' in kw
            has_leading_dot = raw_value.startswith('.')

            if self.has_exact_domain_match(kw) and not has_leading_dot:
                role = 'apex'
            elif ('endswith' in kw) and (not has_startswith) and has_leading_dot:
                role = 'subdomain'
            elif ('endswith' in kw) and (not has_startswith) and (not has_leading_dot):
                # Loose apex: bare domain anchored only by endswith (no
                # startswith, no leading dot) -> over-matches any host ENDING in
                # the literal base domain (the apex, but also look-alikes like
                # notbox.com). Detected only when paired with a matching
                # subdomain rule (see _apex_subdomain_consolidation).
                role = 'loose_apex'
            else:
                return None

            return (role, host_buffer, domain)
        except Exception:
            return None

    def _body_keywords(self, rule, host_buffer):
        # type: (...) -> set
        """Return the normalized Body_Keywords set for a rule: every
        parentheses keyword except msg/sid/rev and the content-anchoring tokens
        (the content:"..." value, startswith, endswith). nocase IS kept so a
        nocase mismatch counts as disagreement. The host buffer keyword is
        normalized to its dotted form."""
        tokens = set()
        raw = (getattr(rule, 'original_options', '') or '')
        for part in _split_option_statements(raw):
            token = part.strip().lower()
            if not token:
                continue
            if token.startswith('msg:') or token.startswith('sid:') or token.startswith('rev:'):
                continue
            if token.startswith('content:'):
                continue
            if token in ('startswith', 'endswith'):
                continue
            # Normalize underscore host-buffer spelling to the dotted form.
            token = token.replace('http_host.raw', 'http.host.raw')
            token = token.replace('http_host', 'http.host')
            tokens.add(token)
        return tokens

    def _body_keywords_agree(self, apex_rule, sub_rule, host_buffer):
        # type: (...) -> bool
        """True iff the two rules carry the same Body_Keywords as a normalized
        set (content-anchoring, msg/sid/rev excluded)."""
        return self._body_keywords(apex_rule, host_buffer) == self._body_keywords(sub_rule, host_buffer)

    @staticmethod
    def _source_rule(rule):
        # type: (...) -> object
        """Return the un-namespaced source rule to render in a suggestion.

        In Multi_Group_Mode the analyzer works on a namespaced copy whose
        variables are rewritten to the internal ``$g<idx>__NAME`` form; the
        copy carries an ``_original_rule`` back-reference to the rule as the
        user authored it. A suggestion shown to the user MUST read from that
        original so it displays ``$WORKSPACES``, not ``$g0__WORKSPACES``
        (Single_Group_Mode has no namespacing and no back-reference, so the
        rule is returned unchanged)."""
        original = getattr(rule, '_original_rule', None)
        return original if original is not None else rule

    def _reused_header(self, rule):
        # type: (...) -> str
        """The 7-field header string reused verbatim from a pair rule, read
        from the un-namespaced source rule so user-authored variables (e.g.
        ``$WORKSPACES``) are preserved rather than the ``$g<idx>__`` form."""
        src = self._source_rule(rule)
        return "{action} {protocol} {src_net} {src_port} {direction} {dst_net} {dst_port}".format(
            action=src.action,
            protocol=src.protocol,
            src_net=src.src_net,
            src_port=src.src_port,
            direction=src.direction,
            dst_net=src.dst_net,
            dst_port=src.dst_port,
        )

    def _synthesize_tailored(self, apex_rule, sub_rule, host_buffer, base_domain):
        # type: (...) -> str
        """Build the single tailored consolidation rule: reuse the pair's
        header and shared Body_Keywords, replacing only the content matching
        with the dotprefix idiom on the host buffer. Never widens scope."""
        header = self._reused_header(apex_rule)
        # Read the shared body keywords from the un-namespaced source rule so
        # any variable-bearing keyword renders in the user-authored form
        # (no $g<idx>__ namespace) in the suggested rule.
        shared = self._body_keywords(self._source_rule(apex_rule), host_buffer)

        # Drop any stale host-buffer / transform / content-anchoring tokens from
        # the shared body; these are re-emitted canonically around dotprefix.
        anchoring = {'tls.sni', 'http.host', 'dotprefix', 'nocase'}
        body_keywords = [tok for tok in shared if tok not in anchoring]
        # Deterministic order for a stable suggestion string.
        body_keywords.sort()

        shared_has_nocase = 'nocase' in shared

        opts = []
        msg = 'Domain allow rule for *.' + base_domain
        opts.append('msg:"' + msg + '"')
        opts.extend(body_keywords)
        opts.append(host_buffer)
        opts.append('dotprefix')
        opts.append('content:".' + base_domain + '"')
        opts.append('endswith')
        if host_buffer == 'tls.sni' and shared_has_nocase:
            opts.append('nocase')
        opts.append('sid:<SID>')
        opts.append('rev:1')

        return header + ' (' + '; '.join(opts) + ';)'

    def _synthesize_fallback(self, apex_rule, host_buffer, base_domain):
        # type: (...) -> str
        """Build the single best-practice fallback consolidation rule using the
        pinned static idiom (TLS carries nocase, HTTP omits it). Reuses the
        header; does not merge divergent bodies."""
        header = self._reused_header(apex_rule)
        d = base_domain
        if host_buffer == 'tls.sni':
            body = ('msg:"Domain allow rule for *.' + d + '"; flow:to_server; '
                    'tls.sni; dotprefix; content:".' + d + '"; endswith; nocase; '
                    'sid:<SID>; rev:1;')
        else:
            body = ('msg:"Domain allow rule for *.' + d + '"; flow:to_server; '
                    'http.host; dotprefix; content:".' + d + '"; endswith; '
                    'sid:<SID>; rev:1;')
        return header + ' (' + body + ')'

    def _build_consolidation_issue(self, upper_line, lower_line, base_domain, apex_is_upper):
        # type: (...) -> str
        """Corrected issue text: the two rules are NOT redundant (apex-only vs
        subdomain-only, disjoint SNI/host sets) and a single dotprefix rule
        covers both. No 'Redundant' / 'remove line' wording."""
        if apex_is_upper:
            apex_line = upper_line
            sub_line = lower_line
        else:
            apex_line = lower_line
            sub_line = upper_line
        return (
            "The apex rule (line {apex}) and the subdomain rule (line {sub}) "
            "together allow access to \"{d}\" and all of its subdomains using "
            "two rules. A single rule using the dotprefix transform can cover "
            "both the apex and its subdomains."
        ).format(apex=self._ln(apex_line), sub=self._ln(sub_line), d=base_domain)

    def _look_alike_domain(self, base_domain):
        # type: (str) -> str
        """Build the fixed Look_Alike_Domain by prepending the literal 'not' to
        the FIRST LABEL of the base domain and re-joining the rest:
        'box.com' -> 'notbox.com', 'a.b.co.uk' -> 'nota.b.co.uk'. A single-label
        domain (no '.') -> 'not' + domain (e.g. 'localnet' -> 'notlocalnet').
        The '.' guard avoids an IndexError on a dotless domain, so this never
        raises. Used ONLY in the loose issue text, never in a synthesized rule
        or the strict issue."""
        if '.' in base_domain:
            first, rest = base_domain.split('.', 1)
            return 'not' + first + '.' + rest
        return 'not' + base_domain

    def _build_loose_consolidation_issue(self, upper_line, lower_line, base_domain, apex_is_upper):
        # type: (...) -> str
        """Loose-variant issue text: the apex-side rule uses endswith with no
        startswith, so it also allows look-alike domains such as the
        Look_Alike_Domain; together with the subdomain rule the pair may permit
        unintended traffic; a single dotprefix rule matches precisely. Embeds
        the not<firstlabel> look-alike and uses no 'Redundant' / 'remove line'
        wording."""
        if apex_is_upper:
            apex_line = upper_line
            sub_line = lower_line
        else:
            apex_line = lower_line
            sub_line = upper_line
        look_alike = self._look_alike_domain(base_domain)
        return (
            "The apex rule (line {apex}) is meant to match the apex \"{d}\", "
            "but it uses endswith with no startswith, so it also allows "
            "look-alike domains such as \"{look}\". Together with the subdomain "
            "rule (line {sub}), these two rules may permit traffic that was not "
            "intended. A single rule using the dotprefix transform matches the "
            "apex and its subdomains precisely, without the look-alike "
            "over-match."
        ).format(apex=self._ln(apex_line), sub=self._ln(sub_line), d=base_domain, look=look_alike)

    def rules_overlap(self, rule1: SuricataRule, rule2: SuricataRule, variables: Dict[str, str]) -> bool:
        """Check if two rules overlap in their matching conditions"""
        # Protocol must be compatible
        if not self.is_equal_or_broader_protocol(rule1, rule2):
            return False
        
        # Direction must overlap
        if not self.directions_overlap(rule1.direction, rule2.direction):
            return False
        
        # Networks must overlap
        if not (self.is_network_equal_or_broader(rule1.src_net, rule2.src_net, variables) and
                self.is_network_equal_or_broader(rule1.dst_net, rule2.dst_net, variables)):
            return False
        
        # Ports must overlap
        if not (self.is_port_equal_or_broader(rule1.src_port, rule2.src_port, variables) and
                self.is_port_equal_or_broader(rule1.dst_port, rule2.dst_port, variables)):
            return False
        
        # Content must be compatible
        if not self.is_content_equal_or_broader(rule1, rule2):
            return False
        
        return True
    
    def is_equal_or_broader_protocol(self, rule1: SuricataRule, rule2: SuricataRule) -> bool:
        """Check if rule1 protocol is equal to or broader than rule2 protocol"""
        proto1 = rule1.protocol.lower()
        proto2 = rule2.protocol.lower()
        
        if proto1 == proto2:
            return True
        
        # 'ip' is broader than all other protocols
        if proto1 == 'ip':
            return True
        
        # tcp / udp contain the application protocols that run only over them,
        # and a dual-transport protocol (dns, nfs, krb5, dcerpc) through its
        # usual transport (Protocol_Table).
        if proto1 in ('tcp', 'udp'):
            if proto2 in _DUAL_APPS:
                return _USUAL_TRANSPORT[proto2] == proto1
            transports = _app_transports(proto2)
            return transports is not None and proto1 in transports
        
        return False
    
    def directions_overlap(self, dir1: str, dir2: str) -> bool:
        """Check if two direction specifications overlap"""
        if dir1 == dir2:
            return True
        if dir1 == '<>' or dir2 == '<>':
            return True  # Bidirectional overlaps with everything
        return False
    
    def is_network_equal_or_broader(self, net1: str, net2: str, variables: Dict[str, str]) -> bool:
        """Check if net1 is equal to or broader than net2 for complete shadowing
        
        Now supports full Suricata CIDR range formats including:
        - Bracket notation: [10.0.0.0/24, !10.0.0.5]
        - Variable groups: [$HOME_NET, !192.168.1.0/24]  
        - Negated groups: ![1.1.1.1, 1.1.1.2]
        """
        if net1 == net2:
            return True
        if net1 == 'any':
            return True  # 'any' is broader than everything
        if net2 == 'any':
            return False  # Specific network cannot be broader than 'any'
        
        # Parse both network specifications into comparable formats
        parsed_net1 = self._parse_network_specification(net1, variables)
        parsed_net2 = self._parse_network_specification(net2, variables)
        
        # If parsing failed for either, be conservative
        if parsed_net1 is None or parsed_net2 is None:
            return False
        
        # Compare parsed specifications for containment
        return self._network_specification_contains(parsed_net1, parsed_net2)
    
    def _parse_network_specification(self, net_spec: str, variables: Dict[str, str]) -> Optional[Dict]:
        """Parse a network specification into a comparable format
        
        Args:
            net_spec: Network specification (e.g., "192.168.1.0/24", "[10.0.0.0/24, !10.0.0.5]", "$HOME_NET")
            variables: Dictionary of variable definitions
            
        Returns:
            Dict with 'type', 'networks', 'excluded' keys, or None if too complex/invalid
        """
        net_spec = net_spec.strip()
        
        # Handle simple 'any'
        if net_spec.lower() == 'any':
            return {'type': 'any', 'networks': set(), 'excluded': set()}
        
        # Handle simple variables - resolve them
        if net_spec.startswith(('$', '@')) and '[' not in net_spec and '!' not in net_spec:
            resolved = variables.get(net_spec, net_spec)
            if resolved == net_spec:
                # Variable not found, be conservative
                return None
            # Handle dictionary format from .var files (with "definition" and "description" keys)
            if isinstance(resolved, dict):
                resolved = resolved.get('definition', resolved)
                resolved = _bracket_network_list(resolved)
                if not isinstance(resolved, str):
                    # If definition is not a string, be conservative
                    return None
            # Recursively parse the resolved value
            return self._parse_network_specification(resolved, variables)
        
        # Handle negated expressions
        if net_spec.startswith('!'):
            negated_part = net_spec[1:].strip()
            if negated_part.startswith('[') and negated_part.endswith(']'):
                # Negated group: ![1.1.1.1, 1.1.1.2] - too complex for reliable analysis
                return None
            else:
                # Simple negation: !192.168.1.0/24 or !$HOME_NET - too complex for reliable analysis
                return None
        
        # Handle bracket notation groups
        if net_spec.startswith('[') and net_spec.endswith(']'):
            return self._parse_network_group(net_spec[1:-1], variables)
        
        # Handle simple CIDR or IP
        try:
            ip_network = ipaddress.ip_network(net_spec, strict=False)
            return {
                'type': 'simple',
                'networks': {ip_network},
                'excluded': set()
            }
        except ValueError:
            return None

    def _resolve_negated_set(self, spec: str, variables: Dict[str, str]) -> Optional[Set]:
        """Resolve a Simple_Negation ``!S`` to a set of ``ipaddress`` networks.

        Returns the concrete set ``S`` (the networks the negation EXCLUDES) when
        ``spec`` is a simple negation of a fully-resolvable set, or ``None`` for
        every un-enumerable case. This is a NEW helper used ONLY by the
        provable-disjointness pre-check; it does NOT alter
        ``_parse_network_specification`` (whose negation branch keeps returning
        ``None`` for every other caller, so the Shadowing_Path is untouched).

        Returns ``None`` (not fully resolvable) when: not a negation; bracketed
        operand; undefined variable; dict definition that is not a string; a
        member that is itself negated or bracketed; an ``ipaddress.ip_network``
        ``ValueError``; or an empty result.
        """
        spec = spec.strip()
        if not spec.startswith('!'):
            return None
        inner = spec[1:].strip()
        # Bracketed/mixed negation is not a Simple_Negation.
        if inner.startswith('['):
            return None
        # Resolve a single variable operand.
        if inner.startswith(('$', '@')):
            resolved = variables.get(inner, inner)
            if resolved == inner:
                # Undefined variable, not resolvable.
                return None
            if isinstance(resolved, dict):
                resolved = resolved.get('definition', resolved)
                if not isinstance(resolved, str):
                    return None
            inner = resolved.strip() if isinstance(resolved, str) else resolved
            # A variable's value may be stored bracketed ("[a,b]", the app's
            # .var format) or not ("a,b", AWS IP sets); both list the same set.
            if isinstance(inner, str) and inner.startswith('[') and inner.endswith(']') \
                    and '[' not in inner[1:-1]:
                inner = inner[1:-1]
        # Split the resolved string (or literal operand) on commas.
        networks = set()
        for member in inner.split(','):
            member = member.strip()
            if not member:
                continue
            # A nested-negated or bracketed member is un-enumerable.
            if member.startswith('!') or member.startswith('['):
                return None
            try:
                networks.add(ipaddress.ip_network(member, strict=False))
            except ValueError:
                return None
        if not networks:
            return None
        return networks

    def _resolve_concrete_cidrs(self, spec: str, variables: Dict[str, str]) -> Optional[Set]:
        """Resolve ``spec`` to a set of concrete ``ipaddress`` networks.

        Returns the ``networks`` set ONLY when ``_parse_network_specification``
        yields a clean concrete spec -- a single CIDR (``type == 'simple'``) or
        a clean bracketed union of concrete CIDRs (``type == 'group'``) -- with
        NO exclusions and a non-empty network set. Returns
        ``None`` for ``any``, exclusion-bearing, negated, or unparseable specs.
        Thin wrapper so the pre-check reuses the existing concrete parsing.
        """
        parsed = self._parse_network_specification(spec, variables)
        if (parsed is not None
                and parsed.get('type') in ('simple', 'group')
                and not parsed.get('excluded')
                and parsed.get('networks')):
            return parsed['networks']
        return None

    def _parse_network_group(self, group_content: str, variables: Dict[str, str]) -> Optional[Dict]:
        """Parse the contents of a network group [item1, item2, ...]"""
        if not group_content.strip():
            return None
        
        networks = set()
        excluded = set()
        
        # Split by commas and process each item
        items = [item.strip() for item in group_content.split(',')]
        
        for item in items:
            if not item:
                continue
            
            # Handle negated items within group
            if item.startswith('!'):
                excluded_item = item[1:].strip()
                if not excluded_item:
                    continue
                
                # Resolve variables in excluded items
                if excluded_item.startswith(('$', '@')):
                    resolved = variables.get(excluded_item, excluded_item)
                    if resolved == excluded_item:
                        # Variable not found, be conservative
                        return None
                    # Handle dictionary format from .var files
                    if isinstance(resolved, dict):
                        resolved = resolved.get('definition', resolved)
                        resolved = _bracket_network_list(resolved)
                        if not isinstance(resolved, str):
                            return None
                    excluded_item = resolved
                
                # Parse as network
                try:
                    if excluded_item.lower() != 'any':
                        excluded_network = ipaddress.ip_network(excluded_item, strict=False)
                        excluded.add(excluded_network)
                except ValueError:
                    # Complex excluded item, too complex for analysis
                    return None
            else:
                # Regular item
                # Resolve variables
                if item.startswith(('$', '@')):
                    resolved = variables.get(item, item)
                    if resolved == item:
                        # Variable not found, be conservative
                        return None
                    # Handle dictionary format from .var files
                    if isinstance(resolved, dict):
                        resolved = resolved.get('definition', resolved)
                        resolved = _bracket_network_list(resolved)
                        if not isinstance(resolved, str):
                            return None
                    item = resolved
                
                # Parse as network
                try:
                    if item.lower() != 'any':
                        network = ipaddress.ip_network(item, strict=False)
                        networks.add(network)
                    else:
                        # 'any' in a group means the group effectively matches everything
                        return {'type': 'any', 'networks': set(), 'excluded': excluded}
                except ValueError:
                    # Complex item, too complex for analysis
                    return None
        
        return {
            'type': 'group',
            'networks': networks,
            'excluded': excluded
        }
    
    def _network_specification_contains(self, broader_spec: Dict, specific_spec: Dict) -> bool:
        """Check if broader network specification contains the specific one"""
        # 'any' contains everything
        if broader_spec['type'] == 'any':
            return True
        
        # Nothing contains 'any' except 'any' itself
        if specific_spec['type'] == 'any':
            return False
        
        # Handle exclusions in the specific spec - if specific has exclusions, be conservative
        if specific_spec['excluded']:
            return False
        
        # Simple case: both are simple networks
        if (broader_spec['type'] == 'simple' and specific_spec['type'] == 'simple' and
            len(broader_spec['networks']) == 1 and len(specific_spec['networks']) == 1):
            
            broader_net = list(broader_spec['networks'])[0]
            specific_net = list(specific_spec['networks'])[0]
            
            # Check basic containment
            is_contained = specific_net.subnet_of(broader_net) or broader_net == specific_net
            
            # If broader spec has exclusions, check if specific network is excluded
            if is_contained and broader_spec['excluded']:
                for excluded_net in broader_spec['excluded']:
                    try:
                        # If the specific network is contained within any excluded network, it's not shadowed
                        if (specific_net.subnet_of(excluded_net) or specific_net == excluded_net or
                            excluded_net.subnet_of(specific_net)):
                            return False
                    except:
                        # On IP network comparison errors, be conservative
                        continue
            
            return is_contained
        
        # Handle group containment scenarios
        if broader_spec['type'] == 'group' and specific_spec['type'] == 'simple':
            # Check if the specific network is contained within any network in the group
            specific_network = list(specific_spec['networks'])[0]
            is_contained = False
            
            for broader_network in broader_spec['networks']:
                try:
                    if specific_network.subnet_of(broader_network) or broader_network == specific_network:
                        is_contained = True
                        break
                except:
                    # On IP network comparison errors, be conservative
                    continue
            
            # If not contained in any broader network, return False
            if not is_contained:
                return False
            
            # If broader spec has exclusions, check if specific network is excluded
            if broader_spec['excluded']:
                for excluded_net in broader_spec['excluded']:
                    try:
                        # If the specific network is contained within any excluded network, it's not shadowed
                        if (specific_network.subnet_of(excluded_net) or specific_network == excluded_net or
                            excluded_net.subnet_of(specific_network)):
                            return False
                    except:
                        # On IP network comparison errors, be conservative
                        continue
            
            return True

        # Group (or simple) vs group: every network of the specific spec must
        # lie inside some network of the broader spec and overlap none of the
        # broader spec's exclusions. This is what lets two rule groups whose
        # $HOME_NET is the same multi-CIDR list (namespaced per group, so the
        # variable names differ) be compared.
        if (broader_spec['type'] in ('simple', 'group')
                and specific_spec['type'] in ('simple', 'group')
                and broader_spec['networks'] and specific_spec['networks']):
            for specific_network in specific_spec['networks']:
                contained = False
                for broader_network in broader_spec['networks']:
                    try:
                        if (specific_network.version == broader_network.version
                                and specific_network.subnet_of(broader_network)):
                            contained = True
                            break
                    except (TypeError, ValueError):
                        continue
                if not contained:
                    return False
                for excluded_net in broader_spec['excluded']:
                    try:
                        if (specific_network.version == excluded_net.version
                                and specific_network.overlaps(excluded_net)):
                            return False
                    except (TypeError, ValueError):
                        return False
            return True
        
        # For other complex scenarios, be conservative
        # Complete analysis would require set operations on IP ranges which is complex
        return False
    
    def is_port_equal_or_broader(self, port1: str, port2: str, variables: Dict[str, str] = None) -> bool:
        """Check if port1 is equal to or broader than port2 for complete shadowing"""
        if port1 == port2:
            return True
        if port1 == 'any':
            return True  # 'any' is broader than everything
        
        # For complete shadowing, port1 must contain every port of port2. A
        # form that can't be read counts as "does not cover".
        try:
            # Simple case: both are single ports
            if port1.isdigit() and port2.isdigit():
                return int(port1) == int(port2)
            ranges1 = self._port_spec_ranges(port1, variables)
            ranges2 = self._port_spec_ranges(port2, variables)
            if ranges1 is None or ranges2 is None:
                return False
            return _port_ranges_contain(ranges1, ranges2)
        except Exception:
            return False

    def _port_spec_ranges(self, port_spec, variables=None):
        """Merged port ranges of a rule's port field with its variables
        expanded, or None when it can't be read (the port reader)."""
        text = _expand_port_variables(port_spec, variables)
        if text is None:
            return None
        return _port_ranges(text)
    
    def parse_port_specification(self, port_spec: str, variables: Dict[str, str] = None) -> Optional[set]:
        """Parse a port specification into a set of port numbers

        Compatibility wrapper over the port reader (``_port_spec_ranges``); the
        analyzer itself works on ranges and does not call it.

        Args:
            port_spec: Port specification (e.g., "80", "[80:90]", "[80,443]", "!80", "$HTTP_PORTS")
            variables: Dictionary of variable definitions for resolution

        Returns:
            Set of port numbers, or None if the specification can't be read
        """
        ranges = self._port_spec_ranges(port_spec, variables)
        if ranges is None:
            return None
        if sum(high - low + 1 for low, high in ranges) > 65536:
            return None
        ports = set()
        for low, high in ranges:
            ports.update(range(low, high + 1))
        return ports
    
    def port_set_contains(self, broader_ports: set, specific_ports: set) -> bool:
        """Check if broader_ports set completely contains specific_ports set
        
        Args:
            broader_ports: Set of ports from the broader rule
            specific_ports: Set of ports from the more specific rule
            
        Returns:
            True if broader_ports completely contains specific_ports
        """
        # For complete shadowing, all ports in specific_ports must be in broader_ports
        return specific_ports.issubset(broader_ports)
    
    def is_content_equal_or_broader(self, rule1: SuricataRule, rule2: SuricataRule) -> bool:
        """Check if rule1 content is equal to or broader than rule2 content for complete shadowing"""
        content1 = self._option_content(rule1).lower()
        content2 = self._option_content(rule2).lower()
        # Keyword views: quoted values (msg, content, pcre, ...) masked so
        # their text never counts as a keyword. content1/content2 keep the
        # values for the domain and equality comparisons below.
        kw_content1 = self._keyword_content(rule1).lower()
        kw_content2 = self._keyword_content(rule2).lower()
        
        # Get full content including original_options for comprehensive analysis
        full_content1 = content1 + ' ' + (rule1.original_options or '').lower()
        full_content2 = content2 + ' ' + (rule2.original_options or '').lower()
        kw_full1 = self._keyword_text(rule1).lower()
        kw_full2 = self._keyword_text(rule2).lower()
        
        # FIRST: Check if rules have mutually exclusive flow states
        # This must come BEFORE other checks since it's a fundamental incompatibility
        if self.flow_states_are_mutually_exclusive(rule1, rule2):
            return False
        
        # SECOND: Check if rule1 has ssl_version restriction
        # ssl_version makes a rule MORE specific (only matches specific TLS versions)
        # A rule with ssl_version:sslv2,sslv3,tls1.0,tls1.1 is NOT broader than rules without it
        # It only matches OLD TLS versions, while domain-based rules match ANY TLS version
        if 'ssl_version:' in kw_full1:
            # Rule1 has version restriction - it's targeting specific versions, not all TLS
            # It cannot be broader than rule2
            return False
        
        # Check if rule1 has only flow keywords (no actual content matching)
        has_only_flow_keywords1 = self.has_only_flow_keywords(kw_content1)
        has_only_flow_keywords2 = self.has_only_flow_keywords(kw_content2)
        
        # If rule1 has only flow keywords and rule2 has app-layer content, rule1 is broader
        # Example: "flow:to_server" (line 87) is broader than "ssl_state:...; ja4.hash; content:...; flowbits:..."
        if has_only_flow_keywords1 and not has_only_flow_keywords2:
            # Rule1 has no content restrictions beyond flow state, so it's broader
            return True
        
        # If rule1 has no content restrictions at all, it's broader
        if not content1 and content2:
            return True
        
        # If rule2 has no content restrictions but rule1 does, rule1 is not broader
        if content1 and not content2:
            return False
        
        # If both have no content, they're equal
        if not content1 and not content2:
            return True
        
        # Apply filters for non-conflicts using FULL content (includes original_options)
        # NOTE: noalert check is intentionally removed here
        # Even if a rule has noalert, it may be setting flowbits or performing other actions
        # that shouldn't be shadowed by broader rules
        if self.has_negated_content(kw_full1) or self.has_negated_content(kw_full2):
            return False
        if self.uses_different_detection_mechanisms(kw_full1, kw_full2):
            return False
        if self.has_geographic_specificity(kw_full1, kw_full2):
            return False
        if self.domains_dont_match_patterns(full_content1, full_content2, kw_full1, kw_full2):
            return False
        if not self.flow_states_overlap(kw_content1, kw_content2):
            return False
        # GEOIP COMPARISON: Check if both rules use geoip and if one is broader
        # Negated geoip (e.g., !KH,!CN) is BROADER than specific geoip (e.g., BT)
        if 'geoip:' in kw_full1 and 'geoip:' in kw_full2:
            # Check if rule1 uses negated pattern (broader) and rule2 uses specific countries
            has_negated_geo1 = ',!' in kw_full1 and 'geoip:' in kw_full1
            has_negated_geo2 = ',!' in kw_full2 and 'geoip:' in kw_full2
            
            if has_negated_geo1 and not has_negated_geo2:
                # Rule1 has negated geoip (blocks all except listed) - BROADER
                # Rule2 has specific countries - NARROWER
                # Rule1 IS broader than rule2
                return True
            elif not has_negated_geo1 and has_negated_geo2:
                # Rule1 has specific countries, rule2 has negated pattern
                # Rule1 is NOT broader
                return False
            elif not has_negated_geo1 and not has_negated_geo2:
                # Both use specific countries (e.g., both have geoip:dst,BT)
                # Extract country codes to compare
                geo_match1 = re.search(r'geoip:dst,([A-Z,]+)', kw_full1)
                geo_match2 = re.search(r'geoip:dst,([A-Z,]+)', kw_full2)
                
                if geo_match1 and geo_match2:
                    countries1 = set(geo_match1.group(1).split(','))
                    countries2 = set(geo_match2.group(1).split(','))
                    
                    # If rule1's countries completely contain rule2's countries, rule1 is equal/broader
                    # Example: geoip:dst,BT,CN contains geoip:dst,BT
                    if countries2.issubset(countries1):
                        return True
                    else:
                        return False
        
        # NEW: Handle endswith patterns for domain matching (critical for TLS SNI and HTTP host shadowing)
        if self.has_endswith_pattern(kw_content1) and self.has_endswith_pattern(kw_content2):
            domain1 = self.extract_endswith_domain(content1)
            domain2 = self.extract_endswith_domain(content2)
            
            if domain1 and domain2:
                # Check if BOTH rules use exact domain matching (startswith + endswith)
                # This means they only match the exact domain, not subdomains
                exact_match1 = self.has_exact_domain_match(kw_content1)
                exact_match2 = self.has_exact_domain_match(kw_content2)
                
                if exact_match1 and exact_match2:
                    # Both use exact matching - only equal if domains are exactly the same
                    return domain1 == domain2
                
                # At least one uses wildcard matching (dotprefix + endswith, or just endswith)
                # Check if domains match at domain boundaries (not just string suffix)
                # For dotprefix + endswith patterns:
                # - ".microsoft.com" matches "microsoft.com", "www.microsoft.com", etc.
                # - ".microsoft.com" does NOT match "c.s-microsoft.com" (ends with "-microsoft.com", not ".microsoft.com")
                
                # If domains are equal, patterns are equal
                if domain1 == domain2:
                    return True
                
                # If rule1 uses exact match but rule2 doesn't, rule1 can't be broader
                if exact_match1 and not exact_match2:
                    return False
                
                # If rule2 uses exact match but rule1 doesn't, check if rule1's wildcard would match rule2
                if not exact_match1 and exact_match2:
                    # rule1 is wildcard, rule2 is exact
                    # Check if rule2's exact domain would match rule1's wildcard pattern
                    return domain2.endswith('.' + domain1) or domain2 == domain1
                
                # Both use wildcards - check domain boundary matching
                # Check if domain2 ends with domain1 at a domain boundary
                # e.g., "aws.amazon.com" ends with ".amazon.com" (broader pattern matches)
                if domain2.endswith('.' + domain1):
                    return True
                
                # Check if domain1 ends with domain2 at a domain boundary
                # e.g., "amazon.com" ends with ".com" but that's not what we're checking
                # If domain1 ends with domain2, then domain2 is broader
                if domain1.endswith('.' + domain2):
                    return False
                
                # If neither ends with the other at a domain boundary, patterns don't shadow
                return False
        
        # For complete shadowing with content, we need very specific analysis
        return content1 == content2
    
    def flow_states_overlap(self, content1: str, content2: str) -> bool:
        """Check if flow states in two rules can overlap"""
        flow1 = self.extract_flow_keywords(content1)
        flow2 = self.extract_flow_keywords(content2)
        
        # If either rule has no flow keywords, assume they could overlap
        if not flow1 or not flow2:
            return True
        
        # Check for mutually exclusive flow states
        # not_established (handshake) is mutually exclusive with established state
        if ('not_established' in flow1 and 'established' in flow2) or \
           ('established' in flow1 and 'not_established' in flow2):
            return False
        
        # to_server vs to_client (opposite directions within the same flow)
        if ('to_server' in flow1 and 'to_client' in flow2 and 
            'not_established' not in flow1 and 'not_established' not in flow2) or \
           ('to_client' in flow1 and 'to_server' in flow2 and 
            'not_established' not in flow1 and 'not_established' not in flow2):
            return False
        
        return True
    
    def flow_states_are_mutually_exclusive(self, rule1: SuricataRule, rule2: SuricataRule) -> bool:
        """Check if two rules have mutually exclusive flow states that prevent conflicts
        
        This is specifically for cases where one rule targets connection establishment
        and another targets application layer content (which requires established connections).
        """
        content1 = self._keyword_content(rule1).lower()
        content2 = self._keyword_content(rule2).lower()
        
        flow1 = self.extract_flow_keywords(content1)
        flow2 = self.extract_flow_keywords(content2)
        
        # Rule targeting not_established (handshake) vs rule requiring application layer parsing
        # This is the PRIMARY check for handshake vs app-layer exclusivity
        if ('not_established' in flow1 and self.requires_established_connection(rule2)) or \
           ('not_established' in flow2 and self.requires_established_connection(rule1)):
            return True
        
        # Additional check: not_established with to_server/to_client vs app-layer protocols
        # Even if we can't determine from keywords alone, app-layer protocols inherently need established connections
        protocol1 = rule1.protocol.lower()
        protocol2 = rule2.protocol.lower()
        
        app_layer_protocols = ['http', 'tls', 'https', 'dns', 'ftp', 'smtp', 'ssh', 'smb', 'dcerpc']
        
        # If one rule has not_established and the other is an app-layer protocol, they're mutually exclusive
        if 'not_established' in flow1 and protocol2 in app_layer_protocols:
            return True
        if 'not_established' in flow2 and protocol1 in app_layer_protocols:
            return True
        
        # Additional check: not_established vs flowbits:isnotset
        # Rules with flowbits:isnotset are typically checking state from established connections
        # They're meant to run AFTER the handshake and AFTER other rules have had a chance to set flowbits
        # Therefore, they don't conflict with not_established handshake rules
        if ('not_established' in flow1 and 'flowbits:isnotset' in content2) or \
           ('not_established' in flow2 and 'flowbits:isnotset' in content1):
            return True
        
        return False
    
    def requires_established_connection(self, rule: SuricataRule) -> bool:
        """Check if rule requires an established connection for application layer parsing"""
        content = self._keyword_content(rule).lower()
        protocol = rule.protocol.lower()
        
        # Application layer protocols inherently require established connections
        if protocol in ['dcerpc', 'dhcp', 'dns', 'ftp', 'http', 'http2', 'https', 'ikev2', 'imap', 'krb5', 'msn', 'ntp', 'pop3', 'quic', 'smb', 'smtp', 'ssh', 'tftp', 'tls']:
            return True
        
        # Application layer keywords that require established connections
        app_layer_keywords = [
            'http.host', 'http.uri', 'http.method', 'http.user_agent',
            'tls.sni', 'tls.subject', 'tls.issuer',
            'ja3.hash', 'ja3s.hash', 'ja4.hash',
            'ssl_state:client_hello', 'ssl_state:server_hello',
            'app-layer-protocol:'
        ]
        
        return any(keyword in content for keyword in app_layer_keywords)
    
    def extract_flow_keywords(self, content: str) -> set:
        """Extract flow-related keywords from rule content"""
        flow_keywords = set()
        
        # Look for flow: keyword and extract its values
        flow_matches = re.findall(r'flow:\s*([^;]+)', content)
        for match in flow_matches:
            # Split by comma and clean up
            keywords = [kw.strip() for kw in match.split(',')]
            flow_keywords.update(keywords)
        
        return flow_keywords
    
    def has_flowbits_dependency(self, rule: SuricataRule) -> bool:
        """True when the rule has any flowbits operation (any op, spacing
        allowed). Used by the disabled reverse-shadowing check."""
        return bool(flowbits_ops(rule))

    def _flowbits_conditional(self, rule: SuricataRule) -> bool:
        """True when the rule's flowbits make it match only conditionally.

        flowbits:isset / isnotset are conditions; set / unset / toggle /
        noalert only change state. An isnotset on a bit that no analyzed rule
        sets is always true, so it is not a real condition (only when this run
        knows every rule that could set a bit).
        """
        set_names = self._flowbits_set_names
        for op, names in self._cached_flowbits_ops(rule):
            if op == 'isset':
                return True
            if op == 'isnotset':
                if set_names is None or any(n in set_names for n in names) or not names:
                    return True
        return False

    def _cached_flowbits_ops(self, rule: SuricataRule):
        cache = getattr(self, '_flowbits_ops_cache', None)
        if cache is None:
            cache = self._flowbits_ops_cache = {}
        hit = cache.get(id(rule))
        if hit is not None and hit[0] is rule:
            return hit[1]
        ops = flowbits_ops(rule)
        cache[id(rule)] = (rule, ops)
        return ops

    def _without_flowbits(self, rule: SuricataRule):
        """A comparison copy of ``rule`` without the options that never change
        which traffic it matches: flowbits (state) and alert / noalert /
        classtype / priority / metadata / reference / target. Cached per run;
        the rule itself is never modified."""
        cache = getattr(self, '_flowbits_free', None)
        if cache is None:
            cache = self._flowbits_free = {}
        key = id(rule)
        hit = cache.get(key)
        if hit is not None and hit[0] is rule:
            return hit[1]
        options = _rule_options_text(rule)
        if _strip_non_matching(options) == options:
            cache[key] = (rule, rule)
            return rule
        clone = copy.copy(rule)
        original = getattr(rule, 'original_options', None) or ''
        content = getattr(rule, 'content', None) or ''
        if original and _from_string_content(original) == content:
            clone.original_options = _strip_non_matching(original)
            clone.content = _from_string_content(clone.original_options)
        else:
            clone.content = (_strip_non_matching(content) or '').rstrip(';')
            if original:
                clone.original_options = _strip_non_matching(original)
        cache[key] = (rule, clone)
        return clone

    def _has_state_keywords(self, rule: SuricataRule) -> bool:
        """True for rules that keep per-flow state (flowint / xbits /
        hostbits): an alert that updates state is not a redundant copy."""
        text = self._keyword_text(rule).lower()
        return bool(re.search(r'(^|;)\s*(flowint|xbits|hostbits)\s*:', text))

    def _has_noalert(self, rule: SuricataRule) -> bool:
        text = self._keyword_text(rule).lower()
        return bool(re.search(r'(^|;)\s*noalert\s*(;|$)', text)) or bool(
            re.search(r'flowbits\s*:\s*noalert', text))
    
    def has_negated_content(self, content: str) -> bool:
        """Check if content has negated matches like content:!"something" or ip_proto:!TCP"""
        if 'content:!' in content:
            return True
        # Also detect negated ip_proto keywords (e.g., ip_proto:!TCP, ip_proto:!UDP)
        # These narrow a rule's scope by excluding specific protocols, so the rule
        # is NOT broader than rules without these restrictions
        if 'ip_proto:!' in content:
            return True
        return False
    
    def uses_different_detection_mechanisms(self, content1: str, content2: str) -> bool:
        """Check if rules use fundamentally different detection mechanisms"""
        # AWS category-based detection (requires external database lookup)
        has_aws_category1 = 'aws_url_category:' in content1 or 'aws_domain_category:' in content1
        has_aws_category2 = 'aws_url_category:' in content2 or 'aws_domain_category:' in content2
        
        # Domain-based detection (tls.sni or http.host with specific content, not just categories)
        has_domain_detection1 = (('tls.sni' in content1 or 'http.host' in content1) and 
                                 'content:' in content1 and not has_aws_category1)
        has_domain_detection2 = (('tls.sni' in content2 or 'http.host' in content2) and 
                                 'content:' in content2 and not has_aws_category2)
        
        # If one uses AWS categories and the other uses specific domain detection, they don't conflict
        # The analyzer cannot determine if a specific domain is in a given AWS category
        if (has_aws_category1 and has_domain_detection2) or (has_aws_category2 and has_domain_detection1):
            return True
        
        # TLS version-specific detection
        has_ssl_version1 = 'ssl_version:' in content1
        has_ssl_version2 = 'ssl_version:' in content2
        
        # If one uses ssl_version and the other uses domain detection, they don't conflict
        # Example: ssl_version:sslv2,sslv3,tls1.0 vs tls.sni with domain content
        if (has_ssl_version1 and has_domain_detection2) or (has_ssl_version2 and has_domain_detection1):
            return True
        
        # JA3/JA4 fingerprinting vs domain detection
        has_ja_fingerprint1 = 'ja3.hash' in content1 or 'ja4.hash' in content1
        has_ja_fingerprint2 = 'ja3.hash' in content2 or 'ja4.hash' in content2
        
        if (has_ja_fingerprint1 and has_domain_detection2) or (has_ja_fingerprint2 and has_domain_detection1):
            return True
        
        # Application layer keywords for content inspection
        app_layer_keywords = ['http.host', 'tls.sni', 'http.', 'tls.', 'ssl_state', 'ja3', 'ja4']
        
        # Network layer keywords for packet-level detection
        network_layer_keywords = ['geoip:', 'ip_proto:']
        
        has_app_layer1 = any(keyword in content1 for keyword in app_layer_keywords)
        has_app_layer2 = any(keyword in content2 for keyword in app_layer_keywords)
        has_network_layer1 = any(keyword in content1 for keyword in network_layer_keywords)
        has_network_layer2 = any(keyword in content2 for keyword in network_layer_keywords)
        
        # If one rule uses app layer detection and the other uses network layer, they don't conflict
        if (has_app_layer1 and has_network_layer2) or (has_network_layer1 and has_app_layer2):
            return True
        
        return False
    
    def has_geographic_specificity(self, content1: str, content2: str) -> bool:
        """Check if one rule has geographic specificity and the other is generic
        
        Enhanced to handle negated geoip patterns which are BROADER than specific country rules.
        Example: geoip:dst,!KH,!CN (all countries except KH/CN) is BROADER than geoip:dst,BT
        """
        geo_keywords = ['geoip:']
        
        has_geo1 = any(keyword in content1 for keyword in geo_keywords)
        has_geo2 = any(keyword in content2 for keyword in geo_keywords)
        
        # If one rule has geographic specificity and the other doesn't, they don't conflict
        if (has_geo1 and not has_geo2) or (has_geo2 and not has_geo1):
            return True
        
        # If BOTH rules have geoip, we need to check if they use different detection
        # Negated geoip (e.g., !KH,!CN) is BROADER and CAN shadow specific geoip (e.g., BT)
        # So we should NOT filter these out as "different detection mechanisms"
        if has_geo1 and has_geo2:
            # Check if either uses negated geoip pattern
            has_negated_geo1 = 'geoip:' in content1 and ',!' in content1
            has_negated_geo2 = 'geoip:' in content2 and ',!' in content2
            
            # If one uses negated geoip and the other uses specific countries, they CAN conflict
            # The negated geoip rule is broader and can shadow the specific country rule
            if (has_negated_geo1 and not has_negated_geo2) or (has_negated_geo2 and not has_negated_geo1):
                # One rule is broad (negated), one is specific - they CAN conflict
                return False
            
            # If both use specific countries (not negated), they use SAME detection mechanism
            # Allow comparison to continue to check if countries match
            if not has_negated_geo1 and not has_negated_geo2:
                return False
            
            # If both use negated patterns, treat as potentially different (complex to analyze)
            return True
        
        return False
    
    def is_intentional_layered_pattern(self, upper_rule: SuricataRule, lower_rule: SuricataRule) -> bool:
        """Check for intentional layered security patterns"""
        # Pattern: specific reject/drop rules before generic alert rules
        if upper_rule.action in ['reject', 'drop'] and lower_rule.action == 'alert':
            upper_content = self._keyword_content(upper_rule).lower()
            lower_content = self._keyword_content(lower_rule).lower()
            
            # Check if upper rule has specific content and lower rule has generic pcre pattern
            if ('content:' in upper_content and 'pcre:' in lower_content and 
                'suspicious' in lower_rule.message.lower()):
                return True
        
        return False
    
    def domains_dont_match_patterns(self, content1: str, content2: str,
                                    keywords1: Optional[str] = None,
                                    keywords2: Optional[str] = None) -> bool:
        """Check if specific domains wouldn't match generic patterns

        ``keywords1``/``keywords2`` are optional keyword views of the same
        rules (quoted values masked); when given, the ``pcre:`` keyword test
        reads them so text inside msg or other quoted values does not count.
        The domain value and the 'suspicious' text are read from content1/2.
        """
        kw1 = content1 if keywords1 is None else keywords1
        kw2 = content2 if keywords2 is None else keywords2
        domain1 = self.extract_domain_from_content(content1)
        domain2 = self.extract_domain_from_content(content2)
        
        # Check if one has a specific domain and the other has a pattern that wouldn't match it
        if domain1 and 'pcre:' in kw2:
            if 'suspicious' in content2 and '.amazonaws.com' in domain1:
                return True
        
        if domain2 and 'pcre:' in kw1:
            if 'suspicious' in content1 and '.amazonaws.com' in domain2:
                return True
        
        return False
    
    def extract_domain_from_content(self, content: str) -> Optional[str]:
        """Extract domain from tls.sni or http.host content"""
        # Look for domain patterns in content
        domain_match = re.search(r'content:\s*"([^"]*)"', content)
        if not domain_match:
            domain_match = re.search(r"content:\s*'([^']*)'", content)
        if domain_match:
            domain = domain_match.group(1)
            if domain.startswith('.'):
                return domain[1:]  # Remove leading dot
            return domain
        return None
    
    def has_endswith_pattern(self, content: str) -> bool:
        """Check if content contains an endswith pattern for domain matching"""
        return ('content:' in content and 'endswith' in content and 
                ('tls.sni' in content or 'http.host' in content))
    
    def has_exact_domain_match(self, content: str) -> bool:
        """Check if content uses startswith + endswith which means exact domain match only"""
        return ('content:' in content and 'startswith' in content and 'endswith' in content and
                ('tls.sni' in content or 'http.host' in content))
    
    def extract_endswith_domain(self, content: str) -> Optional[str]:
        """Extract domain from content that uses endswith pattern"""
        if not self.has_endswith_pattern(content):
            return None
        
        # Look for content:"domain" patterns 
        domain_match = re.search(r'content:\s*"([^"]*)"', content)
        if not domain_match:
            domain_match = re.search(r"content:\s*'([^']*)'", content)
        
        if domain_match:
            domain = domain_match.group(1)
            # Remove leading dot if present (for wildcard domains)
            if domain.startswith('.'):
                domain = domain[1:]
            return domain
        
        return None
    
    def check_reverse_shadowing(self, upper_rule: SuricataRule, lower_rule: SuricataRule,
                               upper_line: int, lower_line: int, variables: Dict[str, str]) -> Optional[Dict]:
        """Check if lower rule makes upper rule unreachable (reverse shadowing)
        
        Args:
            upper_rule: Rule that appears first in the list
            lower_rule: Rule that appears later in the list  
            upper_line: Line number of upper rule
            lower_line: Line number of lower rule
            variables: Dictionary of network variable definitions
            
        Returns:
            Conflict dictionary if reverse shadowing exists, None otherwise
        """
        # Only check if lower rule could make upper rule unreachable
        # This happens when lower rule is broader and would match traffic before upper rule gets a chance
        if not self.rules_overlap_reverse(lower_rule, upper_rule, variables):
            return None
        
        # Apply filters to eliminate false positives
        if self.has_flowbits_dependency(upper_rule) or self.has_flowbits_dependency(lower_rule):
            return None
        
        if self.is_intentional_layered_pattern(lower_rule, upper_rule):
            return None
        
        # Only flag if lower rule is significantly broader (especially protocol "ip")
        if not self.is_significantly_broader(lower_rule, upper_rule):
            return None
        
        # Determine severity - broad rules making specific rules unreachable
        if lower_rule.action in ['pass'] and upper_rule.action in ['drop', 'reject']:
            severity = 'critical'
            issue = f"Broad {lower_rule.action.upper()} rule at line {self._ln(lower_line)} makes specific {upper_rule.action.upper()} rule unreachable (security bypass)"
            suggestion = f"Move line {self._ln(lower_line)} after line {self._ln(upper_line)} or make it more specific"
        elif lower_rule.action in ['pass', 'drop', 'reject'] and upper_rule.action == 'alert':
            severity = 'warning' 
            issue = f"Broad {lower_rule.action.upper()} rule at line {self._ln(lower_line)} makes specific ALERT rule unreachable (missing alerts)"
            suggestion = f"Move line {self._ln(lower_line)} after line {self._ln(upper_line)} or make it more specific"
        else:
            return None
        
        return {
            'upper_rule': upper_rule,
            'lower_rule': lower_rule, 
            'upper_line': upper_line,
            'lower_line': lower_line,
            'severity': severity,
            'issue': issue,
            'suggestion': suggestion
        }
    
    def rules_overlap_reverse(self, broader_rule: SuricataRule, specific_rule: SuricataRule, variables: Dict[str, str]) -> bool:
        """Check if broader rule would match traffic intended for specific rule"""
        # Protocol must be broader or equal
        if not self.is_equal_or_broader_protocol(broader_rule, specific_rule):
            return False
        
        # Direction must overlap
        if not self.directions_overlap(broader_rule.direction, specific_rule.direction):
            return False
        
        # Networks must overlap (broader rule contains specific rule's networks)
        if not (self.is_network_equal_or_broader(broader_rule.src_net, specific_rule.src_net, variables) and
                self.is_network_equal_or_broader(broader_rule.dst_net, specific_rule.dst_net, variables)):
            return False
        
        # Ports must overlap (broader rule contains specific rule's ports)
        if not (self.is_port_equal_or_broader(broader_rule.src_port, specific_rule.src_port, variables) and
                self.is_port_equal_or_broader(broader_rule.dst_port, specific_rule.dst_port, variables)):
            return False
        
        # Content must be broader or equal
        if not self.is_content_equal_or_broader(broader_rule, specific_rule):
            return False
        
        return True
    
    def is_significantly_broader(self, rule1: SuricataRule, rule2: SuricataRule) -> bool:
        """Check if rule1 is significantly broader than rule2 (not just marginally)"""
        # Protocol "ip" is significantly broader than specific protocols
        if rule1.protocol.lower() == 'ip' and rule2.protocol.lower() != 'ip':
            return True
        
        # "any" networks are significantly broader than specific networks
        if ((rule1.src_net == 'any' and rule2.src_net != 'any') or 
            (rule1.dst_net == 'any' and rule2.dst_net != 'any')):
            return True
        
        # "any" ports are significantly broader than specific ports
        if ((rule1.src_port == 'any' and rule2.src_port != 'any') or
            (rule1.dst_port == 'any' and rule2.dst_port != 'any')):
            return True
        
        # No content restrictions vs specific content. Logging and
        # descriptive options (alert, noalert, metadata, classtype, ...)
        # never restrict which traffic a rule matches, so they don't count.
        if not self._has_matching_options(rule1) and self._has_matching_options(rule2):
            return True
        
        # Flow-only keywords vs app-layer content matching
        # Example: "flow:to_server" (line 87) is significantly broader than
        # "ssl_state:...; ja4.hash; content:...; flowbits:..." (lines 93-96)
        content1 = self._keyword_content(rule1).lower()
        content2 = self._keyword_content(rule2).lower()
        
        if self.has_only_flow_keywords(content1) and not self.has_only_flow_keywords(content2):
            # Rule1 has only flow constraints, rule2 has actual content matching
            # HOWEVER: Rule1 is only "significantly broader" if it also has broad network/port scope
            # A flow-only rule targeting a specific IP and specific ports (e.g., AD ports)
            # is NOT broader than an app-layer rule targeting any destination
            # We need rule1 to be at least as broad in network/port scope as rule2
            rule1_has_narrower_scope = (
                (rule1.dst_net != 'any' and rule2.dst_net == 'any') or
                (rule1.src_net != 'any' and rule2.src_net == 'any') or
                (rule1.dst_port != 'any' and rule2.dst_port == 'any') or
                (rule1.src_port != 'any' and rule2.src_port == 'any')
            )
            if not rule1_has_narrower_scope:
                return True
        
        return False
    
    def check_protocol_layering_conflict(self, upper_rule: SuricataRule, lower_rule: SuricataRule,
                                        upper_line: int, lower_line: int, variables: Dict[str, str]) -> Optional[Dict]:
        """Check for protocol layering conflicts based on Suricata's rule type processing order
        
        Suricata processes rules in this order regardless of file position:
        1. SIG_TYPE_IPONLY (IP-only rules - processed first by IPONLY engine)
        2. SIG_TYPE_PKT (packet rules with variable-like keywords)
        3. SIG_TYPE_APPLAYER (application layer rules - processed last)
        
        This can cause conflicts when broader rules of a higher-priority type shadow 
        more specific rules of a lower-priority type.
        
        Args:
            upper_rule: Rule that appears first in the list
            lower_rule: Rule that appears later in the list
            upper_line: Line number of upper rule  
            lower_line: Line number of lower rule
            variables: Dictionary of network variable definitions
            
        Returns:
            Conflict dictionary if protocol layering conflict exists, None otherwise
        """
        
        # Determine Suricata rule types
        upper_type = self.get_suricata_rule_type(upper_rule)
        lower_type = self.get_suricata_rule_type(lower_rule)
        
        # Check for type-based processing conflicts (regardless of file order)
        self._pair_verified_clear = False
        type_conflict = self.check_rule_type_conflict(upper_rule, lower_rule, upper_line, lower_line, 
                                                     upper_type, lower_type, variables)
        if type_conflict:
            return type_conflict
        if self._pair_verified_clear:
            self._pair_verified_clear = False
            return None

        # Two packet rules: an address-level (geoip) drop against another
        # packet rule (design 3.2).
        if upper_type == 'SIG_TYPE_PKT' and lower_type == 'SIG_TYPE_PKT':
            pair = self._packet_pair_finding(upper_rule, lower_rule, upper_line, lower_line, variables)
            if pair is not None:
                finding, sev = pair
                if finding is None:
                    return None
                return tag_finding(finding, Category.PROTOCOL_LAYERING, sev)
        
        # Original protocol layering logic for low-level vs high-level protocols
        return self.check_traditional_protocol_layering(upper_rule, lower_rule, upper_line, lower_line, variables)
    
    def get_detailed_suricata_rule_type(self, rule: SuricataRule) -> str:
        """Determine detailed Suricata rule type (all 10 official types)
        
        Per https://docs.suricata.io/en/latest/rules/rule-types.html
        
        Returns one of:
        - SIG_TYPE_DEONLY (Decoder Events Only)
        - SIG_TYPE_IPONLY (IP Only)
        - SIG_TYPE_LIKE_IPONLY (IP Only with negated addresses)
        - SIG_TYPE_PDONLY (Protocol Detection Only)
        - SIG_TYPE_PKT (Packet)
        - SIG_TYPE_PKT_STREAM (Packet-Stream)
        - SIG_TYPE_STREAM (Stream)
        - SIG_TYPE_APPLAYER (Application Layer Protocol)
        - SIG_TYPE_APP_TX (Application Layer Transaction)
        - SIG_TYPE_NOT_SET (error/unknown)

        The type is the one AWS Network Firewall acts on (live-verified),
        which differs from the Suricata documentation in places: an
        application-protocol rule without a buffer or payload keeps flow
        scope even with flow:established. Cached per rule text.
        """
        return self._static_facts(rule).sig_type

    @staticmethod
    def _static_facts(rule) -> RuleFacts:
        return _static_rule_facts(getattr(rule, 'protocol', '') or '',
                                  getattr(rule, 'src_net', '') or '',
                                  getattr(rule, 'dst_net', '') or '',
                                  getattr(rule, 'original_options', '') or '',
                                  getattr(rule, 'content', '') or '')

    def _rule_facts(self, rule) -> RuleFacts:
        """The rule's RuleFacts, with ``conditional`` for this run."""
        return self._static_facts(rule)._replace(conditional=self._flowbits_conditional(rule))
    
    def _has_negated_addresses(self, src_net: str, dst_net: str) -> bool:
        """Check if network specification contains negated addresses
        
        Examples:
        - ![10.0.0.0/8] - negated group
        - [10.0.0.0/8,!10.0.0.5] - group with negation
        - !192.168.1.0/24 - simple negation
        """
        return _negated_address(src_net, dst_net)
    
    def map_detailed_to_simplified(self, detailed_type: str) -> str:
        """Map detailed 10-type classification to simplified 3-tier for conflict detection
        
        Per detect.h signature_properties:
        - SIG_TYPE_NOT_SET:    SIG_PROP_FLOW_ACTION_PACKET
        - SIG_TYPE_IPONLY:     SIG_PROP_FLOW_ACTION_FLOW
        - SIG_TYPE_LIKE_IPONLY: SIG_PROP_FLOW_ACTION_FLOW
        - SIG_TYPE_PDONLY:     SIG_PROP_FLOW_ACTION_FLOW
        - SIG_TYPE_DEONLY:     SIG_PROP_FLOW_ACTION_PACKET
        - SIG_TYPE_PKT:        SIG_PROP_FLOW_ACTION_PACKET
        - SIG_TYPE_PKT_STREAM: SIG_PROP_FLOW_ACTION_FLOW_IF_STATEFUL
        - SIG_TYPE_STREAM:     SIG_PROP_FLOW_ACTION_FLOW_IF_STATEFUL
        - SIG_TYPE_APPLAYER:   SIG_PROP_FLOW_ACTION_FLOW
        - SIG_TYPE_APP_TX:     SIG_PROP_FLOW_ACTION_FLOW
        
        For AWS Network Firewall (always stateful), PKT_STREAM and STREAM have
        FLOW_IF_STATEFUL which means FLOW action scope in the stateful path.
        We map them to APPLAYER (flow-scope) rather than PKT (packet-scope).
        
        Args:
            detailed_type: One of the 10 detailed SIG_TYPE_* values
        
        Returns:
            Simplified type: SIG_TYPE_IPONLY, SIG_TYPE_PKT, or SIG_TYPE_APPLAYER
        """
        mapping = {
            'SIG_TYPE_DEONLY': 'SIG_TYPE_PKT',          # SIG_PROP_FLOW_ACTION_PACKET
            'SIG_TYPE_IPONLY': 'SIG_TYPE_IPONLY',       # SIG_PROP_FLOW_ACTION_FLOW (IP-only engine)
            'SIG_TYPE_LIKE_IPONLY': 'SIG_TYPE_IPONLY',  # SIG_PROP_FLOW_ACTION_FLOW (IP-only engine)
            'SIG_TYPE_PDONLY': 'SIG_TYPE_APPLAYER',     # SIG_PROP_FLOW_ACTION_FLOW
            'SIG_TYPE_PKT': 'SIG_TYPE_PKT',             # SIG_PROP_FLOW_ACTION_PACKET
            'SIG_TYPE_PKT_STREAM': 'SIG_TYPE_APPLAYER', # SIG_PROP_FLOW_ACTION_FLOW_IF_STATEFUL → FLOW in AWS NF (always stateful)
            'SIG_TYPE_STREAM': 'SIG_TYPE_APPLAYER',     # SIG_PROP_FLOW_ACTION_FLOW_IF_STATEFUL → FLOW in AWS NF (always stateful)
            'SIG_TYPE_APPLAYER': 'SIG_TYPE_APPLAYER',   # SIG_PROP_FLOW_ACTION_FLOW
            'SIG_TYPE_APP_TX': 'SIG_TYPE_APPLAYER',     # SIG_PROP_FLOW_ACTION_FLOW
            'SIG_TYPE_NOT_SET': 'SIG_TYPE_IPONLY',      # Default to IP-only
        }
        return mapping.get(detailed_type, 'SIG_TYPE_IPONLY')
    
    def get_display_label_for_type(self, detailed_type: str) -> str:
        """Get display label for SIG type (raw constant names)
        
        Args:
            detailed_type: One of the 10 detailed SIG_TYPE_* values
        
        Returns:
            Raw constant name for UI display (3-11 characters)
        """
        labels = {
            'SIG_TYPE_DEONLY': 'DEONLY',
            'SIG_TYPE_IPONLY': 'IPONLY',
            'SIG_TYPE_LIKE_IPONLY': 'LIKE_IPONLY',
            'SIG_TYPE_PDONLY': 'PDONLY',
            'SIG_TYPE_PKT': 'PKT',
            'SIG_TYPE_PKT_STREAM': 'PKT_STREAM',
            'SIG_TYPE_STREAM': 'STREAM',
            'SIG_TYPE_APPLAYER': 'APPLAYER',
            'SIG_TYPE_APP_TX': 'APP_TX',
            'SIG_TYPE_NOT_SET': '(unset)',
        }
        return labels.get(detailed_type, '(unset)')
    
    def get_suricata_rule_type(self, rule: SuricataRule) -> str:
        """Determine Suricata rule type for conflict detection (simplified 3-tier)
        
        This uses the detailed classification but maps to simplified 3-tier system
        for AWS Network Firewall conflict detection.
        
        Per https://docs.suricata.io/en/latest/rules/rule-types.html
        """
        detailed_type = self.get_detailed_suricata_rule_type(rule)
        return self.map_detailed_to_simplified(detailed_type)
    
    # Direction-generalized geoip regex (Requirement 5.3 / investigation NEW
    # ITEM B): the existing reuse regex at the shadowing path only matches
    # ``geoip:dst,`` — here we accept any direction token and both positive and
    # negated (``!``) country tokens so ``geoip:any,...`` / ``geoip:src,...``
    # forms are parsed.
    _GEOIP_COUNTRY_RE = re.compile(r'geoip:(?:any|src|dst),([A-Z,!]+)', re.IGNORECASE)

    def _rule_full_content(self, rule) -> str:
        """The rule's options (original_options, else content) with quoted
        values masked, so keyword tests (geoip, app-layer-protocol) never
        match text inside msg or other quoted values. Case is preserved."""
        return self._keyword_text(rule)

    # ------------------------------------------------------------------
    # Option text views (see _option_views). Every keyword test reads a
    # view in which quoted values are masked, so words inside msg, content,
    # pcre or any other quoted value never count as keywords.
    # ------------------------------------------------------------------
    @staticmethod
    def _views(rule):
        return _option_views(getattr(rule, 'original_options', '') or '',
                             getattr(rule, 'content', '') or '')

    def _option_content(self, rule) -> str:
        """The rule's content options (msg/sid/rev excluded), values kept."""
        return self._views(rule)[0]

    def _has_matching_options(self, rule) -> bool:
        """True when the rule has an option that affects which traffic it
        matches (any keyword outside _NON_MATCHING_NAMES)."""
        return bool(_keyword_names_and_flow(self._keyword_content(rule))[0])

    def _keyword_content(self, rule) -> str:
        """_option_content with quoted values masked (case preserved)."""
        return self._views(rule)[1]

    def _keyword_text(self, rule) -> str:
        """original_options (else content) with quoted values masked (case
        preserved). Replaces scanning ``content + ' ' + original_options``."""
        return self._views(rule)[2]

    def _geoip_positive_countries(self, full_content: str):
        """Return the set of positive (non-negated) country codes in the first
        geoip qualifier of ``full_content``, or an empty set when there is no
        geoip qualifier / no positive country. ``!`` tokens are stripped."""
        match = self._GEOIP_COUNTRY_RE.search(full_content or '')
        if not match:
            return set()
        countries = set()
        for token in match.group(1).split(','):
            token = token.strip()
            if not token or token.startswith('!'):
                continue
            countries.add(token.upper())
        return countries

    def _geoip_specificity(self, rule) -> Optional[str]:
        """Classify a rule's geoip qualifier.

        Returns:
          * ``'positive'`` — Positive_Specific_GeoIP: a geoip qualifier with at
            least one country code and NO ``,!`` negation token
            (e.g. ``geoip:any,AF,BY``).
          * ``'negated'`` — Negated_GeoIP: a geoip qualifier containing a ``,!``
            negation token (e.g. ``geoip:any,!CA,!US``), which is genuinely broad.
          * ``None`` — no geoip qualifier, or a bare ``geoip:any`` with no country
            codes (Requirement 4.4).

        Reuses the ``',!'`` discriminator of the shadowing path (lines 733-734 /
        1008-1009) applied to the rule's full content (Requirement 4.3, 5.3).
        """
        full_content = self._rule_full_content(rule)
        lowered = full_content.lower()
        if 'geoip:' not in lowered:
            return None
        if ',!' in full_content:
            return 'negated'
        if self._geoip_positive_countries(full_content):
            return 'positive'
        # geoip present but no positive country and no negation (bare geoip:any)
        return None

    def _is_app_layer_protocol_enforcement(self, rule) -> bool:
        """True iff the rule uses ``app-layer-protocol:!<proto>`` — a
        PDONLY->APPLAYER deliberate egress-enforcement rule (investigation
        NEW ITEM C / sample lines 11/13/15)."""
        full_content = self._rule_full_content(rule).lower()
        return bool(re.search(r'app-layer-protocol:\s*!\w+', full_content))

    def file_order_suggestion(self, upper_line, lower_line, higher_priority_is_upper, action_kind,
                              higher_kind=None, lower_protocol=None):
        """Compose a correct inter-type protocol-layering suggestion
        (Defect #1, Requirement 8).

        ``upper_line`` / ``lower_line`` are the TRUE file positions of the pair
        (``upper_line`` is the physically-earlier rule by construction of the
        pairwise loop). ``higher_priority_is_upper`` is True when the
        higher-PROCESSING-PRIORITY rule is the physically-upper one.
        ``action_kind`` selects the mitigation phrasing:
          * ``'block_pass'``   — drop/reject (higher) vs pass (lower)
          * ``'allow_block'``  — pass (higher) vs drop/reject (lower)
          * ``'block_alert'``  — drop/reject (higher) vs alert (lower)
          * ``'redundant'``    — drop/reject vs drop/reject

        Decision (why no "move above" is ever offered here): this helper serves
        the INTER-TYPE protocol-layering path (IPONLY < PKT < APPLAYER), where
        Suricata's processing order is determined by rule TYPE, not by file
        position. Reordering the rules in the file therefore does NOT change
        which rule pre-empts which — moving the lower-priority rule above the
        higher-priority one is a no-op in BOTH directions, so suggesting it is
        misleading (the problem the user reported). The only effective remedies
        are to constrain the higher-priority rule so it stops pre-empting (add
        flow keywords, tighten scope, add a country/geo qualifier) or to accept
        the behavior if it is intended. (The traditional low-level-vs-high-level
        protocol path, where a file reorder CAN help, composes its own
        file-order advice separately and does not call this helper.) The file
        line numbers are used only to NAME the two rules, never to advise a
        move.
        """
        # Resolve the higher-priority and lower-priority rules' true file lines
        # (used only to name the rules in the advice).
        if higher_priority_is_upper:
            higher_file_line = upper_line
            lower_file_line = lower_line
        else:
            higher_file_line = lower_line
            lower_file_line = upper_line

        constrain = (
            "constrain the higher-priority rule at line {hi} "
            "(add flow keywords, tighten scope, or add a country qualifier) "
            "so it no longer pre-empts the rule at line {lo}"
        ).format(hi=self._ln(higher_file_line), lo=self._ln(lower_file_line))

        pos = ("file or rule group position" if self._cross_group(upper_line, lower_line)
               else "file position")

        # A file-order move cannot fix type-based processing order, so advise
        # constraining the higher-priority rule (or accepting the behavior).
        # Reordering is never suggested here.
        if action_kind == 'redundant':
            # ``higher_kind`` ("IP-only" or "packet") and ``lower_protocol``
            # ("TLS") name the two rules; both are optional.
            order = ("order in the policy" if self._cross_group(upper_line, lower_line)
                     else "order in the file")
            hi = self._ln(higher_file_line)
            lo = self._ln(lower_file_line)
            return (
                "{nr}: the {kind}rule at line {hi} acts on the connection's first packet, "
                "before line {lo} can see the {proto}data, whatever their {order}. If line "
                "{lo} should act on that traffic, narrow line {hi} (tighten its addresses or "
                "ports) so it no longer matches it; otherwise remove line {lo}'s overlap with "
                "line {hi}, or leave as-is if intended."
            ).format(nr=self._no_reorder(upper_line, lower_line),
                     kind=(higher_kind + " ") if higher_kind else "",
                     proto=(lower_protocol + " ") if lower_protocol else "application ",
                     hi=hi, lo=lo, order=order)
        return (
            "{nr} (processing order is "
            "determined by rule type, not {pos}); {constrain}, or "
            "leave as-is if intended."
        ).format(nr=self._no_reorder(upper_line, lower_line), pos=pos, constrain=constrain)

    def check_rule_type_conflict(self, upper_rule: SuricataRule, lower_rule: SuricataRule,
                                upper_line: int, lower_line: int, upper_type: str, lower_type: str,
                                variables: Dict[str, str]) -> Optional[Dict]:
        """Check for conflicts based on Suricata rule type processing order"""
        
        # Rule type processing priority (1 = processes first, 3 = processes last)
        type_priority = {
            'SIG_TYPE_IPONLY': 1,     # Process FIRST - basic IP/TCP/UDP rules without keywords
            'SIG_TYPE_PKT': 2,        # Process SECOND - rules with flow keywords  
            'SIG_TYPE_APPLAYER': 3    # Process LAST - rules with app-layer-protocol or application protocols
        }
        
        # Look for cases where a higher-priority type rule could shadow a lower-priority type rule
        # regardless of file order
        higher_priority_rule = None
        lower_priority_rule = None
        higher_line = None
        lower_line_num = None
        
        if type_priority[upper_type] < type_priority[lower_type]:
            # Upper rule has higher processing priority
            higher_priority_rule = upper_rule
            lower_priority_rule = lower_rule
            higher_line = upper_line
            lower_line_num = lower_line
        elif type_priority[lower_type] < type_priority[upper_type]:
            # Lower rule has higher processing priority  
            higher_priority_rule = lower_rule
            lower_priority_rule = upper_rule
            higher_line = lower_line
            lower_line_num = upper_line
        else:
            # Same type priority - this is NOT a protocol layering conflict
            # It's an intra-type ordering issue handled separately
            return None
        
        # Check if the higher priority rule is a low-level protocol rule
        # that could shadow the more specific lower priority rule
        higher_protocol = higher_priority_rule.protocol.lower()
        higher_content = (higher_priority_rule.content or '').lower()
        
        # Only flag if the higher priority rule is a low-level protocol
        if higher_protocol not in ['ip', 'icmp', 'udp', 'tcp']:
            return None
        
        # Check if higher priority rule could shadow lower priority rule
        if not self.rules_could_match_same_traffic(higher_priority_rule, lower_priority_rule, variables):
            return None
        
        higher_rule_type = self.get_suricata_rule_type(higher_priority_rule)

        # UDP first-packet pair (verified live on AWS Network Firewall): an
        # IP-only udp/ip rule and an application rule for a protocol that runs
        # over UDP meet on the client's first packet (the query), so the
        # earlier rule in the file decides.
        if self._udp_first_packet_pair(higher_priority_rule, lower_priority_rule):
            special = self._first_packet_or_handshake_finding(
                upper_rule, lower_rule, upper_line, lower_line,
                higher_priority_rule, lower_priority_rule,
                higher_line, lower_line_num, higher_line == upper_line, False,
                self.get_display_label_for_type(self.get_detailed_suricata_rule_type(higher_priority_rule)),
                variables, udp_pair=True)
            if special is None or special[0] is None:
                return None
            finding, sev = special
            return tag_finding(finding, Category.PROTOCOL_LAYERING, sev)

        # Packet pass above an application-layer drop (verified live on AWS
        # Network Firewall): the pass covers each packet it matches, including
        # the one that carries the application data, so the drop never acts
        # on that traffic. With the drop earlier in the file the drop decides
        # that packet, so there is no finding.
        if (higher_rule_type == 'SIG_TYPE_PKT'
                and self._pkt_pass_matches_client_data(higher_priority_rule)
                and (lower_priority_rule.action or '').lower() in ('drop', 'reject')
                and self.get_detailed_suricata_rule_type(lower_priority_rule) in _APP_DROP_TYPES
                and not self._acts_on_server_data(lower_priority_rule)):
            if higher_line != upper_line:
                return None
            covers = self._pass_covers_drop(higher_priority_rule, lower_priority_rule, variables)
            made = self._packet_pass_app_drop_finding(
                upper_rule, lower_rule, upper_line, lower_line,
                higher_priority_rule, lower_priority_rule, higher_line, lower_line_num, covers)
            # A Critical shadowing finding for the same pair is kept instead
            # (see _deduplicate_protocol_layering_conflicts).
            self._packet_pass_meta().add(id(made))
            if covers:
                return tag_finding(made, Category.PROTOCOL_LAYERING, Severity.WARNING)
            return tag_finding(made, Category.PROTOCOL_LAYERING, Severity.INFORMATIONAL)

        # Handshake drop (verified live on AWS Network Firewall): a packet-level
        # drop/reject whose only option is a flow keyword without
        # 'established' (e.g. flow:to_server) matches the TCP handshake
        # packets, so it kills the connection before any application-layer
        # rule can match, whatever the file order. Its flow keyword is NOT a
        # mitigation here, and the breadth test below does not apply (a drop
        # on port 443 still blocks every TLS connection to 443). Flag it only
        # when the drop covers the application rule's networks, so a
        # deliberately narrow block (one destination IP) is not reported.
        handshake_drop = (higher_rule_type == 'SIG_TYPE_PKT'
                          and self._pkt_rule_acts_on_handshake(higher_priority_rule))
        address_level_drop = handshake_drop and self._static_facts(higher_priority_rule).address_level
        geoip_handshake_drop = address_level_drop or (
            handshake_drop and self._geoip_flow_handshake(higher_priority_rule))
        if handshake_drop:
            if not self._networks_cover(higher_priority_rule, lower_priority_rule, variables):
                # An address-level drop without a direction of its own also
                # matches the server's handshake reply (reversed or <> header).
                if not (address_level_drop and self._networks_cover_reversed(
                        higher_priority_rule, lower_priority_rule, variables)):
                    return None
        else:
            # Check if higher priority rule is SIGNIFICANTLY broader than lower priority rule
            # This is critical - we only flag if the shadowing is meaningful
            if not self.is_significantly_broader(higher_priority_rule, lower_priority_rule):
                return None

            # Other packet rules get no inter-type finding: handshake drops
            # and packet passes above application-layer drops were handled
            # above. Rules with flow keywords (like flow:established) work
            # with app-layer rules, and for per-packet keywords (flags,
            # itype, ttl, dsize, ...) whether a handshake or data packet
            # matches depends on the value, so no claim is made.
            if higher_rule_type == 'SIG_TYPE_PKT':
                return None
        # If it's IPONLY (no keywords), we continue to flag it
        
        # An IP-only rule against a packet rule with a per-packet keyword
        # (itype, flags, ttl, ...): whether that rule matches the IP-only
        # rule's first packet in a direction depends on the value, so no
        # claim is made (live R7s: an itype pass above an IP-only reply drop
        # passes the reply).
        if (higher_rule_type == 'SIG_TYPE_IPONLY'
                and self.get_detailed_suricata_rule_type(lower_priority_rule) == 'SIG_TYPE_PKT'
                and self._has_per_packet_keyword(lower_priority_rule)):
            return None

        # ------------------------------------------------------------------
        # Informational-layering reframe (Requirements 4, 5, 6) and
        # file-order-aware suggestions (Requirement 8).
        #
        # Decide, on the GeoIP code path itself (NOT the flow-keyword gate),
        # whether this interaction is a deliberate/benign partial pre-emption:
        #   (a) the higher-priority rule carries a Positive_Specific_GeoIP
        #       qualifier (>=1 country, no ',!'), OR
        #   (b) the lower (higher-layer) counterpart is an
        #       app-layer-protocol:!<proto> enforcement rule.
        # A Negated_GeoIP higher rule stays significant (default Warning).
        # ------------------------------------------------------------------
        geo = self._geoip_specificity(higher_priority_rule)
        applayer_enforcement = self._is_app_layer_protocol_enforcement(lower_priority_rule)
        informational = (geo == 'positive') or applayer_enforcement

        # Do NOT downgrade a genuine same/subset-country shadow: if the higher
        # rule is positive-geoip AND the lower rule is confined to the same or a
        # subset country set, keep it significant (Requirement 4.7). Uses the
        # direction-generalized positive-country extraction.
        if geo == 'positive':
            higher_countries = self._geoip_positive_countries(
                self._rule_full_content(higher_priority_rule))
            lower_countries = self._geoip_positive_countries(
                self._rule_full_content(lower_priority_rule))
            lower_is_negated = self._geoip_specificity(lower_priority_rule) == 'negated'
            if lower_countries and not lower_is_negated and lower_countries.issubset(higher_countries):
                # The lower rule is itself scoped to the same/subset countries,
                # so the higher rule genuinely shadows it -> not informational.
                informational = False

        # geoip handshake drops (user decision 2026-12-25):
        # * against a drop or reject there is no finding: both block, and the
        #   lower rule still acts on the traffic the geoip rule does not match
        #   (for example the excluded countries of geoip:any,!CA,!US);
        # * a positive country list blocks only that country's traffic, which
        #   is what the rule is for, so there is no finding unless the other
        #   rule is confined to the same countries (then the Warning below).
        if geoip_handshake_drop:
            if ((lower_priority_rule.action or '').lower() in ('drop', 'reject')
                    or (geo == 'positive' and informational and not applayer_enforcement)):
                # Verified not a conflict: the caller must not fall back to the
                # traditional layering check for this pair.
                self._pair_verified_clear = True
                return None

        # True relative file position of the higher-PRIORITY rule.
        higher_priority_is_upper = (higher_line == upper_line)

        # Generate conflict description based on rule actions
        higher_type_name = higher_priority_rule.protocol.upper()
        lower_type_name = lower_priority_rule.protocol.upper()
        higher_type_label = self.get_display_label_for_type(self.get_detailed_suricata_rule_type(higher_priority_rule))

        def _informational_issue(effect_clause):
            if geoip_handshake_drop:
                return (
                    "{hp} rule at line {hl} ({lbl}) matches the connection's handshake "
                    "packets, so it acts before the {lp} rule at line {ll} can inspect "
                    "application data, but only for the specific traffic it matches "
                    "({eff}); line {ll} still applies to all other traffic. No "
                    "action is required unless this overlap was unintended."
                ).format(hp=higher_type_name, hl=self._ln(higher_line), lbl=higher_type_label,
                         lp=lower_type_name, ll=self._ln(lower_line_num), eff=effect_clause)
            return (
                "{hp} rule at line {hl} ({lbl}) is processed before {lp} rule "
                "at line {ll} due to protocol layering, but it pre-empts "
                "line {ll} only for the specific traffic it matches ({eff}); "
                "line {ll} still applies to all other traffic. No action "
                "is required unless this overlap was unintended."
            ).format(hp=higher_type_name, hl=self._ln(higher_line), lbl=higher_type_label,
                     lp=lower_type_name, ll=self._ln(lower_line_num), eff=effect_clause)

        def _reframed_suggestion():
            # Benign partial-pre-emption wording: never "redundant/unreachable"
            # and never an already-occupied move. Advise narrowing the
            # higher-priority rule only if the overlap was unintended.
            return (
                "No change needed unless the overlap was unintended; if it was, "
                "constrain the higher-priority rule at line {hl} "
                "(add flow keywords, tighten scope, or adjust the country "
                "qualifier) so it no longer pre-empts the rule at line {ll}."
            ).format(hl=self._ln(higher_line), ll=self._ln(lower_line_num))

        if not informational:
            special = self._first_packet_or_handshake_finding(
                upper_rule, lower_rule, upper_line, lower_line,
                higher_priority_rule, lower_priority_rule,
                higher_line, lower_line_num, higher_priority_is_upper,
                handshake_drop, higher_type_label, variables)
            if special is not None:
                # (None, None) means: verified not a conflict for this pair.
                finding, sev = special
                if finding is None:
                    return None
                return tag_finding(finding, Category.PROTOCOL_LAYERING, sev)

            # An IP-only drop that covers only part of the application rule's
            # traffic, by port, by transport or by address (live N1, T1 for
            # the handshake forms): Informational, naming the part it blocks.
            if (higher_rule_type == 'SIG_TYPE_IPONLY'
                    and (higher_priority_rule.action or '').lower() in ('drop', 'reject')
                    and (lower_priority_rule.action or '').lower() in ('pass', 'alert', 'drop', 'reject')):
                addresses_cover = self._networks_cover(
                    higher_priority_rule, lower_priority_rule, variables)
                scope = self._drop_coverage(
                    higher_priority_rule, lower_priority_rule, variables,
                    addresses_cover=addresses_cover)
                if scope is None and not addresses_cover:
                    # The drop covers the rule's ports and transport but only
                    # some of its addresses: still only part of its traffic.
                    app_proto = self._overlap_protocol(lower_priority_rule)
                    if _app_transports(app_proto) is not None:
                        scope = "the {0} traffic it matches".format(app_proto.upper())
                if scope is not None:
                    dparts = self._drop_coverage(
                        higher_priority_rule, lower_priority_rule, variables,
                        addresses_cover=addresses_cover, as_parts=True)
                    issue, suggestion = self._ip_only_partial_drop_texts(
                        higher_type_name, self._ln(higher_line), higher_type_label,
                        lower_type_name, self._ln(lower_line_num), scope,
                        self._overlap_protocol(lower_priority_rule).upper(),
                        dparts[2] if dparts else None)
                    return self._mark_partial(tag_finding({
                        'upper_rule': upper_rule,
                        'lower_rule': lower_rule,
                        'upper_line': upper_line,
                        'lower_line': lower_line,
                        'severity': 'protocol_layering',
                        'issue': issue,
                        'suggestion': suggestion,
                    }, Category.PROTOCOL_LAYERING, Severity.INFORMATIONAL),
                        'drop', higher_line, lower_line_num, higher_priority_rule,
                        lower_priority_rule, higher_type_label,
                        transport=dparts[1] if dparts else None,
                        ports=dparts[2] if dparts else None, addresses_cover=addresses_cover)

            # An IP-only pass that covers only part of the application drop's
            # traffic, by port, by transport or by address (live S7: the pass
            # decides at the SYN, whatever the file order): Informational,
            # naming the part it allows.
            if (higher_rule_type == 'SIG_TYPE_IPONLY'
                    and (higher_priority_rule.action or '').lower() == 'pass'
                    and (lower_priority_rule.action or '').lower() in ('drop', 'reject')):
                parts = self._drop_coverage(higher_priority_rule, lower_priority_rule, variables,
                                            standard_ports=False, as_parts=True)
                addresses_cover = self._networks_cover(
                    higher_priority_rule, lower_priority_rule, variables)
                if parts is None and not addresses_cover:
                    # The pass covers the drop's ports and transport but only
                    # some of its addresses: still only part of its traffic.
                    app_proto = self._overlap_protocol(lower_priority_rule)
                    if _app_transports(app_proto) is not None:
                        parts = (app_proto.upper(), None, None)
                if parts is not None:
                    issue, suggestion = self._ip_only_partial_pass_texts(
                        higher_type_name, self._ln(higher_line), higher_type_label,
                        lower_type_name, (lower_priority_rule.action or '').lower(),
                        self._ln(lower_line_num), parts, addresses_cover)
                    return self._mark_partial(tag_finding({
                        'upper_rule': upper_rule,
                        'lower_rule': lower_rule,
                        'upper_line': upper_line,
                        'lower_line': lower_line,
                        'severity': 'protocol_layering',
                        'issue': issue,
                        'suggestion': suggestion,
                    }, Category.PROTOCOL_LAYERING, Severity.INFORMATIONAL),
                        'pass', higher_line, lower_line_num, higher_priority_rule,
                        lower_priority_rule, higher_type_label,
                        transport=parts[1], ports=parts[2], addresses_cover=addresses_cover)

        result = None

        if (higher_priority_rule.action in ['drop', 'reject'] and 
            lower_priority_rule.action == 'pass'):
            action_kind = 'block_pass'
            if informational:
                issue = _informational_issue(
                    "traffic the higher-priority rule is scoped to block")
                suggestion = _reframed_suggestion()
            else:
                issue = (f"{higher_type_name} rule at line {self._ln(higher_line)} ({higher_type_label}) "
                        f"will be processed before {lower_type_name} rule at line {self._ln(lower_line_num)} due to protocol layering, "
                        f"potentially blocking traffic that should be allowed")
                suggestion = self.file_order_suggestion(
                    upper_line, lower_line, higher_priority_is_upper, action_kind)
            result = {
                'upper_rule': upper_rule,
                'lower_rule': lower_rule,
                'upper_line': upper_line,
                'lower_line': lower_line,
                'severity': 'protocol_layering',
                'issue': issue,
                'suggestion': suggestion
            }
        
        elif (higher_priority_rule.action == 'pass' and 
              lower_priority_rule.action in ['drop', 'reject']):
            action_kind = 'allow_block'
            if informational:
                issue = _informational_issue(
                    "traffic the higher-priority rule is scoped to allow")
                suggestion = _reframed_suggestion()
            else:
                issue = (f"{higher_type_name} rule at line {self._ln(higher_line)} ({higher_type_label}) "
                        f"will be processed before {lower_type_name} rule at line {self._ln(lower_line_num)} due to protocol layering, "
                        f"potentially allowing traffic that should be blocked")
                suggestion = self.file_order_suggestion(
                    upper_line, lower_line, higher_priority_is_upper, action_kind)
            result = {
                'upper_rule': upper_rule,
                'lower_rule': lower_rule,
                'upper_line': upper_line,
                'lower_line': lower_line,
                'severity': 'protocol_layering',
                'issue': issue,
                'suggestion': suggestion
            }
        
        elif (higher_priority_rule.action in ['drop', 'reject'] and 
              lower_priority_rule.action == 'alert'):
            action_kind = 'block_alert'
            if informational:
                issue = _informational_issue(
                    "traffic the higher-priority rule is scoped to block")
                suggestion = _reframed_suggestion()
            else:
                issue = (f"{higher_type_name} rule at line {self._ln(higher_line)} ({higher_type_label}) "
                        f"will be processed before {lower_type_name} rule at line {self._ln(lower_line_num)} due to protocol layering, "
                        f"preventing alerts from being generated")
                suggestion = self.file_order_suggestion(
                    upper_line, lower_line, higher_priority_is_upper, action_kind)
            result = {
                'upper_rule': upper_rule,
                'lower_rule': lower_rule,
                'upper_line': upper_line,
                'lower_line': lower_line,
                'severity': 'protocol_layering',
                'issue': issue,
                'suggestion': suggestion
            }
        
        elif (higher_priority_rule.action in ['drop', 'reject'] and 
              lower_priority_rule.action in ['drop', 'reject']):
            action_kind = 'redundant'
            if informational:
                issue = _informational_issue(
                    "traffic the higher-priority rule is scoped to block")
                suggestion = _reframed_suggestion()
            else:
                issue = (f"{higher_type_name} rule at line {self._ln(higher_line)} ({higher_type_label}) "
                        f"blocks this traffic on the connection's first packet, before the "
                        f"{lower_type_name} rule at line {self._ln(lower_line_num)} can match, so line "
                        f"{self._ln(lower_line_num)} is redundant for that traffic.")
                suggestion = self.file_order_suggestion(
                    upper_line, lower_line, higher_priority_is_upper, action_kind,
                    higher_kind='IP-only' if higher_rule_type == 'SIG_TYPE_IPONLY' else 'packet',
                    lower_protocol=self._overlap_protocol(lower_priority_rule).upper())
            result = {
                'upper_rule': upper_rule,
                'lower_rule': lower_rule,
                'upper_line': upper_line,
                'lower_line': lower_line,
                'severity': 'protocol_layering',
                'issue': issue,
                'suggestion': suggestion
            }
        
        if result is None:
            return None
        
        # Category is always Protocol_Layering; Severity is Informational for the
        # reframe cases, Warning by default (Requirements 6.1-6.3).
        sev = Severity.INFORMATIONAL if informational else Severity.WARNING
        return tag_finding(result, Category.PROTOCOL_LAYERING, sev)
    
    def rules_could_match_same_traffic(self, rule1: SuricataRule, rule2: SuricataRule, variables: Dict[str, str]) -> bool:
        """Check if two rules could potentially match the same traffic"""
        # Networks must overlap
        if not (self.networks_overlap_loose(rule1.src_net, rule2.src_net, variables) and
                self.networks_overlap_loose(rule1.dst_net, rule2.dst_net, variables)):
            return False
        
        # Ports must overlap  
        if not (self.ports_overlap_loose(rule1.src_port, rule2.src_port, variables) and
                self.ports_overlap_loose(rule1.dst_port, rule2.dst_port, variables)):
            return False
        
        # Direction must overlap
        if not self.directions_overlap(rule1.direction, rule2.direction):
            return False
        
        # Protocol compatibility check
        if not self.protocols_could_match_same_traffic(rule1, rule2):
            return False
        
        # Check if rules have mutually exclusive flow states (e.g., handshake vs application layer)
        if self.flow_states_are_mutually_exclusive(rule1, rule2):
            return False
        
        return True
    
    def protocols_could_match_same_traffic(self, rule1: SuricataRule, rule2: SuricataRule) -> bool:
        """Check if two rules' protocol specifications could match the same traffic

        The Overlap_Test protocol part (Protocol_Table): ``ip`` overlaps every
        protocol, ``tcp`` / ``udp`` overlap the application protocols that run
        over them, two different application protocols never overlap, and a
        tcp/udp/ip rule with a positive ``app-layer-protocol:X`` is compared as
        protocol X. The negated ``app-layer-protocol:!X`` form keeps its own
        handling below.
        """
        proto1 = rule1.protocol.lower()
        proto2 = rule2.protocol.lower()
        eff1 = self._overlap_protocol(rule1)
        eff2 = self._overlap_protocol(rule2)
        
        # Same protocol always matches
        if proto1 == proto2 and eff1 == eff2:
            return True
        
        # Different base protocols (TCP vs ICMP vs UDP) cannot match the same traffic
        base_protocols = {'tcp', 'icmp', 'udp'}
        if proto1 in base_protocols and proto2 in base_protocols and proto1 != proto2:
            return False
        
        # Check if rule1 has app-layer-protocol restrictions that could match rule2's protocol
        rule1_content = self._keyword_content(rule1).lower()
        if 'app-layer-protocol:!' in rule1_content:
            # Extract what protocols are excluded
            excluded_pattern = re.search(r'app-layer-protocol:!(\w+)', rule1_content)
            if excluded_pattern:
                excluded_protocol = excluded_pattern.group(1)
                # If rule2's protocol IS the excluded protocol, rule1 CANNOT match rule2's traffic
                if proto2 == excluded_protocol:
                    return False
                # If rule2's protocol is not the excluded protocol, rule1 could match rule2's traffic
                return True
        
        # Check if rule2 has app-layer-protocol restrictions that could match rule1's protocol
        rule2_content = self._keyword_content(rule2).lower()
        if 'app-layer-protocol:!' in rule2_content:
            # Extract what protocols are excluded
            excluded_pattern = re.search(r'app-layer-protocol:!(\w+)', rule2_content)
            if excluded_pattern:
                excluded_protocol = excluded_pattern.group(1)
                # If rule1's protocol IS the excluded protocol, rule2 CANNOT match rule1's traffic
                if proto1 == excluded_protocol:
                    return False
                # If rule1's protocol is not the excluded protocol, rule2 could match rule1's traffic
                return True
        
        if eff1 == eff2:
            return True
        
        # IP can match any protocol (IP is the base layer for all)
        if eff1 == 'ip' or eff2 == 'ip':
            return True
        
        # tcp / udp match the application protocols that run over them.
        for low, app in ((eff1, eff2), (eff2, eff1)):
            if low in ('tcp', 'udp', 'icmp'):
                transports = _app_transports(app)
                return transports is not None and low in transports
        
        # Two different application protocols, or a protocol not in the table.
        return False

    def _overlap_protocol(self, rule: SuricataRule) -> str:
        """The protocol a rule is compared as in the overlap test: its protocol
        field, or X for a tcp/udp/ip rule with a positive app-layer-protocol:X
        when X runs over the rule's transport (any transport for ip)."""
        proto = (rule.protocol or '').lower()
        if proto in ('tcp', 'udp', 'ip'):
            content = self._keyword_content(rule).lower()
            if 'app-layer-protocol' in content:
                match = _POSITIVE_ALP_RE.search(content)
                if match:
                    alp = match.group(1)
                    transports = _app_transports(alp)
                    if transports is not None and (proto == 'ip' or proto in transports):
                        return alp
        return proto
    
    def rule_is_broader_for_type_conflict(self, broader_rule: SuricataRule, specific_rule: SuricataRule) -> bool:
        """Check if one rule is broader than another for type-based conflicts"""
        broader_content = self._option_content(broader_rule).lower()
        specific_content = self._option_content(specific_rule).lower()
        
        # If broader rule has app-layer-protocol negation, it's broader than specific protocol rules
        if 'app-layer-protocol:!' in self._keyword_content(broader_rule).lower():
            return True
        
        # If broader rule has no content restrictions but specific rule does
        if not broader_content and specific_content:
            return True
        
        # TCP protocol is broader than specific application protocols
        if (broader_rule.protocol.lower() == 'tcp' and 
            specific_rule.protocol.lower() in ['http', 'tls', 'https']):
            return True
        
        return False
    
    def check_intra_type_conflict(self, upper_rule: SuricataRule, lower_rule: SuricataRule,
                                 upper_line: int, lower_line: int, variables: Dict[str, str]) -> Optional[Dict]:
        """Check for conflicts within the same Suricata rule type based on file order
        
        Within the same rule type (e.g., both SIG_TYPE_APPLAYER), AWS Network Firewall
        processes rules in file order (top to bottom). So an earlier rule can shadow
        a later rule if it's broader and matches the same traffic.
        
        Args:
            upper_rule: Rule that appears first in the list
            lower_rule: Rule that appears later in the list
            upper_line: Line number of upper rule
            lower_line: Line number of lower rule
            variables: Dictionary of network variable definitions
            
        Returns:
            Conflict dictionary if intra-type conflict exists, None otherwise
        """
        
        # Check if rules could match the same traffic (includes flow state exclusion logic)
        if not self.rules_could_match_same_traffic(upper_rule, lower_rule, variables):
            return None
        
        # Check if upper rule is broader than lower rule  
        if not self.rule_is_broader_for_type_conflict(upper_rule, lower_rule):
            return None
        
        # Additional check: Skip conflicts between TCP handshake rules and application layer content rules
        # This prevents false positives where handshake allowance rules are flagged against content inspection rules
        if self.flow_states_are_mutually_exclusive(upper_rule, lower_rule):
            return None
        
        # Generate conflict based on actions (file order matters)
        if (upper_rule.action in ['drop', 'reject'] and 
            lower_rule.action == 'pass'):
            
            issue = (f"{upper_rule.protocol.upper()} rule at line {self._ln(upper_line)} will be processed before "
                    f"{lower_rule.protocol.upper()} rule at line {self._ln(lower_line)} (same rule type), "
                    f"potentially blocking traffic that should be allowed")
            
            suggestion = self._move_advice(lower_line, upper_line) + " to ensure traffic is allowed as intended"
            
            return {
                'upper_rule': upper_rule,
                'lower_rule': lower_rule,
                'upper_line': upper_line,
                'lower_line': lower_line,
                'severity': 'protocol_layering',
                'issue': issue,
                'suggestion': suggestion
            }
        
        elif (upper_rule.action == 'pass' and 
              lower_rule.action in ['drop', 'reject']):
            
            issue = (f"{upper_rule.protocol.upper()} rule at line {self._ln(upper_line)} will be processed before "
                    f"{lower_rule.protocol.upper()} rule at line {self._ln(lower_line)} (same rule type), "
                    f"potentially allowing traffic that should be blocked")
            
            suggestion = self._move_advice(lower_line, upper_line) + " to ensure traffic is blocked as intended"
            
            return {
                'upper_rule': upper_rule,
                'lower_rule': lower_rule,
                'upper_line': upper_line,
                'lower_line': lower_line,
                'severity': 'protocol_layering',
                'issue': issue,
                'suggestion': suggestion
            }
        
        return None
    
    def check_traditional_protocol_layering(self, upper_rule: SuricataRule, lower_rule: SuricataRule,
                                          upper_line: int, lower_line: int, variables: Dict[str, str]) -> Optional[Dict]:
        """Original protocol layering logic for low-level vs high-level protocols"""
        # Only rules whose protocols can carry the same traffic (for example
        # never an icmp or udp rule with a TCP-only application rule).
        if not self.protocols_could_match_same_traffic(upper_rule, lower_rule):
            return None
        # PRIMARY CASE: Low-level protocol rule followed by higher-layer protocol rule
        # This is the most problematic because low-level rules process first
        if (self.is_low_level_protocol(upper_rule.protocol) and 
            self.is_higher_layer_protocol(lower_rule.protocol)):
            
            # Must be targeting the same networks and ports
            if not self.networks_and_ports_overlap(upper_rule, lower_rule, variables):
                return None
            
            # The low-level protocol rule must be broader (less restrictive) than the higher-layer rule
            if not self.low_level_rule_is_broader_than_app_rule(upper_rule, lower_rule):
                return None
            
            # CRITICAL: Check if the low-level protocol rule lacks flow keywords
            # This is the most dangerous scenario - broad low-level rules without flow constraints
            if self.has_flow_keywords(upper_rule):
                return None  # Flow keywords help mitigate the issue
            
            # Generate appropriate conflict based on actions
            low_level_protocol = upper_rule.protocol.upper()
            higher_protocol_name = lower_rule.protocol.upper()
            
            if (upper_rule.action in ['drop', 'reject'] and 
                lower_rule.action == 'pass'):
                
                issue = (f"{low_level_protocol} rule at line {self._ln(upper_line)} will be processed before {higher_protocol_name} rule at line {self._ln(lower_line)} "
                        f"due to protocol layering, potentially blocking traffic that should be allowed")
                
                suggestion = f"Add flow keywords (e.g., 'flow:established;') to line {self._ln(upper_line)} or move {higher_protocol_name} rule above {low_level_protocol} rule"
                
                return {
                    'upper_rule': upper_rule,
                    'lower_rule': lower_rule,
                    'upper_line': upper_line,
                    'lower_line': lower_line,
                    'severity': 'protocol_layering',
                    'issue': issue,
                    'suggestion': suggestion
                }
            
            elif (upper_rule.action == 'pass' and 
                  lower_rule.action in ['drop', 'reject']):
                
                issue = (f"{low_level_protocol} rule at line {self._ln(upper_line)} will be processed before {higher_protocol_name} rule at line {self._ln(lower_line)} "
                        f"due to protocol layering, potentially allowing traffic that should be blocked")
                
                suggestion = f"Add flow keywords (e.g., 'flow:established;') to line {self._ln(upper_line)}"
                
                return {
                    'upper_rule': upper_rule,
                    'lower_rule': lower_rule,
                    'upper_line': upper_line,  
                    'lower_line': lower_line,
                    'severity': 'protocol_layering',
                    'issue': issue,
                    'suggestion': suggestion
                }
            
            elif (upper_rule.action in ['pass', 'drop', 'reject'] and 
                  lower_rule.action == 'alert'):
                
                issue = (f"{low_level_protocol} rule at line {self._ln(upper_line)} will be processed before {higher_protocol_name} rule at line {self._ln(lower_line)} "
                        f"due to protocol layering, potentially preventing alerts from being generated")
                
                suggestion = f"Add flow keywords (e.g., 'flow:established;') to line {self._ln(upper_line)}"
                
                return {
                    'upper_rule': upper_rule,
                    'lower_rule': lower_rule,
                    'upper_line': upper_line,
                    'lower_line': lower_line,
                    'severity': 'protocol_layering',
                    'issue': issue,
                    'suggestion': suggestion
                }
            
            elif (upper_rule.action in ['drop', 'reject'] and 
                  lower_rule.action in ['drop', 'reject']):
                
                issue = (f"{low_level_protocol} rule at line {self._ln(upper_line)} will be processed before {higher_protocol_name} rule at line {self._ln(lower_line)} "
                        f"due to protocol layering, potentially interfering with application-layer processing")
                
                suggestion = f"Add flow keywords (e.g., 'flow:established;') to line {self._ln(upper_line)}"
                
                return {
                    'upper_rule': upper_rule,
                    'lower_rule': lower_rule,
                    'upper_line': upper_line,
                    'lower_line': lower_line,
                    'severity': 'protocol_layering',
                    'issue': issue,
                    'suggestion': suggestion
                }
        
        # SECONDARY CASE: Higher-layer rule followed by low-level protocol rule 
        # Less common but still problematic in some scenarios
        elif (self.is_higher_layer_protocol(upper_rule.protocol) and 
              self.is_low_level_protocol(lower_rule.protocol)):
            
            # Must be targeting the same networks and ports
            if not self.networks_and_ports_overlap(upper_rule, lower_rule, variables):
                return None
            
            # The low-level protocol rule must be broader (less restrictive) than the higher-layer rule
            if not self.low_level_rule_is_broader_than_app_rule(lower_rule, upper_rule):
                return None
            
            # Check if the low-level protocol rule lacks flow keywords
            if self.has_flow_keywords(lower_rule):
                return None
            
            # Only flag this as a secondary concern (less critical than the primary case)
            protocol_name = lower_rule.protocol.upper()
            higher_protocol_name = upper_rule.protocol.upper()
            
            if (upper_rule.action in ['drop', 'reject'] and 
                lower_rule.action == 'pass'):
                
                issue = (f"Broad {protocol_name} rule at line {self._ln(lower_line)} without flow keywords may interfere with "
                        f"{higher_protocol_name} rule at line {self._ln(upper_line)} in some scenarios")
                
                suggestion = f"Add flow keywords (e.g., 'flow:established;') to line {self._ln(lower_line)}"
                
                return {
                    'upper_rule': upper_rule,
                    'lower_rule': lower_rule,
                    'upper_line': upper_line,
                    'lower_line': lower_line,
                    'severity': 'protocol_layering',
                    'issue': issue,
                    'suggestion': suggestion
                }
        
        return None
    
    def networks_and_ports_overlap(self, rule1: SuricataRule, rule2: SuricataRule, variables: Dict[str, str]) -> bool:
        """Check if two rules have overlapping networks and ports"""
        # Networks must overlap
        if not (self.networks_overlap_loose(rule1.src_net, rule2.src_net, variables) and
                self.networks_overlap_loose(rule1.dst_net, rule2.dst_net, variables)):
            return False
        
        # Ports must overlap  
        if not (self.ports_overlap_loose(rule1.src_port, rule2.src_port, variables) and
                self.ports_overlap_loose(rule1.dst_port, rule2.dst_port, variables)):
            return False
        
        # Direction must overlap
        if not self.directions_overlap(rule1.direction, rule2.direction):
            return False
        
        return True
    
    def _provably_disjoint_concrete_vs_negation(self, a: str, b: str, variables: Dict[str, str]) -> bool:
        """Return ``True`` ONLY when non-overlap of ``a`` and ``b`` is PROVABLE.

        Security-sensitive. Proves disjointness only when one side is a clean
        concrete CIDR / union of concrete CIDRs and the other side is a
        Simple_Negation ``!S`` of a fully-resolvable set, AND every concrete
        CIDR is WHOLLY CONTAINED in some network of ``S`` (so it lies entirely
        outside ``!S``). Every uncertainty — unresolved variable, non-fully-
        resolvable negated set, partial containment, compound/mixed/bracketed
        negation, non-concrete other side, or ANY exception — returns ``False``
        (not proven), so the caller falls through to its conservative logic.

        The entire body is wrapped so it can NEVER raise and can NEVER
        accidentally prove disjointness on an error (degrades to ``False``).
        """
        try:
            def _proves(neg_side, concrete_side):
                negated = self._resolve_negated_set(neg_side, variables)
                if negated is None:
                    return False
                concrete = self._resolve_concrete_cidrs(concrete_side, variables)
                if concrete is None:
                    return False
                # Full_Containment: every concrete CIDR must be wholly inside
                # some network of the negated set.
                for cn in concrete:
                    contained = False
                    for sn in negated:
                        if cn == sn:
                            contained = True
                            break
                        try:
                            if cn.subnet_of(sn):
                                contained = True
                                break
                        except TypeError:
                            # Cross-version (IPv4 vs IPv6) comparison: not
                            # contained; do NOT prove disjointness.
                            continue
                    if not contained:
                        return False
                return True

            return _proves(a, b) or _proves(b, a)
        except Exception:
            return False

    def networks_overlap_loose(self, net1: str, net2: str, variables: Dict[str, str]) -> bool:
        """Check if two networks overlap (looser check than exact shadowing)
        
        Now supports full Suricata CIDR range formats for overlap detection
        """
        if net1 == net2:
            return True
        if net1 == 'any' or net2 == 'any':
            return True

        # --- additive provable-disjointness pre-check (Part 1) ---
        # Returns False ONLY when non-overlap is provable with certainty: one
        # side is a concrete CIDR / clean union and the other is a simple
        # negation !S of a fully-resolvable set with every concrete CIDR wholly
        # contained in S. Any uncertainty falls through to the conservative
        # logic below (unchanged).
        if self._provably_disjoint_concrete_vs_negation(net1, net2, variables):
            return False
        # --- end pre-check; existing behavior unchanged from here down ---

        # Parse both network specifications
        parsed_net1 = self._parse_network_specification(net1, variables)
        parsed_net2 = self._parse_network_specification(net2, variables)
        
        # If parsing failed for either, be conservative (assume overlap)
        if parsed_net1 is None or parsed_net2 is None:
            return True
        
        # 'any' type overlaps with everything
        if parsed_net1['type'] == 'any' or parsed_net2['type'] == 'any':
            return True
        
        # For complex analysis involving exclusions, be conservative
        if parsed_net1['excluded'] or parsed_net2['excluded']:
            return True  # Conservative - exclusions make analysis complex
        
        # Check if any networks in net1 overlap with any networks in net2
        for network1 in parsed_net1['networks']:
            for network2 in parsed_net2['networks']:
                try:
                    if network1.overlaps(network2):
                        return True
                except:
                    return True  # Conservative on IP network errors
        
        # If no overlaps found and no exclusions to consider
        return len(parsed_net1['networks']) == 0 and len(parsed_net2['networks']) == 0
    
    def ports_overlap_loose(self, port1: str, port2: str, variables: Dict[str, str] = None) -> bool:
        """Check if two port specifications overlap (looser check)

        Two specifications overlap when they share at least one port (lists,
        ranges, open-ended ranges, negations and port variables are read). A
        form that can't be read counts as "might overlap".
        """
        if port1 == port2:
            return True
        if port1 == 'any' or port2 == 'any':
            return True
        
        try:
            # For simple port numbers, check for exact match
            if port1.isdigit() and port2.isdigit():
                return int(port1) == int(port2)
            ranges1 = self._port_spec_ranges(port1, variables)
            ranges2 = self._port_spec_ranges(port2, variables)
        except Exception:
            return True
        if ranges1 is None or ranges2 is None:
            return True
        return _port_ranges_intersect(ranges1, ranges2)
    
    
    def is_higher_layer_protocol(self, protocol: str) -> bool:
        """Check if protocol is a higher-layer/application protocol"""
        return protocol.lower() in ['dcerpc', 'dhcp', 'dns', 'ftp', 'http', 'http2', 'https', 'ikev2', 'imap', 'krb5', 'msn', 'nfs', 'ntp', 'pop3', 'quic', 'rdp', 'smb', 'smtp', 'ssh', 'tftp', 'tls']
    
    def is_low_level_protocol(self, protocol: str) -> bool:
        """Check if protocol is a low-level/network protocol"""
        return protocol.lower() in ['ip', 'icmp', 'udp', 'tcp']
    
    def low_level_rule_is_broader_than_app_rule(self, low_level_rule: SuricataRule, app_rule: SuricataRule) -> bool:
        """Check if low-level protocol rule is broader (less restrictive) than application layer rule"""
        # Low-level rule should have fewer content restrictions than higher-layer rule
        low_level_content = self._keyword_content(low_level_rule).lower()
        app_content = self._keyword_content(app_rule).lower()
        
        # If low-level rule has no content restrictions but app rule does, low-level is broader
        if not low_level_content and app_content:
            return True
        
        # If both have content, check for broad low-level protocol patterns
        if low_level_content and app_content:
            # Check if low-level rule uses broad negated application-layer protocol patterns
            # that would actually match the traffic type of the app-layer rule
            
            # Extract the app-layer protocol from the higher-layer rule
            app_protocol = app_rule.protocol.lower()
            
            # Check for patterns that would conflict with the specific app-layer protocol
            conflicting_patterns = []
            
            if app_protocol == 'tls':
                # For TLS rules, only patterns that match TLS traffic are conflicting
                conflicting_patterns = [
                    'app-layer-protocol:!http',    # TLS ≠ HTTP, so TLS traffic matches !http
                    'app-layer-protocol:!dns',     # TLS ≠ DNS, so TLS traffic matches !dns  
                    'app-layer-protocol:!smtp',    # TLS ≠ SMTP, so TLS traffic matches !smtp
                    'app-layer-protocol:!ftp',     # TLS ≠ FTP, so TLS traffic matches !ftp
                    'app-layer-protocol:!ssh',     # TLS ≠ SSH, so TLS traffic matches !ssh
                    # Note: 'app-layer-protocol:!tls' is NOT included because TLS traffic is excluded by !tls
                ]
            elif app_protocol == 'http':
                # For HTTP rules, patterns that match HTTP traffic are conflicting
                conflicting_patterns = [
                    'app-layer-protocol:!tls',     # HTTP ≠ TLS, so HTTP traffic matches !tls
                    'app-layer-protocol:!dns',     # HTTP ≠ DNS, so HTTP traffic matches !dns  
                    'app-layer-protocol:!smtp',    # HTTP ≠ SMTP, so HTTP traffic matches !smtp
                    'app-layer-protocol:!ftp',     # HTTP ≠ FTP, so HTTP traffic matches !ftp
                    'app-layer-protocol:!ssh',     # HTTP ≠ SSH, so HTTP traffic matches !ssh
                    # Note: 'app-layer-protocol:!http' is NOT included because HTTP traffic is excluded by !http
                ]
            else:
                # For other protocols, use a more conservative approach
                conflicting_patterns = [
                    'app-layer-protocol:!http',
                    'app-layer-protocol:!tls',
                    'app-layer-protocol:!dns',
                    'app-layer-protocol:!smtp',
                    'app-layer-protocol:!ftp',
                    'app-layer-protocol:!ssh',
                ]
                # Remove the pattern that would exclude the current app protocol
                exclusion_pattern = f'app-layer-protocol:!{app_protocol}'
                if exclusion_pattern in conflicting_patterns:
                    conflicting_patterns.remove(exclusion_pattern)
            
            # If low-level rule uses any conflicting patterns, it's broader than the app-layer rule
            if any(pattern in low_level_content for pattern in conflicting_patterns):
                return True
            
            # Otherwise, if both have content, low-level rule is not necessarily broader
            return False
        
        # If neither has content, check other factors like network/port specificity
        return True
    
    def has_only_flow_keywords(self, content: str) -> bool:
        """Check if content has ONLY flow-related keywords and no actual content matching
        
        This helps identify rules that are broader because they lack app-layer content restrictions.
        Example: "flow:to_server" has no content matching, making it broader than rules with
        ssl_state, http.host, tls.sni, etc.
        
        NOTE: flowbits are NOT considered "flow-only" - they represent conditional logic/state
        and should be treated as a form of content restriction.
        """
        if not content:
            return False
        
        # List of flow state keywords that don't constitute content matching
        # NOTE: flowbits, flowint, xbits are EXCLUDED - they represent state/conditions
        flow_state_keywords = ['flow:']
        
        # List of actual content matching keywords (including state/condition keywords)
        content_matching_keywords = [
            'content:', 'pcre:', 'http.', 'tls.', 'dns.', 'ssh.', 'ja3.', 'ja4.',
            'ssl_state:', 'file.', 'smb.', 'krb5.', 'dcerpc.', 'ftp.',
            'app-layer-protocol:', 'geoip:', 'byte_test:', 'byte_extract:',
            'isdataat:', 'depth:', 'offset:', 'distance:', 'within:',
            'flowbits:', 'flowint:', 'xbits:', 'hostbits:',  # State/condition keywords
            'aws_url_category:', 'aws_domain_category:',  # AWS category keywords (external DB lookup)
            'ip_proto:',  # IP protocol filter (e.g., ip_proto:!TCP narrows scope)
        ]
        
        # Check if content has any actual content matching or state keywords
        has_content_matching = any(keyword in content for keyword in content_matching_keywords)
        
        # If it has content matching keywords, it's not "flow only"
        if has_content_matching:
            return False
        
        # Check if it has basic flow state keywords (like flow:to_server, flow:established)
        has_flow = any(keyword in content for keyword in flow_state_keywords)
        
        # Return True only if it has flow state keywords but no content matching
        return has_flow
    
    # Option keywords that do not affect what traffic a rule matches.
    _NON_MATCHING_KEYWORDS = frozenset((
        'msg', 'sid', 'rev', 'gid', 'classtype', 'priority', 'reference',
        'metadata', 'target', 'alert', 'noalert',
    ))

    def _match_keywords_and_flow(self, rule: SuricataRule):
        """Return (match_keyword_names, flow_tokens) for a rule.

        ``match_keyword_names`` is the set of option keywords that affect
        matching (descriptive keywords such as msg/sid/alert are dropped).
        ``flow_tokens`` is the set of comma-separated values of every
        ``flow:`` option, lower-cased (e.g. {'established', 'to_server'}).
        Quoted values are already masked by ``_keyword_content``.
        """
        names = set()
        tokens = set()
        for part in self._keyword_content(rule).split(';'):
            part = part.strip()
            if not part:
                continue
            name, _, value = part.partition(':')
            name = name.strip().lower()
            if not name or name in self._NON_MATCHING_KEYWORDS:
                continue
            names.add(name)
            if name == 'flow':
                for token in value.split(','):
                    token = token.strip().lower()
                    if token:
                        tokens.add(token)
        return names, tokens

    def _pkt_rule_acts_on_handshake(self, rule: SuricataRule) -> bool:
        """True for a drop/reject packet rule that matches handshake packets.

        Verified on AWS Network Firewall: ``drop tcp ... (flow:to_server;)``
        drops every SYN, so no application-layer rule ever sees the flow,
        while ``flow:established,to_server`` lets the handshake through.
        Only tcp rules whose sole matching option is ``flow`` qualify, with
        flow values limited to to_server/from_client/stateless (no
        'established').
        Rules with any other matching keyword (flowbits, dsize, content, ...)
        keep the previous behavior.
        """
        if (rule.action or '').lower() not in ('drop', 'reject'):
            return False
        # Address-level drop (a geoip rule without a flow keyword): it matches
        # every packet whose addresses fit, including the handshake
        # (verified live on AWS Network Firewall).
        if ((rule.protocol or '').lower() in ('ip', 'tcp')
                and self._static_facts(rule).address_level):
            return True
        # A geoip drop whose flow option has no 'established' (for example
        # flow:to_server) matches the client's SYN too, so it blocks before
        # application-layer rules can match, whatever the file order
        # (verified live on AWS Network Firewall).
        if self._geoip_flow_handshake(rule):
            return True
        if (rule.protocol or '').lower() != 'tcp':
            return False
        names, tokens = self._match_keywords_and_flow(rule)
        # flowbits do not stop a rule from acting on the handshake, except
        # isset: no bit is set yet on a connection's first packets. Observed
        # on AWS Network Firewall: "reject tcp ... (flowbits:isnotset,x;
        # flow:to_server;)" rejects the SYN.
        if 'flowbits' in names:
            if any(op == 'isset' for op, _ in flowbits_ops(rule)):
                return False
            names = names - {'flowbits'}
        if names != {'flow'} or not tokens:
            return False
        return tokens <= {'to_server', 'from_client', 'stateless'}

    def _geoip_flow_handshake(self, rule: SuricataRule) -> bool:
        """True for an ip/tcp geoip rule whose other matching keywords are
        IP-only compatible and whose flow option is within to_server,
        from_client and stateless (no 'established'); flowbits isset makes it
        conditional, so it does not count."""
        if (rule.protocol or '').lower() not in ('ip', 'tcp'):
            return False
        facts = self._static_facts(rule)
        rest = facts.names - {'flow', 'flowbits'}
        if 'geoip' not in rest or not rest <= (IPONLY_COMPATIBLE | {'geoip'}):
            return False
        if not facts.flow_tokens or not facts.flow_tokens <= {'to_server', 'from_client', 'stateless'}:
            return False
        return not any(op == 'isset' for op, _n in facts.flowbits_ops)

    def _pkt_rule_matches_client_first_packet(self, rule: SuricataRule) -> bool:
        """True for a packet rule that matches the client's first packet.

        Limited to the live-verified form: the only matching option is
        ``flow`` with to_server/from_client (no 'established'), so the rule
        matches the client's SYN.
        """
        names, tokens = self._match_keywords_and_flow(rule)
        if names != {'flow'} or not tokens:
            return False
        return tokens <= {'to_server', 'from_client'}

    def _networks_cover(self, broader: SuricataRule, narrower: SuricataRule,
                        variables: Dict[str, str]) -> bool:
        """True when ``broader``'s source and destination networks each equal
        or contain ``narrower``'s (ports are not compared)."""
        return (self.is_network_equal_or_broader(broader.src_net, narrower.src_net, variables)
                and self.is_network_equal_or_broader(broader.dst_net, narrower.dst_net, variables))

    def _ip_only_rule_matches_reply(self, ip_rule: SuricataRule, pkt_rule: SuricataRule,
                                    variables: Dict[str, str]) -> bool:
        """Could the IP-only rule match the server-to-client reply of a flow
        that ``pkt_rule`` (a client-to-server rule) matches?

        The reply's source is the packet rule's destination and its
        destination is the packet rule's source. Uses the loose (possible
        overlap) network and port checks, so an unknown range counts as a
        possible match.
        """
        if ip_rule.direction == '<>':
            return True
        return (self.networks_overlap_loose(ip_rule.src_net, pkt_rule.dst_net, variables)
                and self.networks_overlap_loose(ip_rule.dst_net, pkt_rule.src_net, variables)
                and self.ports_overlap_loose(ip_rule.src_port, pkt_rule.dst_port, variables)
                and self.ports_overlap_loose(ip_rule.dst_port, pkt_rule.src_port, variables))

    def _first_packet_or_handshake_finding(self, upper_rule, lower_rule, upper_line, lower_line,
                                           higher_rule, lower_rule_pl, higher_line, lower_line_pl,
                                           higher_is_upper, handshake_drop, higher_label,
                                           variables, udp_pair=False):
        """Verified wording for two inter-type pair shapes.

        Returns None when the pair is neither shape (the caller keeps its
        generic wording), ``(None, None)`` when the pair is verified not to
        conflict, or ``(finding_dict, Severity)``.

        Shapes (all verified on AWS Network Firewall, strict order):

        * First-packet pair: an IP-only rule vs a packet rule that matches
          the client's first packet. IP-only rules are inspected once per
          direction, on that direction's first packet; on that packet both
          rules match and the EARLIER rule in the file decides (a pass stops
          later rules; a drop does not stop later rules from matching and
          logging). The IP-only rule also gets one look at the server's first
          reply packet.
        * Handshake drop: a packet-level drop with a non-established flow
          keyword vs an application-layer rule. The drop kills the handshake,
          so file order does not matter.
        * UDP first-packet pair (``udp_pair``): an IP-only udp/ip rule vs an
          application rule for a protocol that runs over UDP. They meet on the
          query, so the earlier rule decides, as for the first-packet pair; the
          application rule decides the whole flow on the query, so there is no
          reply clause.
        """
        h_action = (higher_rule.action or '').lower()
        l_action = (lower_rule_pl.action or '').lower()
        blocking = ('drop', 'reject')
        hp = higher_rule.protocol.upper()
        lp = lower_rule_pl.protocol.upper()
        hl = self._ln(higher_line)
        ll = self._ln(lower_line_pl)
        # Position / reordering phrases: across rule groups, strict order
        # evaluates the groups in policy order, so name the groups.
        no_reorder = self._no_reorder(higher_line, lower_line_pl)
        earlier = self._earlier(higher_line, lower_line_pl)

        def finding(issue, suggestion):
            return {
                'upper_rule': upper_rule,
                'lower_rule': lower_rule,
                'upper_line': upper_line,
                'lower_line': lower_line,
                'severity': 'protocol_layering',
                'issue': issue,
                'suggestion': suggestion,
            }

        if handshake_drop:
            if h_action not in blocking:
                return None
            address_level = self._static_facts(higher_rule).address_level
            # The drop covers only part of the application rule's traffic (by
            # port or by transport): Informational (live N1, T1).
            scope = self._drop_coverage(
                higher_rule, lower_rule_pl, variables,
                reverse=bool(address_level) and not self._networks_cover(
                    higher_rule, lower_rule_pl, variables))
            if scope is not None:
                if address_level:
                    made = finding(
                        "{hp} rule at line {hl} ({lbl}) has no flow keyword, so it drops the "
                        "handshake packets of {scope} before the {lp} rule at line {ll} can match; "
                        "line {ll} still applies to all other {lp} traffic. No action is required "
                        "unless this overlap was unintended.".format(
                            hp=hp, hl=hl, lbl=higher_label, scope=scope, lp=lp, ll=ll),
                        "No change is needed if line {hl} is meant to block only that traffic; "
                        "otherwise narrow line {hl} (for example its country list or addresses) so "
                        "it no longer matches it.".format(hl=hl))
                else:
                    made = finding(
                        "{hp} rule at line {hl} ({lbl}) has no 'established' flow option, so it "
                        "drops the handshake packets of {scope} before the {lp} rule at line {ll} "
                        "can match; line {ll} still applies to all other {lp} traffic. No action is "
                        "required unless this overlap was unintended.".format(
                            hp=hp, hl=hl, lbl=higher_label, scope=scope, lp=lp, ll=ll),
                        "No change is needed if line {hl} is meant to block only that traffic; "
                        "otherwise add 'established' to the flow option at line {hl} (for example, "
                        "flow:established,to_server) so it only acts after the handshake.".format(hl=hl))
                self._handshake_drop_meta()[id(made)] = (higher_rule, lower_rule_pl, higher_line)
                return (made, Severity.INFORMATIONAL)
            if address_level:
                made = self._address_level_handshake_finding(
                    finding, hp, hl, higher_label, lp, ll, l_action, no_reorder,
                    " before the {lp} rule at line {ll} can inspect application data".format(
                        lp=lp, ll=ll))
                if made is None:
                    return None
                self._handshake_drop_meta()[id(made)] = (higher_rule, lower_rule_pl, higher_line)
                return (made, Severity.WARNING)
            cause = ("{hp} rule at line {hl} ({lbl}) has no 'established' flow option, so it "
                     "drops the connection's handshake packets before the {lp} rule at line {ll} "
                     "can inspect application data").format(hp=hp, hl=hl, lbl=higher_label, lp=lp, ll=ll)
            fix = ("add 'established' to the flow option at line {hl} (for example, "
                   "flow:established,to_server) so it only acts after the handshake").format(hl=hl)
            if l_action == 'pass':
                made = finding(cause + ", potentially blocking traffic that should be allowed",
                               no_reorder + "; " + fix +
                               ", or leave as-is if intended.")
            elif l_action == 'alert':
                made = finding(cause + ", preventing alerts from being generated",
                               no_reorder + "; " + fix +
                               ", or leave as-is if intended.")
            elif l_action in blocking:
                made = finding(cause + ", making the rule at line {ll} redundant".format(ll=ll),
                               (no_reorder + ". Remove line {ll}, "
                                "or {fix}, or leave as-is if intended.").format(ll=ll, fix=fix))
            else:
                return None
            # Re-checked against the whole file in analyze_rule_conflicts.
            self._handshake_drop_meta()[id(made)] = (higher_rule, lower_rule_pl, higher_line)
            return (made, Severity.WARNING)

        if udp_pair:
            # The application rule decides the whole flow on the query, so an
            # IP-only rule's look at the reply does not block a flow it passed
            # (live V4, V5).
            reply = False
            reply_servers = ''
            # An ip rule still acts on the TCP part of a dual-transport
            # protocol at the SYN, whatever the file order (live W1, W4).
            tcp_part = ((higher_rule.protocol or '').lower() == 'ip'
                        and self._overlap_protocol(lower_rule_pl) in _DUAL_APPS)
        else:
            if (self.get_detailed_suricata_rule_type(higher_rule) != 'SIG_TYPE_IPONLY'
                    or self.get_suricata_rule_type(lower_rule_pl) != 'SIG_TYPE_PKT'
                    or not self._pkt_rule_matches_client_first_packet(lower_rule_pl)):
                return None
            reply = self._ip_only_rule_matches_reply(higher_rule, lower_rule_pl, variables)
            reply_servers = self._reply_servers(higher_rule, lower_rule_pl, variables)
            tcp_part = False

        # IP-only drop/reject vs packet pass.
        if h_action in blocking and l_action == 'pass':
            if not higher_is_upper:
                if tcp_part:
                    # UDP: the earlier pass decides the query. TCP: the ip
                    # drop blocks the SYN (live W1).
                    covers = self._networks_cover(higher_rule, lower_rule_pl, variables)
                    scope = self._drop_coverage(
                        higher_rule, lower_rule_pl, variables, transport='tcp',
                        addresses_cover=covers)
                    dparts = self._drop_coverage(
                        higher_rule, lower_rule_pl, variables, transport='tcp',
                        addresses_cover=covers, as_parts=True)
                    issue, suggestion = self._ip_only_partial_drop_texts(
                        hp, hl, higher_label, lp, ll, scope,
                        self._overlap_protocol(lower_rule_pl).upper(),
                        dparts[2] if dparts else None)
                    return (self._mark_partial(finding(issue, suggestion), 'drop', higher_line,
                                               lower_line_pl, higher_rule, lower_rule_pl, higher_label,
                                               transport=dparts[1] if dparts else None,
                                               ports=dparts[2] if dparts else None,
                                               addresses_cover=covers),
                            Severity.INFORMATIONAL)
                # The earlier pass decides the client's first packet.
                if not reply:
                    return (None, None)
                return (finding(
                    "{lp} pass rule at line {ll} is {earlier} and allows the client's "
                    "first packet, but the {hp} rule at line {hl} ({lbl}) also matches the first "
                    "reply packet {srv}, so those flows are still blocked".format(
                        lp=lp, ll=ll, hp=hp, hl=hl, lbl=higher_label, srv=reply_servers, earlier=earlier),
                    "If those servers should be reachable, narrow line {hl} so it does not "
                    "match their replies; otherwise leave as-is if intended.".format(hl=hl)),
                    Severity.WARNING)
            if udp_pair:
                scope = self._drop_coverage(
                    higher_rule, lower_rule_pl, variables,
                    addresses_cover=self._networks_cover(higher_rule, lower_rule_pl, variables))
                if scope is not None:
                    move = self._move_advice(lower_line_pl, higher_line)
                    return (finding(
                        "{hp} rule at line {hl} ({lbl}) is {earlier} than the {lp} pass rule at "
                        "line {ll}, so it decides the client's first packet of {scope} and blocks "
                        "those flows; line {ll} still applies to all other {lp} traffic. No action "
                        "is required unless this overlap was unintended.".format(
                            hp=hp, hl=hl, lbl=higher_label, earlier=earlier, lp=lp, ll=ll, scope=scope),
                        "No change is needed if line {hl} is meant to block only that traffic; "
                        "otherwise {move} so the pass decides the client's first packet.".format(
                            hl=hl, move=move[0].lower() + move[1:])),
                        Severity.INFORMATIONAL)
            suggestion = (self._move_advice(lower_line_pl, higher_line)
                          + " so the pass decides the client's first packet.")
            if reply:
                suggestion += (" Line {hl} would still block the reply {srv}, so also narrow "
                               "line {hl} if those servers should be reachable.").format(
                                   hl=hl, srv=reply_servers)
            suggestion += " Or leave as-is if intended."
            return (finding(
                "{hp} rule at line {hl} ({lbl}) is {earlier} than the {lp} pass rule at "
                "line {ll}, so it decides the client's first packet and blocks the whole "
                "flow, potentially blocking traffic that should be allowed".format(
                    hp=hp, hl=hl, lbl=higher_label, lp=lp, ll=ll, earlier=earlier),
                suggestion),
                Severity.WARNING)

        # IP-only pass vs packet drop/reject.
        if h_action == 'pass' and l_action in blocking:
            if not higher_is_upper:
                if tcp_part:
                    # UDP: the earlier drop decides the query. TCP: the ip
                    # pass allows the SYN and the whole flow (live W4).
                    parts = self._drop_coverage(higher_rule, lower_rule_pl, variables, transport='tcp',
                                                standard_ports=False, as_parts=True)
                    covers = self._networks_cover(higher_rule, lower_rule_pl, variables)
                    issue, suggestion = self._ip_only_partial_pass_texts(
                        hp, hl, higher_label, lp, l_action, ll, parts, covers)
                    return (self._mark_partial(finding(issue, suggestion), 'pass', higher_line,
                                               lower_line_pl, higher_rule, lower_rule_pl, higher_label,
                                               transport=parts[1], ports=parts[2],
                                               addresses_cover=covers),
                            Severity.INFORMATIONAL)
                # The earlier drop decides the client's first packet.
                return (None, None)
            pass_covers_drop = (
                self._networks_cover(higher_rule, lower_rule_pl, variables)
                and self.is_port_equal_or_broader(higher_rule.src_port, lower_rule_pl.src_port, variables)
                and self.is_port_equal_or_broader(higher_rule.dst_port, lower_rule_pl.dst_port, variables))
            if udp_pair:
                pass_covers_drop = (pass_covers_drop
                                    and self.is_equal_or_broader_protocol(higher_rule, lower_rule_pl))
            if not pass_covers_drop:
                # Allow-specific-then-deny-the-rest: the drop still applies to
                # all traffic the pass does not match.
                return (finding(
                    "{hp} pass rule at line {hl} ({lbl}) is {earlier} than the {lp} {act} "
                    "rule at line {ll}, so it decides the client's first packet and allows the whole "
                    "flow for the traffic it matches; line {ll} still applies to all other "
                    "traffic".format(hp=hp, hl=hl, lbl=higher_label, lp=lp, act=l_action, ll=ll, earlier=earlier),
                    "No change is needed if line {hl} is an intended exception to line {ll}; "
                    "otherwise narrow line {hl}.".format(hl=hl, ll=ll)),
                    Severity.INFORMATIONAL)
            made = finding(
                "{hp} pass rule at line {hl} ({lbl}) is {earlier} than the {lp} {act} "
                "rule at line {ll}, so it decides the client's first packet and allows the whole "
                "flow; the rule at line {ll} never acts on it, potentially allowing traffic "
                "that should be blocked".format(
                    hp=hp, hl=hl, lbl=higher_label, lp=lp, act=l_action, ll=ll, earlier=earlier),
                (self._move_advice(lower_line_pl, higher_line)
                 + " so it decides the client's first packet, or leave as-is if intended."))
            if udp_pair:
                # A Critical shadowing finding for the same pair is kept
                # instead; its fix (move the drop above) works on UDP (live V3).
                self._packet_pass_meta().add(id(made))
            return (made, Severity.WARNING)

        # IP-only drop/reject vs packet alert (either order).
        if h_action in blocking and l_action == 'alert':
            return (finding(
                "{lp} alert rule at line {ll} still alerts on the client's first packet, but the "
                "{hp} rule at line {hl} ({lbl}) then blocks the whole flow, so line {ll} "
                "cannot alert on any later packet of that flow".format(
                    lp=lp, ll=ll, hp=hp, hl=hl, lbl=higher_label),
                (no_reorder + ". No change is needed if one alert per "
                 "blocked flow is enough; otherwise narrow line {hl} so it does not match "
                 "this traffic.").format(hl=hl)),
                Severity.INFORMATIONAL)

        # IP-only drop/reject vs packet drop/reject (either order).
        if h_action in blocking and l_action in blocking:
            if udp_pair:
                # The IP-only drop covers only part of the application drop's
                # traffic: nothing is lost, line ll still acts on the rest.
                scope = self._drop_coverage(
                    higher_rule, lower_rule_pl, variables,
                    addresses_cover=self._networks_cover(higher_rule, lower_rule_pl, variables))
                if scope is not None:
                    return (finding(
                        "Both rules match the client's first packet of {scope}; the {hp} rule at line "
                        "{hl} ({lbl}) blocks those flows, so line {ll} adds nothing for that traffic; "
                        "line {ll} still applies to all other {lp} traffic.".format(
                            scope=scope, hp=hp, hl=hl, lbl=higher_label, ll=ll, lp=lp),
                        "No change is needed if the overlap is intended; otherwise narrow line {hl} so "
                        "it does not match {scope}.".format(hl=hl, scope=scope)),
                        Severity.INFORMATIONAL)
            return (finding(
                "Both rules match the client's first packet; the {hp} rule at line {hl} ({lbl}) "
                "then blocks the whole flow, making the rule at line {ll} redundant".format(
                    hp=hp, hl=hl, lbl=higher_label, ll=ll),
                (no_reorder + ". Remove line {ll} or narrow line {hl} "
                 "if the overlap was unintended, or leave as-is if intended.").format(ll=ll, hl=hl)),
                Severity.WARNING)

        return None

    def _reply_servers(self, drop_rule, pkt_rule, variables) -> str:
        """Which servers' replies ``drop_rule`` can match ("from servers in X").

        Those whose address is in its source range. For a bidirectional
        ('<>') rule whose two sides cover the packet rule's client and server
        sides, the reply it matches comes from the packet rule's servers
        (narrowed to the drop rule's range when that is smaller).
        """
        bidir = (drop_rule.direction == '<>'
                 and self.networks_overlap_loose(drop_rule.src_net, pkt_rule.src_net, variables)
                 and self.networks_overlap_loose(drop_rule.dst_net, pkt_rule.dst_net, variables))
        if bidir:
            if self.is_network_equal_or_broader(drop_rule.dst_net, pkt_rule.dst_net, variables):
                server_side = pkt_rule.dst_net
            else:
                server_side = drop_rule.dst_net
        else:
            server_side = drop_rule.src_net
        if (server_side or '').strip().lower() == 'any':
            return ("from any server" if bidir
                    else "from any server (its source is 'any')")
        return "from servers in {srv}".format(srv=server_side)

    def _networks_cover_reversed(self, broader: SuricataRule, narrower: SuricataRule,
                                 variables: Dict[str, str]) -> bool:
        """``broader``'s source covers ``narrower``'s destination and its
        destination covers ``narrower``'s source (the reply direction)."""
        return (self.is_network_equal_or_broader(broader.src_net, narrower.dst_net, variables)
                and self.is_network_equal_or_broader(broader.dst_net, narrower.src_net, variables))

    def _pkt_pass_matches_client_data(self, rule: SuricataRule) -> bool:
        """True for a packet pass that can match the client's data packet:
        an address-level pass, or a pass whose matching keywords are a flow
        option (to_server, from_client, established, stateless) plus IP-only
        compatible keywords and set-only flowbits. Not for conditional
        (flowbits isset/isnotset) passes."""
        if (rule.action or '').lower() != 'pass':
            return False
        facts = self._rule_facts(rule)
        if facts.sig_type != 'SIG_TYPE_PKT' or facts.conditional:
            return False
        # xbits / hostbits conditions are treated like flowbits isset/isnotset.
        if _STATE_CONDITION_RE.search(self._keyword_text(rule).lower()):
            return False
        if facts.address_level:
            return True
        if 'flow' not in facts.names or not facts.flow_tokens:
            return False
        if not facts.flow_tokens <= {'to_server', 'from_client', 'established', 'stateless'}:
            return False
        if any(op != 'set' for op, _n in facts.flowbits_ops):
            return False
        return facts.names - {'flow', 'flowbits'} <= IPONLY_COMPATIBLE

    def _acts_on_server_data(self, rule: SuricataRule) -> bool:
        """True for a rule that inspects the server's packets: a to_client /
        from_server flow option, or a buffer only the server sends (for
        example tls.cert_issuer or http.stat_code). A pass on the client's
        packets never covers those packets."""
        facts = self._static_facts(rule)
        if facts.flow_tokens & {'to_client', 'from_server'}:
            return True
        content = self._keyword_content(rule).lower()
        return any(buffer in content for buffer in _SERVER_BUFFERS)

    def _has_per_packet_keyword(self, rule: SuricataRule) -> bool:
        """True when a packet-header keyword (itype, flags, ttl, dsize, ...)
        decides which packets match: a matching keyword other than flow,
        the state keywords (flowbits, flowint, iprep) and the IP-only
        compatible keywords."""
        rest = self._static_facts(rule).names - {'flow', 'flowbits', 'flowint', 'iprep'}
        return not rest <= IPONLY_COMPATIBLE

    @staticmethod
    def _app_data_name(protocol: str) -> str:
        return _APP_DATA_NAMES.get((protocol or '').lower(), "application data")

    def _udp_first_packet_pair(self, ip_rule: SuricataRule, app_rule: SuricataRule) -> bool:
        """True for an IP-only udp/ip rule and an application rule whose
        protocol runs over UDP: they meet on the client's first packet (live
        U8, U9, V1-V3, W1-W4 for dns). An ip rule pairs with the UDP-only
        protocols and the dual-transport protocols whose usual transport is
        UDP (dns, nfs). A udp rule also pairs with krb5 and dcerpc over UDP,
        by analogy with dns (not live-verified for those protocols). An
        application rule that inspects the server's packets is left to the
        existing checks."""
        if self.get_suricata_rule_type(ip_rule) != 'SIG_TYPE_IPONLY':
            return False
        ip_proto = (ip_rule.protocol or '').lower()
        if ip_proto not in ('udp', 'ip'):
            return False
        if self.get_suricata_rule_type(app_rule) != 'SIG_TYPE_APPLAYER':
            return False
        proto = self._overlap_protocol(app_rule)
        if not (proto in _UDP_ONLY_APPS or _USUAL_TRANSPORT.get(proto) == 'udp'
                or (ip_proto == 'udp' and proto in _DUAL_APPS)):
            return False
        return not self._acts_on_server_data(app_rule)

    def _drop_coverage(self, drop: SuricataRule, app: SuricataRule, variables: Dict[str, str],
                       transport: Optional[str] = None, reverse: bool = False,
                       standard_ports: bool = True, as_parts: bool = False,
                       addresses_cover: bool = True):
        """None when ``drop`` covers the application rule's traffic, otherwise
        the part it covers, for finding text ("SSH traffic to port 25",
        "DNS over TCP", "DNS over TCP to port 5353") (Partial_Coverage).

        Transport part: a tcp or udp drop covers only that transport of a
        dual-transport protocol; the usual transport counts as covering
        (live T1). ``transport`` forces it (the TCP part of an ip rule).
        Port part: the drop covers the application rule's destination ports,
        or shares one of the protocol's well-known ports with them (live
        N1). ``reverse`` compares the drop's source port (a drop that matches
        the server's packets). A form that can't be read counts as covering.
        Only application protocols in the Protocol_Table are compared.
        ``standard_ports=False`` is for a pass rule: a pass on only some of
        the drop's ports (even its well-known port) leaves the drop acting on
        the others. ``as_parts=True`` returns (protocol name, transport or
        None, ports or None) instead of the phrase. ``addresses_cover=False``
        (the drop covers fewer addresses than the application rule) makes the
        phrase "the ... traffic it matches", so the text does not suggest that
        all of that protocol's traffic is affected.
        """
        app_proto = self._overlap_protocol(app)
        if _app_transports(app_proto) is None:
            return None
        part = None
        if transport is not None:
            part = transport.upper()
        else:
            drop_proto = (drop.protocol or '').lower()
            if (app_proto in _DUAL_APPS and drop_proto in ('tcp', 'udp')
                    and drop_proto != _USUAL_TRANSPORT[app_proto]):
                part = drop_proto.upper()
        drop_port = drop.src_port if reverse else drop.dst_port
        ports = None
        drop_ranges = self._port_spec_ranges(drop_port, variables)
        app_ranges = self._port_spec_ranges(app.dst_port, variables)
        if (drop_ranges is not None and app_ranges is not None
                and not _port_ranges_contain(drop_ranges, app_ranges)
                and not (standard_ports and any(
                    _port_in_ranges(port, drop_ranges) and _port_in_ranges(port, app_ranges)
                    for port in _STANDARD_PORTS.get(app_proto, ())))):
            ports = (drop_port or '').strip()
        name = app_proto.upper()
        if as_parts:
            return (name, part, ports) if (part or ports) else None
        if not addresses_cover and (part or ports):
            kind = "{0} over {1}".format(name, part) if part else name
            return "the {0} traffic it matches".format(kind) + (
                " to port {0}".format(ports) if ports else "")
        if part and ports:
            return "{0} over {1} to port {2}".format(name, part, ports)
        if part:
            return "{0} over {1}".format(name, part)
        if ports:
            return "{0} traffic to port {1}".format(name, ports)
        return None

    @staticmethod
    def _ip_only_partial_pass_texts(hp, hl, lbl, lp, act, ll, parts, addresses_cover):
        """Issue and suggestion for an IP-only pass that allows only part of
        the application drop's traffic on the connection's first packet.

        ``parts`` is (protocol name, transport, ports) from _drop_coverage.
        When the pass's addresses do not cover the drop's, the scope says
        "the ... traffic it matches", so the text does not suggest that all
        of that protocol's traffic to the port is allowed.
        """
        name, transport, ports = parts
        note = _uncommon_port_sentence([name], ports)
        kind = "{0} over {1}".format(name, transport) if transport else name
        if addresses_cover:
            if transport:
                scope = kind + (" to port {0}".format(ports) if ports else "")
            else:
                scope = "{0} traffic to port {1}".format(name, ports)
            target = scope
        else:
            scope = "the {0} traffic it matches".format(kind) + (
                " to port {0}".format(ports) if ports else "")
            target = "that {0} traffic".format(kind)
        return (
            "{hp} pass rule at line {hl} ({lbl}) allows {scope} on the connection's first packet, "
            "before the {lp} {act} rule at line {ll} can match, so line {ll} never acts on that "
            "traffic; line {ll} still applies to all other {app} traffic.{tail}".format(
                hp=hp, hl=hl, lbl=lbl, scope=scope, lp=lp, act=act, ll=ll, app=name,
                tail=(" " + note) if note else ""),
            "No change is needed if line {hl} is an intended exception to line {ll}; otherwise "
            "narrow line {hl} so it does not match {target}.".format(hl=hl, ll=ll, target=target))

    @staticmethod
    def _ip_only_partial_drop_texts(hp, hl, lbl, lp, ll, scope, app=None, ports=None):
        """Issue and suggestion for an IP-only drop that blocks only part of
        the application rule's traffic on the connection's first packet.
        ``app`` is the protocol the rule is compared as (TLS for a tcp rule
        with app-layer-protocol:tls); it defaults to ``lp``. ``ports`` is the
        port part of the scope, for the uncommon-port sentence."""
        note = _uncommon_port_sentence([app or lp], ports)
        return (
            "{hp} rule at line {hl} ({lbl}) blocks {scope} on the connection's first packet, "
            "before the {lp} rule at line {ll} can match; line {ll} still applies to all other "
            "{app} traffic.{tail} No action is required unless this overlap was unintended.".format(
                hp=hp, hl=hl, lbl=lbl, scope=scope, lp=lp, ll=ll, app=app or lp,
                tail=(" " + note) if note else ""),
            "No change is needed if line {hl} is meant to block only that traffic; otherwise "
            "narrow line {hl} so it does not match it.".format(hl=hl))

    def _pass_covers_drop(self, pass_rule: SuricataRule, drop_rule: SuricataRule,
                          variables: Dict[str, str]) -> bool:
        """True when the packet pass matches all of the drop's traffic: its
        protocol, networks and ports equal or contain the drop's, and it has
        no matching keyword besides its flow option (a geoip or ip_proto pass
        matches only part of the traffic). A tcp pass covers only DNS over
        TCP, so not a dns drop (live T2)."""
        facts = self._static_facts(pass_rule)
        if facts.names - {'flow', 'flowbits'}:
            return False
        if not self.is_equal_or_broader_protocol(pass_rule, drop_rule):
            return False
        return (self._networks_cover(pass_rule, drop_rule, variables)
                and self.is_port_equal_or_broader(pass_rule.src_port, drop_rule.src_port, variables)
                and self.is_port_equal_or_broader(pass_rule.dst_port, drop_rule.dst_port, variables))

    def _packet_pass_meta(self):
        """Per-run registry: id() of covering packet-pass findings (design 3.1a)."""
        meta = getattr(self, '_packet_pass_findings', None)
        if meta is None:
            meta = set()
            self._packet_pass_findings = meta
        return meta

    def _packet_pass_app_drop_finding(self, upper_rule, lower_rule, upper_line, lower_line,
                                      pass_rule, drop_rule, p_line, d_line, covers=True) -> Dict:
        """Packet pass earlier than an application-layer drop (design 3.1a).

        ``covers``: the pass matches all of the drop's traffic (Warning text);
        otherwise the drop still applies to all other traffic (Informational
        text, an intended exception is the usual case).
        """
        act = (drop_rule.action or '').lower()
        p = self._ln(p_line)
        d = self._ln(d_line)
        head = ("{pp} pass rule at line {p} ({lbl}) is {earlier} than the {dp} {act} rule at "
                "line {d}. A packet-level pass covers each packet it matches, including the "
                "packet that carries the {data} line {d} inspects, so line {d} never acts on ").format(
                    pp=pass_rule.protocol.upper(), p=p,
                    lbl=self.get_display_label_for_type(self.get_detailed_suricata_rule_type(pass_rule)),
                    earlier=self._earlier(p_line, d_line), dp=drop_rule.protocol.upper(), act=act,
                    d=d, data=self._app_data_name(drop_rule.protocol))
        move = self._move_advice(d_line, p_line)
        if covers:
            issue = head + ("traffic both rules match, potentially allowing traffic that should be "
                            "blocked")
            suggestion = ("{move} so the {act} is checked first on that packet, or narrow line {p} so "
                          "it does not match this traffic, or leave as-is if intended.").format(
                              move=move, act=act, p=p)
        else:
            issue = head + ("the traffic line {p} matches; line {d} still applies to all other "
                            "traffic").format(p=p, d=d)
            suggestion = ("No change is needed if line {p} is an intended exception to line {d}; "
                          "otherwise {move} so the {act} is checked first on that packet, or narrow "
                          "line {p}.").format(p=p, d=d, move=move[0].lower() + move[1:], act=act)
        return {
            'upper_rule': upper_rule,
            'lower_rule': lower_rule,
            'upper_line': upper_line,
            'lower_line': lower_line,
            'severity': 'protocol_layering',
            'issue': issue,
            'suggestion': suggestion,
        }

    @staticmethod
    def _address_level_handshake_finding(finding, hp, hl, lbl, lp, ll, l_action, no_reorder,
                                         before_clause):
        """Handshake finding for an address-level (geoip) drop: the cause and
        suggestion texts of design 3.1(b), or None for an unhandled action."""
        cause = ("{hp} rule at line {hl} ({lbl}) has no flow keyword, so it matches the "
                 "connection's handshake packets and drops them{before}").format(
                     hp=hp, hl=hl, lbl=lbl, before=before_clause)
        narrow = ("{nr}; narrow line {hl} (for example its country list or addresses) so it no "
                  "longer matches this traffic, or leave as-is if intended.").format(nr=no_reorder, hl=hl)
        if l_action == 'pass':
            return finding(cause + ", potentially blocking traffic that should be allowed", narrow)
        if l_action == 'alert':
            return finding(cause + ", preventing alerts from being generated", narrow)
        if l_action in ('drop', 'reject'):
            return finding(cause + ", making the rule at line {ll} redundant".format(ll=ll),
                           "{nr}. Remove line {ll}, or narrow line {hl}, or leave as-is if "
                           "intended.".format(nr=no_reorder, ll=ll, hl=hl))
        return None

    def _packet_pair_finding(self, upper_rule, lower_rule, upper_line, lower_line, variables):
        """An address-level (geoip) drop D against another packet rule O
        (design 3.2; live-verified GA1, GA2, G9-G11).

        Returns None when the pair is not this shape, ``(None, None)`` when it
        is verified not to conflict, or ``(finding, Severity)``.
        """
        blocking = ('drop', 'reject')
        for d_rule, d_line, o_rule, o_line in ((upper_rule, upper_line, lower_rule, lower_line),
                                               (lower_rule, lower_line, upper_rule, upper_line)):
            if ((d_rule.action or '').lower() in blocking
                    and self._static_facts(d_rule).address_level
                    and self.get_detailed_suricata_rule_type(o_rule) == 'SIG_TYPE_PKT'):
                break
        else:
            return None
        if not self.rules_could_match_same_traffic(d_rule, o_rule, variables):
            return None
        if not self._networks_cover(d_rule, o_rule, variables):
            return None

        o_facts = self._rule_facts(o_rule)
        o_action = (o_rule.action or '').lower()
        dp = d_rule.protocol.upper()
        op_ = o_rule.protocol.upper()
        d = self._ln(d_line)
        o = self._ln(o_line)
        lbl = self.get_display_label_for_type(self.get_detailed_suricata_rule_type(d_rule))
        no_reorder = self._no_reorder(d_line, o_line)

        def finding(issue, suggestion):
            return {
                'upper_rule': upper_rule,
                'lower_rule': lower_rule,
                'upper_line': upper_line,
                'lower_line': lower_line,
                'severity': 'protocol_layering',
                'issue': issue,
                'suggestion': suggestion,
            }

        # A positive country list blocks only that country's traffic, which is
        # what the rule is for; against another drop or reject nothing is lost
        # (user decision 2026-12-25).
        if self._positive_geoip_partial(d_rule, o_rule) or o_action in blocking:
            return (None, None)

        # O needs an established connection: the handshake never completes
        # (either file order; GA1).
        if 'established' in o_facts.flow_tokens:
            made = self._address_level_handshake_finding(
                finding, dp, d, lbl, op_, o, o_action, no_reorder,
                ("; the connection never becomes established, so the {op} {act} rule at line "
                 "{o}, which needs an established connection, never sees this traffic").format(
                     op=op_, act=o_action, o=o))
            if made is None:
                return (None, None)
            self._handshake_drop_meta()[id(made)] = (d_rule, o_rule, d_line)
            return (made, Severity.WARNING)

        # O is a pass that matches the client's first packet (G9, G10, G11).
        if o_action == 'pass' and self._pkt_rule_matches_client_first_packet(o_rule):
            if d_line < o_line:
                return (finding(
                    "{dp} rule at line {d} ({lbl}) is {earlier} than the {op} pass rule at line "
                    "{o} and matches the same client packets, so it drops them before the pass "
                    "is reached, potentially blocking traffic that should be allowed".format(
                        dp=dp, d=d, lbl=lbl, earlier=self._earlier(d_line, o_line), op=op_, o=o),
                    self._move_advice(o_line, d_line)
                    + " so the pass is checked first on each packet. Or leave as-is if intended."),
                    Severity.WARNING)
            if not self._ip_only_rule_matches_reply(d_rule, o_rule, variables):
                return (None, None)
            return (finding(
                "{op} pass rule at line {o} is {earlier} and allows the client's first packet, "
                "but the {dp} rule at line {d} ({lbl}) also matches the replies {srv}, so those "
                "flows are still blocked".format(
                    op=op_, o=o, earlier=self._earlier(d_line, o_line), dp=dp, d=d, lbl=lbl,
                    srv=self._reply_servers(d_rule, o_rule, variables)),
                "If those servers should be reachable, narrow line {d} so it does not match "
                "their replies; otherwise leave as-is if intended.".format(d=d)),
                Severity.WARNING)

        # O is an alert on the same packets: it still logs (GA2).
        if o_action == 'alert':
            return (None, None)
        return None

    def _positive_geoip_partial(self, geo_rule, other_rule) -> bool:
        """True when ``geo_rule`` has a positive country list (no negation)
        and ``other_rule`` is not confined to the same or a subset of those
        countries, so the geoip rule pre-empts it only for part of its
        traffic (the informational reframe)."""
        if self._geoip_specificity(geo_rule) != 'positive':
            return False
        mine = self._geoip_positive_countries(self._rule_full_content(geo_rule))
        theirs = self._geoip_positive_countries(self._rule_full_content(other_rule))
        if (theirs and self._geoip_specificity(other_rule) != 'negated'
                and theirs.issubset(mine)):
            return False
        return True

    def _handshake_drop_meta(self):
        """Per-run registry: id(finding) -> (drop_rule, app_rule, drop_line)."""
        meta = getattr(self, '_handshake_drop_findings', None)
        if meta is None:
            meta = {}
            self._handshake_drop_findings = meta
        return meta

    def _pass_can_decide_first_packet(self, rule: SuricataRule, drop_rule: SuricataRule = None) -> bool:
        """True for a pass rule that can decide a flow's first client packet:
        an IP-only pass, or a packet pass on ip/tcp/udp/icmp whose only
        matching option is a flow keyword without 'established'. An
        application-protocol pass never does (it can't match the SYN; live
        S2, K1). With ``drop_rule``, the pass must also be able to see the
        drop's traffic (protocol part of the overlap test)."""
        if (rule.action or '').lower() != 'pass':
            return False
        if drop_rule is not None and not self.protocols_could_match_same_traffic(rule, drop_rule):
            return False
        if self.get_detailed_suricata_rule_type(rule) in ('SIG_TYPE_IPONLY', 'SIG_TYPE_LIKE_IPONLY'):
            return True
        if (rule.protocol or '').lower() not in _LOW_LEVEL_PROTOCOLS:
            return False
        names, tokens = self._match_keywords_and_flow(rule)
        if names != {'flow'} or not tokens:
            return False
        return tokens <= {'to_server', 'from_client', 'not_established', 'stateless'}

    def _drop_shielded_handshake_findings(self, rules, conflicts, variables) -> None:
        """Remove handshake-drop findings that an earlier pass rule makes moot.

        The pairwise check cannot see a third rule. When a pass rule ABOVE the
        handshake drop can decide the client's first packet for traffic that
        overlaps both the drop and the application rule, that traffic's
        handshake is allowed before the drop is reached, so the finding would
        be misleading. This errs toward fewer findings: any such overlapping
        earlier pass suppresses the finding.
        """
        meta = self._handshake_drop_meta()
        if not meta:
            return
        actual = [r for r in rules if not getattr(r, 'is_comment', False)
                  and not getattr(r, 'is_blank', False)]
        kept = []
        for f in conflicts.get('protocol_layering') or []:
            entry = meta.get(id(f))
            if entry is None:
                kept.append(f)
                continue
            drop_rule, app_rule, drop_line = entry
            shielded = False
            for r in actual:
                if rules.index(r) + 1 >= drop_line:
                    break
                if (self._pass_can_decide_first_packet(r, drop_rule)
                        and self.networks_and_ports_overlap(r, drop_rule, variables)
                        and self.networks_and_ports_overlap(r, app_rule, variables)):
                    shielded = True
                    break
            if not shielded:
                kept.append(f)
        conflicts['protocol_layering'] = kept
        meta.clear()

    def has_flow_keywords(self, rule: SuricataRule) -> bool:
        """Check if rule has any flow keywords that would mitigate protocol layering issues
        
        Note: Suricata allows optional whitespace after the colon in flow keywords,
        e.g., 'flow: to_server' and 'flow:to_server' are both valid. We use regex
        to handle this variation.
        """
        full_content = self._keyword_text(rule).lower()
        
        # Use regex to match flow keywords with optional whitespace after colon
        # This handles both 'flow:to_server' and 'flow: to_server' formats
        if re.search(r'flow:\s*(established|to_server|to_client|not_established|stateless)', full_content):
            return True
        
        # Check for flowbits (no whitespace issue here typically)
        if 'flowbits:' in full_content:
            return True
        
        return False
    
    # ------------------------------------------------------------------
    # Grouping of partial-coverage notes (Rule Analyzer 4.2.1)
    # ------------------------------------------------------------------
    def _partial_meta(self):
        """Per-run registry: id() of a partial-coverage note -> its facts."""
        meta = getattr(self, '_partial_notes', None)
        if meta is None:
            meta = {}
            self._partial_notes = meta
        return meta

    def _mark_partial(self, finding, kind, ip_line, other_line, ip_rule, other_rule, ip_label,
                      transport=None, ports=None, addresses_cover=True):
        """Record a partial-coverage note so it can be grouped with others
        that name the same rule. ``kind`` is 'pass' (an IP-only pass allows
        part of a drop's traffic) or 'drop' (an IP-only drop blocks part of
        another rule's traffic)."""
        # The finding itself is kept so a later dict that reuses its id()
        # (after this one is discarded) is never taken for a note.
        self._partial_meta()[id(finding)] = {
            'finding': finding,
            'kind': kind,
            'ip_line': ip_line,
            'other_line': other_line,
            'ip_rule': ip_rule,
            'other_rule': other_rule,
            'hp': (ip_rule.protocol or '').upper(),
            'lbl': ip_label,
            'lp': (other_rule.protocol or '').upper(),
            'app': self._overlap_protocol(other_rule).upper(),
            'act': (other_rule.action or '').lower(),
            'transport': transport,
            'ports': ports,
            'addresses_cover': bool(addresses_cover),
        }
        return finding

    _GROUP_LIST_LIMIT = 10

    def _group_line_list(self, lines, shared_line):
        """'lines 1, 2 and 4' / 'lines 1, 2, ... 10 and 5 more' for grouped text."""
        shown = [self._ln(n, self._cross_group(n, shared_line)) for n in lines[:self._GROUP_LIST_LIMIT]]
        rest = len(lines) - len(shown)
        if rest > 0:
            return "lines {0} and {1:,} more".format(", ".join(shown), rest)
        return "lines {0} and {1}".format(", ".join(shown[:-1]), shown[-1])

    def _group_partial_coverage_findings(self, conflicts) -> None:
        """Merge partial-coverage notes that name the same rule into one
        Informational finding per shared rule (two or more notes).

        Each note names an IP-only rule and another rule. Greedy: the rule
        named by the most remaining notes forms a group first, so one broad
        rule paired with many narrow ones gives one finding. A rule named by
        only one remaining note keeps that note's own text.
        """
        meta = self._partial_meta()
        items = conflicts.get('protocol_layering') or []
        notes = [f for f in items if meta.get(id(f), {}).get('finding') is f]
        if len(notes) < 2:
            meta.clear()
            return
        position = {id(f): pos for pos, f in enumerate(items)}
        unassigned = set(range(len(notes)))
        by_key = {}
        for idx, f in enumerate(notes):
            m = meta[id(f)]
            by_key.setdefault((m['kind'], 'other', m['other_line']), []).append(idx)
            by_key.setdefault((m['kind'], 'ip', m['ip_line']), []).append(idx)
        replace = {}
        removed = set()
        while True:
            best = None
            best_rank = None
            for key, members in by_key.items():
                count = sum(1 for i in members if i in unassigned)
                if count < 2:
                    continue
                # More notes first; on a tie the application rule ('other')
                # is the shared rule, then the lower line.
                rank = (count, key[1] == 'other', -key[2])
                if best_rank is None or rank > best_rank:
                    best, best_rank = key, rank
            if best is None:
                break
            member_field = 'ip_line' if best[1] == 'other' else 'other_line'
            members = sorted((i for i in by_key[best] if i in unassigned),
                             key=lambda i: meta[id(notes[i])][member_field])
            for i in members:
                unassigned.discard(i)
            grouped = self._grouped_partial_finding(best, [meta[id(notes[i])] for i in members])
            first = min(members, key=lambda i: position[id(notes[i])])
            replace[id(notes[first])] = grouped
            removed.update(id(notes[i]) for i in members if i != first)
        if replace:
            conflicts['protocol_layering'] = [replace.get(id(f), f) for f in items if id(f) not in removed]
        meta.clear()

    def _grouped_partial_finding(self, key, members):
        """One Informational finding for the notes in ``members`` (their
        facts), which all name the shared rule of ``key``."""
        kind, role, shared_line = key
        one = members[0]
        if role == 'other':
            shared_rule = one['other_rule']
            lines = [m['ip_line'] for m in members]
            rules = [m['ip_rule'] for m in members]
        else:
            shared_rule = one['ip_rule']
            lines = [m['other_line'] for m in members]
            rules = [m['other_rule'] for m in members]
        listed = self._group_line_list(lines, shared_line)
        cross = any(self._cross_group(n, shared_line) for n in lines)
        s = self._ln(shared_line, cross)
        n = len(members)
        apps = {m['app'] for m in members}
        app = (next(iter(apps)) + " ") if len(apps) == 1 else ""
        # A port that every grouped note names (all the same transport part
        # too) is kept in the text, with the protocols, as the single notes do.
        shared_port = None
        if all(m['ports'] is not None for m in members) and len({m['ports'] for m in members}) == 1:
            if len({m['transport'] for m in members}) == 1:
                shared_port = one['ports']
        note = ""
        if shared_port is not None:
            protos = []
            for m in members:
                if m['app'] not in protos:
                    protos.append(m['app'])
            names = _join_names(protos)
            transport = one['transport']
            kind_txt = "{0} over {1}".format(names, transport) if transport else names
            covers = all(m['addresses_cover'] for m in members)
            app = names + " "
            note = _uncommon_port_sentence(protos, shared_port)

        def scope(pronoun):
            if shared_port is None:
                return "the {0}traffic {1}".format(app, pronoun)
            if covers:
                head = kind_txt if transport else names + " traffic"
                return "{0} to port {1}".format(head, shared_port)
            return "the {0} traffic {1} to port {2}".format(kind_txt, pronoun, shared_port)

        tail = (" " + note) if note else ""
        if kind == 'pass' and role == 'other':
            issue = ("{n} IP-only pass rules at {listed} each allow {sc} on "
                     "the connection's first packet, before the {lp} {act} rule at line {s} can match, "
                     "so line {s} never acts on that traffic; line {s} still applies to all other "
                     "{app}traffic.{tail}").format(n=n, listed=listed, sc=scope("they match"), app=app,
                                                   lp=one['lp'], act=one['act'], s=s, tail=tail)
            suggestion = ("No change is needed if these pass rules are intended exceptions to line {s}; "
                          "otherwise narrow them so they do not match that {app}traffic.").format(s=s, app=app)
        elif kind == 'pass':
            acts = sorted({m['act'] for m in members})
            actword = " and ".join(acts)
            issue = ("{hp} pass rule at line {s} ({lbl}) allows {sc} on the "
                     "connection's first packet, before the {n} {app}{actword} rules at {listed} can "
                     "match, so those rules never act on that traffic; they still apply to all other "
                     "{app}traffic.{tail}").format(hp=one['hp'], s=s, lbl=one['lbl'], sc=scope("it matches"),
                                                   app=app, n=n, actword=actword, listed=listed, tail=tail)
            suggestion = ("No change is needed if line {s} is an intended exception to those rules; "
                          "otherwise narrow line {s} so it does not match their traffic.").format(s=s)
        elif role == 'ip':
            issue = ("{hp} rule at line {s} ({lbl}) blocks {sc} on the "
                     "connection's first packet, before the {n} {app}rules at {listed} can match; those "
                     "rules still apply to all other {app}traffic.{tail} No action is required unless this "
                     "overlap was unintended.").format(hp=one['hp'], s=s, lbl=one['lbl'], sc=scope("it matches"),
                                                       app=app, n=n, listed=listed, tail=tail)
            suggestion = ("No change is needed if line {s} is meant to block only that traffic; "
                          "otherwise narrow line {s} so it does not match it.").format(s=s)
        else:
            issue = ("{n} IP-only rules at {listed} each block {sc} on the "
                     "connection's first packet, before the {lp} rule at line {s} can match; line {s} "
                     "still applies to all other {app}traffic.{tail} No action is required unless this "
                     "overlap was unintended.").format(n=n, listed=listed, sc=scope("they match"), app=app,
                                                       lp=one['lp'], s=s, tail=tail)
            suggestion = ("No change is needed if those rules are meant to block only that traffic; "
                          "otherwise narrow them so they do not match it.")
        # The pair fields name the shared rule and the first listed rule, so
        # reports, jump links and ignoring keep working; grouped_lines lists
        # every rule the finding covers besides the shared one.
        first_line, first_rule = lines[0], rules[0]
        if shared_line < first_line:
            pair = (shared_rule, first_rule, shared_line, first_line)
        else:
            pair = (first_rule, shared_rule, first_line, shared_line)
        return tag_finding({
            'upper_rule': pair[0],
            'lower_rule': pair[1],
            'upper_line': pair[2],
            'lower_line': pair[3],
            'severity': 'protocol_layering',
            'issue': issue,
            'suggestion': suggestion,
            'shared_line': shared_line,
            'grouped_lines': list(lines),
        }, Category.PROTOCOL_LAYERING, Severity.INFORMATIONAL)

    def _deduplicate_protocol_layering_conflicts(self, conflicts: Dict[str, List[Dict]]) -> None:
        """Remove critical/warning conflicts that are covered by protocol layering conflicts
        
        When both a protocol layering conflict and a critical/warning conflict exist for the same
        rule pair, the protocol layering conflict is the root cause and should be shown instead.
        
        Args:
            conflicts: Dictionary of conflicts to deduplicate in-place
        """
        if not conflicts['protocol_layering']:
            return  # No protocol layering conflicts to check against

        # A covering packet pass above an application-layer drop that the
        # shadowing check already reports as Critical: keep the Critical
        # finding (the drop never acts) and drop the protocol-layering one.
        packet_pass = self._packet_pass_meta()
        if packet_pass:
            critical_pairs = {(c['upper_line'], c['lower_line']) for c in conflicts['critical']}
            conflicts['protocol_layering'] = [
                c for c in conflicts['protocol_layering']
                if not (id(c) in packet_pass
                        and (c['upper_line'], c['lower_line']) in critical_pairs)]
            packet_pass.clear()
            if not conflicts['protocol_layering']:
                return
        
        # Create a set of rule pairs involved in protocol layering conflicts.
        # An Informational protocol-layering finding never replaces a Critical
        # or Warning shadowing finding (it would silently downgrade it).
        protocol_layering_pairs = set()
        for conflict in conflicts['protocol_layering']:
            if conflict.get('sev') is Severity.INFORMATIONAL:
                continue
            upper_line = conflict['upper_line']
            lower_line = conflict['lower_line']
            # Store both orderings since conflicts can be detected in either direction
            protocol_layering_pairs.add((upper_line, lower_line))
            protocol_layering_pairs.add((lower_line, upper_line))
        
        # Remove critical and warning conflicts that match protocol layering pairs
        for severity in ['critical', 'warning']:
            conflicts[severity] = [
                conflict for conflict in conflicts[severity]
                if (conflict['upper_line'], conflict['lower_line']) not in protocol_layering_pairs
            ]
    
    def check_sticky_buffer_ordering(self, rules: List[SuricataRule]) -> List[Dict]:
        """Check for improper sticky buffer keyword ordering in rules
        
        Validates that sticky buffer keywords (e.g., tls.sni, http.host) appear BEFORE
        their associated content keywords. Content keywords without a preceding sticky
        buffer will have no context and may not work as intended.
        
        Args:
            rules: List of SuricataRule objects to analyze
            
        Returns:
            List of dictionaries describing sticky buffer ordering issues
        """
        issues = []
        
        # Define all known sticky buffer keywords
        sticky_buffers = self._get_sticky_buffer_keywords()
        
        # Filter out comments and blank lines
        actual_rules = [r for r in rules if not getattr(r, 'is_comment', False) and not getattr(r, 'is_blank', False)]
        
        for rule in actual_rules:
            # Get line number in original rules list
            line_num = rules.index(rule) + 1
            
            # Get the full rule content for analysis
            # Use original_options if available (more complete), otherwise use content
            # Don't concatenate both to avoid processing duplicate tokens
            full_content = rule.original_options or rule.content or ''
            
            if not full_content.strip():
                continue  # Skip rules with no content
            
            # Parse the rule options to check keyword ordering
            ordering_issues = self._check_rule_sticky_buffer_order(rule, full_content, sticky_buffers, line_num)
            
            if ordering_issues:
                issues.extend(ordering_issues)
        
        return issues
    
    def _get_sticky_buffer_keywords(self) -> set:
        """Get the set of all known Suricata sticky buffer keywords
        
        Returns:
            Set of sticky buffer keyword strings
        """
        return {
            # HTTP sticky buffers
            'http.accept', 'http.accept_enc', 'http.accept_lang', 'http.connection',
            'http.content_len', 'http.content_type', 'http.cookie', 'http.header',
            'http.header_names', 'http.host', 'http.method', 'http.protocol',
            'http.referer', 'http.request_body', 'http.request_header', 'http.request_line',
            'http.response_body', 'http.response_header', 'http.response_line',
            'http.server', 'http.start', 'http.stat_code', 'http.stat_msg',
            'http.uri', 'http.uri.raw', 'http.user_agent',
            
            # TLS sticky buffers
            'tls.cert_fingerprint', 'tls.cert_issuer', 'tls.cert_serial',
            'tls.cert_subject', 'tls.certs', 'tls.sni', 'tls.version',
            
            # DNS sticky buffers
            'dns.query', 'dns.answer',
            
            # SSH sticky buffers
            'ssh.proto', 'ssh.software', 'ssh.protoversion', 'ssh.softwareversion',
            
            # JA3/JA4 sticky buffers
            'ja3.hash', 'ja3.string', 'ja3s.hash', 'ja3s.string',
            'ja4.hash', 'ja4.string',
            
            # File sticky buffers
            'file.data', 'file.name',
            
            # SMB sticky buffers
            'smb.named_pipe', 'smb.share',
            
            # Kerberos sticky buffers
            'krb5.cname', 'krb5.sname',
            
            # Other protocol sticky buffers
            'dcerpc.iface', 'dcerpc.stub_data',
            'ftp.command', 'ftp.command_line',
            'modbus.data', 'modbus.function',
            'nfs3.procedure',
            'sip.method', 'sip.uri', 'sip.request_line', 'sip.stat_code',
            'snmp.community', 'snmp.pdu_type',
        }
    
    def _check_rule_sticky_buffer_order(self, rule: SuricataRule, full_content: str, 
                                        sticky_buffers: set, line_num: int) -> List[Dict]:
        """Check a single rule for sticky buffer ordering issues and dotprefix validation
        
        Args:
            rule: The SuricataRule object to check
            full_content: Full content string with all options
            sticky_buffers: Set of known sticky buffer keywords
            line_num: Line number of this rule
            
        Returns:
            List of issue dictionaries for this rule
        """
        issues = []
        
        # Split rule content into keyword tokens (separated by semicolons)
        # We need to track the position of keywords relative to each other
        tokens = self._tokenize_rule_options(full_content)
        
        if not tokens:
            return issues
        
        # Track the current sticky buffer context (None means no sticky buffer in effect)
        current_sticky_buffer = None
        
        # Track content keywords that appear before any sticky buffer
        orphaned_content_keywords = []
        
        # Track content keywords that appear after a sticky buffer ends but before a new one starts
        misplaced_content_keywords = []
        
        # Check for dotprefix issues first
        dotprefix_issues = self._check_dotprefix_ordering(tokens, line_num, rule)
        if dotprefix_issues:
            issues.extend(dotprefix_issues)
        
        # Always get dotprefix content indices to avoid double-reporting
        # (whether or not there were dotprefix issues, we don't want to also flag
        # these content keywords as orphaned)
        dotprefix_content_indices = self._get_dotprefix_content_indices(tokens)
        
        for i, token in enumerate(tokens):
            token_lower = token.strip().lower()
            
            # Check if this token is a sticky buffer keyword
            if any(token_lower.startswith(sb) for sb in sticky_buffers):
                # Extract the sticky buffer name
                for sb in sticky_buffers:
                    if token_lower.startswith(sb):
                        current_sticky_buffer = sb
                        break
            
            # Check if this token is dotprefix (it establishes context for the next content keyword)
            elif token_lower == 'dotprefix':
                # dotprefix acts like a pseudo-sticky buffer for the next content keyword
                current_sticky_buffer = 'dotprefix'
            
            # Check if this is a content keyword
            elif token_lower.startswith('content:'):
                # Skip this content keyword if it's part of a dotprefix issue already reported
                if i in dotprefix_content_indices:
                    continue
                
                # If no sticky buffer is active, this content has no context
                if current_sticky_buffer is None:
                    # Check if there ARE sticky buffers later in the rule
                    has_sticky_buffers_later = any(
                        any(future_token.strip().lower().startswith(sb) for sb in sticky_buffers)
                        for future_token in tokens[i+1:]
                    )
                    
                    if has_sticky_buffers_later:
                        orphaned_content_keywords.append((i, token))
        
        # Generate issues for orphaned content keywords (Option A: content before any sticky buffer)
        if orphaned_content_keywords:
            # Find the first sticky buffer keyword that appears after the orphaned content
            first_sticky_buffer_index = None
            first_sticky_buffer_name = None
            
            for i, token in enumerate(tokens):
                token_lower = token.strip().lower()
                if any(token_lower.startswith(sb) for sb in sticky_buffers):
                    for sb in sticky_buffers:
                        if token_lower.startswith(sb):
                            first_sticky_buffer_index = i
                            first_sticky_buffer_name = sb
                            break
                    if first_sticky_buffer_index is not None:
                        break
            
            # Check if the orphaned content appears before the first sticky buffer
            for content_index, content_token in orphaned_content_keywords:
                if first_sticky_buffer_index and content_index < first_sticky_buffer_index:
                    issue = {
                        'line': line_num,
                        'rule': rule,
                        'issue': f"Content keyword appears before sticky buffer keyword '{first_sticky_buffer_name}'",
                        'suggestion': f"Move '{first_sticky_buffer_name}' keyword before the content keyword, or add an appropriate sticky buffer before the content keyword",
                        'severity': 'warning'
                    }
                    issues.append(issue)
                    break  # Only report once per rule to avoid clutter
        
        # Check for content keywords with NO sticky buffer at all in the rule (Option B)
        has_any_sticky_buffer = any(
            any(token.strip().lower().startswith(sb) for sb in sticky_buffers)
            for token in tokens
        )
        
        has_content_keyword = any(
            token.strip().lower().startswith('content:')
            for token in tokens
        )
        
        # Only flag if rule has content keywords but uses sticky buffer keywords AFTER the content
        # (This prevents false positives for rules that intentionally don't use sticky buffers)
        if not issues and has_content_keyword and has_any_sticky_buffer:
            # Double-check: This case should have been caught above
            # But if we get here, it means content appears but there's still a sticky buffer issue
            pass
        
        return issues
    
    def _get_dotprefix_content_indices(self, tokens: List[str]) -> set:
        """Get the indices of content keywords that follow dotprefix keywords
        
        This is used to avoid double-reporting when both dotprefix and sticky buffer checks
        would flag the same content keyword.
        
        Args:
            tokens: List of tokenized rule options
            
        Returns:
            Set of token indices for content keywords that have dotprefix before them
        """
        indices = set()
        
        for i, token in enumerate(tokens):
            token_lower = token.strip().lower()
            
            if token_lower == 'dotprefix':
                # Check if the next token is a content keyword
                if i + 1 < len(tokens):
                    next_token = tokens[i + 1].strip().lower()
                    if next_token.startswith('content:'):
                        indices.add(i + 1)  # Add the index of the content keyword
        
        return indices
    
    def _check_dotprefix_ordering(self, tokens: List[str], line_num: int, rule: SuricataRule) -> List[Dict]:
        """Check for proper dotprefix keyword usage and ordering
        
        Validates that:
        1. dotprefix appears directly before content keyword
        2. When dotprefix is used, the content value includes a leading dot
        
        Note: Only one issue is reported per dotprefix keyword to avoid duplicate warnings.
        
        Args:
            tokens: List of tokenized rule options
            line_num: Line number of the rule
            rule: The SuricataRule object
            
        Returns:
            List of issue dictionaries for dotprefix problems
        """
        issues = []
        seen_issues = set()  # Track unique issues to prevent duplicates
        
        # Find all dotprefix keywords
        for i, token in enumerate(tokens):
            token_lower = token.strip().lower()
            
            if token_lower == 'dotprefix':
                # Check if the next token exists
                if i + 1 >= len(tokens):
                    # dotprefix is the last token - invalid
                    issue_key = (line_num, "not_followed_by_content")
                    if issue_key not in seen_issues:
                        issue = {
                            'line': line_num,
                            'rule': rule,
                            'issue': f"dotprefix keyword is not followed by content keyword",
                            'suggestion': "When using dotprefix, place it directly before content and always include the leading dot in the content value (e.g., dotprefix; content:\".example.com\")",
                            'severity': 'warning'
                        }
                        issues.append(issue)
                        seen_issues.add(issue_key)
                    continue  # Move to next token, don't check further for this dotprefix
                
                next_token = tokens[i + 1].strip().lower()
                
                # Case 1: dotprefix is NOT directly before content
                if not next_token.startswith('content:'):
                    issue_key = (line_num, "not_directly_before_content")
                    if issue_key not in seen_issues:
                        issue = {
                            'line': line_num,
                            'rule': rule,
                            'issue': f"dotprefix keyword does not directly precede content keyword",
                            'suggestion': "When using dotprefix, place it directly before content and always include the leading dot in the content value (e.g., dotprefix; content:\".example.com\")",
                            'severity': 'warning'
                        }
                        issues.append(issue)
                        seen_issues.add(issue_key)
                    continue  # Move to next token, don't check leading dot since positioning is wrong
                
                # Case 2: dotprefix IS directly before content - now check if content has leading dot
                # Extract the content value
                content_match = re.search(r'content:\s*"([^"]*)"', next_token)
                if not content_match:
                    content_match = re.search(r"content:\s*'([^']*)'", next_token)
                
                if content_match:
                    content_value = content_match.group(1)
                    # Check if content value starts with a dot
                    if not content_value.startswith('.'):
                        issue_key = (line_num, f"missing_leading_dot_{content_value}")
                        if issue_key not in seen_issues:
                            issue = {
                                'line': line_num,
                                'rule': rule,
                                'issue': f"dotprefix used but content value does not include leading dot (content:\"{content_value}\")",
                                'suggestion': "When using dotprefix, place it directly before content and always include the leading dot in the content value (e.g., dotprefix; content:\".example.com\")",
                                'severity': 'warning'
                            }
                            issues.append(issue)
                            seen_issues.add(issue_key)
        
        return issues
    
    def _tokenize_rule_options(self, content: str) -> List[str]:
        """Tokenize rule options by splitting on semicolons while respecting quotes
        
        Args:
            content: Rule content string with semicolon-separated options
            
        Returns:
            List of token strings
        """
        tokens = []
        current_token = ""
        in_quotes = False
        quote_char = None
        
        for char in content:
            if char in ('"', "'") and (not in_quotes or char == quote_char):
                in_quotes = not in_quotes
                quote_char = char if in_quotes else None
                current_token += char
            elif char == ';' and not in_quotes:
                if current_token.strip():
                    tokens.append(current_token.strip())
                current_token = ""
            else:
                current_token += char
        
        # Add the last token if there is one
        if current_token.strip():
            tokens.append(current_token.strip())
        
        return tokens
    
    def check_udp_flow_established_issues(self, rules: List[SuricataRule]) -> List[Dict]:
        """Check for UDP/ICMP rules that use flow:established with drop/reject actions
        
        UDP and ICMP flows are only considered "established" after bidirectional traffic is seen.
        This means a UDP/ICMP rule with flow:established and drop/reject action will NOT block
        the initial packet (e.g., DNS query, ICMP echo request), creating a security gap.
        
        Args:
            rules: List of SuricataRule objects to analyze
            
        Returns:
            List of dictionaries describing UDP/ICMP flow:established issues
        """
        issues = []
        
        # Define connectionless protocols (UDP-based and ICMP)
        connectionless_protocols = {
            'icmp',     # ICMP (ping, etc.)
            'udp',      # Generic UDP
            'dns',      # DNS over UDP (port 53)
            'dhcp',     # DHCP
            'ntp',      # Network Time Protocol
            'tftp',     # Trivial FTP
            'snmp',     # Simple Network Management Protocol
            'syslog',   # Syslog
            'radius',   # RADIUS
            'quic',     # QUIC (HTTP/3)
        }
        
        # Filter out comments and blank lines
        actual_rules = [r for r in rules if not getattr(r, 'is_comment', False) and not getattr(r, 'is_blank', False)]
        
        for rule in actual_rules:
            # Get line number in original rules list
            line_num = rules.index(rule) + 1
            
            # Check if rule uses a connectionless protocol (UDP-based or ICMP)
            protocol = rule.protocol.lower()
            if protocol not in connectionless_protocols:
                continue
            
            # Check if rule has drop or reject action
            if rule.action.lower() not in ['drop', 'reject']:
                continue
            
            # flow:established in any token order or spacing (quoted values
            # masked). A reply rule (to_client / from_server) acts on the
            # replies, which are established, so it works (live-verified).
            flow_tokens = self.extract_flow_keywords(self._keyword_text(rule).lower())
            if 'established' not in flow_tokens:
                continue
            if flow_tokens & {'to_client', 'from_server'}:
                continue
            
            # This is a problematic pattern - UDP/ICMP drop/reject with flow:established
            # Determine appropriate message based on protocol type
            if protocol == 'icmp':
                packet_example = "ICMP echo requests"
                suggestion_text = f"Remove 'flow:established' to match initial ICMP packets, or add a separate rule without 'flow:established' to catch the first packet in the flow."
            else:
                packet_example = "DNS queries" if protocol == 'dns' else f"{protocol.upper()} packets"
                suggestion_text = f"Remove 'flow:established' to match initial {protocol.upper()} packets, or add a separate rule without 'flow:established' to catch the first packet in the flow."
            
            issue = {
                'line': line_num,
                'rule': rule,
                'protocol': protocol.upper(),
                'action': rule.action.upper(),
                'issue': (f"{rule.action.upper()} rule for {protocol.upper()} protocol uses 'flow:established', "
                         f"but {protocol.upper()} flows are only considered established after bidirectional traffic. "
                         f"Initial packets (like {packet_example}) will NOT match this rule and will be allowed through."),
                'suggestion': suggestion_text,
                'severity': 'warning'
            }
            issues.append(issue)
        
        return issues
    
    def check_protocol_keyword_mismatch(self, rules: List[SuricataRule]) -> List[Dict]:
        """Check for protocols using incompatible application-layer keywords
        
        Uses transport layer hierarchy to detect:
        1. INVALID combinations (WARNING): Protocol's transport incompatible with keyword's requirements
        2. Suboptimal combinations (INFO): Low-level protocol when specific app protocol is better
        
        Args:
            rules: List of SuricataRule objects to analyze
            
        Returns:
            List of dictionaries describing protocol/keyword mismatches
        """
        issues = []
        
        # Protocol hierarchy: Map each protocol to its transport layer
        protocol_transport_layer = {
            # TCP-based protocols
            'tcp': 'tcp',
            'tls': 'tcp',
            'http': 'tcp',
            'http2': 'tcp',
            'https': 'tcp',
            'ssh': 'tcp',
            'smtp': 'tcp',
            'ftp': 'tcp',
            'smb': 'tcp',
            'dcerpc': 'tcp',
            'krb5': 'tcp',
            'imap': 'tcp',
            'pop3': 'tcp',
            'msn': 'tcp',
            'ikev2': 'tcp',
            'rdp': 'tcp',
            
            # UDP-based protocols
            'udp': 'udp',
            'dns': 'udp',
            'dhcp': 'udp',
            'ntp': 'udp',
            'tftp': 'udp',
            'snmp': 'udp',
            'quic': 'udp',
            'syslog': 'udp',
            'radius': 'udp',
            'nfs': 'udp',
            
            # Other
            'icmp': 'icmp',
            'ip': 'ip'  # IP can carry anything
        }
        
        # Define protocol-to-keyword mappings
        protocol_keyword_map = {
            'tls': ['tls.sni', 'tls.cert_subject', 'tls.cert_issuer', 'tls.cert_serial',
                    'tls.cert_fingerprint', 'tls.certs', 'tls.version', 'ja3.hash', 
                    'ja3.string', 'ja3s.hash', 'ja3s.string', 'ja4.hash', 'ja4.string'],
            'http': ['http.host', 'http.uri', 'http.method', 'http.user_agent', 'http.header',
                     'http.cookie', 'http.accept', 'http.content_type', 'http.request_header',
                     'http.response_header', 'http.request_body', 'http.response_body'],
            'dns': ['dns.query', 'dns.answer'],
            'ssh': ['ssh.proto', 'ssh.software', 'ssh.protoversion', 'ssh.softwareversion'],
            'smtp': ['smtp.command', 'smtp.data'],
            'ftp': ['ftp.command', 'ftp.command_line'],
            'smb': ['smb.named_pipe', 'smb.share'],
            'dcerpc': ['dcerpc.iface', 'dcerpc.stub_data'],
            'krb5': ['krb5.cname', 'krb5.sname']
        }
        
        # AWS Category keywords with their protocol requirements, mirroring AWS
        # Network Firewall's own category validator. Each value is
        # (allowed header protocols, display text for messages). 'http1' is
        # accepted by the service but is not a selectable protocol in the app,
        # so it is omitted from the display text.
        aws_category_keywords = {
            'aws_url_category': ({'http', 'http1', 'http2'}, 'HTTP or HTTP2'),
            'aws_domain_category': ({'http', 'http1', 'http2', 'tls'}, 'TLS, HTTP, or HTTP2'),
        }
        
        # Map each app protocol to its required transport layer
        keyword_transport_requirements = {
            'tls': 'tcp',
            'http': 'tcp',
            'ssh': 'tcp',
            'smtp': 'tcp',
            'ftp': 'tcp',
            'smb': 'tcp',
            'dcerpc': 'tcp',
            'krb5': 'tcp',
            'dns': 'udp'
        }
        
        # Filter out comments and blank lines
        actual_rules = [r for r in rules if not getattr(r, 'is_comment', False) and not getattr(r, 'is_blank', False)]
        
        for rule in actual_rules:
            # Get line number in original rules list
            line_num = rules.index(rule) + 1
            
            protocol = rule.protocol.lower()
            
            # Get protocol's transport layer
            protocol_transport = protocol_transport_layer.get(protocol, None)
            if not protocol_transport:
                continue  # Unknown protocol, skip
            
            # Get rule options with quoted values masked
            full_content = self._keyword_text(rule)
            full_content_lower = full_content.lower()
            
            # Check for AWS category keywords first (special validation rules)
            for aws_keyword, (required_protocols, protocol_list) in aws_category_keywords.items():
                if aws_keyword in full_content_lower:
                    # Check if current protocol is in the allowed set
                    if protocol not in required_protocols:
                        issue = {
                            'line': line_num,
                            'rule': rule,
                            'current_protocol': protocol.upper(),
                            'suggested_protocol': protocol_list,
                            'keywords': [aws_keyword],
                            'issue': (f"Rule uses {protocol.upper()} protocol with AWS category keyword '{aws_keyword}'. "
                                     f"This keyword only supports {protocol_list} protocol(s) - this rule will never match"),
                            'suggestion': f"Change protocol from '{protocol}' to {protocol_list} (or remove '{aws_keyword}' keyword)",
                            'severity': 'warning'
                        }
                        issues.append(issue)
                        break  # Only report once per rule
            
            # Check if rule uses any application-layer keywords
            for app_protocol, keywords in protocol_keyword_map.items():
                # Check if any of the app-layer keywords are present
                mismatched_keywords = [kw for kw in keywords if kw in full_content_lower]
                
                if mismatched_keywords:
                    keyword_list = ', '.join(f"'{kw}'" for kw in mismatched_keywords[:3])
                    if len(mismatched_keywords) > 3:
                        keyword_list += f" and {len(mismatched_keywords) - 3} more"
                    
                    # Get transport layer required by these keywords
                    required_transport = keyword_transport_requirements.get(app_protocol)
                    
                    # Check for cross-protocol keyword mismatch (app-layer protocol using different app-layer keywords)
                    if protocol in protocol_keyword_map and protocol != app_protocol:
                        # App-layer protocol using keywords from DIFFERENT app-layer protocol
                        # e.g., HTTP using tls.sni or TLS using http.host
                        # This is INVALID - the keywords won't match the protocol's traffic
                        issue = {
                            'line': line_num,
                            'rule': rule,
                            'current_protocol': protocol.upper(),
                            'suggested_protocol': app_protocol.upper(),
                            'keywords': mismatched_keywords,
                            'issue': (f"Rule uses {protocol.upper()} protocol with {app_protocol.upper()}-specific keyword(s): {keyword_list}. "
                                     f"{protocol.upper()} traffic does not contain {app_protocol.upper()} data - this rule will never match"),
                            'suggestion': f"Change protocol from '{protocol}' to '{app_protocol}' (or use appropriate {protocol.upper()} keywords instead)",
                            'severity': 'warning'
                        }
                        issues.append(issue)
                        break
                    
                    # Check transport compatibility
                    if protocol == 'ip':
                        # IP is universal - can't determine transport, skip check
                        continue
                    elif protocol_transport != required_transport:
                        # INVALID: Transport layer mismatch
                        # e.g., DHCP (udp) with tls.sni (requires tcp)
                        issue = {
                            'line': line_num,
                            'rule': rule,
                            'current_protocol': protocol.upper(),
                            'suggested_protocol': app_protocol.upper(),
                            'keywords': mismatched_keywords,
                            'issue': (f"Rule uses {protocol.upper()} protocol with {app_protocol.upper()}-specific keyword(s): {keyword_list}. "
                                     f"{app_protocol.upper()} requires {required_transport.upper()} transport but {protocol.upper()} uses {protocol_transport.upper()} - this rule will never match"),
                            'suggestion': f"Change protocol from '{protocol}' to '{app_protocol}' to fix transport layer mismatch",
                            'severity': 'warning'
                        }
                        issues.append(issue)
                        break
                    elif protocol in ['tcp', 'udp'] and protocol != app_protocol:
                        # SUBOPTIMAL: Low-level protocol with app-layer keywords
                        # Transport matches, but using specific protocol is better
                        issue = {
                            'line': line_num,
                            'rule': rule,
                            'current_protocol': protocol.upper(),
                            'suggested_protocol': app_protocol.upper(),
                            'keywords': mismatched_keywords,
                            'issue': (f"Rule uses {protocol.upper()} protocol with {app_protocol.upper()}-specific keyword(s): {keyword_list}"),
                            'suggestion': f"Consider using '{app_protocol}' protocol instead of '{protocol}' for better clarity and performance",
                            'severity': 'info'
                        }
                        issues.append(issue)
                        break
        
        return issues
    
    def check_port_protocol_mismatch(self, rules: List[SuricataRule]) -> List[Dict]:
        """Check for protocols on unusual/unexpected ports
        
        Detects when protocols are used on non-standard ports that might indicate
        configuration errors.
        
        Args:
            rules: List of SuricataRule objects to analyze
            
        Returns:
            List of dictionaries describing port/protocol mismatches
        """
        issues = []
        
        # Define typical ports for each protocol
        protocol_typical_ports = {
            'http': {80, 8080, 8000, 8888, 3000, 5000},
            'https': {443, 8443},
            'tls': {443, 8443, 465, 587, 993, 995, 636},  # HTTPS, SMTPS, IMAPS, POP3S, LDAPS
            'ssh': {22},
            'ftp': {20, 21},
            'smtp': {25, 465, 587},  # SMTP, SMTPS, Submission
            'dns': {53},
            'dhcp': {67, 68},
            'ntp': {123},
            'snmp': {161, 162},
            'tftp': {69},
            'pop3': {110, 995},  # POP3, POP3S
            'imap': {143, 993},  # IMAP, IMAPS
            'smb': {139, 445},
            'rdp': {3389}
        }
        
        # Filter out comments and blank lines
        actual_rules = [r for r in rules if not getattr(r, 'is_comment', False) and not getattr(r, 'is_blank', False)]
        
        for rule in actual_rules:
            line_num = rules.index(rule) + 1
            protocol = rule.protocol.lower()
            
            # Only check protocols that have typical ports defined
            if protocol not in protocol_typical_ports:
                continue
            
            # Check destination port (most relevant for protocol detection)
            dst_port = rule.dst_port.strip()
            
            # Skip 'any' and variables - can't validate those
            if dst_port.lower() == 'any' or dst_port.startswith(('$', '@', '[')):
                continue
            
            # Parse single port
            try:
                port_num = int(dst_port)
            except ValueError:
                continue  # Not a simple port, skip
            
            # Check if port is in the typical set for this protocol
            typical_ports = protocol_typical_ports[protocol]
            if port_num not in typical_ports:
                # Found mismatch
                typical_ports_str = ', '.join(str(p) for p in sorted(typical_ports))
                
                issue = {
                    'line': line_num,
                    'rule': rule,
                    'protocol': protocol.upper(),
                    'port': port_num,
                    'typical_ports': typical_ports_str,
                    'issue': f"Rule uses {protocol.upper()} protocol on port {port_num}, but {protocol.upper()} typically uses ports: {typical_ports_str}",
                    'suggestion': f"Verify that {protocol.upper()} is actually running on port {port_num}, or check if protocol should be changed",
                    'severity': 'info'
                }
                issues.append(issue)
        
        return issues
    
    def check_contradictory_flow_keywords(self, rules: List[SuricataRule]) -> List[Dict]:
        """Check for contradictory flow keywords in same rule
        
        Detects mutually exclusive flow states like:
        - flow:to_server,to_client (can't be both directions)
        - flow:established,not_established (can't be both states)
        
        Args:
            rules: List of SuricataRule objects to analyze
            
        Returns:
            List of dictionaries describing contradictory flow keywords
        """
        issues = []
        
        # Filter out comments and blank lines
        actual_rules = [r for r in rules if not getattr(r, 'is_comment', False) and not getattr(r, 'is_blank', False)]
        
        for rule in actual_rules:
            line_num = rules.index(rule) + 1
            
            # Extract flow keywords
            flow_keywords = self.extract_flow_keywords(self._keyword_text(rule))
            
            if not flow_keywords:
                continue
            
            # Check for contradictions
            contradictions = []
            
            # Check for both to_server and to_client
            if 'to_server' in flow_keywords and 'to_client' in flow_keywords:
                contradictions.append("'to_server' and 'to_client' (flow cannot be in both directions)")
            
            # Check for both established and not_established
            if 'established' in flow_keywords and 'not_established' in flow_keywords:
                contradictions.append("'established' and 'not_established' (mutually exclusive states)")

            # not_established on a TCP application-protocol rule: the protocol
            # is identified only from the first data packet, which on TCP is
            # established, so the rule never matches (live-verified for tls
            # and http; the other TCP protocols by analogy).
            protocol = (rule.protocol or '').lower()
            not_established_app = (protocol in _TCP_APP_PROTOCOLS
                                   and 'not_established' in flow_keywords)
            if not_established_app:
                contradictions.append(
                    "'not_established' on a {p} rule: AWS Network Firewall identifies {p} only "
                    "from the first data packet, which on TCP is already established, so this "
                    "rule never matches".format(p=protocol.upper()))
            
            if contradictions:
                contradiction_str = '; '.join(contradictions)
                if not_established_app and len(contradictions) == 1:
                    dst_port = (rule.dst_port or '').strip()
                    port = dst_port if dst_port.isdigit() else 'any'
                    suggestion = (
                        "To act on the TCP handshake, use a tcp rule with flow:not_established "
                        "instead (for example, pass tcp $HOME_NET any -> any {port} "
                        "(flow:not_established,to_server; ...)). To act on {p} traffic, use "
                        "flow:established or remove the flow state.").format(port=port, p=protocol.upper())
                else:
                    suggestion = "Remove one of the contradictory flow keywords - the rule will never match in its current state"
                issue = {
                    'line': line_num,
                    'rule': rule,
                    'contradictions': contradictions,
                    'issue': f"Rule contains contradictory flow keywords: {contradiction_str}",
                    'suggestion': suggestion,
                    'severity': 'warning'
                }
                issues.append(issue)
        
        return issues
    
    def check_packet_drop_flow_pass_conflict(self, rules: List[SuricataRule],
                                             variables: Optional[Dict[str, str]] = None) -> List[Dict]:
        """Check for a packet-level DROP/REJECT placed before an application-
        layer PASS that matches the same traffic.

        In strict order the earlier packet-level drop acts on the flow's packets
        before the application-layer pass can match, so the traffic is blocked;
        placing the pass first lets it decide the flow (observed on AWS Network
        Firewall with a ``flow:established,to_server`` drop and a ``tls.sni``
        pass, in both orders).

        A drop whose flow option lacks 'established' drops the TCP handshake
        whatever the order; that case is reported by the protocol-layering
        check (with the correct "add 'established'" fix), so it is skipped
        here to avoid contradictory advice.

        Args:
            rules: List of SuricataRule objects to analyze
            variables: Network variable definitions (so rules that use
                different, non-overlapping variable values are not paired)

        Returns:
            List of dictionaries describing packet/flow action conflicts
        """
        issues = []
        variables = variables or {}

        # Filter out comments and blank lines
        actual_rules = [r for r in rules if not getattr(r, 'is_comment', False) and not getattr(r, 'is_blank', False)]

        for i in range(len(actual_rules)):
            rule1 = actual_rules[i]
            type1 = self.get_suricata_rule_type(rule1)
            if not (type1 == 'SIG_TYPE_PKT' and rule1.action.lower() in ['drop', 'reject']):
                continue
            # Handshake drops are reported by the protocol-layering check.
            if self._pkt_rule_acts_on_handshake(rule1):
                continue
            for j in range(i + 1, len(actual_rules)):
                rule2 = actual_rules[j]
                type2 = self.get_suricata_rule_type(rule2)
                if not (type2 == 'SIG_TYPE_APPLAYER' and rule2.action.lower() == 'pass'):
                    continue
                if not self.rules_could_match_same_traffic(rule1, rule2, variables):
                    continue
                # Skip if rules use different detection mechanisms
                # (e.g., one uses geoip and the other uses domain matching)
                rule1_content = self._keyword_content(rule1).lower()
                rule2_content = self._keyword_content(rule2).lower()
                # A negated geoip drop (all countries except a few) acts on the
                # pass's traffic to every other country (verified live: an
                # established geoip drop above a tls.sni pass blocks).
                negated_geo_drop = self._geoip_specificity(rule1) == 'negated'
                if (not negated_geo_drop
                        and self.uses_different_detection_mechanisms(rule1_content, rule2_content)):
                    continue
                if (not negated_geo_drop
                        and self.has_geographic_specificity(rule1_content, rule2_content)):
                    continue

                line1 = rules.index(rule1) + 1
                line2 = rules.index(rule2) + 1
                act = rule1.action.upper()
                self._qualify_groups = self._cross_group(line1, line2)
                # The drop covers only part of the pass's traffic (by port or
                # by transport): Informational (tagged in
                # _tag_specialized_findings).
                scope = self._drop_coverage(rule1, rule2, variables,
                                            addresses_cover=self._networks_cover(rule1, rule2, variables))
                if scope is not None:
                    move = self._move_advice(line2, line1)
                    issues.append({
                        'line1': line1,
                        'line2': line2,
                        'rule1': rule1,
                        'rule2': rule2,
                        'issue': ("Packet-level {act} rule at line {l1} is {earlier} than the "
                                  "application-layer PASS rule at line {l2} and matches part of its "
                                  "traffic ({scope}), so it acts on those packets before the PASS "
                                  "rule can match; line {l2} still applies to all other "
                                  "traffic").format(
                                      act=act, l1=self._ln(line1), l2=self._ln(line2),
                                      earlier=self._earlier(line1, line2), scope=scope),
                        'suggestion': ("No change is needed if line {l1} is meant to block only that "
                                       "traffic; otherwise {move} so the PASS rule decides the flow "
                                       "first, or narrow line {l1}.").format(
                                           l1=self._ln(line1), move=move[0].lower() + move[1:]),
                        'severity': 'info'
                    })
                    self._qualify_groups = False
                    continue
                issues.append({
                    'line1': line1,
                    'line2': line2,
                    'rule1': rule1,
                    'rule2': rule2,
                    'issue': ("Packet-level {act} rule at line {l1} is {earlier} than the "
                              "application-layer PASS rule at line {l2} and matches the same "
                              "traffic, so it acts on the flow's packets before the PASS rule "
                              "can match, blocking traffic that line {l2} should allow").format(
                                  act=act, l1=self._ln(line1), l2=self._ln(line2),
                                  earlier=self._earlier(line1, line2)),
                    'suggestion': ("{move} so the PASS rule decides the flow first, or narrow "
                                   "the rules so they do not overlap, or leave as-is if "
                                   "intended.").format(move=self._move_advice(line2, line1)),
                    'severity': 'warning'
                })
                self._qualify_groups = False

        return issues

    def check_asymmetric_flow_policies(self, rules: List[SuricataRule], variables: Dict[str, str]) -> List[Dict]:
        """Check for asymmetric flow policies that allow one direction but block the other
        
        Detects when rules allow traffic in one direction (to_server) but block the
        return traffic (to_client), or vice versa. Each pair is a Warning whose text
        follows a decision table that matches the live results on AWS Network
        Firewall (check_asymmetric_flow_pair).
        
        Args:
            rules: List of SuricataRule objects to analyze
            variables: Dictionary of network variable definitions
            
        Returns:
            List of dictionaries describing asymmetric flow policy issues
        """
        issues = []
        
        # Filter out comments and blank lines
        actual_rules = [r for r in rules if not getattr(r, 'is_comment', False) and not getattr(r, 'is_blank', False)]
        
        # Check each pair of rules for asymmetric flow policies
        for i in range(len(actual_rules)):
            for j in range(i + 1, len(actual_rules)):
                rule_a = actual_rules[i]
                rule_b = actual_rules[j]
                line_a = rules.index(rule_a) + 1
                line_b = rules.index(rule_b) + 1
                
                # Check if these rules create an asymmetric flow policy
                self._qualify_groups = self._cross_group(line_a, line_b)
                asymmetric_issue = self.check_asymmetric_flow_pair(
                    rule_a, rule_b, line_a, line_b, variables
                )
                self._qualify_groups = False
                if asymmetric_issue:
                    issues.append(asymmetric_issue)
        
        return issues
    
    def check_asymmetric_flow_pair(self, rule1: SuricataRule, rule2: SuricataRule,
                                   line1: int, line2: int, variables: Dict[str, str]) -> Optional[Dict]:
        """Check if two rules create an asymmetric flow policy
        
        Args:
            rule1: First rule
            rule2: Second rule
            line1: Line number of first rule
            line2: Line number of second rule
            variables: Dictionary of network variable definitions
            
        Returns:
            Issue dictionary if asymmetric policy exists, None otherwise
        """
        # Extract flow directions
        content1 = self._keyword_content(rule1).lower()
        content2 = self._keyword_content(rule2).lower()
        
        # Skip alert rules entirely - they only log/observe traffic and don't make
        # allow/block decisions, so they cannot create asymmetric flow policies
        if rule1.action.lower() == 'alert':
            return None
        if rule2.action.lower() == 'alert':
            return None
        
        flow1 = self.extract_flow_keywords(content1)
        flow2 = self.extract_flow_keywords(content2)
        
        # Check if one has to_server and the other has to_client
        has_to_server_1 = 'to_server' in flow1
        has_to_client_1 = 'to_client' in flow1
        has_to_server_2 = 'to_server' in flow2
        has_to_client_2 = 'to_client' in flow2
        
        # Must have opposite flow directions
        opposite_directions = (
            (has_to_server_1 and has_to_client_2) or
            (has_to_client_1 and has_to_server_2)
        )
        
        if not opposite_directions:
            return None
        
        # Skip if either rule targets handshake traffic (not_established)
        # Handshake rules are unidirectional by nature
        if 'not_established' in flow1 or 'not_established' in flow2:
            return None
        
        # Check if rules target the same connection (networks and ports must overlap)
        if not self.rules_target_same_connection(rule1, rule2, variables):
            return None
        
        # Check for conflicting actions (one allows, one blocks)
        action1 = rule1.action.lower()
        action2 = rule2.action.lower()
        
        allow_actions = {'pass', 'alert'}  # alert doesn't block, so effectively allows
        block_actions = {'drop', 'reject'}
        
        action1_allows = action1 in allow_actions
        action2_allows = action2 in allow_actions
        action1_blocks = action1 in block_actions
        action2_blocks = action2 in block_actions
        
        # Check for asymmetric policy: one direction allows, other blocks
        if not ((action1_allows and action2_blocks) or (action1_blocks and action2_allows)):
            return None
        
        # Determine which rule is which direction
        if has_to_server_1:
            to_server_rule, to_server_line = rule1, line1
            to_server_action = action1
            to_client_rule, to_client_line = rule2, line2
            to_client_action = action2
        else:
            to_server_rule, to_server_line = rule2, line2
            to_server_action = action2
            to_client_rule, to_client_line = rule1, line1
            to_client_action = action1
        
        type1 = self.get_suricata_rule_type(rule1)
        type2 = self.get_suricata_rule_type(rule2)

        # Decision table (design 3.4, live-verified on AWS Network Firewall).
        # S is the to_server rule, C the to_client rule; the first matching
        # row decides. Every row is a Warning.
        s_ln = self._ln(to_server_line)
        c_ln = self._ln(to_client_line)
        server_first = next((p for p in (to_server_rule.protocol.lower(), to_client_rule.protocol.lower())
                             if p in _SERVER_FIRST_PROTOCOLS), None)
        c_facts = self._static_facts(to_client_rule)
        if to_server_action == 'pass':
            if ((to_client_rule.protocol or '').lower() in ('tcp', 'ip')
                    and c_facts.sig_type == 'SIG_TYPE_PKT'
                    and 'established' not in c_facts.flow_tokens):
                severity_text = "WARNING - Handshake reply blocked"
                impact_text = ("Line {c} has no 'established' flow option, so it drops the server's "
                               "SYN-ACK and the connection never completes, whatever line {s} "
                               "allows.").format(c=c_ln, s=s_ln)
                suggestion = ("If line {c} should only act on server responses, add 'established' to "
                              "its flow option (for example, flow:established,to_client); otherwise "
                              "leave as-is if intended.").format(c=c_ln)
            elif self._flow_scope(to_server_rule) and server_first:
                severity_text = "WARNING - Server greeting blocked"
                impact_text = ("{proto} servers send their greeting before the client sends data, so "
                               "line {c} drops the greeting before line {s} can match, and the "
                               "connection fails.").format(proto=server_first.upper(), c=c_ln, s=s_ln)
                suggestion = ("If this traffic should be allowed, narrow line {c} so it does not match "
                              "these servers' packets; otherwise leave as-is if intended.").format(c=c_ln)
            elif self._flow_scope(to_server_rule):
                severity_text = "WARNING - Drop has no effect"
                impact_text = ("Line {s} ({lbl}) passes the whole flow from the client's {data} on, "
                               "before the server responds, so line {c} never acts on the flows line "
                               "{s} passes.").format(
                                   s=s_ln, c=c_ln, data=self._app_data_name(to_server_rule.protocol),
                                   lbl=self.get_display_label_for_type(
                                       self.get_detailed_suricata_rule_type(to_server_rule)))
                suggestion = ("If those responses should be blocked, move the condition into line {s} "
                              "or narrow line {s} so it does not pass that traffic; otherwise remove "
                              "line {c}, or leave as-is if intended.").format(s=s_ln, c=c_ln)
            else:
                severity_text = "WARNING - Packet-level asymmetry"
                impact_text = ("Rules behave as configured, but create an asymmetric policy that will "
                               "disrupt bidirectional communication.")
                suggestion = (f"Either block both directions or allow both directions. "
                              f"Bidirectional communication requires traffic flow in both directions.")
        elif (self._flow_scope(to_client_rule) and server_first
              and server_first in _GREETING_WAIT_PROTOCOLS):
            # The client waits for the greeting, so the to_client pass decides
            # the whole flow on it (live M6, I5, O5, F5).
            severity_text = "WARNING - Drop has no effect"
            impact_text = ("{proto} clients wait for the server's greeting before they send anything, "
                           "so line {c} ({lbl}) passes the whole flow on that greeting and line {s} has "
                           "no effect on the flows line {c} passes.").format(
                               proto=server_first.upper(), c=c_ln, s=s_ln,
                               lbl=self.get_display_label_for_type(
                                   self.get_detailed_suricata_rule_type(to_client_rule)))
            suggestion = ("If the client's traffic should be blocked, move the condition into line {c} "
                          "or narrow line {c} so it does not pass that traffic; otherwise remove line "
                          "{s}, or leave as-is if intended.").format(c=c_ln, s=s_ln)
        elif self._flow_scope(to_client_rule) and server_first:
            severity_text = "WARNING - Timing-dependent"
            impact_text = ("{proto} servers send their greeting first. Line {c} can pass the whole flow "
                           "on that greeting, but a client packet sent before it is dropped by line "
                           "{s}, so the connection may or may not complete.").format(
                               proto=server_first.upper(), c=c_ln, s=s_ln)
            suggestion = ("Make the intent explicit: if this traffic should be allowed, narrow line "
                          "{s}; if it should be blocked, remove line {c}.").format(s=s_ln, c=c_ln)
        else:
            severity_text = "WARNING - Client traffic blocked"
            impact_text = ("Line {s} drops the client's packets, so the connection fails whatever line "
                           "{c} allows for the server's packets.").format(s=s_ln, c=c_ln)
            suggestion = ("If this traffic should be allowed, narrow line {s}; otherwise line {c} has "
                          "no effect on it and can be removed, or leave as-is if intended.").format(
                              s=s_ln, c=c_ln)
        severity = 'warning'

        # Direction sentence (unchanged)
        if to_server_action in allow_actions and to_client_action in block_actions:
            issue = (f"{severity_text}: Asymmetric flow policy detected. "
                    f"Client→Server traffic is {to_server_action.upper()} (line {s_ln}), "
                    f"but Server→Client response is {to_client_action.upper()} (line {c_ln}). "
                    f"{impact_text}")
        else:
            issue = (f"{severity_text}: Asymmetric flow policy detected. "
                    f"Server→Client traffic is {to_client_action.upper()} (line {c_ln}), "
                    f"but Client→Server traffic is {to_server_action.upper()} (line {s_ln}). "
                    f"{impact_text}")
        
        return {
            'line1': min(line1, line2),
            'line2': max(line1, line2),
            'rule1': rule1,
            'rule2': rule2,
            'to_server_line': to_server_line,
            'to_client_line': to_client_line,
            'to_server_action': to_server_action.upper(),
            'to_client_action': to_client_action.upper(),
            'rule_type1': type1,
            'rule_type2': type2,
            'issue': issue,
            'suggestion': suggestion,
            'severity': severity
        }
    
    def _flow_scope(self, rule: SuricataRule) -> bool:
        """True when the rule's action covers the whole flow (design 3.4)."""
        return self.get_detailed_suricata_rule_type(rule) in _FLOW_SCOPE_TYPES

    def check_packet_pass_reply_drop(self, rules: List[SuricataRule],
                                     variables: Dict[str, str]) -> List[Dict]:
        """A packet pass without a flow keyword whose replies are dropped
        (design 3.5; live-verified Q1, Q2, C1-C5, G4, and R7s for the shield).

        The pass (for example itype, flags or geoip, no flow keyword) covers
        only the packets it matches, so a drop or reject that matches the
        replies still blocks them and the connection fails, unless another
        pass earlier than the drop matches the replies. File order between
        the pass and the drop does not matter.
        """
        issues = []
        actual = [r for r in rules if not getattr(r, 'is_comment', False) and not getattr(r, 'is_blank', False)]
        lines = {}
        for r in actual:
            lines[id(r)] = rules.index(r) + 1
        blocking = ('drop', 'reject')
        for a in actual:
            if (a.action or '').lower() != 'pass':
                continue
            fa = self._rule_facts(a)
            if (fa.sig_type != 'SIG_TYPE_PKT'
                    or (a.protocol or '').lower() not in _LOW_LEVEL_PROTOCOLS
                    or 'flow' in fa.names or a.direction != '->' or fa.conditional):
                continue
            set_only = all(op == 'set' for op, _n in fa.flowbits_ops)
            kw = next((n for n in fa.ordered_names
                       if n not in IPONLY_COMPATIBLE and not (n == 'flowbits' and set_only)),
                      fa.ordered_names[0] if fa.ordered_names else 'packet')
            a_line = lines[id(a)]
            for b in actual:
                if b is a or (b.action or '').lower() not in blocking:
                    continue
                if self._static_facts(b).flow_tokens & {'to_server', 'from_client', 'not_established'}:
                    continue
                if not self.rules_target_same_connection(a, b, variables):
                    continue
                b_line = lines[id(b)]
                if self._reply_pass_before(actual, lines, a, b_line, variables):
                    continue
                first, second = (a, b) if a_line < b_line else (b, a)
                self._qualify_groups = self._cross_group(a_line, b_line)
                a_ref = self._ln(a_line)
                b_ref = self._ln(b_line)
                issue = ("WARNING - Packet-level pass only: Client→Server traffic is PASS (line {a}, "
                         "{lbl}), but line {a} has no flow keyword and its {kw} keyword makes it a "
                         "packet rule, so it passes only the packets it matches, not the replies. "
                         "Server→Client replies are {act} by line {b}, so the connection fails.").format(
                             a=a_ref, lbl=self.get_display_label_for_type(fa.sig_type), kw=kw,
                             act=('REJECTED' if b.action.lower().startswith('reject') else 'DROPPED'),
                             b=b_ref)
                suggestion = ("If the replies should be allowed, add a pass for them above line {b}, "
                              "or narrow line {b} so it does not match them; otherwise leave as-is if "
                              "intended.").format(b=b_ref)
                self._qualify_groups = False
                issues.append({
                    'line1': min(a_line, b_line),
                    'line2': max(a_line, b_line),
                    'rule1': first,
                    'rule2': second,
                    'to_server_line': a_line,
                    'to_client_line': b_line,
                    'to_server_action': 'PASS',
                    'to_client_action': b.action.upper(),
                    'rule_type1': self.get_suricata_rule_type(first),
                    'rule_type2': self.get_suricata_rule_type(second),
                    'issue': issue,
                    'suggestion': suggestion,
                    'severity': 'warning',
                })
        return issues

    def _reply_pass_before(self, actual, lines, pass_rule, before_line, variables) -> bool:
        """True when a pass other than ``pass_rule``, earlier than
        ``before_line``, can match ``pass_rule``'s replies (not conditional)."""
        for r in actual:
            if r is pass_rule or lines[id(r)] >= before_line:
                continue
            if (r.action or '').lower() != 'pass' or self._flowbits_conditional(r):
                continue
            reply = (self.networks_overlap_loose(r.src_net, pass_rule.dst_net, variables)
                     and self.networks_overlap_loose(r.dst_net, pass_rule.src_net, variables))
            if not reply and r.direction == '<>':
                reply = (self.networks_overlap_loose(r.src_net, pass_rule.src_net, variables)
                         and self.networks_overlap_loose(r.dst_net, pass_rule.dst_net, variables))
            if reply:
                return True
        return False

    def rules_target_same_connection(self, rule1: SuricataRule, rule2: SuricataRule,
                                     variables: Dict[str, str]) -> bool:
        """Check if two rules with opposite flow directions target the same connection
        
        For opposite flow directions (to_server vs to_client), we need to check if
        the rules match the same connection by comparing networks and ports in both
        directions.
        
        Args:
            rule1: First rule (e.g., with to_server)
            rule2: Second rule (e.g., with to_client)
            variables: Dictionary of network variable definitions
            
        Returns:
            True if rules target the same connection
        """
        # Protocol must be compatible
        if not self.protocols_could_match_same_traffic(rule1, rule2):
            return False
        
        # For opposite flow directions, we need to check if:
        # rule1's src→dst matches rule2's dst→src (and vice versa)
        
        # Check forward direction: rule1's src/dst vs rule2's dst/src
        forward_match = (
            self.networks_overlap_loose(rule1.src_net, rule2.dst_net, variables) and
            self.networks_overlap_loose(rule1.dst_net, rule2.src_net, variables) and
            self.ports_overlap_loose(rule1.src_port, rule2.dst_port, variables) and
            self.ports_overlap_loose(rule1.dst_port, rule2.src_port, variables)
        )
        
        # For bidirectional rules (<>), also check reverse
        if rule1.direction == '<>' or rule2.direction == '<>':
            reverse_match = (
                self.networks_overlap_loose(rule1.src_net, rule2.src_net, variables) and
                self.networks_overlap_loose(rule1.dst_net, rule2.dst_net, variables) and
                self.ports_overlap_loose(rule1.src_port, rule2.src_port, variables) and
                self.ports_overlap_loose(rule1.dst_port, rule2.dst_port, variables)
            )
            return forward_match or reverse_match
        
        return forward_match
    
    def check_reject_on_unsupported_protocol(self, rules: List[SuricataRule]) -> List[Dict]:
        """Check for reject actions on protocols outside the AWS reject allowlist

        AWS Network Firewall accepts the reject action only on the header
        protocols in REJECT_CAPABLE_PROTOCOLS (tcp, http, tls, smb, dcerpc, ssh,
        smtp); any other protocol (ip, udp, icmp, dns, quic, http2, ftp, ...)
        fails service validation. Uses the shared is_reject_allowed() predicate
        (src/core/aws_rule_constraints.py), the same one the main editor uses.
        Each offending rule is reported exactly once.

        Args:
            rules: List of SuricataRule objects to analyze

        Returns:
            List of dictionaries describing reject on unsupported protocol issues
        """
        issues = []
        allowlist = reject_allowlist_text()
        
        # Filter out comments and blank lines
        actual_rules = [r for r in rules if not getattr(r, 'is_comment', False) and not getattr(r, 'is_blank', False)]
        
        for rule in actual_rules:
            if is_reject_allowed(rule.action, rule.protocol):
                continue
            # Get line number in original rules list
            line_num = rules.index(rule) + 1
            protocol = (rule.protocol or '').strip().lower() or '(none)'
            issue = {
                'line': line_num,
                'rule': rule,
                'protocol': protocol,
                'issue': (f"AWS Network Firewall does not support the REJECT action on the "
                          f"'{protocol}' protocol. It accepts reject only on {allowlist}, "
                          f"so this rule will be rejected as invalid."),
                'suggestion': (f"Change action from 'reject' to 'drop' (or use one of the "
                               f"protocols that support reject: {allowlist})"),
                'severity': 'critical'
            }
            issues.append(issue)
        
        return issues
    
    def check_unsupported_keywords(self, rules: List[SuricataRule]) -> List[Dict]:
        """Check for AWS Network Firewall unsupported keywords
        
        AWS Network Firewall does not support certain Suricata keywords:
        - Datasets (dataset, datarep)
        - IP reputation (iprep)
        - File extraction (file keywords except file.data, file.name)
        - Thresholding keywords
        
        Per: https://docs.aws.amazon.com/network-firewall/latest/developerguide/suricata-limitations-caveats.html
        
        Args:
            rules: List of SuricataRule objects to analyze
            
        Returns:
            List of dictionaries describing unsupported keyword issues
        """
        issues = []
        
        # Define unsupported keywords
        unsupported_keywords = {
            # Datasets
            'dataset': 'Datasets are not supported by AWS Network Firewall',
            'datarep': 'Dataset reputation is not supported by AWS Network Firewall',
            
            # IP reputation (note: iprep is already detected in rule type classification)
            # We still check here for completeness
            'iprep:': 'IP reputation (iprep) is not supported by AWS Network Firewall',
            
            # File extraction keywords (excluding file.data and file.name which are supported)
            'filestore': 'File extraction (filestore) is not supported by AWS Network Firewall',
            'filemagic:': 'File extraction (filemagic) is not supported by AWS Network Firewall',
            'filename:': 'File extraction (filename) is not supported by AWS Network Firewall',
            'fileext:': 'File extraction (fileext) is not supported by AWS Network Firewall',
            'filesize:': 'File extraction (filesize) is not supported by AWS Network Firewall',
            'filemd5:': 'File extraction (filemd5) is not supported by AWS Network Firewall',
            'filesha1:': 'File extraction (filesha1) is not supported by AWS Network Firewall',
            'filesha256:': 'File extraction (filesha256) is not supported by AWS Network Firewall',
            
            # NOTE: 'threshold:' was moved out of unsupported keywords - it is now supported
            # in limited capacity by AWS Network Firewall (handled as a warning below)
        }
        
        # Filter out comments and blank lines
        actual_rules = [r for r in rules if not getattr(r, 'is_comment', False) and not getattr(r, 'is_blank', False)]
        
        for rule in actual_rules:
            line_num = rules.index(rule) + 1
            
            # Get rule options with quoted values masked
            full_content = self._keyword_text(rule)
            full_content_lower = full_content.lower()
            
            # Check for each unsupported keyword
            found_keywords = []
            for keyword, reason in unsupported_keywords.items():
                if keyword in full_content_lower:
                    found_keywords.append((keyword, reason))
            
            # Report issues for found unsupported keywords
            if found_keywords:
                for keyword, reason in found_keywords:
                    issue = {
                        'line': line_num,
                        'rule': rule,
                        'keyword': keyword,
                        'issue': f"Rule uses unsupported keyword '{keyword}'. {reason}",
                        'suggestion': f"Remove '{keyword}' keyword - AWS Network Firewall does not support this feature",
                        'severity': 'critical'
                    }
                    issues.append(issue)

            # A SYN-only rule without a flow direction: CreateRuleGroup
            # rejects the rule group (shared predicate, also used by the
            # rule validator and Test Flow).
            if is_syn_only_without_direction(rule):
                issues.append({
                    'line': line_num,
                    'rule': rule,
                    'keyword': 'flags:S',
                    'issue': ("AWS Network Firewall rejects a SYN-only rule (flags:S) to specific "
                              "destination ports without a flow direction (\"SYN-only to port(s) ... "
                              "w/o direction specified\"), so this rule group will be rejected as "
                              "invalid."),
                    'suggestion': ("Add a flow direction, for example flow:to_server, or set the "
                                   "destination port to any."),
                    'severity': 'critical'
                })
        
        return issues
    
    # Keywords that satisfy AWS Network Firewall's pcre companion requirement.
    # Source: CreateRuleGroup DryRun rejection text (Oct 25 2026):
    # 'Using "pcre" without one of the following options is not allowed:
    # [tls.sni, http.host, dns.query, http.uri, content]'.
    _PCRE_COMPANION_KEYWORDS = frozenset(
        ('content', 'tls.sni', 'http.host', 'http.uri', 'dns.query'))

    @staticmethod
    def _option_keyword_names(options: str) -> List[str]:
        """Return the keyword name of every option statement in ``options``.

        Statements are ``;``-separated outside double quotes; a backslash
        escapes the next character (so ``\\"`` and ``\\;`` never toggle
        quoting or end a statement). The keyword name is the text before the
        first ``:`` of the statement (or the whole statement for bare
        keywords such as ``nocase``), stripped of whitespace. Text inside
        quoted values (e.g. ``msg:"content:x"``) is never returned as a
        keyword. Case is preserved.
        """
        return [statement.split(':', 1)[0].strip()
                for statement in _split_option_statements(options)]

    def check_pcre_restrictions(self, rules: List[SuricataRule]) -> List[Dict]:
        """Check for PCRE keyword usage restrictions in AWS Network Firewall

        AWS Network Firewall only allows the 'pcre' keyword when the rule also
        has at least one of these companion option statements:
        - content (including negated content:!"...")
        - tls.sni
        - http.host (NOT http.host.raw)
        - http.uri (NOT http.uri.raw)
        - dns.query

        Matching is done on parsed option statement keyword names, so text
        inside quoted values such as msg never counts, and option order and
        the rule header protocol are irrelevant.

        Evidence: AWS Network Firewall CreateRuleGroup DryRun, Oct 25 2026.
        The rejection message lists [tls.sni, http.host, dns.query, http.uri,
        content]. The DryRun showed the 'pcre' keyword check is case-sensitive
        (an uppercase 'PCRE:' statement was accepted), so only the exact
        lowercase 'pcre' keyword is checked. Companion case sensitivity was not
        verified; companions are matched case-insensitively, which is lenient
        and can never produce a false rejection.
        Per: https://docs.aws.amazon.com/network-firewall/latest/developerguide/suricata-limitations-caveats.html

        Args:
            rules: List of SuricataRule objects to analyze
        Returns:
            List of dictionaries describing PCRE restriction violations
        """
        issues = []
        # Filter out comments and blank lines
        actual_rules = [r for r in rules if not getattr(r, 'is_comment', False) and not getattr(r, 'is_blank', False)]
        for rule in actual_rules:
            line_num = rules.index(rule) + 1
            # Use original_options when available (the full options text of a
            # loaded or editor-built rule); otherwise fall back to content
            # (a constructor-built rule whose msg is a separate field). Never
            # concatenate both: content is a subset of original_options.
            options_text = (getattr(rule, 'original_options', '') or
                            getattr(rule, 'content', '') or '')
            keyword_names = self._option_keyword_names(options_text)
            # Case-sensitive: AWS accepted an uppercase 'PCRE:' statement.
            if 'pcre' not in keyword_names:
                continue
            # Companions matched case-insensitively (lenient; see docstring).
            has_allowed_companion = any(
                name.lower() in self._PCRE_COMPANION_KEYWORDS for name in keyword_names)
            if not has_allowed_companion:
                issue = {
                    'line': line_num,
                    'rule': rule,
                    'issue': (f"Rule uses 'pcre' keyword without allowed companion keywords. "
                             f"AWS Network Firewall only allows 'pcre' with: content, tls.sni, http.host, http.uri, or dns.query"),
                    'suggestion': f"Add one of the allowed companion keywords (content, tls.sni, http.host, http.uri, or dns.query) or remove 'pcre' keyword",
                    'severity': 'critical'
                }
                issues.append(issue)
        return issues

    def check_threshold_keyword(self, rules: List[SuricataRule]) -> List[Dict]:
        """Check for threshold keyword usage in AWS Network Firewall
        
        AWS Network Firewall supports the threshold keyword in limited capacity.
        This is not an error, but users should be aware of the limitations.
        
        Args:
            rules: List of SuricataRule objects to analyze
            
        Returns:
            List of dictionaries describing threshold keyword usage
        """
        issues = []
        
        # Filter out comments and blank lines
        actual_rules = [r for r in rules if not getattr(r, 'is_comment', False) and not getattr(r, 'is_blank', False)]
        
        for rule in actual_rules:
            line_num = rules.index(rule) + 1
            
            # Get rule options with quoted values masked
            full_content = self._keyword_text(rule)
            full_content_lower = full_content.lower()
            
            # Check if rule contains threshold keyword
            if 'threshold:' in full_content_lower:
                issue = {
                    'line': line_num,
                    'rule': rule,
                    'issue': (f"Rule uses 'threshold' keyword. AWS Network Firewall supports the threshold keyword "
                             f"in limited capacity. Verify that your threshold configuration is compatible with "
                             f"AWS Network Firewall's supported threshold options."),
                    'suggestion': f"Review AWS Network Firewall documentation to confirm your threshold configuration is supported",
                    'severity': 'warning'
                }
                issues.append(issue)
        
        return issues
    
    def check_priority_strict_order(self, rules: List[SuricataRule]) -> List[Dict]:
        """Check for priority keyword in strict evaluation order mode
        
        AWS Network Firewall uses strict evaluation order by default, where the 'priority'
        keyword is not supported. Rules are evaluated in file order within their tier.
        
        Per: https://docs.aws.amazon.com/network-firewall/latest/developerguide/suricata-limitations-caveats.html
        
        Args:
            rules: List of SuricataRule objects to analyze
            
        Returns:
            List of dictionaries describing priority keyword usage issues
        """
        issues = []
        
        # Filter out comments and blank lines
        actual_rules = [r for r in rules if not getattr(r, 'is_comment', False) and not getattr(r, 'is_blank', False)]
        
        for rule in actual_rules:
            line_num = rules.index(rule) + 1
            
            # Get rule options with quoted values masked
            full_content = self._keyword_text(rule)
            full_content_lower = full_content.lower()
            
            # Check if rule contains priority keyword
            if 'priority:' in full_content_lower:
                issue = {
                    'line': line_num,
                    'rule': rule,
                    'issue': (f"Rule uses 'priority' keyword. AWS Network Firewall uses strict evaluation order "
                             f"(file order) and does not support the 'priority' keyword."),
                    'suggestion': f"Remove 'priority' keyword and rely on file order for rule evaluation",
                    'severity': 'warning'
                }
                issues.append(issue)
        
        return issues
    
    def _format_line_ref(self, line, attribution=None) -> str:
        """Render a single finding line reference for display.

        This is the one place per-finding line numbering is rendered so the
        text and HTML reports stay consistent (Req 7.4, 7.5, 7.6).

        Args:
            line: The 1-based line number as computed by the analyzer (its
                position in the analyzed list). In multi-group mode this is the
                Combined_Rule_Stream position; in single-group mode it is the
                position within the one group.
            attribution: A ``RuleAttribution`` (from
                ``src.analysis.policy_models``) for this line, or ``None``.
                When ``None`` (single-group / no attribution), the today's exact
                ``Line N`` text is produced. When a ``RuleAttribution`` is
                supplied, a group-qualified ``group "X" line M`` form is produced
                using the source group's name and the rule's in-group line
                number, so the reader can locate the rule in the right file
                (matches the design mockup phrasing, e.g.
                ``analysis_rule_group.suricata line 52``).

        Returns:
            The rendered reference string (no surrounding markup).
        """
        if attribution is None:
            return f"Line {line}"
        return f'{attribution.group_name} line {attribution.in_group_line}'

    def _line_ref_for_field(self, conflict, field_name, attribution):
        """Resolve the display line-ref for a finding's line field.

        Looks up the per-finding ``_attribution`` annotation (added in-place by
        ``PolicyReviewService.attribute_findings``) for ``field_name`` and routes
        it through ``_format_line_ref``. When attribution is off (``attribution``
        falsy) or the finding carries no ``_attribution``/ref for this field, the
        plain ``Line N`` text is reproduced exactly, guaranteeing single-group
        byte-for-byte parity.

        Args:
            conflict: The finding dict.
            field_name: The line field to render (e.g. ``"upper_line"``,
                ``"lower_line"``, ``"line"``, ``"line1"``, ``"line2"``).
            attribution: The generator's ``attribution`` argument (on/off flag).

        Returns:
            The rendered line-ref string for this field.
        """
        line_value = conflict.get(field_name)
        rule_attr = None
        if attribution:
            attr_data = conflict.get("_attribution")
            if isinstance(attr_data, dict):
                ref = attr_data.get("refs", {}).get(field_name)
                if isinstance(ref, dict):
                    rule_attr = ref.get("attribution")
        return self._format_line_ref(line_value, rule_attr)

    def _suggestion_text(self, conflict, attribution):
        """Return the finding's suggestion/action text.

        In multi-rule-group runs the analyzer already writes group-aware
        advice when the finding is created (it knows each line's rule group),
        so the stored suggestion is shown as-is in every mode. ``attribution``
        is kept for signature stability.
        """
        return conflict.get("suggestion", "")

    def _line_ref_for_value(self, conflict, field_name, attribution):
        """Line reference for a duplicate line field (e.g. ``to_server_line``),
        resolved through whichever of ``line1``/``line2`` carries the same
        value so it gets the same group attribution."""
        value = conflict.get(field_name)
        for alias in ("line1", "line2"):
            if conflict.get(alias) == value:
                return self._line_ref_for_field(conflict, alias, attribution)
        return self._format_line_ref(value, None)

    def _format_policy_set_header_text(self, header) -> str:
        """Render the multi-group Policy_Set summary header (plain text).

        Enumerates every group in Group_Order with its ordinal, name, a
        current-group flag, and analyzable rule count, and notes the chosen
        policy-wide $HOME_NET when the groups disagreed (Req 8.2, 8.3, 9.2).
        See ``generate_analysis_report`` for the ``header`` dict shape.
        """
        lines = "Rule groups analyzed (evaluation order, top first):\n"
        for ordinal, group in enumerate(header.get("groups", []), 1):
            name = group.get("name", "")
            current_marker = " (current)" if group.get("is_current") else ""
            count = group.get("analyzable_rule_count", 0)
            lines += f"  {ordinal}. {name}{current_marker} \u2014 {count} rules\n"
        for label, body in self._policy_set_home_net_lines(header):
            lines += f"{label}{body}\n"
        skipped = header.get("not_analyzed") or []
        if skipped:
            lines += ("Not analyzed (AWS still evaluates these groups in this order; "
                      "findings don't account for their rules):\n")
            for entry in skipped:
                lines += f"  - {self._not_analyzed_text(entry)}\n"
        return lines

    def generate_analysis_report(self, conflicts: Dict[str, List[Dict]],
                               total_rules: int, current_file: str = None, 
                               version: str = None, *, attribution=None,
                               policy_set_header=None) -> str:
        """Generate formatted analysis report with timestamp and version info

        Args:
            conflicts: The Findings_Dict from ``analyze_rule_conflicts``.
            total_rules: Total analyzable rule count for the summary line.
            current_file: File name for the single-group ``File:`` header line.
            version: Unused legacy arg (the analyzer's own version is always
                used); retained for signature stability.
            attribution: Multi-group attribution switch (keyword-only, additive).
                When falsy/``None`` (the default), per-finding line rendering and
                suggestions are byte-for-byte identical to today. When truthy,
                each finding's own ``_attribution`` annotation (added in place by
                ``PolicyReviewService.attribute_findings``) is consulted so line
                references render as ``group "X" line M`` and cross-group findings
                get group-aware suggestions. The value is used only as an on/off
                flag; the per-finding data travels on the findings themselves, so
                passing ``True`` is sufficient.
            policy_set_header: Multi-group Policy_Set summary header (keyword-only,
                additive). When ``None`` (the default), today's single ``File:``
                header line is emitted unchanged. When provided it replaces that
                line with an enumerated policy-level header. Expected shape (a
                plain dict, built by Task 7.3 from a ``PolicySet``)::

                    {
                        "groups": [
                            {"name": str,          # group name / filename
                             "is_current": bool,   # True for the Current_Group
                             "analyzable_rule_count": int},
                            ...                     # in Group_Order (top first)
                        ],
                        "home_net": Optional[str],  # chosen policy-wide $HOME_NET
                        "home_net_differed": bool,  # True if groups disagreed
                    }

        Returns:
            The rendered plain-text report.

        Note:
            With ``attribution`` and ``policy_set_header`` both absent/``None``
            the output is byte-for-byte identical to the pre-feature report
            (single-group parity, Req 1.4, 1.5, 7.7, 8.4, 9.3).
        """
        import datetime
        
        total_conflicts = sum(len(conflicts[severity]) for severity in conflicts)
        timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        
        # Always use the analyzer's own version
        analyzer_version = get_analyzer_version()
        
        if policy_set_header is not None:
            report = f"SURICATA RULE ANALYSIS REPORT (Multi-Rule-Group)\n"
            report += f"=" * 50 + "\n\n"
            report += f"Generated: {timestamp}\n"
            report += f"Rule Analyzer Version: {analyzer_version}\n"
            report += self._format_policy_set_header_text(policy_set_header)
            report += "\n"
        else:
            report = f"SURICATA RULE ANALYSIS REPORT\n"
            report += f"=" * 50 + "\n\n"
            report += f"Generated: {timestamp}\n"
            report += f"Rule Analyzer Version: {analyzer_version}\n"
            report += f"File: {current_file or 'Unsaved'}\n\n"
        
        # Disclaimer
        report += "DISCLAIMER:\n"
        report += "This analysis is provided for illustrative purposes only and should be used\n"
        report += "as a starting point for rule review. All findings must be validated by a\n"
        report += "qualified security professional familiar with your specific environment\n"
        report += "and requirements. The tool may produce false positives or miss complex\n"
        report += "rule interactions. Always test rule changes in a non-production environment.\n\n"
        
        report += f"Total Rules Analyzed: {total_rules}\n"
        report += f"Total Conflicts Found: {total_conflicts}\n\n"
        
        if total_conflicts == 0:
            report += "✓ No rule conflicts detected. Your rule ordering looks good!\n"
            return report
        
        # Protocol layering issues (displayed first)
        if conflicts['protocol_layering']:
            report += f"🔄 PROTOCOL LAYERING CONFLICTS ({len(conflicts['protocol_layering'])})\n"
            report += f"-" * 30 + "\n"
            for i, conflict in enumerate(conflicts['protocol_layering'], 1):
                report += f"{i}. {self._line_ref_for_field(conflict, 'upper_line', attribution)} vs {self._line_ref_for_field(conflict, 'lower_line', attribution)}\n"
                report += f"   Issue: {conflict['issue']}\n"
                report += f"   Upper: {self._export_rule_text(conflict['upper_rule'])}\n"
                report += f"   Lower: {self._export_rule_text(conflict['lower_rule'])}\n"
                report += f"   Action: {self._suggestion_text(conflict, attribution)}\n\n"
        
        # Critical issues (displayed second)
        if conflicts['critical']:
            report += f"🚨 CRITICAL ISSUES ({len(conflicts['critical'])})\n"
            report += f"-" * 30 + "\n"
            for i, conflict in enumerate(conflicts['critical'], 1):
                report += f"{i}. {self._line_ref_for_field(conflict, 'upper_line', attribution)} shadows {self._line_ref_for_field(conflict, 'lower_line', attribution)}\n"
                report += f"   Issue: {conflict['issue']}\n"
                report += f"   Upper: {self._export_rule_text(conflict['upper_rule'])}\n"
                report += f"   Lower: {self._export_rule_text(conflict['lower_rule'])}\n"
                report += f"   Action: {self._suggestion_text(conflict, attribution)}\n\n"
        
        # Warning issues
        if conflicts['warning']:
            report += f"⚠️ WARNING ISSUES ({len(conflicts['warning'])})\n"
            report += f"-" * 30 + "\n"
            for i, conflict in enumerate(conflicts['warning'], 1):
                report += f"{i}. {self._line_ref_for_field(conflict, 'upper_line', attribution)} shadows {self._line_ref_for_field(conflict, 'lower_line', attribution)}\n"
                report += f"   Issue: {conflict['issue']}\n"
                report += f"   Upper: {self._export_rule_text(conflict['upper_rule'])}\n"
                report += f"   Lower: {self._export_rule_text(conflict['lower_rule'])}\n"
                report += f"   Action: {self._suggestion_text(conflict, attribution)}\n\n"
        
        # Info issues
        if conflicts['info']:
            report += f"ℹ️ INFORMATIONAL ({len(conflicts['info'])})\n"
            report += f"-" * 30 + "\n"
            for i, conflict in enumerate(conflicts['info'], 1):
                report += f"{i}. {self._line_ref_for_field(conflict, 'upper_line', attribution)} shadows {self._line_ref_for_field(conflict, 'lower_line', attribution)}\n"
                report += f"   Issue: {conflict['issue']}\n"
                report += f"   Upper: {self._export_rule_text(conflict['upper_rule'])}\n"
                report += f"   Lower: {self._export_rule_text(conflict['lower_rule'])}\n"
                report += f"   Action: {self._suggestion_text(conflict, attribution)}\n\n"
        
        # Sticky buffer ordering issues
        if conflicts.get('sticky_buffer_order'):
            report += f"⚠️ STICKY BUFFER ORDERING ISSUES ({len(conflicts['sticky_buffer_order'])})\n"
            report += f"-" * 30 + "\n"
            for i, issue in enumerate(conflicts['sticky_buffer_order'], 1):
                report += f"{i}. {self._line_ref_for_field(issue, 'line', attribution)}\n"
                report += f"   Issue: {issue['issue']}\n"
                report += f"   Rule: {self._export_rule_text(issue['rule'])}\n"
                report += f"   Action: {issue['suggestion']}\n\n"
        
        # UDP flow:established issues
        if conflicts.get('udp_flow_established'):
            report += f"⚠️ UDP FLOW:ESTABLISHED WARNINGS ({len(conflicts['udp_flow_established'])})\n"
            report += f"-" * 30 + "\n"
            for i, issue in enumerate(conflicts['udp_flow_established'], 1):
                report += f"{i}. {self._line_ref_for_field(issue, 'line', attribution)} - {issue['protocol']} {issue['action']} rule\n"
                report += f"   Issue: {issue['issue']}\n"
                report += f"   Rule: {self._export_rule_text(issue['rule'])}\n"
                report += f"   Action: {issue['suggestion']}\n\n"
        
        # Protocol/keyword mismatch issues (can contain both WARNING and INFO severity)
        if conflicts.get('protocol_keyword_mismatch'):
            # Count severities
            warning_count = sum(1 for issue in conflicts['protocol_keyword_mismatch'] if issue['severity'] == 'warning')
            info_count = sum(1 for issue in conflicts['protocol_keyword_mismatch'] if issue['severity'] == 'info')
            
            report += f"⚠️ PROTOCOL/KEYWORD MISMATCH ({len(conflicts['protocol_keyword_mismatch'])})\n"
            if warning_count > 0 and info_count > 0:
                report += f"   ({warning_count} warnings, {info_count} info)\n"
            report += f"-" * 30 + "\n"
            for i, issue in enumerate(conflicts['protocol_keyword_mismatch'], 1):
                severity_icon = "⚠️" if issue['severity'] == 'warning' else "ℹ️"
                report += f"{i}. {severity_icon} {self._line_ref_for_field(issue, 'line', attribution)}\n"
                report += f"   Issue: {issue['issue']}\n"
                report += f"   Rule: {self._export_rule_text(issue['rule'])}\n"
                report += f"   Suggestion: {issue['suggestion']}\n\n"
        
        # Port/protocol mismatch issues
        if conflicts.get('port_protocol_mismatch'):
            report += f"ℹ️ PORT/PROTOCOL MISMATCH (INFO) ({len(conflicts['port_protocol_mismatch'])})\n"
            report += f"-" * 30 + "\n"
            for i, issue in enumerate(conflicts['port_protocol_mismatch'], 1):
                report += f"{i}. {self._line_ref_for_field(issue, 'line', attribution)}\n"
                report += f"   Issue: {issue['issue']}\n"
                report += f"   Rule: {self._export_rule_text(issue['rule'])}\n"
                report += f"   Suggestion: {issue['suggestion']}\n\n"
        
        # Contradictory flow keywords
        if conflicts.get('contradictory_flow'):
            report += f"⚠️ CONTRADICTORY FLOW KEYWORDS ({len(conflicts['contradictory_flow'])})\n"
            report += f"-" * 30 + "\n"
            for i, issue in enumerate(conflicts['contradictory_flow'], 1):
                report += f"{i}. {self._line_ref_for_field(issue, 'line', attribution)}\n"
                report += f"   Issue: {issue['issue']}\n"
                report += f"   Rule: {self._export_rule_text(issue['rule'])}\n"
                report += f"   Suggestion: {issue['suggestion']}\n\n"
        
        # Packet-scope DROP/REJECT vs flow-scope PASS conflicts
        if conflicts.get('packet_drop_flow_pass'):
            report += f"⚠️ PACKET/FLOW ACTION CONFLICTS ({len(conflicts['packet_drop_flow_pass'])})\n"
            report += f"-" * 30 + "\n"
            for i, issue in enumerate(conflicts['packet_drop_flow_pass'], 1):
                report += f"{i}. {self._line_ref_for_field(issue, 'line1', attribution)} vs {self._line_ref_for_field(issue, 'line2', attribution)}\n"
                report += f"   Issue: {issue['issue']}\n"
                report += f"   Upper: {self._export_rule_text(issue['rule1'])}\n"
                report += f"   Lower: {self._export_rule_text(issue['rule2'])}\n"
                report += f"   Suggestion: {self._suggestion_text(issue, attribution)}\n\n"
        
        # Asymmetric flow policy issues (both CRITICAL and WARNING severities)
        if conflicts.get('asymmetric_flow'):
            # Count severities
            critical_count = sum(1 for issue in conflicts['asymmetric_flow'] if issue['severity'] == 'critical')
            warning_count = sum(1 for issue in conflicts['asymmetric_flow'] if issue['severity'] == 'warning')
            
            if critical_count > 0:
                report += f"🚨 ASYMMETRIC FLOW POLICIES - CRITICAL ({critical_count})\n"
                report += f"-" * 30 + "\n"
                for i, issue in enumerate([iss for iss in conflicts['asymmetric_flow'] if iss['severity'] == 'critical'], 1):
                    report += f"{i}. {self._line_ref_for_field(issue, 'line1', attribution)} vs {self._line_ref_for_field(issue, 'line2', attribution)}\n"
                    report += f"   Issue: {issue['issue']}\n"
                    report += f"   To Server ({self._line_ref_for_value(issue, 'to_server_line', attribution)}): {issue['to_server_action']}\n"
                    report += f"   To Client ({self._line_ref_for_value(issue, 'to_client_line', attribution)}): {issue['to_client_action']}\n"
                    report += f"   Rule Types: {issue['rule_type1']}, {issue['rule_type2']}\n"
                    report += f"   Action: {self._suggestion_text(issue, attribution)}\n\n"
            
            if warning_count > 0:
                report += f"⚠️ ASYMMETRIC FLOW POLICIES - WARNING ({warning_count})\n"
                report += f"-" * 30 + "\n"
                for i, issue in enumerate([iss for iss in conflicts['asymmetric_flow'] if iss['severity'] == 'warning'], 1):
                    report += f"{i}. {self._line_ref_for_field(issue, 'line1', attribution)} vs {self._line_ref_for_field(issue, 'line2', attribution)}\n"
                    report += f"   Issue: {issue['issue']}\n"
                    report += f"   To Server ({self._line_ref_for_value(issue, 'to_server_line', attribution)}): {issue['to_server_action']}\n"
                    report += f"   To Client ({self._line_ref_for_value(issue, 'to_client_line', attribution)}): {issue['to_client_action']}\n"
                    report += f"   Rule Types: {issue['rule_type1']}, {issue['rule_type2']}\n"
                    report += f"   Action: {self._suggestion_text(issue, attribution)}\n\n"
        
        # Reject on protocols outside the AWS reject allowlist (AWS Network Firewall restriction)
        if conflicts.get('reject_unsupported_protocol'):
            report += f"🚨 REJECT ON UNSUPPORTED PROTOCOL - CRITICAL ({len(conflicts['reject_unsupported_protocol'])})\n"
            report += f"-" * 30 + "\n"
            for i, issue in enumerate(conflicts['reject_unsupported_protocol'], 1):
                report += f"{i}. {self._line_ref_for_field(issue, 'line', attribution)}\n"
                report += f"   Issue: {issue['issue']}\n"
                report += f"   Rule: {self._export_rule_text(issue['rule'])}\n"
                report += f"   Suggestion: {issue['suggestion']}\n\n"
        
        # AWS Network Firewall: Unsupported keywords (CRITICAL)
        if conflicts.get('unsupported_keywords'):
            report += f"🚨 AWS UNSUPPORTED KEYWORDS - CRITICAL ({len(conflicts['unsupported_keywords'])})\n"
            report += f"-" * 30 + "\n"
            for i, issue in enumerate(conflicts['unsupported_keywords'], 1):
                report += f"{i}. {self._line_ref_for_field(issue, 'line', attribution)} - Keyword: '{issue['keyword']}'\n"
                report += f"   Issue: {issue['issue']}\n"
                report += f"   Rule: {self._export_rule_text(issue['rule'])}\n"
                report += f"   Suggestion: {issue['suggestion']}\n\n"
        
        # AWS Network Firewall: PCRE restrictions (CRITICAL)
        if conflicts.get('pcre_restrictions'):
            report += f"🚨 AWS PCRE RESTRICTIONS - CRITICAL ({len(conflicts['pcre_restrictions'])})\n"
            report += f"-" * 30 + "\n"
            for i, issue in enumerate(conflicts['pcre_restrictions'], 1):
                report += f"{i}. {self._line_ref_for_field(issue, 'line', attribution)}\n"
                report += f"   Issue: {issue['issue']}\n"
                report += f"   Rule: {self._export_rule_text(issue['rule'])}\n"
                report += f"   Suggestion: {issue['suggestion']}\n\n"
        
        # AWS Network Firewall: Threshold keyword (limited support - WARNING)
        if conflicts.get('threshold_limited'):
            report += f"⚠️ AWS THRESHOLD KEYWORD - LIMITED SUPPORT ({len(conflicts['threshold_limited'])})\n"
            report += f"-" * 30 + "\n"
            for i, issue in enumerate(conflicts['threshold_limited'], 1):
                report += f"{i}. {self._line_ref_for_field(issue, 'line', attribution)}\n"
                report += f"   Issue: {issue['issue']}\n"
                report += f"   Rule: {self._export_rule_text(issue['rule'])}\n"
                report += f"   Suggestion: {issue['suggestion']}\n\n"
        
        # AWS Network Firewall: Priority keyword in strict order (WARNING)
        if conflicts.get('priority_strict_order'):
            report += f"⚠️ AWS PRIORITY KEYWORD - WARNING ({len(conflicts['priority_strict_order'])})\n"
            report += f"-" * 30 + "\n"
            for i, issue in enumerate(conflicts['priority_strict_order'], 1):
                report += f"{i}. {self._line_ref_for_field(issue, 'line', attribution)}\n"
                report += f"   Issue: {issue['issue']}\n"
                report += f"   Rule: {self._export_rule_text(issue['rule'])}\n"
                report += f"   Suggestion: {issue['suggestion']}\n\n"
        
        report += "\nRECOMMENDATIONS:\n"
        report += "- Address asymmetric flow policies (both directions must be consistent)\n"
        report += "- Address protocol layering conflicts (add flow constraints)\n"
        report += "- Address critical shadowing issues (security bypasses)\n"
        report += "- Fix UDP flow:established warnings to block initial UDP packets\n"
        report += "- Fix sticky buffer ordering to ensure content keywords have proper context\n"
        report += "- Use Move Up/Down buttons to reorder rules\n"
        report += "- Make broader rules more specific when possible\n"
        report += "- Test rule changes in a non-production environment\n"
        
        return report
    
    @staticmethod
    def _not_analyzed_text(entry) -> str:
        """'name (priority N): reason' for one not-analyzed group entry."""
        name = entry.get("name", "")
        priority = entry.get("priority")
        reason = entry.get("reason", "")
        where = f" (priority {priority})" if priority is not None else ""
        return f"{name}{where}: {reason}"

    @staticmethod
    def _policy_set_home_net_lines(header):
        """(label, text) lines describing the policy-level $HOME_NET.

        ``home_net_source`` None is the offline Review Rule Groups path (the
        open file stands in for the policy level; wording unchanged). The live
        Review Firewall Policy path names where the value came from: the
        policy, the AWS default (firewall VPC CIDR), or neither.
        """
        out = []
        home_net = header.get("home_net")
        source = header.get("home_net_source")
        detail = header.get("home_net_detail")
        differed = header.get("home_net_differed")
        if source is None:
            if home_net and differed:
                out.append(("Policy $HOME_NET: ", f"{home_net} (from the currently open file; used only for groups that don't define their own)"))
                out.append(("Note: ", "rule groups define $HOME_NET differently; each group was analyzed against its own value. "
                            "Groups that don't define their own $EXTERNAL_NET use the open file's $EXTERNAL_NET."))
            elif home_net:
                out.append(("Policy $HOME_NET: ", f"{home_net}"))
            return out
        if source == "policy" and home_net:
            out.append(("Policy $HOME_NET: ", f"{home_net} (policy level; used for rule groups that don't define their own)"))
        elif source == "vpc_default" and home_net:
            fw = f" of firewall(s) {detail}" if detail else ""
            out.append(("Policy $HOME_NET: ", f"{home_net} (not set in the policy; AWS default: the VPC CIDR{fw})"))
        else:
            why = f" ({detail})" if detail else ""
            out.append(("Policy $HOME_NET: ", "not set in the policy, and the AWS default (the firewall VPC CIDR) "
                        f"could not be determined{why}. Rules in groups that don't define their own "
                        "$HOME_NET are analyzed with it unknown."))
        overrides = header.get("group_home_nets") or []
        if overrides:
            out.append(("Rule groups with their own $HOME_NET: ",
                        "; ".join(f"{name} ({value})" for name, value in overrides)))
        if home_net:
            out.append(("Note: ", "rule groups that don't define their own $EXTERNAL_NET use the negation of the "
                        "policy $HOME_NET, even when they define their own $HOME_NET (as AWS Network Firewall does)."))
        return out

    def _format_policy_set_header_html(self, header) -> str:
        """Render the multi-group Policy_Set summary header (HTML meta block).

        Produces the inner HTML that replaces the single ``File:`` meta line,
        enumerating groups in Group_Order and noting the chosen $HOME_NET when
        the groups differed. Shares the same ``header`` dict shape and wording
        intent as the text header (Req 8.2, 8.3, 9.2).
        """
        html = "<strong>Rule groups analyzed (evaluation order, top first):</strong><br>"
        for ordinal, group in enumerate(header.get("groups", []), 1):
            name = group.get("name", "")
            current_marker = " (current)" if group.get("is_current") else ""
            count = group.get("analyzable_rule_count", 0)
            html += f"&nbsp;&nbsp;{ordinal}. {name}{current_marker} \u2014 {count} rules<br>"
        parts = []
        for label, body in self._policy_set_home_net_lines(header):
            if label.startswith("Note:"):
                parts.append("<em>{0}</em>".format(html_module.escape(label + body, quote=False)))
            else:
                parts.append("<strong>{0}</strong> {1}".format(
                    html_module.escape(label.rstrip(), quote=False), html_module.escape(body, quote=False)))
        skipped = header.get("not_analyzed") or []
        if skipped:
            parts.append("<strong>Not analyzed</strong> (AWS still evaluates these groups in "
                         "this order; findings don't account for their rules):")
            for entry in skipped:
                parts.append("&nbsp;&nbsp;- " + html_module.escape(
                    self._not_analyzed_text(entry), quote=False))
        html += "<br>".join(parts)
        return html

    def _export_rule_text(self, rule):
        # type: (...) -> str
        """Render a rule for the text/HTML/PDF export using the un-namespaced
        source rule, so user-authored variables (e.g. ``$HOME_NET``) are shown
        rather than the internal ``$g<idx>__NAME`` form, and showing the full
        rule text (no truncation)."""
        return self._source_rule(rule).to_string()

    def generate_html_report(self, conflicts: Dict[str, List[Dict]], 
                           total_rules: int, current_file: str = None, 
                           version: str = None, *, attribution=None,
                           policy_set_header=None) -> str:
        """Generate HTML formatted analysis report

        Keyword-only ``attribution`` and ``policy_set_header`` args behave
        exactly as documented on ``generate_analysis_report`` (same contracts /
        same header dict shape). When both are absent/``None`` the HTML output is
        byte-for-byte identical to today (single-group parity, Req 1.4, 1.5,
        7.7, 8.4, 9.3).
        """
        import datetime
        
        total_conflicts = sum(len(conflicts[severity]) for severity in conflicts)
        timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        
        # Always use the analyzer's own version
        analyzer_version = get_analyzer_version()
        
        if policy_set_header is not None:
            report_title = "SURICATA RULE ANALYSIS REPORT (Multi-Rule-Group)"
            header_detail = self._format_policy_set_header_html(policy_set_header)
        else:
            report_title = "SURICATA RULE ANALYSIS REPORT"
            header_detail = f"<strong>File:</strong> {current_file or 'Unsaved'}"
        
        html = f"""<!DOCTYPE html>
<html>
<head>
    <title>Suricata Rule Analysis Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 40px; line-height: 1.6; }}
        .header {{ background-color: #f8f9fa; padding: 20px; border-radius: 5px; margin-bottom: 30px; }}
        .title {{ color: #2c3e50; font-size: 24px; font-weight: bold; margin-bottom: 10px; }}
        .meta {{ color: #6c757d; font-size: 14px; }}
        .disclaimer {{ background-color: #fff3cd; padding: 15px; border-left: 4px solid #ffc107; margin: 20px 0; }}
        .summary {{ background-color: #e9ecef; padding: 15px; border-radius: 5px; margin: 20px 0; }}
        .critical {{ color: #dc3545; font-weight: bold; }}
        .warning {{ color: #fd7e14; font-weight: bold; }}
        .info {{ color: #17a2b8; font-weight: bold; }}
        .success {{ color: #28a745; font-weight: bold; }}
        .conflict {{ margin: 15px 0; padding: 10px; border-left: 3px solid #dee2e6; }}
        .conflict-critical {{ border-left-color: #dc3545; }}
        .conflict-warning {{ border-left-color: #fd7e14; }}
        .conflict-info {{ border-left-color: #17a2b8; }}
        .rule-text {{ font-family: monospace; background-color: #f8f9fa; padding: 5px; border-radius: 3px; font-size: 12px; }}
        .recommendations {{ background-color: #d1ecf1; padding: 15px; border-radius: 5px; margin: 20px 0; }}
    </style>
</head>
<body>
    <div class="header">
        <div class="title">{report_title}</div>
        <div class="meta">
            <strong>Generated:</strong> {timestamp}<br>
            <strong>Rule Analyzer Version:</strong> {analyzer_version}<br>
            {header_detail}
        </div>
    </div>
    
    <div class="disclaimer">
        <strong>DISCLAIMER:</strong><br>
        This analysis is provided for illustrative purposes only and should be used
        as a starting point for rule review. All findings must be validated by a
        qualified security professional familiar with your specific environment
        and requirements. The tool may produce false positives or miss complex
        rule interactions. Always test rule changes in a non-production environment.
    </div>
    
    <div class="summary">
        <strong>Analysis Summary:</strong><br>
        Total Rules Analyzed: {total_rules}<br>
        Total Conflicts Found: {total_conflicts}
    </div>
"""
        
        if total_conflicts == 0:
            html += '<div class="success">✓ No rule conflicts detected. Your rule ordering looks good!</div>'
        else:
            # Protocol layering issues (displayed first)
            if conflicts['protocol_layering']:
                html += f'<h2 style="color: #6f42c1; font-weight: bold;">🔄 PROTOCOL LAYERING CONFLICTS ({len(conflicts["protocol_layering"])})</h2>'
                for i, conflict in enumerate(conflicts['protocol_layering'], 1):
                    html += f'<div class="conflict" style="border-left-color: #6f42c1;">'
                    html += f'<strong>{i}. {self._line_ref_for_field(conflict, "upper_line", attribution)} vs {self._line_ref_for_field(conflict, "lower_line", attribution)}</strong><br>'
                    html += f'<strong>Issue:</strong> {conflict["issue"]}<br>'
                    html += f'<strong>Action:</strong> {self._suggestion_text(conflict, attribution)}<br>'
                    html += f'<div class="rule-text">Upper: {self._export_rule_text(conflict["upper_rule"])}</div>'
                    html += f'<div class="rule-text">Lower: {self._export_rule_text(conflict["lower_rule"])}</div>'
                    html += '</div>'
            
            # Critical issues (displayed second)
            if conflicts['critical']:
                html += f'<h2 class="critical">🚨 CRITICAL ISSUES ({len(conflicts["critical"])})</h2>'
                for i, conflict in enumerate(conflicts['critical'], 1):
                    html += f'<div class="conflict conflict-critical">'
                    html += f'<strong>{i}. {self._line_ref_for_field(conflict, "upper_line", attribution)} shadows {self._line_ref_for_field(conflict, "lower_line", attribution)}</strong><br>'
                    html += f'<strong>Issue:</strong> {conflict["issue"]}<br>'
                    html += f'<strong>Action:</strong> {self._suggestion_text(conflict, attribution)}<br>'
                    html += f'<div class="rule-text">Upper: {self._export_rule_text(conflict["upper_rule"])}</div>'
                    html += f'<div class="rule-text">Lower: {self._export_rule_text(conflict["lower_rule"])}</div>'
                    html += '</div>'
            
            # Warning issues
            if conflicts['warning']:
                html += f'<h2 class="warning">⚠️ WARNING ISSUES ({len(conflicts["warning"])})</h2>'
                for i, conflict in enumerate(conflicts['warning'], 1):
                    html += f'<div class="conflict conflict-warning">'
                    html += f'<strong>{i}. {self._line_ref_for_field(conflict, "upper_line", attribution)} shadows {self._line_ref_for_field(conflict, "lower_line", attribution)}</strong><br>'
                    html += f'<strong>Issue:</strong> {conflict["issue"]}<br>'
                    html += f'<strong>Action:</strong> {self._suggestion_text(conflict, attribution)}<br>'
                    html += f'<div class="rule-text">Upper: {self._export_rule_text(conflict["upper_rule"])}</div>'
                    html += f'<div class="rule-text">Lower: {self._export_rule_text(conflict["lower_rule"])}</div>'
                    html += '</div>'
            
            # Info issues
            if conflicts['info']:
                html += f'<h2 class="info">ℹ️ INFORMATIONAL ({len(conflicts["info"])})</h2>'
                for i, conflict in enumerate(conflicts['info'], 1):
                    html += f'<div class="conflict conflict-info">'
                    html += f'<strong>{i}. {self._line_ref_for_field(conflict, "upper_line", attribution)} shadows {self._line_ref_for_field(conflict, "lower_line", attribution)}</strong><br>'
                    html += f'<strong>Issue:</strong> {conflict["issue"]}<br>'
                    html += f'<strong>Action:</strong> {self._suggestion_text(conflict, attribution)}<br>'
                    html += f'<div class="rule-text">Upper: {self._export_rule_text(conflict["upper_rule"])}</div>'
                    html += f'<div class="rule-text">Lower: {self._export_rule_text(conflict["lower_rule"])}</div>'
                    html += '</div>'
            
            # Sticky buffer ordering issues
            if conflicts.get('sticky_buffer_order'):
                html += f'<h2 class="warning">⚠️ STICKY BUFFER ORDERING ISSUES ({len(conflicts["sticky_buffer_order"])})</h2>'
                for i, issue in enumerate(conflicts['sticky_buffer_order'], 1):
                    html += f'<div class="conflict conflict-warning">'
                    html += f'<strong>{i}. {self._line_ref_for_field(issue, "line", attribution)}</strong><br>'
                    html += f'<strong>Issue:</strong> {issue["issue"]}<br>'
                    html += f'<strong>Action:</strong> {issue["suggestion"]}<br>'
                    html += f'<div class="rule-text">Rule: {self._export_rule_text(issue["rule"])}</div>'
                    html += '</div>'
            
            # UDP flow:established issues
            if conflicts.get('udp_flow_established'):
                html += f'<h2 class="warning">⚠️ UDP FLOW:ESTABLISHED WARNINGS ({len(conflicts["udp_flow_established"])})</h2>'
                for i, issue in enumerate(conflicts['udp_flow_established'], 1):
                    html += f'<div class="conflict conflict-warning">'
                    html += f'<strong>{i}. {self._line_ref_for_field(issue, "line", attribution)} - {issue["protocol"]} {issue["action"]} rule</strong><br>'
                    html += f'<strong>Issue:</strong> {issue["issue"]}<br>'
                    html += f'<strong>Action:</strong> {issue["suggestion"]}<br>'
                    html += f'<div class="rule-text">Rule: {self._export_rule_text(issue["rule"])}</div>'
                    html += '</div>'
            
            # Protocol/keyword mismatch issues (can contain both WARNING and INFO severity)
            if conflicts.get('protocol_keyword_mismatch'):
                warning_count = sum(1 for issue in conflicts['protocol_keyword_mismatch'] if issue['severity'] == 'warning')
                info_count = sum(1 for issue in conflicts['protocol_keyword_mismatch'] if issue['severity'] == 'info')
                
                title = f'⚠️ PROTOCOL/KEYWORD MISMATCH ({len(conflicts["protocol_keyword_mismatch"])})'
                if warning_count > 0 and info_count > 0:
                    title += f' - {warning_count} warnings, {info_count} info'
                
                html += f'<h2 class="warning">{title}</h2>'
                for i, issue in enumerate(conflicts['protocol_keyword_mismatch'], 1):
                    # Use warning or info styling based on individual issue severity
                    conflict_class = 'conflict-warning' if issue['severity'] == 'warning' else 'conflict-info'
                    severity_icon = '⚠️' if issue['severity'] == 'warning' else 'ℹ️'
                    
                    html += f'<div class="conflict {conflict_class}">'
                    html += f'<strong>{i}. {severity_icon} {self._line_ref_for_field(issue, "line", attribution)}</strong><br>'
                    html += f'<strong>Issue:</strong> {issue["issue"]}<br>'
                    html += f'<strong>Suggestion:</strong> {issue["suggestion"]}<br>'
                    html += f'<div class="rule-text">Rule: {self._export_rule_text(issue["rule"])}</div>'
                    html += '</div>'
            
            # Port/protocol mismatch issues
            if conflicts.get('port_protocol_mismatch'):
                html += f'<h2 class="info">ℹ️ PORT/PROTOCOL MISMATCH (INFO) ({len(conflicts["port_protocol_mismatch"])})</h2>'
                for i, issue in enumerate(conflicts['port_protocol_mismatch'], 1):
                    html += f'<div class="conflict conflict-info">'
                    html += f'<strong>{i}. {self._line_ref_for_field(issue, "line", attribution)}</strong><br>'
                    html += f'<strong>Issue:</strong> {issue["issue"]}<br>'
                    html += f'<strong>Suggestion:</strong> {issue["suggestion"]}<br>'
                    html += f'<div class="rule-text">Rule: {self._export_rule_text(issue["rule"])}</div>'
                    html += '</div>'
            
            # Contradictory flow keywords
            if conflicts.get('contradictory_flow'):
                html += f'<h2 class="warning">⚠️ CONTRADICTORY FLOW KEYWORDS ({len(conflicts["contradictory_flow"])})</h2>'
                for i, issue in enumerate(conflicts['contradictory_flow'], 1):
                    html += f'<div class="conflict conflict-warning">'
                    html += f'<strong>{i}. {self._line_ref_for_field(issue, "line", attribution)}</strong><br>'
                    html += f'<strong>Issue:</strong> {issue["issue"]}<br>'
                    html += f'<strong>Suggestion:</strong> {issue["suggestion"]}<br>'
                    html += f'<div class="rule-text">Rule: {self._export_rule_text(issue["rule"])}</div>'
                    html += '</div>'
            
            # Packet-scope DROP/REJECT vs flow-scope PASS conflicts
            if conflicts.get('packet_drop_flow_pass'):
                html += f'<h2 class="warning">⚠️ PACKET/FLOW ACTION CONFLICTS ({len(conflicts["packet_drop_flow_pass"])})</h2>'
                for i, issue in enumerate(conflicts['packet_drop_flow_pass'], 1):
                    html += f'<div class="conflict conflict-warning">'
                    html += f'<strong>{i}. {self._line_ref_for_field(issue, "line1", attribution)} vs {self._line_ref_for_field(issue, "line2", attribution)}</strong><br>'
                    html += f'<strong>Issue:</strong> {issue["issue"]}<br>'
                    html += f'<strong>Suggestion:</strong> {self._suggestion_text(issue, attribution)}<br>'
                    html += f'<div class="rule-text">Upper: {self._export_rule_text(issue["rule1"])}</div>'
                    html += f'<div class="rule-text">Lower: {self._export_rule_text(issue["rule2"])}</div>'
                    html += '</div>'
            
            # Asymmetric flow policy issues (both CRITICAL and WARNING severities)
            if conflicts.get('asymmetric_flow'):
                critical_count = sum(1 for issue in conflicts['asymmetric_flow'] if issue['severity'] == 'critical')
                warning_count = sum(1 for issue in conflicts['asymmetric_flow'] if issue['severity'] == 'warning')
                
                if critical_count > 0:
                    html += f'<h2 class="critical">🚨 ASYMMETRIC FLOW POLICIES - CRITICAL ({critical_count})</h2>'
                    for i, issue in enumerate([iss for iss in conflicts['asymmetric_flow'] if iss['severity'] == 'critical'], 1):
                        html += f'<div class="conflict conflict-critical">'
                        html += f'<strong>{i}. {self._line_ref_for_field(issue, "line1", attribution)} vs {self._line_ref_for_field(issue, "line2", attribution)}</strong><br>'
                        html += f'<strong>Issue:</strong> {issue["issue"]}<br>'
                        html += f'<strong>To Server ({self._line_ref_for_value(issue, 'to_server_line', attribution)}):</strong> {issue["to_server_action"]}<br>'
                        html += f'<strong>To Client ({self._line_ref_for_value(issue, 'to_client_line', attribution)}):</strong> {issue["to_client_action"]}<br>'
                        html += f'<strong>Rule Types:</strong> {issue["rule_type1"]}, {issue["rule_type2"]}<br>'
                        html += f'<strong>Action:</strong> {self._suggestion_text(issue, attribution)}<br>'
                        html += '</div>'
                
                if warning_count > 0:
                    html += f'<h2 class="warning">⚠️ ASYMMETRIC FLOW POLICIES - WARNING ({warning_count})</h2>'
                    for i, issue in enumerate([iss for iss in conflicts['asymmetric_flow'] if iss['severity'] == 'warning'], 1):
                        html += f'<div class="conflict conflict-warning">'
                        html += f'<strong>{i}. {self._line_ref_for_field(issue, "line1", attribution)} vs {self._line_ref_for_field(issue, "line2", attribution)}</strong><br>'
                        html += f'<strong>Issue:</strong> {issue["issue"]}<br>'
                        html += f'<strong>To Server ({self._line_ref_for_value(issue, 'to_server_line', attribution)}):</strong> {issue["to_server_action"]}<br>'
                        html += f'<strong>To Client ({self._line_ref_for_value(issue, 'to_client_line', attribution)}):</strong> {issue["to_client_action"]}<br>'
                        html += f'<strong>Rule Types:</strong> {issue["rule_type1"]}, {issue["rule_type2"]}<br>'
                        html += f'<strong>Action:</strong> {self._suggestion_text(issue, attribution)}<br>'
                        html += '</div>'
            
            # Reject on protocols outside the AWS reject allowlist (AWS Network Firewall restriction)
            if conflicts.get('reject_unsupported_protocol'):
                html += f'<h2 class="critical">🚨 REJECT ON UNSUPPORTED PROTOCOL - CRITICAL ({len(conflicts["reject_unsupported_protocol"])})</h2>'
                for i, issue in enumerate(conflicts['reject_unsupported_protocol'], 1):
                    html += f'<div class="conflict conflict-critical">'
                    html += f'<strong>{i}. {self._line_ref_for_field(issue, "line", attribution)}</strong><br>'
                    html += f'<strong>Issue:</strong> {issue["issue"]}<br>'
                    html += f'<strong>Suggestion:</strong> {issue["suggestion"]}<br>'
                    html += f'<div class="rule-text">Rule: {self._export_rule_text(issue["rule"])}</div>'
                    html += '</div>'
            
            # AWS Network Firewall: Unsupported keywords (CRITICAL)
            if conflicts.get('unsupported_keywords'):
                html += f'<h2 class="critical">🚨 AWS UNSUPPORTED KEYWORDS - CRITICAL ({len(conflicts["unsupported_keywords"])})</h2>'
                for i, issue in enumerate(conflicts['unsupported_keywords'], 1):
                    html += f'<div class="conflict conflict-critical">'
                    html += f'<strong>{i}. {self._line_ref_for_field(issue, "line", attribution)} - Keyword: \'{issue["keyword"]}\'</strong><br>'
                    html += f'<strong>Issue:</strong> {issue["issue"]}<br>'
                    html += f'<strong>Suggestion:</strong> {issue["suggestion"]}<br>'
                    html += f'<div class="rule-text">Rule: {self._export_rule_text(issue["rule"])}</div>'
                    html += '</div>'
            
            # AWS Network Firewall: PCRE restrictions (CRITICAL)
            if conflicts.get('pcre_restrictions'):
                html += f'<h2 class="critical">🚨 AWS PCRE RESTRICTIONS - CRITICAL ({len(conflicts["pcre_restrictions"])})</h2>'
                for i, issue in enumerate(conflicts['pcre_restrictions'], 1):
                    html += f'<div class="conflict conflict-critical">'
                    html += f'<strong>{i}. {self._line_ref_for_field(issue, "line", attribution)}</strong><br>'
                    html += f'<strong>Issue:</strong> {issue["issue"]}<br>'
                    html += f'<strong>Suggestion:</strong> {issue["suggestion"]}<br>'
                    html += f'<div class="rule-text">Rule: {self._export_rule_text(issue["rule"])}</div>'
                    html += '</div>'
            
            # AWS Network Firewall: Threshold keyword (limited support - WARNING)
            if conflicts.get('threshold_limited'):
                html += f'<h2 class="warning">⚠️ AWS THRESHOLD KEYWORD - LIMITED SUPPORT ({len(conflicts["threshold_limited"])})</h2>'
                for i, issue in enumerate(conflicts['threshold_limited'], 1):
                    html += f'<div class="conflict conflict-warning">'
                    html += f'<strong>{i}. {self._line_ref_for_field(issue, "line", attribution)}</strong><br>'
                    html += f'<strong>Issue:</strong> {issue["issue"]}<br>'
                    html += f'<strong>Suggestion:</strong> {issue["suggestion"]}<br>'
                    html += f'<div class="rule-text">Rule: {self._export_rule_text(issue["rule"])}</div>'
                    html += '</div>'
            
            # AWS Network Firewall: Priority keyword in strict order (WARNING)
            if conflicts.get('priority_strict_order'):
                html += f'<h2 class="warning">⚠️ AWS PRIORITY KEYWORD - WARNING ({len(conflicts["priority_strict_order"])})</h2>'
                for i, issue in enumerate(conflicts['priority_strict_order'], 1):
                    html += f'<div class="conflict conflict-warning">'
                    html += f'<strong>{i}. {self._line_ref_for_field(issue, "line", attribution)}</strong><br>'
                    html += f'<strong>Issue:</strong> {issue["issue"]}<br>'
                    html += f'<strong>Suggestion:</strong> {issue["suggestion"]}<br>'
                    html += f'<div class="rule-text">Rule: {self._export_rule_text(issue["rule"])}</div>'
                    html += '</div>'
        
        html += '''
    <div class="recommendations">
        <h3>RECOMMENDATIONS:</h3>
        <ul>
            <li>Address protocol layering conflicts first (add flow constraints)</li>
            <li>Address critical issues next (security bypasses)</li>
            <li>Fix UDP flow:established warnings to block initial UDP packets</li>
            <li>Fix sticky buffer ordering to ensure content keywords have proper context</li>
            <li>Use Move Up/Down buttons to reorder rules</li>
            <li>Make broader rules more specific when possible</li>
            <li>Test rule changes in a non-production environment</li>
        </ul>
    </div>
</body>
</html>'''
        
        return html
