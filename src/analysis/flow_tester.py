"""
Flow Tester (Test Flow) simulation engine, version 2.

UI-free. Simulates one connection packet by packet, in both directions, and
checks each packet against the rule group's rules in file order, the way AWS
Network Firewall evaluates a rule group in strict order. A rule's type
decides when it can match and how far its action reaches; rules are never
re-sorted by type.

Version: see src/core/version.py (FLOW_TESTER_VERSION).
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from src.analysis.flow_packets import (
    DEFAULT_DROP_ESTABLISHED_APP, DEFAULT_NONE, NOT_MODELED_PROTOCOLS, Packet,
    TestConnection, build_packet_sequence,
)
from src.analysis.flow_rules import (
    READ_ERROR_PREFIX, CompiledRule, Unevaluable, VariableMap, compile_rules,
    match_address, type_label,
)


DEFAULT_ACTION_LABELS = {
    DEFAULT_NONE: "None",
    DEFAULT_DROP_ESTABLISHED_APP: "Application drop established (server-directed only)",
}

# Effects, most significant first (design §6).
EFFECT_BLOCKED = "Blocked"
EFFECT_PASSED_FLOW = "Passed (flow)"
EFFECT_PASSED_PACKET = "Passed (packet)"
EFFECT_PURE_ACK = "Dropped pure ACK"
EFFECT_AFTER_BLOCK = "Matched after block"
EFFECT_ALERT = "Alert only"
EFFECT_NOT_REACHED = "Not reached (passed earlier)"
EFFECT_NOT_EVALUATED = "Not evaluated: "

_EFFECT_ORDER = (EFFECT_BLOCKED, EFFECT_PASSED_FLOW, EFFECT_PASSED_PACKET, EFFECT_PURE_ACK,
                 EFFECT_AFTER_BLOCK, EFFECT_ALERT, EFFECT_NOT_REACHED, EFFECT_NOT_EVALUATED)

STATUS_PASSED = "passed"
STATUS_BLOCKED = "blocked"
STATUS_PURE_ACK = "dropped (pure ACK)"
STATUS_NOT_INSPECTED = "not inspected"
STATUS_NOT_SENT = "not sent"


@dataclass
class RuleHit:
    line: int
    sid: str
    action: str
    rule_type: str
    protocol: str
    details: str
    packets: List[int] = field(default_factory=list)
    effect: str = ""
    packet_effects: Dict[int, str] = field(default_factory=dict)
    flowbits: List[str] = field(default_factory=list)
    deciding: bool = False
    could_change: bool = False   # unevaluable rule that could change the result (Requirement 5.3)


@dataclass
class PacketResult:
    index: int
    label: str
    to_server: bool
    src: str
    dst: str
    status: str
    decision: str = ""
    hits: List[Tuple[int, str]] = field(default_factory=list)
    deciding: bool = False


@dataclass
class FlowResult:
    verdict: str
    action: Optional[str]
    decided_by: Optional[RuleHit]
    decided_by_default: bool
    decided_at: Optional[int]
    handshake_completed: Optional[bool]
    packets: List[PacketResult]
    hits: List[RuleHit]
    not_loaded: List[Tuple[int, str, str]]
    warnings: List[str]
    summary: str = ""
    could_change: List[str] = field(default_factory=list)  # one text per marked rule (not in warnings)
    protocol: str = ""
    default_action: str = DEFAULT_NONE
    src: str = ""
    dst: str = ""


def _endpoint(ip, port):
    return ip if port is None else "%s:%s" % (ip, port)


def _default_drops(default_action: str, packet: Packet) -> bool:
    """Default action model (design §5, F12 as corrected by V11)."""
    if default_action != DEFAULT_DROP_ESTABLISHED_APP:
        return False
    if packet.transport == 6:
        return packet.to_server and packet.established
    if packet.transport in (17, 1):
        return True
    return False


def _is_pure_ack(packet: Packet) -> bool:
    return packet.transport == 6 and packet.tcp_flags == "A" and not packet.has_payload


class FlowTester:
    """Simulates one connection against a rule group in strict order."""

    def __init__(self, rules, variables, rule_analyzer):
        self.rules = rules or []
        self.variables = variables or {}
        self.rule_analyzer = rule_analyzer

    # ------------------------------------------------------------------
    def run(self, conn: TestConnection) -> FlowResult:
        variable_map = VariableMap(self.variables)
        compiled = compile_rules(self.rules, variable_map, self.rule_analyzer)
        packets = build_packet_sequence(conn)
        default_action = conn.default_action or DEFAULT_NONE

        flowbits = set()  # type: Set[str]
        hits = {}  # type: Dict[int, RuleHit]
        results = []  # type: List[PacketResult]
        flow_passed_by = None  # type: Optional[CompiledRule]
        flow_passed_at = None  # type: Optional[int]
        blocked_rule = None  # type: Optional[CompiledRule]
        blocked_by_default = False
        decided_at = None  # type: Optional[int]
        stopped = False
        pure_ack_warnings = []  # type: List[str]

        def record(cr, packet, effect, flowbits_done=None):
            hit = hits.get(cr.line)
            if hit is None:
                hit = RuleHit(cr.line, cr.sid, cr.action, type_label(cr.rule_type),
                              cr.protocol, cr.details)
                hits[cr.line] = hit
            if packet.index not in hit.packets:
                hit.packets.append(packet.index)
            hit.packet_effects[packet.index] = effect
            for text in flowbits_done or []:
                if text not in hit.flowbits:
                    hit.flowbits.append(text)
            packet_hits.append((cr.line, effect))

        for packet in packets:
            src = _endpoint(packet.src_ip, packet.src_port)
            dst = _endpoint(packet.dst_ip, packet.dst_port)
            if stopped:
                results.append(PacketResult(packet.index, packet.label, packet.to_server,
                                            src, dst, STATUS_NOT_SENT, "not sent"))
                continue
            if flow_passed_by is not None:
                results.append(PacketResult(
                    packet.index, packet.label, packet.to_server, src, dst,
                    STATUS_NOT_INSPECTED,
                    "not inspected (flow passed by line %d)" % flow_passed_by.line))
                continue

            packet_hits = []  # type: List[Tuple[int, str]]
            passed = None  # type: Optional[CompiledRule]
            blocked = None  # type: Optional[CompiledRule]
            for cr in compiled:
                if cr.not_loaded or not cr.checked_on_packet(packet):
                    continue
                try:
                    result = cr.match(packet, flowbits)
                except Exception as exc:  # one bad rule never stops the test
                    result = Unevaluable(READ_ERROR_PREFIX + (str(exc) or exc.__class__.__name__))
                if isinstance(result, Unevaluable):
                    record(cr, packet, EFFECT_NOT_EVALUATED + result.reason)
                    continue
                if not result:
                    continue
                done = cr.apply_flowbits(flowbits)
                if passed is not None:
                    record(cr, packet, EFFECT_NOT_REACHED, done)
                    continue
                if cr.action == "pass":
                    if blocked is not None:
                        record(cr, packet, EFFECT_AFTER_BLOCK, done)
                    else:
                        passed = cr
                        if cr.scope == "flow":
                            flow_passed_by = cr
                            flow_passed_at = packet.index
                            record(cr, packet, EFFECT_PASSED_FLOW, done)
                        else:
                            record(cr, packet, EFFECT_PASSED_PACKET, done)
                elif cr.action in ("drop", "reject"):
                    if blocked is None:
                        blocked = cr
                        record(cr, packet, EFFECT_BLOCKED, done)
                    else:
                        record(cr, packet, EFFECT_AFTER_BLOCK, done)
                else:
                    record(cr, packet, EFFECT_ALERT, done)

            default_blocked = (passed is None and blocked is None
                               and _default_drops(default_action, packet))
            if (blocked is not None or default_blocked) and _is_pure_ack(packet):
                if blocked is not None:
                    hits[blocked.line].packet_effects[packet.index] = EFFECT_PURE_ACK
                    packet_hits[:] = [(ln, EFFECT_PURE_ACK if ln == blocked.line and
                                       eff == EFFECT_BLOCKED else eff)
                                      for ln, eff in packet_hits]
                    pure_ack_warnings.append(
                        "Line %d (SID %s) drops the pure ACK at packet %d. This does not stop "
                        "the connection: the next data packet acknowledges too."
                        % (blocked.line, blocked.sid, packet.index))
                    decision = "line %d %s (pure ACK; the connection continues)" % (
                        blocked.line, blocked.action)
                else:
                    decision = "default action drop (pure ACK; the connection continues)"
                results.append(PacketResult(packet.index, packet.label, packet.to_server,
                                            src, dst, STATUS_PURE_ACK, decision, packet_hits))
                continue
            if blocked is not None or default_blocked:
                if blocked is not None:
                    blocked_rule = blocked
                    decision = "line %d %s" % (blocked.line, blocked.action)
                else:
                    blocked_by_default = True
                    decision = "default action drop"
                decided_at = packet.index
                stopped = True
                results.append(PacketResult(packet.index, packet.label, packet.to_server,
                                            src, dst, STATUS_BLOCKED, decision, packet_hits,
                                            deciding=True))
                continue
            if passed is not None:
                kind = "flow pass" if passed.scope == "flow" else "packet pass"
                decision = "line %d (%s)" % (passed.line, kind)
            else:
                decision = "no rule"
            results.append(PacketResult(packet.index, packet.label, packet.to_server,
                                        src, dst, STATUS_PASSED, decision, packet_hits,
                                        deciding=(flow_passed_at == packet.index)))

        for hit in hits.values():
            hit.packets.sort()
            hit.effect = _overall_effect(hit.packet_effects)

        decided_by = None  # type: Optional[RuleHit]
        if blocked_rule is not None:
            decided_by = hits[blocked_rule.line]
            verdict, action = "BLOCKED", blocked_rule.action
        elif blocked_by_default:
            verdict, action = "BLOCKED", "drop"
        else:
            verdict, action = "ALLOWED", None
            if flow_passed_by is not None:
                decided_by = hits[flow_passed_by.line]
                decided_at = flow_passed_at
        if decided_by is not None:
            decided_by.deciding = True

        is_tcp = bool(packets) and packets[0].transport == 6
        handshake_completed = None  # type: Optional[bool]
        if is_tcp:
            handshake_completed = not (verdict == "BLOCKED" and decided_at is not None
                                       and decided_at <= 3)

        hit_list = [hits[line] for line in sorted(hits)]
        not_loaded = [(cr.line, cr.sid, cr.not_loaded) for cr in compiled if cr.not_loaded]
        packet_by_index = {p.index: p for p in packets}

        result = FlowResult(
            verdict=verdict, action=action, decided_by=decided_by,
            decided_by_default=blocked_by_default, decided_at=decided_at,
            handshake_completed=handshake_completed, packets=results, hits=hit_list,
            not_loaded=not_loaded, warnings=[],
            protocol=(conn.protocol or "").lower(), default_action=default_action,
            src=_endpoint(conn.src_ip, packets[0].src_port if packets else None),
            dst=_endpoint(conn.dst_ip, packets[0].dst_port if packets else None),
        )
        result.summary = self._summary(result, packet_by_index, is_tcp)
        result.warnings = self._warnings(result, conn, variable_map, compiled, pure_ack_warnings)
        return result

    # ------------------------------------------------------------------
    @staticmethod
    def _summary(result: FlowResult, packet_by_index, is_tcp: bool) -> str:
        if result.verdict == "ALLOWED":
            if result.decided_by is not None:
                packet = packet_by_index[result.decided_at]
                return ("ALLOWED \u2014 passed by line %d (SID %s) at packet %d (%s); "
                        "later packets are not inspected."
                        % (result.decided_by.line, result.decided_by.sid, packet.index,
                           packet.short_label))
            if result.default_action == DEFAULT_NONE:
                return ("ALLOWED \u2014 no rule blocked this connection, and the default "
                        "action is None.")
            return ("ALLOWED \u2014 no user rule blocked this connection, and the default drop "
                    "rules did not apply.")
        packet = packet_by_index[result.decided_at]
        if result.decided_by_default:
            return ('BLOCKED by the default action "%s" at packet %d (%s): no rule passed '
                    "this packet." % (DEFAULT_ACTION_LABELS[result.default_action],
                                      packet.index, packet.short_label))
        text = ("BLOCKED (%s) by line %d (SID %s) at packet %d (%s)."
                % (result.action, result.decided_by.line, result.decided_by.sid,
                   packet.index, packet.short_label))
        if is_tcp:
            if result.handshake_completed:
                text += " The TCP handshake completed first, so a port scan shows the port open."
            else:
                text += " The TCP handshake never completes."
            if result.action == "reject":
                text += " A TCP reset is sent."
        return text

    @staticmethod
    def _warnings(result: FlowResult, conn: TestConnection, variable_map: VariableMap,
                  compiled: List[CompiledRule], pure_ack_warnings: List[str]) -> List[str]:
        warnings = []  # type: List[str]

        # $HOME_NET (Requirement 6.7)
        home_node, home_def = variable_map.home_net()
        if home_node is not None:
            try:
                src_in = match_address(home_node, ipaddress.ip_address(conn.src_ip)) is True
                dst_in = match_address(home_node, ipaddress.ip_address(conn.dst_ip)) is True
            except ValueError:
                src_in = dst_in = True
            if not src_in and not dst_in:
                warnings.append(
                    "Neither %s nor %s is in $HOME_NET (%s). Rules that use $HOME_NET won't "
                    "match this connection." % (conn.src_ip, conn.dst_ip, home_def))

        # Unevaluable rules that could change the result (Requirement 5.3)
        decided = result.decided_by is not None or result.decided_by_default
        deciding_line = None
        if result.decided_by is not None:
            deciding_line = result.decided_by.line
        for hit in result.hits:
            reasons = [eff[len(EFFECT_NOT_EVALUATED):] for _idx, eff in
                       sorted(hit.packet_effects.items())
                       if eff.startswith(EFFECT_NOT_EVALUATED)]
            if not reasons:
                continue
            if decided:
                effect = hit.packet_effects.get(result.decided_at, "")
                if not effect.startswith(EFFECT_NOT_EVALUATED):
                    continue
                if hit.action not in ("pass", "drop", "reject"):
                    continue
                if deciding_line is not None and hit.line >= deciding_line:
                    continue
                reason = effect[len(EFFECT_NOT_EVALUATED):]
            else:
                if hit.action not in ("drop", "reject"):
                    continue
                reason = reasons[0]
            hit.could_change = True
            result.could_change.append(_could_change_text(hit, reason))
        # The rules themselves are marked in the Matched Rules table; one summary line here.
        count = len(result.could_change)
        if count:
            warnings.append("%d %s Test Flow can't evaluate could change this result (marked in the "
                            "table)." % (count, "rule" if count == 1 else "rules"))

        # Protocols without keyword models
        if result.protocol in NOT_MODELED_PROTOCOLS:
            warnings.append(
                "%s application-layer keywords are not evaluated; rules that use them are "
                "listed as not evaluated." % result.protocol.upper())

        # Rules not loaded
        for line, sid, reason in result.not_loaded:
            warnings.append("Line %d (SID %s): %s" % (line, sid, reason))

        warnings.extend(pure_ack_warnings)
        return warnings


def _could_change_text(hit: RuleHit, reason: str) -> str:
    if reason.startswith(READ_ERROR_PREFIX):
        return ("Line %d (SID %s) could change this result: Test Flow could not read it (%s)."
                % (hit.line, hit.sid, reason[len(READ_ERROR_PREFIX):]))
    return ("Line %d (SID %s) could change this result: it needs %s, which Test Flow can't "
            "evaluate." % (hit.line, hit.sid, reason))


def _overall_effect(packet_effects: Dict[int, str]) -> str:
    values = list(packet_effects.values())
    for effect in _EFFECT_ORDER:
        if effect == EFFECT_NOT_EVALUATED:
            for value in values:
                if value.startswith(EFFECT_NOT_EVALUATED):
                    return value
        elif effect in values:
            return effect
    return values[0] if values else ""
