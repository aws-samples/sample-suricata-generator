"""
Test-mode export conversion ("Export for testing (no blocking)").

UI-free: no tkinter, no global state. FileManager and the Export Options
dialog call ``convert_for_test_mode()``; the rules it returns are what every
export path (Terraform, CloudFormation, Direct Deploy) writes.

The conversion copies production's evaluation order without blocking:

- ``pass`` rules stay real passes and gain the ``alert`` keyword so they log.
- ``drop`` and ``reject`` rules become ``alert`` rules that set a "pending"
  flowbit. A helper rule at the top of the group commits "pending" to "done"
  at the start of the flow's next packet.
- Every other converted rule (except the type-sensitive ones) is gated on
  "done", so it stops matching once production would have stopped
  inspecting the flow.
- IP-only drop/reject/alert rules become two gated copies limited to the
  first packet of each direction (``flow.pkts``), the packets an IP-only rule
  is inspected on.
- Optionally, rules that emulate the policy default action
  "Application drop established (server-directed only)" are added last.

Behavior was verified with live traffic on AWS Network Firewall (strict
order); see the design document of the test-mode precedence simulation spec.
"""

from __future__ import annotations

import re
from copy import deepcopy
from typing import Iterable, List, Optional, Set

from src.core.constants import SuricataConstants
from src.core.rule_options import split_option_statements
from src.core.suricata_rule import SuricataRule

# ---------------------------------------------------------------------------
# Reserved names and option text
# ---------------------------------------------------------------------------

RESERVED_FLOWBIT_PREFIX = "tmsim_"
FLOWBIT_PENDING = "tmsim_pending"   # a drop matched on this packet
FLOWBIT_DONE = "tmsim_done"         # production would no longer inspect the flow
FLOWBIT_APP = "tmsim_app"           # default drop emulation: a TLS or HTTP flow
FLOWBIT_PASSED = "tmsim_passed"     # a pass matched this packet (cleared per packet)

GATE = "flowbits:isnotset,%s" % FLOWBIT_DONE
DROP_MARKER = "flowbits:set,%s" % FLOWBIT_PENDING
NOT_PENDING = "flowbits:isnotset,%s" % FLOWBIT_PENDING
PASS_MARKER = "flowbits:set,%s" % FLOWBIT_PASSED
NOT_PASSED = "flowbits:isnotset,%s" % FLOWBIT_PASSED
CLIENT_COPY_OPTIONS = ("flow:to_server", "flow.pkts:toserver,1")
REPLY_COPY_OPTIONS = ("flow:to_client", "flow.pkts:toclient,1")

# Message_Tag: a stable contract read by later tools (Analyze Rule Usage).
# Format: " {tm:<kind>[ <arg>]}" at the very end of an Added_Rule's message.
TAG_REPLY_OF = "reply-of"
TAG_DEFAULT_DROP = "default-drop"
TAG_HELPER = "helper"
MESSAGE_TAG_REGEX = r"\{tm:(reply-of|default-drop|helper)(?: (\d+))?\}$"
MESSAGE_TAG_RE = re.compile(MESSAGE_TAG_REGEX)


def message_tag(kind, arg=None):
    # type: (str, Optional[object]) -> str
    """Return the Message_Tag text for ``kind`` (with its leading space)."""
    if arg is None:
        return " {tm:%s}" % kind
    return " {tm:%s %s}" % (kind, arg)


# ---------------------------------------------------------------------------
# Shared texts (dialog, exported comment block, success message, templates)
# ---------------------------------------------------------------------------

OPTION_LABEL = "Export for testing (no blocking)"
OPTION_INFO = "Log what each rule would do without blocking traffic"
MODE_LABEL = "Test Mode (no blocking)"

DEFAULT_DROP_ACTION_NAME = "Application drop established (server-directed only)"
DEFAULT_DROP_OPTION_LABEL = "Emulate default drop: " + DEFAULT_DROP_ACTION_NAME
DEFAULT_DROP_OPTION_INFO = (
    "Check to see what this default action would drop. Leave unchecked if this "
    "rule group has its own drop rules for unmatched traffic, or if the policy "
    "uses no default drop. Sees only this rule group."
)

TEMPLATE_DESCRIPTION_PREFIX = (
    "TEST MODE (no blocking): drop/reject converted to alert; requires a policy "
    "with no default drop action."
)

PREREQUISITE_TEXT = (
    "REQUIRED: the firewall POLICY must have NO default drop action. A default "
    "drop would block traffic that this test only reports."
)

HOW_IT_WORKS_LINES = (
    "Drop/reject rules become alerts ([TEST-DROP])",
    "Pass rules still pass and log ([TEST-PASS])",
    "Rules production would not reach stay silent",
    "Default alert actions are not needed",
)

LIMIT_LINES = (
    "Only this rule group is simulated",
    "A drop logs once per flow (production may log it again on each later "
    "packet, such as TCP retries)",
)

RULE_LENGTH_NOTE = (
    "The rule is within the limit in production; the test-mode additions "
    "(gates, first-packet options, [TEST-...] prefix) make it too long. "
    "Shorten its message or options to test it."
)

COMMIT_COMMENT = (
    "# Test mode helper: commits a drop decision at the start of the flow's "
    "next packet."
)
PASSED_COMMENT = (
    "# Test mode helper: clears the per-packet pass mark at the start of every packet "
    "(a drop on a packet that a pass already passed does not end the flow)."
)
DEFAULT_DROP_COMMENT = (
    '# Test mode: emulates the default action "%s".' % DEFAULT_DROP_ACTION_NAME
)


def template_description(version):
    # type: (str) -> str
    """Description used by the CloudFormation and Terraform templates."""
    return "%s Created by Suricata Generator version %s" % (
        TEMPLATE_DESCRIPTION_PREFIX, version)


def warning_comment_lines(version):
    # type: (str) -> List[str]
    """The warning comment block at the top of every test-mode export."""
    return [
        "# TEST MODE (no blocking) - exported by Suricata Generator %s" % version,
        "# Drop and reject rules were converted to alert ([TEST-DROP] / [TEST-REJECT]).",
        "# Pass rules still pass traffic and log it ([TEST-PASS]), as in production.",
        "# Rules that production would no longer reach for a flow stay silent.",
        "#",
        "# Prerequisite: the firewall policy must have NO default drop action",
        "# (a default drop would block traffic this test only reports).",
        "# Default alert actions are not needed.",
        "#",
        "# Limits:",
        "# - Only this rule group is simulated; rules in other rule groups are not seen.",
        "# - A drop logs once per flow here; in production a drop may log again on",
        "#   each later packet of the flow (for example TCP retries or further pings).",
        "# - An IP-only (including negated-address), plain application-layer or",
        "#   protocol-detection pass, or a protocol-detection alert, can log once",
        "#   after an earlier drop.",
        "# - Rules tagged {tm:...} were added by test mode; {tm:reply-of N} belongs to sid N.",
        "# - [TEST-DEFAULT-DROP] (if present) emulates \"%s\"" % DEFAULT_DROP_ACTION_NAME,
        "#   and is accurate only if no later rule group passes the same traffic.",
        "#",
        "# Export again without test mode for production.",
    ]


def prerequisites_panel_text():
    # type: () -> str
    """Text of the Export Options dialog's Test Mode Prerequisites panel."""
    lines = [PREREQUISITE_TEXT, "", "How it works:"]
    lines += ["\u2022 " + line for line in HOW_IT_WORKS_LINES]
    lines += ["", "Limits:"]
    lines += ["\u2022 " + line for line in LIMIT_LINES]
    return "\n".join(lines)


def success_message(first_line, filename, added_rule_count):
    # type: (str, str, int) -> str
    """Body of the 'Test Export Complete' message."""
    return "\n".join([
        first_line,
        "",
        "File: %s" % filename,
        "",
        "\u2713 Drop/reject rules converted to alert ([TEST-DROP])",
        "\u2713 Pass rules kept; they log as [TEST-PASS]",
        "\u2713 Rules production would not reach stay silent",
        "\u2713 %d rules added by test mode (tagged {tm:...})" % added_rule_count,
        "\u2713 Source file NOT modified",
        "",
        "BEFORE DEPLOYING: the firewall policy must have NO default",
        "drop action. Default alert actions are not needed.",
        "",
        "Export again without test mode for production deployment.",
    ])


def preview_lines(result, count=3):
    # type: (TestModeResult, int) -> List[str]
    """Lines for the Export Options preview: the first ``count`` Test_Rules
    converted from Source_Rules, exactly as exported, then a summary line."""
    if result.error:
        return [result.error]
    converted = result.converted_source_rules()
    if not converted:
        return ["No rules to preview"]
    lines = [rule.to_string() for rule in converted[:count]]
    remaining = len(converted) - len(lines)
    added = result.added_rule_count
    if remaining or added:
        text = "... %d more rules" % remaining
        if added:
            text += " (+ %d added by test mode)" % added
        lines.append(text)
    return lines


def warning_comment_block(version):
    # type: (str) -> str
    """The warning block as text, followed by a blank line."""
    return "\n".join(warning_comment_lines(version)) + "\n\n"


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------

# SIG types whose pass is type-sensitive: a Gate would change its scope.
# SIG_TYPE_APPLAYER passes are gated: on AWS Network Firewall a flowbits gate
# keeps an application-protocol pass flow-scoped, and the gate is needed so a
# pass that production never reaches (after a handshake drop) is not logged in
# the test run (verified live). SIG_TYPE_PDONLY passes stay ungated: a gate
# (flowbits:isnotset) would turn a protocol-detection rule into a packet rule.
_UNGATED_PASS_TYPES = frozenset([
    'SIG_TYPE_IPONLY', 'SIG_TYPE_LIKE_IPONLY', 'SIG_TYPE_PDONLY',
])
# SIG types whose alert is type-sensitive (its inspection point cannot be kept).
_UNGATED_ALERT_TYPES = frozenset(['SIG_TYPE_PDONLY'])
# SIG types exported as a client copy plus a Reply_Copy (drop/reject/alert).
_TWO_COPY_TYPES = frozenset(['SIG_TYPE_IPONLY'])

# Conversion plans returned by classify()
PLAN_PASS_GATED = "pass-gated"
PLAN_PASS_UNGATED = "pass-ungated"
PLAN_DROP = "drop"                    # alert + Gate + drop marker
PLAN_DROP_TWO_COPIES = "drop-two-copies"
PLAN_ALERT = "alert"                  # alert + Gate
PLAN_ALERT_UNGATED = "alert-ungated"
PLAN_ALERT_TWO_COPIES = "alert-two-copies"


def base_action(action):
    # type: (str) -> str
    """Lower-case action with the reject variants folded into 'reject'."""
    action = (action or '').strip().lower()
    if action.startswith('reject'):
        return 'reject'
    return action


def classify(sig_type, action):
    # type: (str, str) -> str
    """Map a Source_Rule's SIG type and action to its conversion plan."""
    action = base_action(action)
    if action == 'pass':
        return PLAN_PASS_UNGATED if sig_type in _UNGATED_PASS_TYPES else PLAN_PASS_GATED
    if action in ('drop', 'reject'):
        return PLAN_DROP_TWO_COPIES if sig_type in _TWO_COPY_TYPES else PLAN_DROP
    if sig_type in _TWO_COPY_TYPES:
        return PLAN_ALERT_TWO_COPIES
    if sig_type in _UNGATED_ALERT_TYPES:
        return PLAN_ALERT_UNGATED
    return PLAN_ALERT


# ---------------------------------------------------------------------------
# Result
# ---------------------------------------------------------------------------

class TestModeResult(object):
    """Outcome of convert_for_test_mode().

    rules: SuricataRule objects to export (comment/blank rows included), in
        output order. Empty when ``error`` is set.
    added_rule_count: number of Added_Rules (Reply_Copies and Helper_Rules).
    added_sids: SIDs of the Added_Rules.
    error: user-facing message when the export must stop, else None.

    Every row in ``rules`` has a ``tm_source_line`` attribute: the 1-based
    row number of the Source_Rule it came from (a Reply_Copy has its
    Source_Rule's), or None for rows test mode added (Helper_Rules,
    Default_Drop_Rules and their comment rows).
    """

    __test__ = False  # not a pytest test class

    def __init__(self, rules=None, added_rule_count=0, added_sids=None, error=None):
        self.rules = rules if rules is not None else []
        self.added_rule_count = added_rule_count
        self.added_sids = set(added_sids or ())
        self.error = error

    def converted_source_rules(self):
        # type: () -> List[SuricataRule]
        """Test_Rules that keep a Source_Rule's SID (for the dialog preview)."""
        return [r for r in self.rules if _is_rule(r) and r.sid not in self.added_sids]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _is_rule(rule):
    return not getattr(rule, 'is_comment', False) and not getattr(rule, 'is_blank', False)


def _comment(text):
    row = SuricataRule()
    row.is_comment = True
    row.comment_text = text
    return row


def _statements(rule):
    return split_option_statements(getattr(rule, 'content', '') or '')


def _has_statement(statements, name):
    return any(s.strip().lower() == name for s in statements)


def _flowbit_names(statements):
    """Flowbit names referenced by a rule's flowbits options."""
    names = []
    for statement in statements:
        key, sep, value = statement.partition(':')
        if not sep or key.strip().lower() != 'flowbits':
            continue
        parts = value.split(',', 1)
        if len(parts) < 2:
            continue
        for name in re.split(r'[|&]', parts[1]):
            name = name.strip()
            if name:
                names.append(name)
    return names


def _with_prefix(message, action):
    prefix = "[TEST-%s]" % base_action(action).upper()
    if message.startswith('[TEST'):
        return message
    return "%s %s" % (prefix, message) if message else prefix


def _set_options(rule, statements):
    """Replace a rule's content with ``statements`` and keep original_options
    in step with what to_string() will write."""
    rule.content = '; '.join(statements)
    text = rule.to_string()
    start = text.find('(')
    rule.original_options = text[start + 1:-1] if start != -1 and text.endswith(')') else ''


def _make_rule(action, protocol, src_net, src_port, direction, dst_net, dst_port,
               message, statements, sid):
    rule = SuricataRule(action=action, protocol=protocol, src_net=src_net,
                        src_port=src_port, dst_net=dst_net, dst_port=dst_port,
                        message=message, content='', sid=sid, direction=direction,
                        original_options='', rev=1)
    _set_options(rule, list(statements))
    return rule


class _SidAllocator(object):
    """Allocates Added_Rule SIDs top-down from SID_MAX, skipping used SIDs."""

    def __init__(self, used):
        # type: (Iterable[int]) -> None
        self._used = set(used)
        self._next = SuricataConstants.SID_MAX

    def take(self):
        # type: () -> Optional[int]
        while self._next >= SuricataConstants.SID_MIN and self._next in self._used:
            self._next -= 1
        if self._next < SuricataConstants.SID_MIN:
            return None
        sid = self._next
        self._used.add(sid)
        self._next -= 1
        return sid


class _SidsExhausted(Exception):
    pass


def _default_drop_rules(take, track_passed=False):
    """The Default_Drop_Rules (comment row first). ``take`` allocates a SID.

    With ``track_passed``, they also require that no pass matched the packet.
    """
    dd = ["flowbits:isnotset,%s" % FLOWBIT_DONE, NOT_PENDING] + \
        ([NOT_PASSED] if track_passed else []) + [DROP_MARKER]
    tag = message_tag(TAG_DEFAULT_DROP)
    helper = "Test mode helper" + message_tag(TAG_HELPER)
    specs = [
        ('tls', "[TEST-DEFAULT-DROP] TLS request not passed" + tag,
         ["flow:to_server", "ssl_state:client_hello"] + dd),
        ('http', "[TEST-DEFAULT-DROP] HTTP request not passed" + tag,
         ["flow:to_server", "http.host", "bsize:>0"] + dd),
        ('tls', helper, ["flowbits:set,%s" % FLOWBIT_APP, "noalert"]),
        ('http', helper, ["flowbits:set,%s" % FLOWBIT_APP, "noalert"]),
        ('tcp', "[TEST-DEFAULT-DROP] TCP traffic not passed" + tag,
         ["flow:established,to_server", "flowbits:isnotset,%s" % FLOWBIT_APP] + dd),
        ('udp', "[TEST-DEFAULT-DROP] UDP traffic not passed" + tag, list(dd)),
        ('icmp', "[TEST-DEFAULT-DROP] ICMP traffic not passed" + tag, list(dd)),
        ('ip', "[TEST-DEFAULT-DROP] IP traffic not passed" + tag,
         ["ip_proto:!6", "ip_proto:!17", "ip_proto:!1", "flow:established,to_server"] + dd),
    ]
    rows = [_comment(DEFAULT_DROP_COMMENT)]
    for protocol, message, statements in specs:
        rows.append(_make_rule('alert', protocol, 'any', 'any', '->', 'any', 'any',
                               message, statements, take()))
    return rows


def check_source_rules(rules):
    # type: (List[SuricataRule]) -> Optional[str]
    """Return the user-facing error that stops a test-mode export, else None.

    Line numbers count every row (rules, comments and blank lines) from 1.
    """
    for index, rule in enumerate(rules):
        if not _is_rule(rule):
            continue
        line = index + 1
        for name in _flowbit_names(_statements(rule)):
            if name.startswith(RESERVED_FLOWBIT_PREFIX):
                return ("Rule at line %d uses the flowbit name '%s'. Names starting with "
                        "'%s' are reserved for test mode. Rename it to export in test mode."
                        % (line, name, RESERVED_FLOWBIT_PREFIX))
        if MESSAGE_TAG_RE.search(getattr(rule, 'message', '') or ''):
            return ("Rule at line %d has a message ending in '{tm:...}', which test mode "
                    "reserves for the rules it adds. Change the message to export in "
                    "test mode." % line)
    return None


# ---------------------------------------------------------------------------
# Conversion
# ---------------------------------------------------------------------------

def convert_for_test_mode(rules, default_drop=False, analyzer=None):
    # type: (List[SuricataRule], bool, object) -> TestModeResult
    """Convert ``rules`` for a test-mode export.

    Args:
        rules: the open file's rows (rules, comments, blank lines). Not modified.
        default_drop: add the Default_Drop_Rules (emulated default drop).
        analyzer: a RuleAnalyzer (created when omitted), used only for
            get_detailed_suricata_rule_type().

    Returns:
        TestModeResult. When ``error`` is set, nothing may be exported.
    """
    error = check_source_rules(rules)
    if error:
        return TestModeResult(error=error)

    if analyzer is None:
        from src.analysis.rule_analyzer import RuleAnalyzer
        analyzer = RuleAnalyzer()

    plans = []
    for rule in rules:
        if _is_rule(rule):
            plans.append(classify(analyzer.get_detailed_suricata_rule_type(rule), rule.action))
        else:
            plans.append(None)

    # The reserved flowbits are emitted only when something sets "pending":
    # AWS rejects a rule group that checks a flowbit no rule sets.
    simulate = default_drop or any(p in (PLAN_DROP, PLAN_DROP_TWO_COPIES) for p in plans)
    # A pass stops the later rules on its packet, but a later drop-marker rule
    # that matches the same packet would still set its flowbit (its alert is
    # suppressed, its flowbits:set is not). Every pass therefore marks the
    # packet as passed, and drop-marker rules require that mark to be unset.
    # Emitted only when a pass and a drop marker are both present.
    track_passed = simulate and any(p in (PLAN_PASS_GATED, PLAN_PASS_UNGATED) for p in plans)

    used = [r.sid for r in rules if _is_rule(r)]
    allocator = _SidAllocator(used)
    added_sids = set()  # type: Set[int]

    def take():
        sid = allocator.take()
        if sid is None:
            raise _SidsExhausted()
        added_sids.add(sid)
        return sid

    try:
        output = []  # type: List[SuricataRule]
        if simulate:
            output.append(_comment(COMMIT_COMMENT))
            output.append(_make_rule(
                'alert', 'ip', 'any', 'any', '->', 'any', 'any',
                "Test mode helper" + message_tag(TAG_HELPER),
                ["flow:stateless", "flowbits:isset,%s" % FLOWBIT_PENDING,
                 "flowbits:set,%s" % FLOWBIT_DONE, "flowbits:unset,%s" % FLOWBIT_PENDING,
                 "noalert"],
                take()))
        if track_passed:
            output.append(_comment(PASSED_COMMENT))
            output.append(_make_rule(
                'alert', 'ip', 'any', 'any', '->', 'any', 'any',
                "Test mode helper" + message_tag(TAG_HELPER),
                ["flow:stateless", "flowbits:isset,%s" % FLOWBIT_PASSED,
                 "flowbits:unset,%s" % FLOWBIT_PASSED, "noalert"],
                take()))

        gate = [GATE] if simulate else []
        marker = ([NOT_PASSED] if track_passed else []) + ([DROP_MARKER] if simulate else [])
        pass_marker = [PASS_MARKER] if track_passed else []

        for index, (rule, plan) in enumerate(zip(rules, plans)):
            line = index + 1
            if plan is None:
                row = deepcopy(rule)
                row.tm_source_line = line
                output.append(row)
                continue
            statements = _statements(rule)
            test_rule = deepcopy(rule)
            test_rule.tm_source_line = line
            test_rule.message = _with_prefix(rule.message or '', rule.action)

            if plan in (PLAN_PASS_GATED, PLAN_PASS_UNGATED):
                extra = []
                if not _has_statement(statements, 'noalert') and \
                        not _has_statement(statements, 'alert'):
                    extra.append('alert')
                if plan == PLAN_PASS_GATED:
                    extra += gate
                extra += pass_marker
                test_rule.action = 'pass'
                _set_options(test_rule, statements + extra)
                output.append(test_rule)
                continue

            test_rule.action = 'alert'
            if plan == PLAN_DROP:
                _set_options(test_rule, statements + gate + marker)
                output.append(test_rule)
            elif plan == PLAN_ALERT:
                _set_options(test_rule, statements + gate)
                output.append(test_rule)
            elif plan == PLAN_ALERT_UNGATED:
                _set_options(test_rule, list(statements))
                output.append(test_rule)
            else:  # two copies (IP-only drop/reject/alert)
                tail = gate + (marker if plan == PLAN_DROP_TWO_COPIES else [])
                _set_options(test_rule, statements + list(CLIENT_COPY_OPTIONS) + tail)
                output.append(test_rule)
                reply = deepcopy(test_rule)
                reply.sid = take()
                reply.rev = 1
                reply.message = test_rule.message + message_tag(TAG_REPLY_OF, rule.sid)
                _set_options(reply, statements + list(REPLY_COPY_OPTIONS) + tail)
                output.append(reply)

        if default_drop:
            output.extend(_default_drop_rules(take, track_passed))
        for row in output:
            if not hasattr(row, 'tm_source_line'):
                row.tm_source_line = None
    except _SidsExhausted:
        return TestModeResult(error=(
            "There are not enough unused SIDs for the rules test mode adds. "
            "Free some SIDs near %d to export in test mode." % SuricataConstants.SID_MAX))

    return TestModeResult(rules=output, added_rule_count=len(added_sids),
                          added_sids=added_sids)
