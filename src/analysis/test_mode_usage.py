"""Test-mode awareness for Analyze Rule Usage (UI-free).

A rule group exported with "Export for testing (no blocking)" logs its alerts
under the same SIDs as the production rules, but with a message that starts
with ``[TEST-<ACTION>]``. Rules that test mode adds (reply-direction copies of
IP-only rules, helper rules, the default drop emulation) also end their message
with a tag such as ``{tm:reply-of 100045}``.

This module decides, from per-SID figures and each SID's latest message, which
log lines count for which rule. It has no tkinter imports, no AWS calls and no
global state, so it works on plain dicts and is fully unit-testable.

Public pieces:
  parse_message_tag(), is_test_mode_line()   classify one message
  LineSelection, WholeGroupTestMode          which lines count for a SID
  has_candidate_line()                       does the test-line query need to run
  apply_test_mode()                          adjust the per-SID figures
  last_test_export_date()                    newest test-mode export in a history
  build_notice(), notice_to_text(), notice_to_html(), stats_notice_text()
"""
from __future__ import annotations

import html
import re
from datetime import date, datetime
from typing import Any, Dict, Iterable, List, Optional, Tuple

# A line is a Test_Mode_Line when its message starts with this prefix ...
TEST_PREFIX = "[TEST-"
# ... or ends with a Message_Tag: " {tm:<kind>[ <number>]}". Any kind made of
# lower-case letters, digits and hyphens is accepted so a later version can add
# kinds without breaking this one.
TAG_RE = re.compile(r"\{tm:([a-z0-9-]+)(?: ([0-9]+))?\}$")

KIND_REPLY_OF = "reply-of"
KIND_DEFAULT_DROP = "default-drop"
KIND_HELPER = "helper"
KNOWN_KINDS = frozenset([KIND_REPLY_OF, KIND_DEFAULT_DROP, KIND_HELPER])

HISTORY_TEST_EXPORT_ACTION = "test_export"

# Row classes assigned to each test-line row.
ROW_TEST_RULE = "test_rule"        # prefix, no tag: keeps its Source_Rule's SID
ROW_REPLY_COPY = "reply_copy"
ROW_DEFAULT_DROP = "default_drop"
ROW_HELPER = "helper"
ROW_UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Message classification
# ---------------------------------------------------------------------------

def parse_message_tag(msg: Optional[str]) -> Optional[Tuple[str, Optional[int]]]:
    """Return ``(kind, argument)`` for a message ending with a Message_Tag.

    ``argument`` is None when the tag has none. Returns None when the message
    has no tag at its end.
    """
    if not msg:
        return None
    match = TAG_RE.search(msg)
    if not match:
        return None
    arg = int(match.group(2)) if match.group(2) is not None else None
    return match.group(1), arg


def is_test_mode_line(msg: Optional[str]) -> bool:
    """True when a log message belongs to a test-mode deployment."""
    if not msg:
        return False
    return msg.startswith(TEST_PREFIX) or TAG_RE.search(msg) is not None


def classify_row(msg: Optional[str]) -> Tuple[str, Optional[str], Optional[int]]:
    """Classify a test-line row by its latest message.

    Returns ``(row_class, kind, argument)``. A ``reply-of`` tag without a SID
    cannot be folded anywhere and is treated like an unknown kind.
    """
    tag = parse_message_tag(msg)
    if tag is None:
        return ROW_TEST_RULE, None, None
    kind, arg = tag
    if kind == KIND_REPLY_OF and arg is not None:
        return ROW_REPLY_COPY, kind, arg
    if kind == KIND_DEFAULT_DROP:
        return ROW_DEFAULT_DROP, kind, arg
    if kind == KIND_HELPER:
        return ROW_HELPER, kind, arg
    return ROW_UNKNOWN, kind, arg


# ---------------------------------------------------------------------------
# Which lines count for a SID (the replaceable policy)
# ---------------------------------------------------------------------------

class LineSelection(object):
    """Decides, per SID, whether its figures come from all lines or from its
    Test_Mode_Lines. A later phase that tests single rules inside a production
    rule group can supply its own policy to ``apply_test_mode()``."""

    def use_test_lines(self, sid: int, in_open_file: bool, has_test_lines: bool) -> bool:
        raise NotImplementedError


class WholeGroupTestMode(LineSelection):
    """The open file was exported whole in test mode.

    Open_File SIDs count their Test_Mode_Lines only (a SID without any is
    silent). Other SIDs count their Test_Mode_Lines when they have any, and all
    their lines otherwise.
    """

    def use_test_lines(self, sid: int, in_open_file: bool, has_test_lines: bool) -> bool:
        return in_open_file or has_test_lines


# ---------------------------------------------------------------------------
# Detection
# ---------------------------------------------------------------------------

def has_candidate_line(detection_counts: Dict[int, int],
                       open_file_sids: Iterable[int],
                       known_sids: Iterable[int]) -> bool:
    """True when the main query flagged a possible test-mode line that matters.

    ``detection_counts`` maps SID to the number of its lines whose message
    contains ``[TEST-`` or ``{tm:``. Only SIDs in the open file, or in no
    known source at all, count: lines of managed rule groups and additional
    local files alone never start the test-line query.
    """
    open_sids = set(open_file_sids)
    known = set(known_sids)
    for sid, count in detection_counts.items():
        if count and (sid in open_sids or sid not in known):
            return True
    return False


# ---------------------------------------------------------------------------
# Applying test mode to the per-SID figures
# ---------------------------------------------------------------------------

def _days_since(last_hit: Optional[datetime], now: datetime) -> Optional[int]:
    if not last_hit:
        return None
    days = (now.replace(tzinfo=None).date() - last_hit.replace(tzinfo=None).date()).days
    return max(0, days)


def _later(first: Optional[datetime], second: Optional[datetime]) -> Optional[datetime]:
    if first is None:
        return second
    if second is None:
        return first
    return first if first >= second else second


def _earlier(first: Optional[datetime], second: Optional[datetime]) -> Optional[datetime]:
    if first is None:
        return second
    if second is None:
        return first
    return first if first <= second else second


def apply_test_mode(main_stats: Dict[int, Dict[str, Any]],
                    test_rows: Dict[int, Dict[str, Any]],
                    open_file_sids: Iterable[int],
                    policy: Optional[LineSelection] = None,
                    now: Optional[datetime] = None
                    ) -> Tuple[Dict[int, Dict[str, Any]], Optional[Dict[str, Any]]]:
    """Adjust the per-SID figures of an analysis for a test-mode deployment.

    Args:
        main_stats: per-SID figures from the main query, ``{sid: {'hits',
            'last_hit', 'last_hit_days'}}`` (all lines).
        test_rows: per-SID rows from the test-line query, ``{sid: {'hits',
            'first_hit', 'last_hit', 'last_msg'}}`` (Test_Mode_Lines only).
        open_file_sids: SIDs of the rules open in the Generator.
        policy: which lines count for which SID (default: WholeGroupTestMode).
        now: the clock for ``last_hit_days`` (default: the current time).

    Returns:
        ``(stats, test_mode)``. In a Standard_Analysis (Requirement 2.4) that is
        ``(main_stats, None)`` unchanged; otherwise the adjusted per-SID figures
        and the ``test_mode`` results entry.
    """
    open_sids = set(open_file_sids)
    policy = policy or WholeGroupTestMode()
    now = now or datetime.now()

    classes = {}   # sid -> (row_class, kind, arg)
    for sid, row in test_rows.items():
        classes[sid] = classify_row(row.get('last_msg'))

    # Requirement 2.4: a Test_Mode_Analysis begins with an untagged test line for
    # an Open_File SID, or a Reply_Copy naming an Open_File SID.
    detected = False
    for sid, (row_class, _kind, arg) in classes.items():
        if row_class == ROW_TEST_RULE and sid in open_sids:
            detected = True
        elif row_class == ROW_REPLY_COPY and arg in open_sids:
            detected = True
    if not detected:
        return main_stats, None

    adjusted = {}          # type: Dict[int, Dict[str, Any]]
    excluded = 0
    for sid in set(main_stats) | set(test_rows):
        in_open = sid in open_sids
        row = test_rows.get(sid)
        main = main_stats.get(sid)
        if in_open:
            main_hits = main['hits'] if main else 0
            test_hits = row['hits'] if row else 0
            excluded += max(0, main_hits - test_hits)
        if not policy.use_test_lines(sid, in_open, row is not None):
            if main is not None:
                adjusted[sid] = dict(main)
            continue
        if row is None:
            continue    # silent in test mode: the analyzer reports it as unused
        adjusted[sid] = {
            'hits': row['hits'],
            'last_hit': row.get('last_hit'),
            'last_hit_days': _days_since(row.get('last_hit'), now),
        }

    folded_into = set()    # type: set
    folded_copies = 0
    orphans = []           # type: List[Dict[str, Any]]
    default_drop_sids = []  # type: List[int]
    default_drop_hits = 0
    unknown_kinds = {}     # type: Dict[str, int]

    for sid in sorted(classes):
        row_class, kind, arg = classes[sid]
        row = test_rows[sid]
        if row_class == ROW_REPLY_COPY:
            adjusted.pop(sid, None)
            target = adjusted.get(arg) if arg in open_sids else None
            if arg not in open_sids:
                orphans.append({'sid': sid, 'names_sid': arg, 'hits': row['hits']})
                continue
            if not policy.use_test_lines(arg, True, True):
                continue
            if target is None:
                target = {'hits': 0, 'last_hit': None, 'last_hit_days': None}
                adjusted[arg] = target
            target['hits'] += row['hits']
            target['last_hit'] = _later(target['last_hit'], row.get('last_hit'))
            target['last_hit_days'] = _days_since(target['last_hit'], now)
            folded_into.add(arg)
            folded_copies += 1
        elif row_class == ROW_DEFAULT_DROP:
            if sid in adjusted:
                default_drop_sids.append(sid)
                default_drop_hits += row['hits']
        elif row_class == ROW_HELPER:
            adjusted.pop(sid, None)
        elif row_class == ROW_UNKNOWN:
            adjusted.pop(sid, None)
            unknown_kinds[kind] = unknown_kinds.get(kind, 0) + row['hits']

    first_hits = [r.get('first_hit') for r in test_rows.values() if r.get('first_hit')]
    last_hits = [r.get('last_hit') for r in test_rows.values() if r.get('last_hit')]
    test_mode = {
        'excluded_production_hits': excluded,
        'first_test_hit': min(first_hits) if first_hits else None,
        'last_test_hit': max(last_hits) if last_hits else None,
        'default_drop': ({'hits': default_drop_hits, 'sids': sorted(default_drop_sids)}
                         if default_drop_sids else {}),
        'orphan_reply_copies': orphans,
        'unknown_kinds': unknown_kinds,
        'folded_copies': folded_copies,
        'folded_into_sids': sorted(folded_into),
        'last_test_export': None,
    }
    return adjusted, test_mode


# ---------------------------------------------------------------------------
# Change-tracking history
# ---------------------------------------------------------------------------

def last_test_export_date(history_entries: Optional[Iterable[Dict[str, Any]]]) -> Optional[date]:
    """Date of the newest test-mode export among history entries (or None).

    Entries are the ``.history`` file's change list plus the application's
    pending history; each has an ISO ``timestamp`` and an ``action``.
    """
    newest = None  # type: Optional[datetime]
    for entry in history_entries or []:
        if not isinstance(entry, dict) or entry.get('action') != HISTORY_TEST_EXPORT_ACTION:
            continue
        stamp = entry.get('timestamp')
        try:
            when = stamp if isinstance(stamp, datetime) else datetime.fromisoformat(str(stamp))
        except (TypeError, ValueError):
            continue
        when = when.replace(tzinfo=None)
        if newest is None or when > newest:
            newest = when
    return newest.date() if newest is not None else None


# ---------------------------------------------------------------------------
# Notice text
# ---------------------------------------------------------------------------

NOTICE_TITLE = "Test-mode deployment"
NOTICE_INTRO_WINDOW = (
    'These results come from a rule group exported in test mode '
    '("Export for testing (no blocking)"). The rules did not block traffic; '
    'each rule is shown with the action it would take in production.')
NOTICE_INTRO_REPORT = (
    'These results come from a rule group exported in test mode. The rules did '
    'not block traffic; each rule is shown with the action it would take in '
    'production.')
DEFAULT_DROP_EMULATION_NOTE = "The emulation sees only this rule group."
PARTIAL_RANGE_HOURS = 24


def _friendly_date(value) -> str:
    return "%s %d, %d" % (value.strftime("%b"), value.day, value.year)


def _fmt_date(value, style: str) -> str:
    return value.strftime("%Y-%m-%d") if style == 'iso' else _friendly_date(value)


def _fmt_datetime(value, style: str) -> str:
    if style == 'iso':
        return value.strftime("%Y-%m-%d %H:%M")
    return "%s %s" % (_friendly_date(value), value.strftime("%H:%M"))


def _join_and(items: List[str]) -> str:
    if len(items) <= 1:
        return "".join(items)
    return "%s and %s" % (", ".join(items[:-1]), items[-1])


def _sid_phrase(sids: List[int], prefix: str = "") -> str:
    label = "SID" if len(sids) == 1 else "SIDs"
    return "%s%s %s" % (prefix, label, _join_and([str(s) for s in sids]))


def build_notice(test_mode: Dict[str, Any],
                 range_start: Optional[datetime] = None,
                 style: str = 'friendly') -> Dict[str, Any]:
    """Build the test-mode notice for the results window and the exports.

    Each line is present only when it applies. ``style`` is ``'friendly'`` for
    the window (``Dec 7, 2026``) or ``'iso'`` for exported reports
    (``2026-12-07``). Returns ``{'title', 'intro', 'lines'}``.
    """
    lines = []  # type: List[str]
    if range_start is None:
        range_start = test_mode.get('range_start')
    first = test_mode.get('first_test_hit')
    last = test_mode.get('last_test_hit')
    if first and last:
        lines.append("Test-mode activity: %s to %s" % (
            _fmt_datetime(first, style), _fmt_datetime(last, style)))
    export = test_mode.get('last_test_export')
    if export:
        lines.append("Last test-mode export: %s" % _fmt_date(export, style))
    excluded = test_mode.get('excluded_production_hits') or 0
    if excluded > 0:
        lines.append("%s production hits seen in the same period were excluded "
                     "from this analysis" % format(excluded, ","))
    drop = test_mode.get('default_drop') or {}
    if drop.get('sids'):
        where = (_sid_phrase(drop['sids'], "untracked ") if style == 'iso'
                 else "listed on the Untracked tab (%s)" % _sid_phrase(drop['sids']))
        lines.append("Default drop (emulated): %s hits, %s. %s" % (
            format(drop.get('hits', 0), ","), where, DEFAULT_DROP_EMULATION_NOTE))
    if first and range_start is not None:
        gap_hours = (first.replace(tzinfo=None) - range_start.replace(tzinfo=None)).total_seconds() / 3600.0
        if gap_hours > PARTIAL_RANGE_HOURS:
            lines.append("Test mode was active for part of this time range; per-day "
                         "rates use the whole range. Choose a custom range from %s "
                         "for test-mode rates." % _fmt_date(first, style))
    orphans = test_mode.get('orphan_reply_copies') or []
    if orphans:
        total = sum(o.get('hits', 0) for o in orphans)
        sids = sorted(set(o['sid'] for o in orphans))
        lines.append("%s hits on copies of rules that are not in the open file (%s)" % (
            format(total, ","), _sid_phrase(sids)))
    unknown = test_mode.get('unknown_kinds') or {}
    if unknown:
        total = sum(unknown.values())
        kinds = ["'%s'" % k for k in sorted(unknown)]
        word = "kind" if len(kinds) == 1 else "kinds"
        lines.append("%s hits from a newer test-mode export (tag %s %s) were not analyzed" % (
            format(total, ","), word, _join_and(kinds)))
    return {
        'title': NOTICE_TITLE,
        'intro': NOTICE_INTRO_REPORT if style == 'iso' else NOTICE_INTRO_WINDOW,
        'lines': lines,
    }


def notice_to_text(notice: Dict[str, Any], width: int = 78) -> str:
    """Plain-text form of a notice, for text reports. Ends with a blank line."""
    import textwrap
    out = [notice['title'].upper()]
    out.extend("  " + part for part in textwrap.wrap(notice['intro'], width - 2))
    for line in notice['lines']:
        wrapped = textwrap.wrap(line, width - 4)
        out.append("  - " + wrapped[0])
        out.extend("    " + part for part in wrapped[1:])
    return "\n".join(out) + "\n\n"


def notice_to_html(notice: Dict[str, Any]) -> str:
    """HTML form of a notice: one highlighted box, for HTML reports."""
    items = "".join("<li>%s</li>" % html.escape(line) for line in notice['lines'])
    return (
        '<div class="test-mode-notice" style="background:#e8f1fb;border-left:4px solid '
        '#2b6cb0;color:#1a365d;padding:12px 16px;margin:0 0 20px 0;border-radius:4px;">'
        '<strong>&#9432; %s</strong>'
        '<p style="margin:6px 0;">%s</p>'
        '<ul style="margin:6px 0 0 18px;padding:0;">%s</ul></div>'
    ) % (html.escape(notice['title']), html.escape(notice['intro']), items)


def stats_notice_text(test_mode: Dict[str, Any], sids: Iterable[int] = (),
                      unused: bool = False, multiple: bool = False) -> str:
    """Notice for the CloudWatch Statistics dialog (one rule, an unused rule, or
    several rules). The Reply_Copy sentence appears only when one of ``sids``
    had a folded Reply_Copy."""
    if multiple:
        text = "Hits logged in test mode (rules did not block)."
    elif unused:
        text = "No hits logged in test mode (rule did not block)."
    else:
        text = "Hits logged in test mode (rule did not block)."
    folded = set(test_mode.get('folded_into_sids') or [])
    if not unused and any(sid in folded for sid in sids):
        text += (" Includes hits on the rules' reply-direction copies."
                 if multiple else " Includes hits on the rule's reply-direction copy.")
    return text
