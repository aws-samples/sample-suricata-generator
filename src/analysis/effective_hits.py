"""Effective hits for Analyze Rule Usage (UI-free, no AWS calls).

A ``pass`` rule with the ``alert`` keyword that sits below a ``drop`` or
``reject`` rule still writes an alert-log line for the same traffic, but the
verdict in that line says the traffic was dropped: an earlier rule decided it.
Those lines are noise. This module finds the pass rules and removes such lines
from the per-rule figures.

Only lines of pass rules are ever removed. Lines of alert, drop and reject
rules, and of SIDs whose action is not known, are always counted.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, Iterable, Optional, Set, Tuple

SHADOWED_EXPLANATION = (
    'These are pass rules with the alert keyword that follow a drop or reject rule. '
    'Although they appear in the logs, the action was decided by a previous rule, so '
    'their hits are not counted anywhere else in these results.')

SHADOWED_TEST_MODE_NOTE = (
    'A test-mode deployment does not block traffic, so shadowing cannot be observed in it.')


def _is_rule(rule: Any) -> bool:
    """True for a parsed rule (not a comment or a blank line)."""
    return not (getattr(rule, 'is_comment', False) or getattr(rule, 'is_blank', False))


def collect_pass_sids(rules: Optional[Iterable[Any]],
                      local_file_rules: Optional[Dict[str, Iterable[Any]]] = None,
                      managed_rule_metadata: Optional[Dict[str, Iterable[Dict[str, Any]]]] = None
                      ) -> Set[int]:
    """Return the SIDs whose action is ``pass``.

    A SID takes the action of the first source that holds it: the open file,
    then the additional local files (in dict order), then the managed rule
    groups (their metadata ``action``). A SID found in no source is not a pass
    rule.
    """
    claimed: Dict[int, str] = {}

    for rule in rules or []:
        if not _is_rule(rule) or getattr(rule, 'sid', None) is None:
            continue
        claimed.setdefault(rule.sid, (getattr(rule, 'action', '') or '').strip().lower())

    for rules_list in (local_file_rules or {}).values():
        for rule in rules_list or []:
            if not _is_rule(rule) or getattr(rule, 'sid', None) is None:
                continue
            claimed.setdefault(rule.sid, (getattr(rule, 'action', '') or '').strip().lower())

    for entries in (managed_rule_metadata or {}).values():
        for entry in entries or []:
            sid = entry.get('sid')
            if sid is None:
                continue
            try:
                sid = int(sid)
            except (ValueError, TypeError):
                continue
            claimed.setdefault(sid, (entry.get('action') or '').strip().lower())

    return {sid for sid, action in claimed.items() if action == 'pass'}


def _days_since(last_hit: Optional[datetime], now: datetime) -> Optional[int]:
    if last_hit is None:
        return None
    return max(0, (now.replace(tzinfo=None).date() - last_hit.replace(tzinfo=None).date()).days)


def apply_effective_hits(sid_stats: Dict[int, Dict[str, Any]],
                         blocked: Dict[int, Dict[str, Any]],
                         pass_sids: Set[int],
                         skip_sids: Iterable[int] = (),
                         now: Optional[datetime] = None
                         ) -> Tuple[Dict[int, Dict[str, Any]], Dict[int, int]]:
    """Remove the overridden lines of pass rules from the per-SID figures.

    Args:
        sid_stats: ``{sid: {'hits', 'last_hit', 'last_hit_days', ...}}``.
        blocked: ``{sid: {'blocked_hits': n, 'last_unblocked': datetime or None}}``,
            the lines whose verdict is drop or reject.
        pass_sids: SIDs of pass rules.
        skip_sids: SIDs left untouched (their figures come from another source).
        now: the clock for ``last_hit_days`` (default: the current time).

    Returns:
        ``(new_stats, shadowed)``. ``new_stats`` is a new dict (the inputs are not
        modified). ``shadowed`` maps each SID whose lines were all overridden to
        its logged hits; such a SID stays in ``new_stats`` with 0 hits.
        Affected SIDs also carry ``logged_hits`` and ``overridden_hits``.
    """
    now = now or datetime.now()
    skip = set(skip_sids)
    new_stats: Dict[int, Dict[str, Any]] = {}
    shadowed: Dict[int, int] = {}

    for sid, stats in sid_stats.items():
        info = blocked.get(sid)
        if sid not in pass_sids or sid in skip or not info:
            new_stats[sid] = stats
            continue
        hits = stats.get('hits', 0)
        overridden = min(int(info.get('blocked_hits', 0) or 0), hits)
        if overridden <= 0:
            new_stats[sid] = stats
            continue

        updated = dict(stats)
        updated['logged_hits'] = hits
        updated['overridden_hits'] = overridden
        effective = hits - overridden
        if effective > 0:
            last_hit = info.get('last_unblocked') or stats.get('last_hit')
            updated['hits'] = effective
            updated['last_hit'] = last_hit
            updated['last_hit_days'] = _days_since(last_hit, now)
        else:
            updated['hits'] = 0
            updated['last_hit'] = None
            updated['last_hit_days'] = None
            shadowed[sid] = hits
        new_stats[sid] = updated

    return new_stats, shadowed
