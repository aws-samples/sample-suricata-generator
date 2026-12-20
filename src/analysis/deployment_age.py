"""
Rule deployment age for Analyze Rule Usage.

A rule's age counts from when its current deployed version reached AWS, not
from when it was edited. The rule group is always exported as a whole, so the
deployed version of a rule is its last revision at or before the most recent
export, and that version went out with the first export after it.

Inputs are change-tracking entries (``.history`` ``changes`` plus unsaved
pending entries): each has an ISO ``timestamp``, an ``action`` and ``details``.
Rule revisions are entries whose details hold a ``rule_snapshot``. Exports are
``production_export`` entries (Terraform, CloudFormation and Direct Deploy);
``test_export`` entries count only for a test-mode analysis.

Pure functions, no UI.
"""
from __future__ import annotations

import datetime as _dt
import json
import os
from typing import Dict, Iterable, List, Optional

STATUS_DEPLOYED = "deployed"          # Age known: days since its version was exported
STATUS_NOT_DEPLOYED = "not_deployed"  # Created after the most recent export
STATUS_UNKNOWN = "unknown"            # No revision for the rule, or no export recorded

PRODUCTION_EXPORT_ACTION = "production_export"
TEST_EXPORT_ACTION = "test_export"

NOT_DEPLOYED_LABEL = "Not deployed"
UNKNOWN_LABEL = "Unknown"
EDITED_MARK = " (edited)"


def parse_timestamp(value) -> Optional[_dt.datetime]:
    """Parse a history timestamp (ISO string or datetime) to a naive datetime."""
    if isinstance(value, _dt.datetime):
        ts = value
    elif isinstance(value, str) and value.strip():
        text = value.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            ts = _dt.datetime.fromisoformat(text)
        except ValueError:
            return None
    else:
        return None
    if ts.tzinfo is not None:
        # Compare in local time, as the history timestamps are written.
        ts = ts.astimezone().replace(tzinfo=None)
    return ts


def load_history_entries(history_path: Optional[str]) -> List[dict]:
    """The ``changes`` list of a .history file, or [] if missing/unreadable."""
    if not history_path or not os.path.exists(history_path):
        return []
    try:
        with open(history_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return []
    changes = data.get("changes", []) if isinstance(data, dict) else []
    return changes if isinstance(changes, list) else []


def export_times(entries: Iterable[dict], test_mode: bool = False) -> List[_dt.datetime]:
    """Timestamps of the exports that count for this kind of analysis, sorted."""
    action = TEST_EXPORT_ACTION if test_mode else PRODUCTION_EXPORT_ACTION
    times = []
    for entry in entries or []:
        if isinstance(entry, dict) and entry.get("action") == action:
            ts = parse_timestamp(entry.get("timestamp"))
            if ts is not None:
                times.append(ts)
    return sorted(times)


def _as_sid(value) -> Optional[int]:
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def revision_index(entries: Iterable[dict]):
    """Index rule-revision timestamps.

    Returns (by_guid, by_sid, editor_by_sid), each mapping the key to a list
    of datetimes:
    - by_guid / by_sid: entries with a rule snapshot (Rule Editor, paste,
      templates, baseline snapshots, ...), by rule GUID and by SID.
    - editor_by_sid: Advanced Editor entries, which save no snapshot but list
      the SIDs they added (``added_sids``) or changed (``modified_sids``).
    """
    by_guid: Dict[str, List[_dt.datetime]] = {}
    by_sid: Dict[int, List[_dt.datetime]] = {}
    editor_by_sid: Dict[int, List[_dt.datetime]] = {}
    for entry in entries or []:
        if not isinstance(entry, dict):
            continue
        details = entry.get("details") or {}
        if not isinstance(details, dict):
            continue
        listed = list(details.get("added_sids") or []) + list(details.get("modified_sids") or [])
        if listed:
            ts = parse_timestamp(entry.get("timestamp"))
            if ts is not None:
                for value in listed:
                    sid = _as_sid(value)
                    if sid is not None:
                        editor_by_sid.setdefault(sid, []).append(ts)
        snapshot = details.get("rule_snapshot")
        if not isinstance(snapshot, dict):
            continue
        ts = parse_timestamp(entry.get("timestamp"))
        if ts is None:
            continue
        guid = details.get("rule_guid") or snapshot.get("rule_guid")
        if guid:
            by_guid.setdefault(guid, []).append(ts)
        sid = _as_sid(details.get("sid", snapshot.get("sid")))
        if sid is not None:
            by_sid.setdefault(sid, []).append(ts)
    return by_guid, by_sid, editor_by_sid


def deployment_info(revision_times: List[_dt.datetime],
                    exports: List[_dt.datetime]) -> dict:
    """Deployment facts for one rule.

    Returns a dict with ``status`` (one of the STATUS_ values),
    ``deployed_since`` (datetime of the export that deployed the current
    deployed version, or None) and ``edited_since_export`` (the rule has a
    revision newer than the most recent export).
    """
    info = {"status": STATUS_UNKNOWN, "deployed_since": None, "edited_since_export": False}
    if not revision_times or not exports:
        return info
    last_export = exports[-1]
    info["edited_since_export"] = any(t > last_export for t in revision_times)
    deployed_revisions = [t for t in revision_times if t <= last_export]
    if not deployed_revisions:
        info["status"] = STATUS_NOT_DEPLOYED
        return info
    deployed_revision = max(deployed_revisions)
    info["status"] = STATUS_DEPLOYED
    info["deployed_since"] = next(e for e in exports if e >= deployed_revision)
    return info


def days_since(when: Optional[_dt.datetime], today: Optional[_dt.date] = None) -> Optional[int]:
    """Calendar days from ``when`` to today (same counting as the rest of the analysis)."""
    if when is None:
        return None
    today = today or _dt.date.today()
    day = when.date() if isinstance(when, _dt.datetime) else when
    return (today - day).days


def deployment_ages(entries: Iterable[dict], sids: Iterable[int],
                    rule_guids: Optional[Dict[int, str]] = None,
                    test_mode: bool = False) -> Dict[int, dict]:
    """Deployment facts for each SID (see deployment_info).

    A SID with a GUID in ``rule_guids`` is matched by GUID; otherwise by SID.
    Advanced Editor edits of the SID count as revisions in both cases (a rule
    added there gets a GUID only when it is later edited in the Rule Editor).
    """
    entries = list(entries or [])
    exports = export_times(entries, test_mode)
    by_guid, by_sid, editor_by_sid = revision_index(entries)
    rule_guids = rule_guids or {}
    result = {}
    for sid in sids:
        guid = rule_guids.get(sid)
        times = list(by_guid.get(guid, []) if guid else by_sid.get(sid, []))
        times.extend(editor_by_sid.get(sid, []))
        result[sid] = deployment_info(times, exports)
    return result


def apply_to_stat(stat: dict, info: dict, today: Optional[_dt.date] = None) -> None:
    """Write deployment facts into a sid_stats entry.

    ``days_in_production`` (shown as the rule's age) and
    ``days_since_last_modified`` (used to sort unused rules into Confirmed /
    Recently Deployed / Unknown Age) both become the deployment age.
    """
    days = days_since(info.get("deployed_since"), today) \
        if info.get("status") == STATUS_DEPLOYED else None
    stat["days_in_production"] = days
    stat["days_since_last_modified"] = days
    stat["deploy_status"] = info.get("status", STATUS_UNKNOWN)
    stat["edited_since_export"] = bool(info.get("edited_since_export"))


def info_to_json(info: dict) -> dict:
    """JSON-friendly copy of a deployment_info dict (for .stats files)."""
    since = info.get("deployed_since")
    return {"status": info.get("status", STATUS_UNKNOWN),
            "deployed_since": since.isoformat() if since is not None else None,
            "edited_since_export": bool(info.get("edited_since_export"))}


def info_from_json(data: dict) -> dict:
    """Inverse of info_to_json."""
    data = data or {}
    return {"status": data.get("status", STATUS_UNKNOWN),
            "deployed_since": parse_timestamp(data.get("deployed_since")),
            "edited_since_export": bool(data.get("edited_since_export"))}


def is_not_deployed(stat: dict) -> bool:
    return (stat or {}).get("deploy_status") == STATUS_NOT_DEPLOYED


def unused_bucket(stat: dict, min_days: int) -> str:
    """'confirmed', 'recent' or 'unknown' for a rule with no hits.

    A rule created after the most recent export is never in AWS, so it is
    listed as Recently Deployed (never suggested for removal).
    """
    stat = stat or {}
    if is_not_deployed(stat):
        return "recent"
    days = stat.get("days_since_last_modified")
    if days is None:
        return "unknown"
    return "confirmed" if days >= min_days else "recent"


def format_age(stat: dict, unit: str = "", unknown: str = UNKNOWN_LABEL) -> str:
    """Display text for a rule's age.

    ``unit`` is appended to a number (e.g. "d" or " days"). A rule edited
    since the last export gets an "(edited)" mark: its age is that of the
    version in AWS, which is older than the current edit.
    """
    stat = stat or {}
    if is_not_deployed(stat):
        return NOT_DEPLOYED_LABEL
    days = stat.get("days_in_production")
    if days is None:
        return unknown
    text = f"{days}{unit}"
    if stat.get("edited_since_export"):
        text += EDITED_MARK
    return text
