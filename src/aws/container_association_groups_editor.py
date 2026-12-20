"""
Filter-groups editor for one container-association monitoring configuration.

A configuration in groups mode holds 1 to 10 groups; a container matches when
it matches every filter of at least one group (OR across groups, AND inside a
group), and each filter can be negated (NOT). This module provides:

- Tkinter-free helpers that edit the groups data with the AWS limits
  (add/remove group or filter, counter text, collecting rows from plain
  values, toggling a discovered attribute in a group). They are unit tested
  headlessly.
- GroupsEditor, the tkinter widget used inside a configuration card of the
  Container Association Manager's add/edit form. It makes no AWS calls; the
  manager passes in its tooltip class and color palette so this module does
  not import the manager.

Data shape (shared with container_association_api):
    groups = [{'filters': [{'key': str, 'value': str, 'negated': bool}, ...]}, ...]
"""

from __future__ import annotations

import copy
import tkinter as tk
from tkinter import ttk
from typing import Callable, Dict, Optional, Set, Tuple

from src.aws.container_association_api import MAX_FILTER_GROUPS, MAX_FILTERS_PER_GROUP


# ===========================================================================
# Tkinter-free helpers
# ===========================================================================

def blank_filter() -> dict:
    """A new, empty filter row (not negated)."""
    return {'key': '', 'value': '', 'negated': False}


def new_group() -> dict:
    """A new group with one empty filter row, ready for typing."""
    return {'filters': [blank_filter()]}


def can_add_group(groups: list) -> bool:
    return len(groups or []) < MAX_FILTER_GROUPS


def can_remove_group(groups: list) -> bool:
    """At least one group stays (same rule as "at least one configuration")."""
    return len(groups or []) > 1


def can_add_filter(group: dict) -> bool:
    return len(group.get('filters') or []) < MAX_FILTERS_PER_GROUP


def add_group(groups: list) -> bool:
    """Append a new group when the limit allows. Returns True if added."""
    if not can_add_group(groups):
        return False
    groups.append(new_group())
    return True


def remove_group(groups: list, index: int) -> bool:
    """Remove the group at 'index' unless it is the last one. Returns True if removed."""
    if not can_remove_group(groups) or not 0 <= index < len(groups):
        return False
    del groups[index]
    return True


def add_filter(group: dict, key: str = '', value: str = '', negated: bool = False) -> bool:
    """Append a filter to a group when the limit allows. Returns True if added."""
    if not can_add_filter(group):
        return False
    group.setdefault('filters', []).append(
        {'key': key, 'value': value, 'negated': bool(negated)})
    return True


def remove_filter(group: dict, index: int) -> bool:
    """Remove the filter at 'index'. A group may become empty (validation flags it)."""
    filters = group.get('filters') or []
    if not 0 <= index < len(filters):
        return False
    del filters[index]
    return True


def counter_text(groups: list) -> str:
    """Footer counter, e.g. 'Groups: 2 of 10'."""
    return f"Groups: {len(groups or [])} of {MAX_FILTER_GROUPS}"


def collect_groups(rows: list) -> list:
    """Build groups from plain widget values.

    Args:
        rows: one list per group of (key, value, negated) tuples, as typed.

    Returns:
        groups with keys and values stripped. A fully blank row is dropped;
        a half-filled row (only a key or only a value) is kept so pre-flight
        validation can flag it. Groups are kept even when they end up empty,
        so validation can ask the user to add a filter or remove the group.
    """
    groups = []
    for group_rows in rows or []:
        filters = []
        for key, value, negated in group_rows:
            key = (key or '').strip()
            value = (value or '').strip()
            if not key and not value:
                continue
            filters.append({'key': key, 'value': value, 'negated': bool(negated)})
        groups.append({'filters': filters})
    return groups


def group_pairs(group: dict) -> Set[Tuple[str, str]]:
    """(key, value) pairs of a group's non-negated filters (for discovery ticks)."""
    return {(f.get('key', ''), f.get('value', ''))
            for f in (group.get('filters') or []) if not f.get('negated')}


def toggle_pair(group: dict, key: str, value: str) -> Optional[bool]:
    """Tick or untick a discovered attribute in a group.

    Unticking removes every non-negated filter with that key and value.
    Ticking adds it (not negated) once; a matching row is never duplicated.
    A fully blank row is reused before a new row is added.

    Returns:
        True when the pair is now in the group, False when it was removed, or
        None when it could not be added because the group is full.
    """
    filters = group.setdefault('filters', [])
    matches = [i for i, f in enumerate(filters)
               if not f.get('negated') and f.get('key') == key and f.get('value') == value]
    if matches:
        for i in reversed(matches):
            del filters[i]
        return False
    for f in filters:
        if not (f.get('key') or '').strip() and not (f.get('value') or '').strip():
            f.update({'key': key, 'value': value, 'negated': False})
            return True
    if not add_filter(group, key, value, False):
        return None
    return True


# ===========================================================================
# Tooltip texts (Requirement 6)
# ===========================================================================

HINT_TEXT = "Values may use * as a wildcard (for example payments-*)."

TIP_NOT = ("NOT matches containers whose attribute has a different value.\n"
           "A container that does not have this key at all matches neither\n"
           "the filter nor its NOT form.")

TIP_KEY = ("Keys must match exactly. A misspelled key matches nothing and is\n"
           "not reported as an error, so only the syntax is checked here.\n"
           "On EKS, 'namespace' is not case-sensitive; label keys are.")

TIP_VALUE = ("* matches any characters (zero or more).\n"
             "The pattern must match the whole value.\n"
             "Matching is case-sensitive.\n"
             "Use \\* for a literal asterisk. At most 10 * per value.")


# ===========================================================================
# Widget
# ===========================================================================

class GroupsEditor:
    """Edits one configuration's filter groups (mockup 3 of the design).

    Args:
        parent: The container widget to build into.
        cfg: The configuration dict; cfg['groups'] is the starting data (copied).
        colors: {'grey': str, 'warn': str} from the manager's palette.
        tooltip_cls: The manager's tooltip class, called as tooltip_cls(widget, text).
        on_change: Called after a structural change (group or filter added or
            removed, a row edited by discovery), so the card can refresh its
            discovery selector and ticks. Optional.
        wheel: The form's scroll-wheel handler; bound on the editor's widgets
            so the wheel scrolls the form while the pointer is over them.
    """

    def __init__(self, parent, cfg: dict, colors: Dict[str, str], tooltip_cls,
                 on_change: Optional[Callable[[], None]] = None,
                 wheel: Optional[Callable] = None):
        self.cfg = cfg
        self.colors = colors or {}
        self.tooltip_cls = tooltip_cls
        self.on_change = on_change
        self.wheel = wheel
        self.target = 0
        # The editor works on its own copy; the card reads it back with
        # get_groups(), so collecting the state never misaligns the rows.
        self.groups = copy.deepcopy(cfg.get('groups') or []) or [new_group()]
        self._rows = []   # per group: list of (key_var, value_var, neg_var)

        self.frame = ttk.Frame(parent)
        hint = ttk.Label(self.frame, text=HINT_TEXT, foreground=self.colors.get('grey'))
        hint.pack(anchor=tk.W, pady=(0, 4))
        self._bind_wheel(hint)
        self._groups_frame = ttk.Frame(self.frame)
        self._groups_frame.pack(fill=tk.X)
        footer = ttk.Frame(self.frame)
        footer.pack(fill=tk.X, pady=(6, 0))
        self._add_group_btn = ttk.Button(footer, text="+ Add group", command=self._on_add_group)
        self._add_group_btn.pack(side=tk.LEFT)
        self._counter = ttk.Label(footer, text="", foreground=self.colors.get('grey'))
        self._counter.pack(side=tk.RIGHT)
        self._bind_wheel(footer)
        self._render()

    # -- public API ---------------------------------------------------
    def pack(self, **kwargs):
        self.frame.pack(**kwargs)

    def get_groups(self) -> list:
        """Groups as typed (stripped; fully blank rows dropped; half-filled kept)."""
        self._sync()
        return collect_groups([[(f['key'], f['value'], f['negated'])
                                for f in g.get('filters') or []]
                               for g in self.groups])

    def group_count(self) -> int:
        return len(self.groups)

    def set_target(self, index: int) -> None:
        """Choose the group that discovered attributes are added to."""
        self.target = max(0, min(int(index), self.group_count() - 1))

    def target_pairs(self) -> Set[Tuple[str, str]]:
        """(key, value) pairs in the target group, for refreshing discovery ticks."""
        self._sync()
        groups = self.groups
        if not groups:
            return set()
        return group_pairs(groups[min(self.target, len(groups) - 1)])

    def toggle_filter(self, key: str, value: str) -> Optional[bool]:
        """Tick/untick a discovered attribute in the target group (see toggle_pair)."""
        self._sync()
        groups = self.groups
        result = toggle_pair(groups[min(self.target, len(groups) - 1)], key, value)
        self._render()
        return result

    # -- internals ----------------------------------------------------
    def _bind_wheel(self, widget):
        if self.wheel is None:
            return

        def handler(event):
            self.wheel(event)
            return "break"
        for seq in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
            try:
                widget.bind(seq, handler, add='+')
            except tk.TclError:
                pass

    def _sync(self):
        """Copy the entry values back into self.groups (no stripping)."""
        groups = self.groups
        for g_idx, rows in enumerate(self._rows):
            if g_idx >= len(groups):
                break
            filters = groups[g_idx].setdefault('filters', [])
            for f_idx, (key_var, value_var, neg_var) in enumerate(rows):
                if f_idx < len(filters):
                    filters[f_idx]['key'] = key_var.get()
                    filters[f_idx]['value'] = value_var.get()
                    filters[f_idx]['negated'] = bool(neg_var.get())

    def _changed(self):
        self._render()
        if self.on_change is not None:
            self.on_change()

    def _on_add_group(self):
        self._sync()
        if add_group(self.groups):
            self._changed()

    def _on_remove_group(self, index):
        self._sync()
        if remove_group(self.groups, index):
            if self.target >= len(self.groups):
                self.target = len(self.groups) - 1
            self._changed()

    def _on_add_filter(self, index):
        self._sync()
        if add_filter(self.groups[index]):
            self._changed()

    def _on_remove_filter(self, g_index, f_index):
        self._sync()
        if remove_filter(self.groups[g_index], f_index):
            self._changed()

    def _render(self):
        for child in self._groups_frame.winfo_children():
            child.destroy()
        self._rows = []
        groups = self.groups
        grey = self.colors.get('grey')
        for g_idx, group in enumerate(groups):
            if g_idx > 0:
                divider = ttk.Label(self._groups_frame, text="\u2014\u2014\u2014  OR  \u2014\u2014\u2014",
                                    foreground=grey, font=("TkDefaultFont", 9, "bold"))
                divider.pack(anchor=tk.CENTER, pady=2)
                self._bind_wheel(divider)
            box = ttk.LabelFrame(self._groups_frame, text=f"Group {g_idx + 1}")
            box.pack(fill=tk.X, pady=(2, 2))
            self._bind_wheel(box)
            rows = []
            for f_idx, f in enumerate(group.get('filters') or []):
                rows.append(self._render_filter_row(box, g_idx, f_idx, f))
            self._rows.append(rows)

            actions = ttk.Frame(box)
            actions.pack(fill=tk.X, padx=6, pady=(2, 6))
            add_btn = ttk.Button(actions, text="+ Add filter",
                                 command=lambda i=g_idx: self._on_add_filter(i))
            add_btn.pack(side=tk.LEFT)
            if not can_add_filter(group):
                add_btn.configure(state='disabled')
            rm_btn = ttk.Button(actions, text="Remove group",
                                command=lambda i=g_idx: self._on_remove_group(i))
            rm_btn.pack(side=tk.RIGHT)
            if not can_remove_group(groups):
                rm_btn.configure(state='disabled')
            self._bind_wheel(actions)
        try:
            self._add_group_btn.configure(state=('normal' if can_add_group(groups) else 'disabled'))
            self._counter.configure(text=counter_text(groups))
        except tk.TclError:
            pass

    def _render_filter_row(self, box, g_idx, f_idx, f):
        row = ttk.Frame(box)
        row.pack(fill=tk.X, padx=6, pady=1)
        neg_var = tk.BooleanVar(value=bool(f.get('negated')))
        key_var = tk.StringVar(value=f.get('key', ''))
        value_var = tk.StringVar(value=f.get('value', ''))
        not_cb = ttk.Checkbutton(row, text="NOT", variable=neg_var)
        not_cb.pack(side=tk.LEFT)
        key_lbl = ttk.Label(row, text="Key")
        key_lbl.pack(side=tk.LEFT, padx=(6, 2))
        key_entry = ttk.Entry(row, textvariable=key_var, width=22)
        key_entry.pack(side=tk.LEFT)
        ttk.Label(row, text="=").pack(side=tk.LEFT, padx=4)
        value_lbl = ttk.Label(row, text="Value")
        value_lbl.pack(side=tk.LEFT, padx=(0, 2))
        value_entry = ttk.Entry(row, textvariable=value_var, width=22)
        value_entry.pack(side=tk.LEFT)
        rm = ttk.Button(row, text="\u2715", width=3,
                        command=lambda: self._on_remove_filter(g_idx, f_idx))
        rm.pack(side=tk.LEFT, padx=(6, 0))
        if self.tooltip_cls is not None:
            self.tooltip_cls(not_cb, TIP_NOT)
            self.tooltip_cls(key_entry, TIP_KEY)
            self.tooltip_cls(key_lbl, TIP_KEY)
            self.tooltip_cls(value_entry, TIP_VALUE)
            self.tooltip_cls(value_lbl, TIP_VALUE)
        for w in (row, not_cb, key_lbl, key_entry, value_lbl, value_entry, rm):
            self._bind_wheel(w)
        return (key_var, value_var, neg_var)
