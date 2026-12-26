"""Rule group capacity helpers (UI-free).

AWS Network Firewall fixes a stateful rule group's capacity when the group is
created; ``UpdateRuleGroup`` cannot change it, and each stateful rule uses one
unit. This module holds the pure logic behind the export capacity field and
the direct-deploy capacity handling: rule counting, the default value,
validation, recognizing a capacity-exceeded error, the related message text,
and deleting a rule group while waiting until AWS reports it gone.

No tkinter imports here; the dialogs in suricata_generator.py and
FileManager.deploy_to_aws call into these functions.
"""
from __future__ import annotations

import time
from typing import Callable, Iterable, Optional, Tuple

from src.core.constants import SuricataConstants

# Choices returned by FileManager._show_overwrite_confirmation_dialog.
CHOICE_CANCEL = None
CHOICE_UPDATE = "update"
CHOICE_RECREATE = "recreate"

# How long one sleep slice lasts while waiting for a delete, so the caller's
# on_wait callback (for example a progress window refresh) runs often.
_WAIT_SLICE_SECONDS = 0.1


def count_rules(rows: Iterable) -> int:
    """Return the number of rows AWS counts: not comment and not blank."""
    return len([r for r in rows
                if not getattr(r, 'is_comment', False)
                and not getattr(r, 'is_blank', False)])


def export_rule_count(rules, test_mode: bool, default_drop: bool) -> int:
    """Return the rule count of the rows as they will be exported.

    In test mode the rules are converted first (the conversion adds rules).
    If the conversion fails, the source rule count is returned; the export
    reports the conversion error separately.
    """
    if not test_mode:
        return count_rules(rules)
    try:
        from src.managers.test_mode_export import convert_for_test_mode
        result = convert_for_test_mode(rules, default_drop=default_drop)
    except Exception:
        return count_rules(rules)
    if getattr(result, 'error', None):
        return count_rules(rules)
    return count_rules(result.rules)


def default_capacity(rule_count: int) -> int:
    """Return the default capacity: the rule count plus the fixed buffer."""
    return rule_count + SuricataConstants.CAPACITY_BUFFER


def validate_capacity(text, rule_count: int) -> Tuple[Optional[int], Optional[str]]:
    """Validate the capacity typed by the user.

    Returns ``(value, None)`` when valid, or ``(None, message)`` when not.
    Surrounding spaces are ignored; only plain digits are accepted (no sign,
    decimals or thousands separators).
    """
    stripped = (text or '').strip()
    if not _is_plain_digits(stripped):
        return None, "Capacity must be a whole number."
    value = int(stripped)
    if value < rule_count:
        return None, ("The capacity must be at least the number of rules "
                      "({}). AWS counts one unit per rule.".format(rule_count))
    maximum = SuricataConstants.MAX_RULE_GROUP_CAPACITY
    if value > maximum:
        return None, ("Capacity can be at most {:,}, the maximum AWS allows "
                      "for one rule group.".format(maximum))
    return value, None


def _is_plain_digits(text: str) -> bool:
    """True when text is one or more ASCII digits 0-9 only."""
    return bool(text) and all('0' <= ch <= '9' for ch in text)


def is_capacity_exceeded_error(error_code, error_message) -> bool:
    """True when an AWS error says the rule group's capacity is exceeded."""
    return (error_code == 'InvalidRequestException'
            and 'capacity exceeded' in str(error_message or '').lower())


def _known_capacity(value) -> bool:
    """True when value is a real capacity number (an int, not bool)."""
    return isinstance(value, int) and not isinstance(value, bool)


def capacity_exceeded_message(name: str, existing_capacity, rule_count: int,
                              unused: bool = False) -> str:
    """Return the message shown when the rules don't fit the group's capacity.

    Args:
        name: Rule group name.
        existing_capacity: The group's capacity, or None when unknown.
        rule_count: Rules in this deployment.
        unused: True when the group is in no firewall policy; adds the hint
            to use the delete-and-recreate option (only when the capacity is
            known, because that option is offered only then).
    """
    if _known_capacity(existing_capacity):
        first = ("The rule group '{}' has a capacity of {}, but this "
                 "deployment has {} rules.".format(name, existing_capacity, rule_count))
    else:
        first = ("AWS rejected the deployment because the rules exceed the "
                 "rule group's capacity. This deployment has {} rules.".format(rule_count))
    message = (first + "\n\n"
               "A rule group's capacity cannot be changed after it is created. "
               "To deploy these rules, remove rules, or deploy to a new rule "
               "group name with a larger capacity.")
    if unused and _known_capacity(existing_capacity):
        message += ("\n\nOr deploy again and tick 'Delete the existing rule "
                    "group first' in the overwrite warning.")
    return message


def show_capacity_note(existing_capacity, entered_capacity) -> bool:
    """True only when the existing capacity is known and differs from the entered one."""
    return _known_capacity(existing_capacity) and existing_capacity != entered_capacity


def show_recreate_option(associations, existing_capacity, entered_capacity) -> bool:
    """True when the delete-and-recreate checkbox should be offered."""
    return associations == 0 and show_capacity_note(existing_capacity, entered_capacity)


def delete_and_wait(client, name: str, *, poll_seconds: float = 5,
                    timeout_seconds: float = 300,
                    on_wait: Optional[Callable[[], None]] = None,
                    sleep: Callable[[float], None] = time.sleep,
                    clock: Callable[[], float] = time.monotonic) -> None:
    """Delete a stateful rule group and wait until AWS reports it gone.

    A delete is not immediate: describe_rule_group keeps returning the group
    for a while after delete_rule_group succeeds. This polls until it raises
    ResourceNotFoundException.

    Raises:
        botocore ClientError: from the delete call (or a describe error other
            than not-found), unchanged.
        TimeoutError: when the group still exists after timeout_seconds.
    """
    client.delete_rule_group(RuleGroupName=name, Type='STATEFUL')
    not_found = client.exceptions.ResourceNotFoundException
    deadline = clock() + timeout_seconds
    while True:
        try:
            client.describe_rule_group(RuleGroupName=name, Type='STATEFUL')
        except not_found:
            return
        if clock() >= deadline:
            raise TimeoutError(
                "The rule group '{}' is still being deleted.".format(name))
        next_poll = min(clock() + poll_seconds, deadline)
        while True:
            if on_wait is not None:
                on_wait()
            remaining = next_poll - clock()
            if remaining <= 0:
                break
            sleep(min(_WAIT_SLICE_SECONDS, remaining))
