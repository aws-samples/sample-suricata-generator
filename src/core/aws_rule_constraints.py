"""AWS Network Firewall rule constraints shared across the app.

UI-free shared source of truth for the `reject` action protocol allowlist and
for the SYN-only-without-direction rule shape AWS rejects
(is_syn_only_without_direction, used by the rule validator and Test Flow).
Used by the main editor's save checks (suricata_generator.py, which re-exports
these names) and the Rule Analyzer (src/analysis/rule_analyzer.py). Kept in its
own module so the analyzer can import it without importing the GUI module.
"""

# Protocols on which the Suricata `reject` action is valid. This set mirrors
# AWS Network Firewall's own reject allowlist: the service accepts `reject` only
# on these header protocols and rejects every other protocol as unsupported.
REJECT_CAPABLE_PROTOCOLS = frozenset({
    'tcp', 'http', 'tls', 'smb', 'dcerpc', 'ssh', 'smtp',
})

# The same allowlist in a fixed display order, for user-facing messages.
REJECT_CAPABLE_PROTOCOLS_DISPLAY = (
    'tcp', 'http', 'tls', 'smb', 'dcerpc', 'ssh', 'smtp',
)


def reject_allowlist_text():
    """Return the allowlist as English prose: 'tcp, http, ..., ssh, and smtp'."""
    names = list(REJECT_CAPABLE_PROTOCOLS_DISPLAY)
    return ', '.join(names[:-1]) + ', and ' + names[-1]


def is_reject_allowed(action, protocol):
    """Return True if the given action/protocol combination is allowed.

    Only the `reject` action is restricted: it is allowed only on the AWS
    Network Firewall reject allowlist (see REJECT_CAPABLE_PROTOCOLS). All other
    actions are always allowed. The comparison is case-insensitive, and an
    unknown/empty protocol is treated as NOT reject-capable (reject blocked) to
    be safe.
    """
    action = (action or '').strip().lower()
    protocol = (protocol or '').strip().lower()
    if action == 'reject':
        return protocol in REJECT_CAPABLE_PROTOCOLS
    return True


# flow options that give a rule a direction. established, not_established
# and stateless do not.
_FLOW_DIRECTION_TOKENS = frozenset({'to_server', 'to_client', 'from_client', 'from_server'})


def _option_statements(rule):
    """Keyword statements of a rule as (keyword, value) pairs (quote-aware)."""
    from src.core.rule_options import split_option_statements
    pairs = []
    for statement in split_option_statements(getattr(rule, 'content', '') or ''):
        if ':' in statement:
            keyword, value = statement.split(':', 1)
        else:
            keyword, value = statement, ''
        pairs.append((keyword.strip().lower(), value.strip()))
    return pairs


def _is_syn_only_flags(value):
    """True if a flags value tests only the S flag (S, S+, S*, with a mask).

    ``flags:!S`` and any value with a second flag letter (SA, SF, ...) are
    not SYN-only.
    """
    test_part = value.split(',', 1)[0]
    if '!' in test_part:
        return False
    letters = {ch.upper() for ch in test_part if ch not in '+* \t'}
    return letters == {'S'}


def is_syn_only_without_direction(rule):
    """Return True for a SYN-only rule without a flow direction.

    AWS Network Firewall rejects such a rule group at CreateRuleGroup
    ("SYN-only to port(s) ... w/o direction specified"). The shape is:
    a ``flags`` value whose only flag letter is S (with or without the ``+``
    or ``*`` modifier and a mask), a destination port other than ``any``
    (single ports, ranges, lists, negations and port variables all count),
    and no ``to_server``, ``to_client``, ``from_client`` or ``from_server``
    in its ``flow`` option. It applies on every protocol and with ``<>``.

    ``rule`` is a parsed rule (SuricataRule). Never raises: a rule that
    can't be read returns False.
    """
    try:
        if rule is None or getattr(rule, 'is_comment', False) or getattr(rule, 'is_blank', False):
            return False
        dst_port = (getattr(rule, 'dst_port', '') or '').strip().lower()
        if not dst_port or dst_port == 'any':
            return False
        statements = _option_statements(rule)
        if not any(kw == 'flags' and _is_syn_only_flags(val) for kw, val in statements):
            return False
        for kw, val in statements:
            if kw != 'flow':
                continue
            tokens = {tok.strip().lower() for tok in val.split(',')}
            if tokens & _FLOW_DIRECTION_TOKENS:
                return False
        return True
    except Exception:
        return False
