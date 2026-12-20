"""
UI-free API layer for the Container Association Manager.

This module contains thin, testable wrappers over the boto3 calls the
Container Association Manager needs, plus pure request/diff builders. It has
no tkinter dependency: every function that talks to AWS takes an explicit
boto3 client, so it can be unit-tested with mocked clients.

Responsibilities:
- Network Firewall container-association CRUD + tagging wrappers.
- Pure request builders (build_create_request / build_update_request) and the
  edit diff (diff_association) used by the Review screen.
- ECS / EKS cluster listing and ECS attribute discovery.
- AWS RAM sharing (share / unshare) and shared-with detection + availability.

All wrappers pass the AWS response through (or a lightly normalized shape);
error handling and dialogs live in the UI layer (container_association_manager).
The pure builders never call AWS and never raise on empty/optional fields.

Verified AWS shapes (Network Firewall API Reference / Developer Guide):
- CreateContainerAssociation: ContainerAssociationName, Type (ECS|EKS),
  ContainerMonitoringConfigurations [{ClusterArn, AttributeFilters:[{Key,Value}]}],
  optional Description, optional Tags [{Key,Value}].
- UpdateContainerAssociation: ContainerAssociationArn, Type, UpdateToken,
  ContainerMonitoringConfigurations, optional Description.
- DescribeContainerAssociation returns the config plus Status and UpdateToken.
- DeleteContainerAssociation is async (Status -> DELETING) and is blocked while
  a rule group references the association.

Filter groups (botocore 1.45.0 and later): a monitoring configuration carries
EITHER AttributeFilters (plain list, all must match) OR AttributeFilterGroups
[{AttributeFilters: [{Key, Value, Negated?}]}] (a container matches when it
matches every filter of at least one group), never both. An update that omits
a configuration's groups clears them, so this module keeps a per-configuration
'mode' ('simple' | 'groups') and always writes back what it read. An older SDK
drops the groups when it parses a describe response; describe_with_raw() reads
the raw response body to detect that and mark the association as not safe to
edit (blocked_reason).
"""

import json as _json
import weakref as _weakref
from typing import Dict, List, Optional, Tuple


# ===========================================================================
# Network Firewall: container association CRUD + tags
# ===========================================================================

def list_container_associations(nfw_client) -> list:
    """List all container associations in the client's account/Region.

    Handles NextToken pagination transparently and normalizes each summary to
    a consistent shape. The AWS ListContainerAssociations response returns
    ContainerAssociationSummary objects with only `Arn` and `Name` (Type and
    Status are NOT in the list — they come from DescribeContainerAssociation).

    Args:
        nfw_client: A boto3 'network-firewall' client.

    Returns:
        List of dicts, each {'arn': str, 'name': str}.
    """
    associations = []
    next_token = None
    while True:
        kwargs = {}
        if next_token:
            kwargs['NextToken'] = next_token
        response = nfw_client.list_container_associations(**kwargs)
        for summary in response.get('ContainerAssociations', []):
            arn = summary.get('Arn', '')
            name = summary.get('Name') or (arn.split('/')[-1] if arn else '')
            associations.append({'arn': arn, 'name': name})
        next_token = response.get('NextToken')
        if not next_token:
            break
    return associations


def describe_container_association(nfw_client, arn: str) -> dict:
    """Describe a single container association (raw AWS response).

    The response is a FLAT object (not nested under 'ContainerAssociation'):
    ContainerAssociationArn, ContainerAssociationName, Type, Status,
    ContainerMonitoringConfigurations, Description, Tags, UpdateToken, ...

    Args:
        nfw_client: A boto3 'network-firewall' client.
        arn: The container association ARN.

    Returns:
        The full AWS response dict.
    """
    return nfw_client.describe_container_association(ContainerAssociationArn=arn)


def describe_container_association_normalized(nfw_client, arn: str) -> dict:
    """Describe an association and return a normalized, tool-friendly dict.

    Reads the flat DescribeContainerAssociation response and maps it to the
    keys the manager/edit form use.

    Args:
        nfw_client: A boto3 'network-firewall' client.
        arn: The container association ARN.

    Returns:
        {'arn', 'name', 'type', 'status', 'description', 'update_token',
         'monitoring': [{'cluster_arn', 'mode',
                         'filters': [{'key','value'}],
                         'groups': [{'filters': [{'key','value','negated'}]}]}],
         'tags': {k: v}}  (tags is populated only if present on the response).
        Each configuration's 'mode' is 'groups' when AWS returned a non-empty
        AttributeFilterGroups list, else 'simple'; only the list that matches
        the mode is filled. An empty groups list means "no filter" to AWS, so
        it is normalized to simple mode with no filters.
    """
    resp = nfw_client.describe_container_association(ContainerAssociationArn=arn)
    monitoring = [_normalize_monitoring_config(cfg)
                  for cfg in resp.get('ContainerMonitoringConfigurations', [])]
    tags = {t['Key']: t['Value'] for t in resp.get('Tags', [])}
    return {
        'arn': resp.get('ContainerAssociationArn', arn),
        'name': resp.get('ContainerAssociationName', ''),
        'type': resp.get('Type', ''),
        'status': resp.get('Status', ''),
        'description': resp.get('Description', '') or '',
        'update_token': resp.get('UpdateToken', ''),
        'monitoring': monitoring,
        'tags': tags,
    }


def _normalize_monitoring_config(cfg: dict) -> dict:
    """Map one ContainerMonitoringConfiguration (AWS shape) to the state shape."""
    groups_raw = cfg.get('AttributeFilterGroups') or []
    if groups_raw:
        groups = []
        for g in groups_raw:
            groups.append({'filters': [
                {'key': f.get('Key', ''), 'value': f.get('Value', ''),
                 'negated': bool(f.get('Negated', False))}
                for f in (g.get('AttributeFilters') or [])]})
        return {'cluster_arn': cfg.get('ClusterArn', ''), 'mode': 'groups',
                'filters': [], 'groups': groups}
    return {
        'cluster_arn': cfg.get('ClusterArn', ''),
        'mode': 'simple',
        'filters': [{'key': f.get('Key', ''), 'value': f.get('Value', '')}
                    for f in (cfg.get('AttributeFilters') or [])],
        'groups': [],
    }


# ---------------------------------------------------------------------------
# Raw-response check: is an existing association safe to edit?
#
# An SDK drops response fields its model does not know. On an SDK older than
# botocore 1.45.0 a group-based association therefore parses as "no filters",
# and saving it would send no groups, which makes AWS clear them. The raw body
# is read through botocore's documented 'before-parse' event, before parsing,
# so the Manager can see what AWS really returned.
# ---------------------------------------------------------------------------

_RAW_DESCRIBE_EVENT = 'before-parse.network-firewall.DescribeContainerAssociation'
_RAW_DESCRIBE_HANDLER_ID = 'suricata-generator-container-association-raw-describe'

# Holder for the most recent raw describe body. UI calls are sequential (one
# thread), so a single slot is enough; describe_with_raw clears it before each
# call.
_RAW_HOLDER = {}

# Clients whose event system already has the handler (weak, so clients are not
# kept alive). botocore also de-duplicates on unique_id.
_HOOKED_CLIENTS = _weakref.WeakSet()

# Fields of the configuration and filter shapes this version understands.
_KNOWN_CONFIG_FIELDS = frozenset(('ClusterArn', 'AttributeFilters', 'AttributeFilterGroups'))
_KNOWN_GROUP_FIELDS = frozenset(('AttributeFilters',))
_KNOWN_FILTER_FIELDS = frozenset(('Key', 'Value', 'Negated'))


def _capture_raw_describe_body(response_dict=None, **kwargs):
    """'before-parse' handler: keep a copy of the raw body. Never raises."""
    try:
        if isinstance(response_dict, dict):
            _RAW_HOLDER['body'] = response_dict.get('body')
    except Exception:
        pass


def _register_raw_hook(nfw_client) -> bool:
    """Register the raw-body handler once per client. Returns True on success."""
    try:
        if nfw_client in _HOOKED_CLIENTS:
            return True
    except TypeError:
        pass
    try:
        nfw_client.meta.events.register(
            _RAW_DESCRIBE_EVENT, _capture_raw_describe_body,
            unique_id=_RAW_DESCRIBE_HANDLER_ID)
    except Exception:
        return False
    try:
        _HOOKED_CLIENTS.add(nfw_client)
    except TypeError:
        pass
    return True


def _blocked_reason_groups() -> str:
    return ("This association uses filter groups. Update boto3 (botocore "
            f"{MIN_BOTOCORE_FILTER_GROUPS} or newer) to edit it.")


BLOCKED_REASON_UNKNOWN_FIELDS = (
    "This association uses settings this version of the program does not "
    "understand, so it cannot be edited here.")


def _blocked_reason_unverified() -> str:
    return ("This association could not be verified as safe to edit. Update "
            f"boto3 (botocore {MIN_BOTOCORE_FILTER_GROUPS} or newer).")


def _scan_filters(filters, path: str, unknown: list) -> None:
    """Record unknown fields of a raw filter list under 'path'."""
    if not isinstance(filters, list):
        unknown.append(path)
        return
    for f_idx, f in enumerate(filters):
        f_path = f"{path}[{f_idx}]"
        if not isinstance(f, dict):
            unknown.append(f_path)
            continue
        for k in sorted(f):
            if k not in _KNOWN_FILTER_FIELDS:
                unknown.append(f"{f_path}.{k}")


def analyze_raw_describe(raw: dict, sdk_has_groups: bool) -> dict:
    """Decide from a raw describe body whether the association is safe to edit.

    Only the monitoring configurations are inspected; top-level response keys
    (status, counts, tokens, ...) are ignored.

    Args:
        raw: The raw DescribeContainerAssociation body, parsed from JSON.
        sdk_has_groups: Whether the installed SDK knows filter groups.

    Returns:
        {'has_groups': bool, 'unknown_fields': [str], 'blocked_reason': str|None}
    """
    has_groups = False
    unknown = []
    configs = raw.get('ContainerMonitoringConfigurations') if isinstance(raw, dict) else None
    if configs is None:
        configs = []
    if not isinstance(configs, list):
        unknown.append('ContainerMonitoringConfigurations')
        configs = []
    for c_idx, cfg in enumerate(configs):
        c_path = f"ContainerMonitoringConfigurations[{c_idx}]"
        if not isinstance(cfg, dict):
            unknown.append(c_path)
            continue
        for k in sorted(cfg):
            if k not in _KNOWN_CONFIG_FIELDS:
                unknown.append(f"{c_path}.{k}")
        if 'AttributeFilters' in cfg:
            _scan_filters(cfg['AttributeFilters'], f"{c_path}.AttributeFilters", unknown)
        if 'AttributeFilterGroups' in cfg:
            has_groups = True
            groups = cfg['AttributeFilterGroups']
            g_base = f"{c_path}.AttributeFilterGroups"
            if not isinstance(groups, list):
                unknown.append(g_base)
                continue
            for g_idx, g in enumerate(groups):
                g_path = f"{g_base}[{g_idx}]"
                if not isinstance(g, dict):
                    unknown.append(g_path)
                    continue
                for k in sorted(g):
                    if k not in _KNOWN_GROUP_FIELDS:
                        unknown.append(f"{g_path}.{k}")
                if 'AttributeFilters' in g:
                    _scan_filters(g['AttributeFilters'], f"{g_path}.AttributeFilters", unknown)

    if has_groups and not sdk_has_groups:
        reason = _blocked_reason_groups()
    elif unknown:
        reason = BLOCKED_REASON_UNKNOWN_FIELDS
    else:
        reason = None
    return {'has_groups': has_groups, 'unknown_fields': unknown, 'blocked_reason': reason}


def _parse_raw_body(body) -> Optional[dict]:
    """Parse a captured raw body (bytes or str) as a JSON object, else None."""
    if body is None:
        return None
    try:
        if isinstance(body, (bytes, bytearray)):
            text = bytes(body).decode('utf-8')
        elif isinstance(body, str):
            text = body
        else:
            return None
        parsed = _json.loads(text)
    except Exception:
        return None
    return parsed if isinstance(parsed, dict) else None


def describe_with_raw(nfw_client, arn: str) -> dict:
    """Normalized describe plus the raw-response safety analysis.

    Returns the dict of describe_container_association_normalized() with four
    more keys: 'has_groups', 'unknown_fields', 'blocked_reason' and 'raw_ok'.
    'blocked_reason' is None when the association may be updated.

    When the raw body could not be read or parsed ('raw_ok' False): on an SDK
    without filter groups the association is blocked (fail closed); on a
    current SDK the parsed response is complete for everything this version
    knows, so it is used instead and the association is not blocked.

    AWS errors from the describe call propagate to the caller unchanged.
    """
    sdk_has_groups = supports_filter_groups(nfw_client)
    _register_raw_hook(nfw_client)
    _RAW_HOLDER.clear()
    result = describe_container_association_normalized(nfw_client, arn)
    raw = _parse_raw_body(_RAW_HOLDER.pop('body', None))
    _RAW_HOLDER.clear()
    if raw is not None:
        analysis = analyze_raw_describe(raw, sdk_has_groups)
    elif sdk_has_groups:
        analysis = {
            'has_groups': any(m.get('mode') == 'groups' for m in result.get('monitoring', [])),
            'unknown_fields': [], 'blocked_reason': None}
    else:
        analysis = {'has_groups': False, 'unknown_fields': [],
                    'blocked_reason': _blocked_reason_unverified()}
    result.update(analysis)
    result['raw_ok'] = raw is not None
    return result


def create_container_association(nfw_client, params: dict) -> dict:
    """Create a container association.

    Args:
        nfw_client: A boto3 'network-firewall' client.
        params: Request params from build_create_request().

    Returns:
        The AWS response dict (includes 'ContainerAssociationArn' and 'Status').
    """
    return nfw_client.create_container_association(**params)


def update_container_association(nfw_client, params: dict) -> dict:
    """Update a container association.

    Args:
        nfw_client: A boto3 'network-firewall' client.
        params: Request params from build_update_request() (includes UpdateToken).

    Returns:
        The AWS response dict.
    """
    return nfw_client.update_container_association(**params)


def delete_container_association(nfw_client, arn: str) -> dict:
    """Delete a container association (asynchronous; transitions to DELETING).

    AWS rejects the call while a rule group still references the association;
    the caller surfaces that error verbatim.

    Args:
        nfw_client: A boto3 'network-firewall' client.
        arn: The container association ARN.

    Returns:
        The AWS response dict.
    """
    return nfw_client.delete_container_association(ContainerAssociationArn=arn)


def list_tags(nfw_client, arn: str) -> dict:
    """Return the association's tags as a {key: value} dict.

    Args:
        nfw_client: A boto3 'network-firewall' client.
        arn: The container association ARN.

    Returns:
        Dict mapping tag keys to values ({} when there are none).
    """
    response = nfw_client.list_tags_for_resource(ResourceArn=arn)
    return {t['Key']: t['Value'] for t in response.get('Tags', [])}


def tag_resource(nfw_client, arn: str, tags: dict) -> None:
    """Add or overwrite tags on the association.

    TagResource overwrites the value of an existing key, so this covers both
    "add tag" and "change tag value".

    Args:
        nfw_client: A boto3 'network-firewall' client.
        arn: The container association ARN.
        tags: {key: value} pairs to apply. No-op when empty.
    """
    if not tags:
        return
    nfw_client.tag_resource(
        ResourceArn=arn,
        Tags=[{'Key': k, 'Value': v} for k, v in tags.items()],
    )


def untag_resource(nfw_client, arn: str, keys: list) -> None:
    """Remove tags (by key) from the association.

    Args:
        nfw_client: A boto3 'network-firewall' client.
        arn: The container association ARN.
        keys: Tag keys to remove. No-op when empty.
    """
    if not keys:
        return
    nfw_client.untag_resource(ResourceArn=arn, TagKeys=list(keys))


# ===========================================================================
# Pure request / diff builders (no AWS calls)
# ===========================================================================

def _build_monitoring_configurations(monitoring: list) -> list:
    """Build the ContainerMonitoringConfigurations list from state.

    Each config becomes {'ClusterArn': ...} plus its filters in the form that
    matches the configuration's 'mode' (missing means 'simple'):
    - simple: {'AttributeFilters': [{'Key', 'Value'}, ...]} only when it has
      filters. Empty filter lists omit the key entirely (correct for ECS
      Fargate / no-filter configs).
    - groups: {'AttributeFilterGroups': [{'AttributeFilters': [{'Key',
      'Value'} plus 'Negated': True only where negated]}]} only when it has
      groups, in the order held in the state.
    Never both keys for one configuration. The list that does not match the
    mode is ignored.
    """
    configs = []
    for c in monitoring or []:
        entry = {'ClusterArn': c['cluster_arn']}
        if c.get('mode') == 'groups':
            groups = c.get('groups') or []
            if groups:
                entry['AttributeFilterGroups'] = [
                    {'AttributeFilters': [_group_filter_request(f)
                                          for f in (g.get('filters') or [])]}
                    for g in groups
                ]
        else:
            filters = c.get('filters') or []
            if filters:
                entry['AttributeFilters'] = [
                    {'Key': f['key'], 'Value': f['value']} for f in filters
                ]
        configs.append(entry)
    return configs


def _group_filter_request(f: dict) -> dict:
    """One filter of a group in request form; 'Negated' only when true.

    'Negated': False is omitted because AWS treats it the same as no flag.
    """
    item = {'Key': f['key'], 'Value': f['value']}
    if f.get('negated'):
        item['Negated'] = True
    return item


def build_create_request(state: dict) -> dict:
    """Build CreateContainerAssociation params from the in-memory add state.

    Omits AttributeFilters for configs with no filters, and omits Description
    and Tags when they are empty. Never calls AWS.

    Args:
        state: The add/edit state dict (see design Data Models). Requires
               'name', 'type', and 'monitoring'; optional 'description', 'tags'.

    Returns:
        Params dict suitable for create_container_association().
    """
    params = {
        'ContainerAssociationName': state['name'],
        'Type': state['type'],
        'ContainerMonitoringConfigurations': _build_monitoring_configurations(
            state.get('monitoring', [])
        ),
    }
    description = (state.get('description') or '').strip()
    if description:
        params['Description'] = description
    tags = state.get('tags') or {}
    if tags:
        params['Tags'] = [{'Key': k, 'Value': v} for k, v in tags.items()]
    return params


def build_update_request(state: dict, update_token: str) -> dict:
    """Build UpdateContainerAssociation params from the edit state.

    Type and name are immutable, so they are not changed here; the ARN and the
    UpdateToken (for optimistic concurrency) identify the target. Description is
    always included so it can be cleared (empty string) or set. Tags are applied
    separately via tag_resource/untag_resource, not through this call.

    Args:
        state: The edit state dict; requires 'arn', 'type', 'monitoring';
               optional 'description'.
        update_token: The UpdateToken captured from the describe response.

    Returns:
        Params dict suitable for update_container_association().

    Raises:
        ValueError: when the state carries a 'blocked_reason' (the association
            could not be verified as safe to update, for example because the
            SDK cannot read its filter groups). This is a line of defense
            behind the disabled Edit action.
    """
    blocked = state.get('blocked_reason')
    if blocked:
        raise ValueError(blocked)
    return {
        'ContainerAssociationArn': state['arn'],
        'Type': state['type'],
        'UpdateToken': update_token,
        'ContainerMonitoringConfigurations': _build_monitoring_configurations(
            state.get('monitoring', [])
        ),
        'Description': (state.get('description') or '').strip(),
    }


def _monitoring_as_map(monitoring: list) -> dict:
    """Index monitoring configs by cluster ARN, with filters as a {key: value} map.

    Note: this collapses multiple configs that share a cluster ARN and is only
    safe when each cluster appears once. The diff uses _config_signatures()
    instead so that multiple configurations on the same cluster (the AZ-OR
    pattern) are compared correctly.
    """
    result = {}
    for c in monitoring or []:
        filters = {f['key']: f['value'] for f in (c.get('filters') or [])}
        result[c['cluster_arn']] = filters
    return result


def _config_signature(cfg: dict) -> str:
    """Return a stable, human-readable signature for one monitoring configuration.

    Combines the cluster ARN with its (order-independent) set of key=value
    filters, so two configurations are 'the same' only when they target the
    same cluster AND carry the same filters. This lets the diff treat multiple
    configurations on the same cluster (each with different filters) as distinct
    units instead of collapsing them by cluster ARN.
    """
    cluster = cfg.get('cluster_arn', '')
    if cfg.get('mode') == 'groups':
        groups = sorted(_group_signature(g) for g in (cfg.get('groups') or []))
        if not groups:
            return cluster + " || (no filters)"
        return cluster + " || " + " OR ".join(f"({g})" for g in groups)
    filters = sorted(f"{f.get('key','')}={f.get('value','')}"
                     for f in (cfg.get('filters') or []))
    return cluster + " || " + ", ".join(filters) if filters else cluster + " || (no filters)"


def _filter_text(f: dict) -> str:
    """Render one group filter as 'key=value' or 'NOT key=value'."""
    text = f"{f.get('key', '')}={f.get('value', '')}"
    return ("NOT " + text) if f.get('negated') else text


def _group_signature(group: dict) -> str:
    """Order-independent text of one group: its filters sorted, joined by AND."""
    filters = sorted((group.get('filters') or []),
                     key=lambda f: (f.get('key', ''), f.get('value', ''), bool(f.get('negated'))))
    return " AND ".join(_filter_text(f) for f in filters)


def format_group(group: dict) -> str:
    """Render one group in the user's order: 'a=b AND NOT c=d'."""
    filters = group.get('filters') or []
    if not filters:
        return "(no filters)"
    return " AND ".join(_filter_text(f) for f in filters)


def groups_summary_text(cluster: str, groups: list) -> str:
    """Collapsed-card summary for groups mode: 'cluster: 2 groups (3 filters, 1 negated)'."""
    groups = groups or []
    n_groups = len(groups)
    n_filters = sum(len(g.get('filters') or []) for g in groups)
    n_neg = sum(1 for g in groups for f in (g.get('filters') or []) if f.get('negated'))
    g_word = "group" if n_groups == 1 else "groups"
    f_word = "filter" if n_filters == 1 else "filters"
    return f"{cluster}: {n_groups} {g_word} ({n_filters} {f_word}, {n_neg} negated)"


def _config_signatures(monitoring: list) -> list:
    """Return the list of (signature, cfg) pairs for a monitoring list."""
    return [(_config_signature(c), c) for c in (monitoring or [])]


def _sig_cluster(sig: str) -> str:
    """The cluster ARN part of a configuration signature."""
    return sig.partition(" || ")[0]


def _cfg_mode(cfg: dict) -> str:
    """A configuration's mode; a missing mode means 'simple'."""
    return 'groups' if cfg.get('mode') == 'groups' else 'simple'


def _positions_of(groups: list, keys: list, wanted) -> list:
    """(1-based index, group) for the groups whose signature is in the multiset 'wanted'."""
    remaining = dict(wanted)
    out = []
    for i, (g, k) in enumerate(zip(groups, keys), start=1):
        if remaining.get(k, 0) > 0:
            out.append((i, g))
            remaining[k] -= 1
    return out


def _group_change_lines(index: int, old_group: dict, new_group: dict) -> list:
    """Filter-level lines for one changed group (added, removed, NOT flag changed)."""
    from collections import Counter
    old_f = Counter(_filter_text(f) for f in (old_group.get('filters') or []))
    new_f = Counter(_filter_text(f) for f in (new_group.get('filters') or []))
    removed = old_f - new_f
    added = new_f - old_f
    lines = []
    for text in sorted(removed.elements()):
        flipped = text[4:] if text.startswith("NOT ") else "NOT " + text
        if added[flipped] > 0:
            added[flipped] -= 1
            lines.append(f"~ Group {index}: {text} changed to {flipped}")
        else:
            lines.append(f"~ Group {index}: {text} removed")
    for text in sorted(added.elements()):
        lines.append(f"~ Group {index}: {text} added")
    return lines


def _config_change_details(old_cfg: dict, new_cfg: dict) -> list:
    """Detail lines for one changed configuration where either side uses groups."""
    from collections import Counter
    lines = []
    old_mode, new_mode = _cfg_mode(old_cfg), _cfg_mode(new_cfg)
    old_groups = old_cfg.get('groups') or []
    new_groups = new_cfg.get('groups') or []
    if old_mode != new_mode:
        lines.append(f"Mode: {old_mode} \u2192 {new_mode}")
        if old_mode == 'simple':
            old_filters = old_cfg.get('filters') or []
            if old_filters:
                lines.append("\u2212 Filters: " + " AND ".join(
                    f"{f.get('key', '')}={f.get('value', '')}" for f in old_filters))
        else:
            for i, g in enumerate(old_groups, start=1):
                lines.append(f"\u2212 Group {i}: {format_group(g)}")
        if new_mode == 'simple':
            new_filters = new_cfg.get('filters') or []
            if new_filters:
                lines.append("+ Filters: " + " AND ".join(
                    f"{f.get('key', '')}={f.get('value', '')}" for f in new_filters))
        else:
            for i, g in enumerate(new_groups, start=1):
                lines.append(f"+ Group {i}: {format_group(g)}")
        return lines

    old_keys = [_group_signature(g) for g in old_groups]
    new_keys = [_group_signature(g) for g in new_groups]
    removed = _positions_of(old_groups, old_keys, Counter(old_keys) - Counter(new_keys))
    added = _positions_of(new_groups, new_keys, Counter(new_keys) - Counter(old_keys))
    if len(removed) == 1 and len(added) == 1:
        lines.extend(_group_change_lines(added[0][0], removed[0][1], added[0][1]))
    else:
        for i, g in removed:
            lines.append(f"\u2212 Group {i}: {format_group(g)}")
        for i, g in added:
            lines.append(f"+ Group {i}: {format_group(g)}")
    return lines


def diff_association(loaded: dict, edited: dict) -> dict:
    """Compute a human-readable diff between the loaded and edited state.

    Used by the edit Review screen to show precisely what Deploy will change.
    Pure; never calls AWS.

    Args:
        loaded: Snapshot of the association as loaded (keys: description,
                monitoring, tags, share).
        edited: The current edited state (same keys).

    Returns:
        Dict describing changes:
          {
            'description': None | (old, new),
            'configs_added': [signature, ...],    # whole configurations added
            'configs_removed': [signature, ...],  # whole configurations removed
            'tags_added': [(k, v)], 'tags_removed': [k],
            'tags_changed': [(k, old, new)],
            'share': None | (old_desc, new_desc),
          }
        A configuration signature is 'cluster-arn || key=value, key=value' (or
        '... || (no filters)'); in groups mode it is
        'cluster-arn || (a=1 AND NOT b=2) OR (c=3)'. Editing a simple
        configuration's filters shows as one configuration removed and one
        added. When either side uses groups and exactly one configuration on
        the cluster was removed and one added, the pair is reported instead
        under 'configs_changed': [{'cluster_arn', 'old', 'new',
        'details': [line, ...]}] (mode change, groups added or removed, a
        filter added, removed or its NOT flag changed). Only changed sections are
        populated; unchanged fields are omitted so the caller renders only what
        differs.
    """
    diff = {}

    # Description
    old_desc = (loaded.get('description') or '').strip()
    new_desc = (edited.get('description') or '').strip()
    if old_desc != new_desc:
        diff['description'] = (old_desc, new_desc)

    # Monitoring configurations, compared as whole units (cluster + its filter
    # set). This correctly represents multiple configurations on the SAME
    # cluster with different filters (the AZ-OR pattern): adding "cluster/X with
    # AZ=2b" alongside an existing "cluster/X with AZ=2a" shows as an ADDED
    # configuration, not a filter change. Compared as multisets so duplicates
    # are handled.
    from collections import Counter
    old_pairs = _config_signatures(loaded.get('monitoring', []))
    old_sigs = Counter(sig for sig, _ in old_pairs)
    new_pairs = _config_signatures(edited.get('monitoring', []))
    new_sigs = Counter(sig for sig, _ in new_pairs)

    added_list = sorted((new_sigs - old_sigs).elements())
    removed_list = sorted((old_sigs - new_sigs).elements())

    # A configuration that uses groups (before or after) is reported as one
    # change with group-level detail, when the pairing is unambiguous: exactly
    # one removed and one added configuration on the same cluster. Otherwise
    # it falls back to "removed" plus "added".
    old_by_sig = {sig: c for sig, c in old_pairs}
    new_by_sig = {sig: c for sig, c in new_pairs}
    changed = []
    for cluster in sorted({_sig_cluster(s) for s in added_list + removed_list}):
        rem = [s for s in removed_list if _sig_cluster(s) == cluster]
        add = [s for s in added_list if _sig_cluster(s) == cluster]
        if len(rem) != 1 or len(add) != 1:
            continue
        old_cfg, new_cfg = old_by_sig[rem[0]], new_by_sig[add[0]]
        if 'groups' not in (_cfg_mode(old_cfg), _cfg_mode(new_cfg)):
            continue
        changed.append({'cluster_arn': cluster, 'old': rem[0], 'new': add[0],
                        'details': _config_change_details(old_cfg, new_cfg)})
        removed_list.remove(rem[0])
        added_list.remove(add[0])

    if added_list:
        diff['configs_added'] = added_list
    if removed_list:
        diff['configs_removed'] = removed_list
    if changed:
        diff['configs_changed'] = changed

    # Tags
    old_tags = loaded.get('tags') or {}
    new_tags = edited.get('tags') or {}
    t_added = [(k, new_tags[k]) for k in new_tags if k not in old_tags]
    t_removed = [k for k in old_tags if k not in new_tags]
    t_changed = [(k, old_tags[k], new_tags[k])
                 for k in new_tags if k in old_tags and old_tags[k] != new_tags[k]]
    if t_added:
        diff['tags_added'] = sorted(t_added)
    if t_removed:
        diff['tags_removed'] = sorted(t_removed)
    if t_changed:
        diff['tags_changed'] = sorted(t_changed)

    # Sharing
    old_share = _describe_share(loaded.get('share'))
    new_share = _describe_share(edited.get('share'))
    if old_share != new_share:
        diff['share'] = (old_share, new_share)

    return diff


def _describe_share(share: Optional[dict]) -> str:
    """Render a share state ({'enabled': bool, 'account_id': str}) as text."""
    if not share or not share.get('enabled'):
        return 'not shared'
    account = share.get('account_id') or '(unspecified)'
    return f'share with {account}'


# ===========================================================================
# ECS / EKS cluster listing and ECS attribute discovery
# ===========================================================================

def list_ecs_clusters(ecs_client) -> list:
    """List ECS clusters (name + ARN) in the client's Region.

    ecs:ListClusters returns cluster ARNs; the name is derived from the ARN.
    Handles NextToken pagination.

    Args:
        ecs_client: A boto3 'ecs' client.

    Returns:
        List of {'name': str, 'arn': str} dicts.
    """
    clusters = []
    next_token = None
    while True:
        kwargs = {}
        if next_token:
            kwargs['nextToken'] = next_token
        response = ecs_client.list_clusters(**kwargs)
        for arn in response.get('clusterArns', []):
            clusters.append({'name': arn.split('/')[-1], 'arn': arn})
        next_token = response.get('nextToken')
        if not next_token:
            break
    # Sort by name (case-insensitive) so the picker is easy to scan.
    clusters.sort(key=lambda c: c['name'].lower())
    return clusters


def discover_ecs_attributes(ecs_client, cluster_arn: str) -> list:
    """Discover container-instance attributes present on an ECS cluster.

    Lists the cluster's container instances then describes them, collecting the
    distinct attribute key/value pairs from attributes[]. Returns an empty list
    when the cluster has no container instances (e.g., scaled to zero) so the UI
    can fall back to free-form entry.

    Args:
        ecs_client: A boto3 'ecs' client.
        cluster_arn: The ECS cluster ARN.

    Returns:
        List of {'key': str, 'value': str} dicts, de-duplicated, sorted by key.
    """
    # Collect container-instance ARNs (paginated).
    instance_arns = []
    next_token = None
    while True:
        kwargs = {'cluster': cluster_arn}
        if next_token:
            kwargs['nextToken'] = next_token
        response = ecs_client.list_container_instances(**kwargs)
        instance_arns.extend(response.get('containerInstanceArns', []))
        next_token = response.get('nextToken')
        if not next_token:
            break

    if not instance_arns:
        return []

    # Describe in batches of 100 (AWS limit) and collect distinct attributes.
    seen = set()
    attributes = []
    for i in range(0, len(instance_arns), 100):
        batch = instance_arns[i:i + 100]
        response = ecs_client.describe_container_instances(
            cluster=cluster_arn, containerInstances=batch
        )
        for instance in response.get('containerInstances', []):
            for attr in instance.get('attributes', []):
                key = attr.get('name')
                value = attr.get('value', '')
                if not key:
                    continue
                # Only VALUED attributes are usable as container-association
                # filters: the AWS ContainerAttribute model requires a non-empty
                # Value (pattern \\S+). Capability flags (e.g.
                # com.amazonaws.ecs.capability.*) are presence-only with no
                # value and can never be a valid filter, so we drop them here
                # rather than presenting unusable choices.
                if not value or not value.strip():
                    continue
                dedup_key = (key, value)
                if dedup_key in seen:
                    continue
                seen.add(dedup_key)
                attributes.append({'key': key, 'value': value})

    attributes.sort(key=lambda a: (a['key'], a['value']))
    return attributes


def list_eks_clusters(eks_client) -> list:
    """List EKS cluster names in the client's Region.

    eks:ListClusters returns names only (not ARNs); resolve_eks_cluster_arn()
    obtains the ARN for a chosen cluster. Handles nextToken pagination.

    Args:
        eks_client: A boto3 'eks' client.

    Returns:
        List of cluster name strings.
    """
    names = []
    next_token = None
    while True:
        kwargs = {}
        if next_token:
            kwargs['nextToken'] = next_token
        response = eks_client.list_clusters(**kwargs)
        names.extend(response.get('clusters', []))
        next_token = response.get('nextToken')
        if not next_token:
            break
    # Sort by name (case-insensitive) so the picker is easy to scan.
    names.sort(key=str.lower)
    return names


def resolve_eks_cluster_arn(eks_client, name: str) -> str:
    """Resolve an EKS cluster name to its ARN via eks:DescribeCluster.

    Args:
        eks_client: A boto3 'eks' client.
        name: The EKS cluster name.

    Returns:
        The cluster ARN string.
    """
    response = eks_client.describe_cluster(name=name)
    return response['cluster']['arn']


# ===========================================================================
# AWS RAM: sharing / unsharing and shared-with detection
# ===========================================================================

# Name used for the resource share this tool creates/manages, so it can be
# located again for subsequent associate/disassociate operations.
TOOL_RESOURCE_SHARE_NAME = 'SuricataGenerator-ContainerAssociations'


def _find_tool_resource_share(ram_client) -> Optional[dict]:
    """Return the tool-managed resource share (owned by SELF), or None."""
    next_token = None
    while True:
        kwargs = {
            'resourceOwner': 'SELF',
            'name': TOOL_RESOURCE_SHARE_NAME,
        }
        if next_token:
            kwargs['nextToken'] = next_token
        response = ram_client.get_resource_shares(**kwargs)
        shares = response.get('resourceShares', [])
        # Prefer an ACTIVE share if several match the name.
        active = [s for s in shares if s.get('status') == 'ACTIVE']
        if active:
            return active[0]
        if shares:
            return shares[0]
        next_token = response.get('nextToken')
        if not next_token:
            return None


def create_or_associate_share(ram_client, assoc_arn: str, account_id: str) -> dict:
    """Share a container association with a single account via AWS RAM.

    Reuses the tool-managed resource share if it exists (associating the
    association ARN and the target account to it); otherwise creates a new
    resource share named TOOL_RESOURCE_SHARE_NAME with the association and
    principal.

    Args:
        ram_client: A boto3 'ram' client.
        assoc_arn: The container association ARN to share.
        account_id: The 12-digit consumer account ID.

    Returns:
        The AWS response dict from the create or associate call.
    """
    existing = _find_tool_resource_share(ram_client)
    if existing:
        return ram_client.associate_resource_share(
            resourceShareArn=existing['resourceShareArn'],
            resourceArns=[assoc_arn],
            principals=[account_id],
        )
    return ram_client.create_resource_share(
        name=TOOL_RESOURCE_SHARE_NAME,
        resourceArns=[assoc_arn],
        principals=[account_id],
        allowExternalPrincipals=True,
    )


def disassociate_share(ram_client, assoc_arn: str, account_id: str) -> None:
    """Remove a container association's share to an account (tool-managed share).

    Disassociates the association ARN and/or the principal from the tool-managed
    resource share. No-op when the tool-managed share does not exist.

    Args:
        ram_client: A boto3 'ram' client.
        assoc_arn: The container association ARN to unshare.
        account_id: The consumer account ID to remove.
    """
    existing = _find_tool_resource_share(ram_client)
    if not existing:
        return
    ram_client.disassociate_resource_share(
        resourceShareArn=existing['resourceShareArn'],
        resourceArns=[assoc_arn],
        principals=[account_id],
    )


def disassociate_resource_from_shares(ram_client, assoc_arn: str) -> bool:
    """Remove an association resource from the tool-managed RAM share entirely.

    Used when the association is being deleted: detaching the resource from the
    share (by resource ARN, for all principals) prevents an orphaned/leaked
    resource-share association lingering in RAM after the association is gone.

    Args:
        ram_client: A boto3 'ram' client.
        assoc_arn: The container association ARN to detach from the share.

    Returns:
        True if a disassociation call was made, False if there was nothing to do
        (e.g., no tool-managed share exists). Raises on an actual RAM API error
        so the caller can report it.
    """
    existing = _find_tool_resource_share(ram_client)
    if not existing:
        return False
    ram_client.disassociate_resource_share(
        resourceShareArn=existing['resourceShareArn'],
        resourceArns=[assoc_arn],
    )
    return True


def get_shared_with(ram_client, assoc_arns: list) -> dict:
    """Map each association ARN to the principal(s) it is shared with.

    Walks the caller's owned RAM resource-share associations (resource side for
    the association ARNs, principal side for the consumer principals) and groups
    principals by association ARN. Returns only ARNs that are actually shared.

    Args:
        ram_client: A boto3 'ram' client.
        assoc_arns: The association ARNs to report on.

    Returns:
        Dict {assoc_arn: [principal, ...]} for shared associations. ARNs that
        are not shared are omitted (caller renders "Not shared").
    """
    arn_set = set(assoc_arns or [])
    if not arn_set:
        return {}

    # Map resource association ARN -> resourceShareArn (for the associations we care about).
    share_to_arns = {}   # resourceShareArn -> set(assoc_arn)
    next_token = None
    while True:
        kwargs = {
            'associationType': 'RESOURCE',
        }
        if next_token:
            kwargs['nextToken'] = next_token
        response = ram_client.get_resource_share_associations(**kwargs)
        for assoc in response.get('resourceShareAssociations', []):
            resource_arn = assoc.get('associatedEntity')
            share_arn = assoc.get('resourceShareArn')
            if resource_arn in arn_set and assoc.get('status') != 'DISASSOCIATED':
                share_to_arns.setdefault(share_arn, set()).add(resource_arn)
        next_token = response.get('nextToken')
        if not next_token:
            break

    if not share_to_arns:
        return {}

    # For each relevant share, collect its principal associations.
    result = {}
    next_token = None
    while True:
        kwargs = {
            'associationType': 'PRINCIPAL',
        }
        if next_token:
            kwargs['nextToken'] = next_token
        response = ram_client.get_resource_share_associations(**kwargs)
        for assoc in response.get('resourceShareAssociations', []):
            share_arn = assoc.get('resourceShareArn')
            principal = assoc.get('associatedEntity')
            if share_arn in share_to_arns and assoc.get('status') != 'DISASSOCIATED':
                for resource_arn in share_to_arns[share_arn]:
                    result.setdefault(resource_arn, [])
                    if principal not in result[resource_arn]:
                        result[resource_arn].append(principal)
        next_token = response.get('nextToken')
        if not next_token:
            break

    return result


def supports_container_associations(nfw_client) -> bool:
    """Return True if the boto3 network-firewall client exposes the container-
    association operations.

    Container associations were added to the AWS SDK in the botocore 1.43.x
    series. An older-but-installed boto3 has the client but not these methods,
    so `HAS_BOTO3` being True is not sufficient. Callers use this to show a
    clear "update boto3" message instead of a raw AttributeError.

    Args:
        nfw_client: A boto3 'network-firewall' client.

    Returns:
        True when list_container_associations is available on the client.
    """
    return hasattr(nfw_client, 'list_container_associations')


# Minimum botocore version that introduced the container-association APIs
# (used only for user-facing guidance messages).
MIN_BOTOCORE_VERSION = "1.43.62"

# Minimum botocore / boto3 versions whose Network Firewall model includes
# container-association filter groups (AttributeFilterGroups). boto3 1.45.0
# requires botocore 1.45.0 or newer. Used for user-facing guidance only; the
# run-time decision is supports_filter_groups().
MIN_BOTOCORE_FILTER_GROUPS = "1.45.0"
MIN_BOTO3_FILTER_GROUPS = "1.45.0"


def supports_filter_groups(nfw_client) -> bool:
    """Return True if the client's service model knows filter groups.

    Inspects the 'ContainerMonitoringConfiguration' shape of the client's
    service model for an 'AttributeFilterGroups' member. Returns False on any
    error (an old SDK, a mocked client, a missing attribute); never raises.

    Args:
        nfw_client: A boto3 'network-firewall' client.

    Returns:
        True when the installed SDK can read and write filter groups.
    """
    try:
        shape = nfw_client.meta.service_model.shape_for('ContainerMonitoringConfiguration')
        members = shape.members
        return isinstance(members, dict) and 'AttributeFilterGroups' in members
    except Exception:
        return False


def ram_read_available(ram_client) -> bool:
    """Return True if the caller can read RAM resource-share associations.

    A lightweight probe used to drive the all-or-nothing greying of the
    "Shared with" column and share controls. Returns False on any AccessDenied
    or other error rather than raising.

    Args:
        ram_client: A boto3 'ram' client.

    Returns:
        True when a resource-share associations read succeeds, else False.
    """
    try:
        # Note: get_resource_share_associations does NOT accept resourceOwner
        # (that parameter belongs to get_resource_shares / list_resources).
        ram_client.get_resource_share_associations(
            associationType='RESOURCE', maxResults=1
        )
        return True
    except Exception:
        return False


# ===========================================================================
# Pre-flight validation (pure; no AWS calls) — Requirement 7a
# ===========================================================================

import re as _re
from src.core.constants import looks_like_cluster_arn, arn_region, arn_account

# Association name: ^[a-zA-Z0-9-]+$, length 1..128 (verified AWS constraint).
_NAME_RE = _re.compile(r'^[a-zA-Z0-9-]+$')

# AWS account id: exactly 12 digits.
_ACCOUNT_RE = _re.compile(r'^\d{12}$')

NAME_MAX = 128
DESCRIPTION_MAX = 512
MAX_MONITORING_CONFIGS = 5
MAX_FILTER_GROUPS = 10          # filter groups per monitoring configuration
MAX_FILTERS_PER_GROUP = 10      # filters per filter group (minimum 1)
MAX_WILDCARDS = 10              # unescaped '*' per filter value
TAG_KEY_MAX = 128
TAG_VALUE_MAX = 256

# Allowed characters for group filter keys and values (observed AWS behavior:
# values with spaces, '$', '=' or ',' are rejected; keys do not allow '*').
_FILTER_KEY_RE = _re.compile(r'^[A-Za-z0-9_./-]+$')
_FILTER_VALUE_RE = _re.compile(r'^[A-Za-z0-9_./:*\\-]+$')


def _escape_scan(value: str) -> Tuple[int, bool]:
    """Scan a filter value: (unescaped '*' count, ends with a lone backslash)."""
    count = 0
    i = 0
    n = len(value)
    while i < n:
        ch = value[i]
        if ch == '\\':
            if i + 1 >= n:
                return count, True
            i += 2
            continue
        if ch == '*':
            count += 1
        i += 1
    return count, False


def count_unescaped_wildcards(value: str) -> int:
    """Number of '*' in a value that are not escaped as '\\*'."""
    return _escape_scan(value or '')[0]


def validate_filter_key(key: str) -> Optional[str]:
    """Return an error for a filter-group key, or None when its syntax is allowed.

    A key whose syntax is allowed may still match nothing (a misspelled key is
    not an AWS error), so None does not mean the key exists on the cluster.
    """
    if not key:
        return "the key is empty."
    if any(ch.isspace() for ch in key):
        return "the key contains a space."
    if '*' in key:
        return "the key may not contain * (wildcards are only allowed in values)."
    if not _FILTER_KEY_RE.match(key):
        return "the key may contain only letters, digits, -, _, . and /."
    return None


def validate_filter_value(value: str) -> Optional[str]:
    """Return an error for a filter-group value, or None when its syntax is allowed."""
    if not value:
        return "the value is empty."
    if any(ch.isspace() for ch in value):
        return "the value contains a space."
    if not _FILTER_VALUE_RE.match(value):
        return "the value may contain only letters, digits, -, _, ., /, :, * and \\."
    count, trailing = _escape_scan(value)
    if trailing:
        return "the value ends with a single backslash, which AWS rejects."
    if count > MAX_WILDCARDS:
        return (f"the value has more than {MAX_WILDCARDS} unescaped * characters "
                f"({count}).")
    return None


def simple_filters_to_groups(filters: list) -> list:
    """Simple-mode filters become Group 1 (not negated). No filters -> one empty group."""
    return [{'filters': [{'key': f.get('key', ''), 'value': f.get('value', ''),
                          'negated': False} for f in (filters or [])]}]


def groups_to_simple_filters(groups: list) -> list:
    """The filters of the single group as a plain list (call only when allowed)."""
    out = []
    for g in groups or []:
        for f in (g.get('filters') or []):
            out.append({'key': f.get('key', ''), 'value': f.get('value', '')})
    return out


CONVERT_TO_SIMPLE_REFUSED = (
    "Simple mode means every filter must match: no OR and no NOT. Switching now "
    "would change which containers are tracked and could apply your rules to "
    "workloads you did not intend.\n\n"
    "To switch, first remove the extra groups and clear the NOT boxes so one "
    "group with plain filters is left.")


def can_convert_groups_to_simple(groups: list) -> Tuple[bool, Optional[str]]:
    """Whether groups can become a plain list without changing what is tracked.

    Allowed for no groups, or exactly one group without a negated filter.

    Returns:
        (ok, reason) where reason is None when ok, else the refusal text.
    """
    groups = groups or []
    if not groups:
        return True, None
    if len(groups) == 1 and not any(f.get('negated') for f in (groups[0].get('filters') or [])):
        return True, None
    return False, CONVERT_TO_SIMPLE_REFUSED


def validate_association_name(name: str) -> Optional[str]:
    """Return an error string if the association name is invalid, else None.

    Enforces the AWS pattern ^[a-zA-Z0-9-]+$ and length 1..128 (R6.3).
    """
    if not name:
        return "Name is required."
    if len(name) > NAME_MAX:
        return f"Name must be at most {NAME_MAX} characters."
    if not _NAME_RE.match(name):
        return "Name may contain only letters, numbers, and hyphens (a-z A-Z 0-9 -)."
    return None


def validate_description(description: str) -> Optional[str]:
    """Return an error string if the description is too long, else None (R9.1)."""
    if description and len(description) > DESCRIPTION_MAX:
        return f"Description must be at most {DESCRIPTION_MAX} characters."
    return None


def validate_account_id(account_id: str) -> Optional[str]:
    """Return an error string if the account id is not 12 digits, else None (R9.3)."""
    if not account_id or not _ACCOUNT_RE.match(account_id.strip()):
        return "Enter a valid 12-digit AWS account ID."
    return None


def validate_tags(tags: dict) -> Optional[str]:
    """Return an error string if any tag violates AWS constraints, else None (R9.2).

    Constraints: key 1..128 chars, value 0..256 chars, no 'aws:' reserved
    prefix on keys. (Keys are already unique by virtue of being dict keys.)
    """
    for key, value in (tags or {}).items():
        if not key or len(key) < 1 or len(key) > TAG_KEY_MAX:
            return f"Tag key '{key}' must be 1-{TAG_KEY_MAX} characters."
        if key.lower().startswith('aws:'):
            return f"Tag key '{key}' may not use the reserved 'aws:' prefix."
        if value is not None and len(value) > TAG_VALUE_MAX:
            return f"Tag value for '{key}' must be at most {TAG_VALUE_MAX} characters."
    return None


def preflight_validate(state: dict, existing_names=None) -> dict:
    """Validate an add/edit state before Review; return blocking errors + warnings.

    Blocking errors (R6.3, R7a.1, R9): missing/invalid name (create only),
    zero monitoring configurations, a config without a cluster, an over-long
    description, invalid tags, and (when sharing is enabled) an invalid account
    id. Non-blocking warnings (R7.7, R7a.2, R7a.3, R7a.4): name collision,
    cluster ARN wrong type/region/account (manual entry), and duplicate cluster
    across configurations.

    Args:
        state: The add/edit state dict.
        existing_names: Iterable of association names already present in the
            account/Region (for the create-time collision warning). Optional.

    Returns:
        {'errors': [str, ...], 'warnings': [str, ...]}. Empty 'errors' means the
        state may proceed to Review.
    """
    errors = []
    warnings = []
    mode = state.get('mode', 'create')
    ctype = state.get('type', '')

    # Name (immutable on edit, so only validated on create).
    if mode == 'create':
        name_err = validate_association_name(state.get('name', ''))
        if name_err:
            errors.append(name_err)
        elif existing_names and state.get('name') in set(existing_names):
            warnings.append(
                f"An association named '{state['name']}' already exists in this "
                f"account/Region. Names must be unique; AWS will reject a duplicate.")

    # Description.
    desc_err = validate_description(state.get('description', ''))
    if desc_err:
        errors.append(desc_err)

    # Tags.
    tag_err = validate_tags(state.get('tags', {}))
    if tag_err:
        errors.append(tag_err)

    # Sharing.
    share = state.get('share') or {}
    if share.get('enabled'):
        acct_err = validate_account_id(share.get('account_id', ''))
        if acct_err:
            errors.append(acct_err)

    # Monitoring configurations.
    monitoring = state.get('monitoring') or []
    if len(monitoring) == 0:
        errors.append("Add at least one monitoring configuration (a cluster).")
    if len(monitoring) > MAX_MONITORING_CONFIGS:
        errors.append(f"An association may have at most {MAX_MONITORING_CONFIGS} "
                      f"monitoring configurations.")

    seen_configs = {}   # full config signature -> [config indices]
    target_region = state.get('region')
    target_account = None  # account is not always known client-side; only warn on ARN mismatch pairs
    for idx, cfg in enumerate(monitoring, start=1):
        cluster_arn = (cfg.get('cluster_arn') or '').strip()
        if not cluster_arn:
            errors.append(f"Configuration {idx} has no cluster selected.")
            continue
        # Track truly-identical configurations (same cluster AND same filters).
        # Two configs on the same cluster with DIFFERENT filters are the intended
        # AZ-OR pattern and are NOT redundant, so we key on the full signature.
        seen_configs.setdefault(_config_signature(cfg), []).append(idx)
        # Shape/type/region warnings for cluster ARNs (R7a.3, R7a.4).
        if not looks_like_cluster_arn(cluster_arn, ctype):
            warnings.append(
                f"Configuration {idx}: '{cluster_arn}' does not look like an "
                f"{ctype} cluster ARN.")
        else:
            c_region = arn_region(cluster_arn)
            if target_region and c_region and c_region != target_region:
                warnings.append(
                    f"Configuration {idx}: cluster Region '{c_region}' differs from "
                    f"the association Region '{target_region}'. All cluster ARNs must "
                    f"be in the same Region and account as the association.")

        if cfg.get('mode') == 'groups':
            has_filters = _validate_groups_config(idx, cfg, errors, warnings)
        else:
            has_filters = _validate_simple_filters(idx, cfg, errors, warnings)

        # Fargate / no-instances signal (ECS only): the config has attribute
        # filters, but attribute discovery ran successfully and found nothing on
        # this cluster. AWS attribute filters only match EC2 launch-type container
        # instances; Fargate tasks have no container instance attributes and are
        # never filtered. With no registered instances, the filters match nothing
        # right now. Non-blocking (the cluster may gain EC2 instances later), so
        # this is a warning, not an error. Only fires when discovery succeeded and
        # was empty (see _no_discovered_attrs) so a manual ARN or a failed
        # discovery never triggers it. Applies to both modes.
        if (ctype == 'ECS' and has_filters and cfg.get('_no_discovered_attrs')):
            warnings.append(
                f"Configuration {idx} has attribute filters, but this cluster has "
                f"no registered EC2 container instances right now, so the filters "
                f"won't match anything at the moment. Attribute filters only match "
                f"EC2 launch-type container instances \u2014 Fargate tasks have no "
                f"attributes and are never filtered. To collect IPs from Fargate "
                f"tasks, use a configuration with no attribute filters.")

    for sig, idxs in seen_configs.items():
        if len(idxs) > 1:
            cluster = sig.split(" || ")[0]
            cluster_name = cluster.split('/')[-1] if '/' in cluster else cluster
            warnings.append(
                f"Configurations {', '.join(str(i) for i in idxs)} are identical "
                f"(same cluster '{cluster_name}' and same filters); the duplicate is "
                f"redundant. Two configurations on the same cluster are only useful "
                f"when their filters differ (for example, a different AZ).")

    return {'errors': errors, 'warnings': warnings}


def _validate_groups_config(idx: int, cfg: dict, errors: list, warnings: list) -> bool:
    """Validate one groups-mode configuration; return True if it has a valid filter.

    Errors name their location ("Configuration 2, Group 1, filter 3: ...").
    """
    groups = cfg.get('groups') or []
    has_filters = False
    if not groups:
        errors.append(f"Configuration {idx}: add at least one group, or switch the "
                      f"configuration to Simple mode.")
    if len(groups) > MAX_FILTER_GROUPS:
        errors.append(f"Configuration {idx}: at most {MAX_FILTER_GROUPS} groups are "
                      f"allowed ({len(groups)} given).")
    for g_idx, group in enumerate(groups, start=1):
        g_loc = f"Configuration {idx}, Group {g_idx}"
        filters = group.get('filters') or []
        if not filters:
            errors.append(f"{g_loc}: add at least one filter or remove the group.")
        if len(filters) > MAX_FILTERS_PER_GROUP:
            errors.append(f"{g_loc}: at most {MAX_FILTERS_PER_GROUP} filters are "
                          f"allowed in a group ({len(filters)} given).")
        key_values = {}   # key -> set of values (non-negated, no wildcard)
        for f_idx, f in enumerate(filters, start=1):
            loc = f"{g_loc}, filter {f_idx}"
            key = f.get('key') or ''
            value = f.get('value') or ''
            key_err = validate_filter_key(key)
            value_err = validate_filter_value(value)
            if key_err:
                errors.append(f"{loc}: {key_err}")
            if value_err:
                errors.append(f"{loc}: {value_err}")
            if not key_err and not value_err:
                has_filters = True
                if not f.get('negated') and count_unescaped_wildcards(value) == 0:
                    key_values.setdefault(key, set()).add(value)
        # Same key with two exact values in one group = an impossible AND.
        for key, values in key_values.items():
            if len(values) > 1:
                vals = ", ".join(sorted(values))
                warnings.append(
                    f"{g_loc} filters on '{key}' with multiple values ({vals}). "
                    f"Filters within a group are combined with AND, so a container "
                    f"can't match more than one value for the same key \u2014 this group "
                    f"matches nothing. To match ANY of these values, put each in its "
                    f"own group (groups are combined with OR).")
    return has_filters


def _validate_simple_filters(idx: int, cfg: dict, errors: list, warnings: list) -> bool:
    """Validate one simple-mode configuration (unchanged rules); True if it has a filter."""
    # Every attribute filter must have a non-empty Key AND Value: the AWS
    # ContainerAttribute model requires both (pattern \\S+). Catch it here
    # rather than letting AWS reject the request.
    key_values = {}   # key -> set of values (for same-key AND detection)
    for f in cfg.get('filters', []):
        key = (f.get('key') or '').strip()
        value = (f.get('value') or '').strip()
        if key and not value:
            errors.append(
                f"Configuration {idx}: attribute filter '{key}' needs a value "
                f"(both key and value are required).")
        elif value and not key:
            errors.append(
                f"Configuration {idx}: an attribute filter has a value but no key "
                f"(both key and value are required).")
        elif key and value:
            key_values.setdefault(key, set()).add(value)

    # Same key with multiple values in ONE configuration = an impossible AND
    # (a container can't have two different values for one attribute), so it
    # matches nothing. Warn and point to the OR-across-configs pattern (R8.9).
    for key, values in key_values.items():
        if len(values) > 1:
            vals = ", ".join(sorted(values))
            warnings.append(
                f"Configuration {idx} filters on '{key}' with multiple values "
                f"({vals}) in the same configuration. Filters within a "
                f"configuration are combined with AND, so a container can't match "
                f"more than one value for the same key \u2014 this matches nothing. "
                f"To match ANY of these values, put each in its own configuration "
                f"(configurations are combined with OR).")
    return bool(key_values)


# ===========================================================================
# Review-screen formatting (pure; no AWS calls)
# ===========================================================================

def format_create_summary_lines(state: dict) -> list:
    """Return human-readable summary lines for a create Review (R10.2)."""
    lines = []
    lines.append(f"Region:  {state.get('region', '')}")
    lines.append(f"Type:    {state.get('type', '')}")
    lines.append(f"Name:    {state.get('name', '')}")
    monitoring = state.get('monitoring', [])
    if len(monitoring) > 1:
        lines.append("Configurations (a container matches if it matches ANY configuration \u2014 OR):")
    else:
        lines.append("Configurations:")
    for i, cfg in enumerate(monitoring, start=1):
        if i > 1:
            lines.append("   \u2014 OR \u2014")
        if cfg.get('mode') == 'groups':
            groups = cfg.get('groups') or []
            or_note = ("  (matches if ANY group matches \u2014 OR)" if len(groups) > 1 else "")
            lines.append(f"   Configuration {i}: {cfg.get('cluster_arn', '(no cluster)')}{or_note}")
            for g_idx, g in enumerate(groups, start=1):
                if g_idx > 1:
                    lines.append("       --or--")
                lines.append(f"       Group {g_idx}: {format_group(g)}")
            if not groups:
                lines.append("       (no attribute filters)")
            continue
        filters = cfg.get('filters', [])
        # Only call out AND when a configuration actually has 2+ filters.
        and_note = "  (must match ALL of the following \u2014 AND)" if len(filters) > 1 else ""
        lines.append(f"   Configuration {i}: {cfg.get('cluster_arn', '(no cluster)')}{and_note}")
        for f in filters:
            lines.append(f"       {f['key']} = {f['value']}")
        if not filters:
            lines.append("       (no attribute filters)")
    desc = (state.get('description') or '').strip()
    lines.append(f"Description: {desc if desc else '(none)'}")
    tags = state.get('tags') or {}
    if tags:
        lines.append("Tags: " + ", ".join(f"{k}={v}" for k, v in tags.items()))
    else:
        lines.append("Tags: (none)")
    share = state.get('share') or {}
    if share.get('enabled'):
        lines.append(f"Sharing: share with {share.get('account_id', '')}")
    else:
        lines.append("Sharing: not shared")
    return lines


def format_monitoring_lines(monitoring: list, hide_filters: bool = False) -> list:
    """Render monitoring configurations as read-only display lines.

    Each configuration shows its cluster ARN and its filters (indented). Filters
    within a configuration are AND'd; a '--or--' separator is inserted between
    configurations to make the OR-across-configurations semantics explicit. A
    groups-mode configuration lists 'Group N: a=b AND NOT c=d' lines with an
    indented '--or--' between groups.

    Args:
        monitoring: list of {'cluster_arn', 'mode', 'filters', 'groups'}.
        hide_filters: When True (the association is blocked, for example the
            SDK is too old to read its filter groups), each configuration shows
            only its cluster and a "filters not shown" line, so a group-based
            association is never shown as having no filters.

    Returns:
        List of text lines.
    """
    lines = []
    for i, cfg in enumerate(monitoring or []):
        if i > 0:
            lines.append("    --or--")
        lines.append(cfg.get('cluster_arn', '(no cluster)'))
        if hide_filters:
            lines.append("    filters not shown (SDK too old to read filter groups)")
            continue
        if cfg.get('mode') == 'groups':
            groups = cfg.get('groups') or []
            for g_idx, g in enumerate(groups, start=1):
                if g_idx > 1:
                    lines.append("      --or--")
                lines.append(f"    Group {g_idx}: {format_group(g)}")
            if not groups:
                lines.append("    (no attribute filters)")
            continue
        filters = cfg.get('filters', [])
        if filters:
            for f in filters:
                lines.append(f"    {f.get('key')} = {f.get('value')}")
        else:
            lines.append("    (no attribute filters)")
    return lines


def _pretty_config_signature(sig: str) -> str:
    """Render a config signature ('arn || filters') as 'cluster (filters)'."""
    cluster, _, filters = sig.partition(" || ")
    name = cluster.split('/')[-1] if '/' in cluster else cluster
    return f"{name} ({filters})"


def format_diff_lines(diff: dict) -> list:
    """Return human-readable 'what will change' lines for an edit Review (R10.3).

    Returns ['(no changes)'] when the diff is empty.
    """
    if not diff:
        return ["(no changes)"]
    lines = []
    if 'description' in diff:
        old, new = diff['description']
        lines.append(f"Description:  \"{old}\" \u2192 \"{new}\"")
    for sig in diff.get('configs_added', []):
        lines.append(f"+ Configuration: {_pretty_config_signature(sig)}")
    for sig in diff.get('configs_removed', []):
        lines.append(f"\u2212 Configuration: {_pretty_config_signature(sig)}")
    for change in diff.get('configs_changed', []):
        cluster = change.get('cluster_arn', '')
        name = cluster.split('/')[-1] if '/' in cluster else cluster
        lines.append(f"~ Configuration {name}")
        for detail in change.get('details', []):
            lines.append(f"    {detail}")
    for k, v in diff.get('tags_added', []):
        lines.append(f"+ Tag {k}={v}")
    for k in diff.get('tags_removed', []):
        lines.append(f"\u2212 Tag {k}")
    for k, old, new in diff.get('tags_changed', []):
        lines.append(f"~ Tag {k}: {old} \u2192 {new}")
    if 'share' in diff:
        old, new = diff['share']
        lines.append(f"Sharing:  {old} \u2192 {new}")
    return lines


def shared_cell_text(owned: bool, ram_available: bool, principals=None) -> str:
    """Text for the landing table's "Shared with" cell.

    The value depends on both ownership and where the sharing data comes from:

    - RAM perms unavailable -> blank (we can't report sharing at all).
    - Not owned (the association is owned by another account and shared INTO
      this one) -> "Shared from another account". RAM only reports shares THIS
      account owns, so `principals` is empty for a shared-in row; reporting
      "Not shared" there would be misleading, since it clearly IS shared.
    - Owned -> the principal account id(s) it is shared with, or "Not shared"
      when there are none.

    Args:
        owned: Whether the current account owns the association.
        ram_available: Whether RAM sharing data could be read.
        principals: Account ids the association is shared with (owner's view).

    Returns:
        The cell text.
    """
    if not ram_available:
        return ''
    if not owned:
        return 'Shared from another account'
    principals = principals or []
    if not principals:
        return 'Not shared'
    if len(principals) == 1:
        return principals[0]
    return f"{principals[0]}  +{len(principals) - 1} more"
