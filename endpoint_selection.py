# SPDX-License-Identifier: GPL-3.0-or-later
"""Which allowed ports one endpoint check uses, and how its saved batch stays bound to them.

A selection can only narrow the operator's grant: it becomes a Network holding just
the chosen ports, so admission, planning, scheduling and the socket boundary all
apply the same smaller grid. A batch narrower than the grant records both lists in
its own immutable batch_stored event, written in the batch's transaction. This needs
no store upgrade. A batch without that record always means every allowed port, so
missing evidence is never read as a deliberate selection.
"""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import replace
from ipaddress import ip_network
import json
import re
import sqlite3

from .config import Limits, MAX_TCP_ENDPOINT_PORTS, MAX_UDP_ENDPOINT_PORTS, NAME_PATTERN, Network, PortSelection
from .errors import BoundsError, RequestError
from .storage import Store, encode, response_json

Methods = tuple[tuple[str, int], ...]
CEILINGS = {'tcp_ports': MAX_TCP_ENDPOINT_PORTS, 'udp_ports': MAX_UDP_ENDPOINT_PORTS}
OPTIONS = {'--tcp-ports': 'tcp_ports', '--udp-ports': 'udp_ports', '--group': 'group'}
PLAN_OPTION = '--plan-only'
RECORD = 'endpoint_selection'
PORT_TEXT = r'[1-9][0-9]{0,4}(?:,[1-9][0-9]{0,4})*'


def narrow(network: Network, methods: Methods) -> Network:
    """Keep only these ports of the current grant; refuse any that it does not allow."""
    chosen = set(methods)
    if not chosen or not chosen <= set(network.endpoint_methods):
        raise RequestError('network.endpoints.tcp_ports/udp_ports: selected ports are outside current port policy')
    return replace(network, endpoint_ports=tuple(port for port in network.endpoint_ports if ('tcp', port) in chosen),
                   endpoint_udp_ports=tuple(port for port in network.endpoint_udp_ports if ('udp', port) in chosen),
                   endpoint_defaults=None, endpoint_groups=())


def shown(network: Network) -> dict[str, list[int]]:
    return {'tcp': list(network.endpoint_ports), 'udp': list(network.endpoint_udp_ports)}


def with_ports(result: dict, network: Network, maximum: int) -> dict:
    """Add the ports to a saved batch's answer, unless only they would break the byte limit.

    A limit that was enough to recover or continue a batch must stay enough.
    """
    full = {**result, 'selected_ports': shown(network)}
    try:
        response_json(full, maximum)
    except BoundsError:
        return result
    return full


def requested(network: Network, params: dict) -> Network:
    """Resolve one new check. Only an omitted selection uses the operator's defaults."""
    listed = {key: _ports(key, params[key]) for key in CEILINGS if key in params}
    if 'group' in params:
        if listed:
            raise RequestError('group: select a group OR tcp_ports/udp_ports, not both')
        return _allowed(network, _group(network, params['group']), 'group ')
    if listed:
        return _allowed(network, PortSelection(**listed), '')
    if network.endpoint_defaults is not None:
        return _allowed(network, network.endpoint_defaults, 'network.endpoints.defaults.')
    return narrow(network, network.endpoint_methods)


def _ports(key: str, value: object) -> tuple[int, ...]:
    if type(value) is not list or not 1 <= len(value) <= CEILINGS[key]:
        raise RequestError(f'{key}: list of 1..{CEILINGS[key]} ports required; omit {key} to leave that protocol out')
    if any(type(port) is not int or not 1 <= port <= 65535 for port in value) or len(set(value)) != len(value):
        raise RequestError(f'{key}: distinct integer ports in 1..65535 required')
    return tuple(value)


def _group(network: Network, name: object) -> PortSelection:
    if isinstance(name, str) and re.fullmatch(NAME_PATTERN, name) is not None:
        for group in network.endpoint_groups:
            if group.name == name:
                return group.ports
    raise RequestError('group: select one group configured for this network; '
                       'status lists them in configured_scopes endpoint_groups')


def _allowed(network: Network, ports: PortSelection, label: str) -> Network:
    """Name the field that reaches outside the grant, never the port."""
    for key, chosen, allowed, setting in (
            ('tcp_ports', ports.tcp_ports, network.endpoint_ports, 'endpoint_ports'),
            ('udp_ports', ports.udp_ports, network.endpoint_udp_ports, 'endpoint_udp_ports')):
        if not set(chosen) <= set(allowed):
            raise RequestError(f'{label}{key}: every port must be allowed for this network and protocol; '
                               f'status lists allowed ports in configured_scopes {setting}')
    return narrow(network, ports.methods)


def from_text(options: dict[str, list[str] | None]) -> dict:
    """Turn CLI/slash text into tool arguments. A repeated option is refused, not last-wins."""
    params: dict = {}
    for key, values in options.items():
        if values is None:
            continue
        if len(values) != 1:
            raise RequestError(f'{key}: give this option once')
        if key not in CEILINGS:
            params[key] = values[0]
        elif re.fullmatch(PORT_TEXT, values[0]) is None:
            raise RequestError(f'{key}: comma-separated port numbers without spaces required, for example 22,2222')
        else:
            params[key] = [int(port) for port in values[0].split(',')]
    return params


def from_words(words: Iterable[str]) -> dict | None:
    """Parse the CLI's selection options from a slash command; None means invalid syntax."""
    options: dict[str, list[str] | None] = {}
    plan: dict = {}
    remaining = iter(words)
    for word in remaining:
        if word == PLAN_OPTION:
            plan = {'plan_only': True}
            continue
        key, value = OPTIONS.get(word), next(remaining, None)
        if key is None or value is None:
            return None
        options[key] = [*(options.get(key) or []), value]
    return {**from_text(options), **plan}


def recorded(allowed: Network, selected: Network) -> dict:
    """Event details binding a narrower batch to its ports and the grant it came from."""
    if selected.endpoint_methods == allowed.endpoint_methods:
        return {}
    return {RECORD: {'allowed': shown(allowed), 'selected': shown(selected)}}


def saved(store: Store, batch: sqlite3.Row, allowed: Network) -> Methods | None:
    """Ports saved with an original batch; None means every allowed port.

    Rebuild the complete event from current policy and compare its exact text. Any
    changed grant, edited list, count or completion, or second event, is refused.
    """
    rows = store.connection.execute(
        "SELECT details_json FROM audit_events WHERE batch_id=? AND action='batch_stored' LIMIT 2",
        (batch['id'],)).fetchall()
    texts = [row['details_json'] for row in rows]
    if not any(isinstance(text, str) and RECORD in text for text in texts):
        return None
    try:
        if len(texts) == 1 and len(texts[0]) <= Limits().output_bytes:
            ports = json.loads(texts[0])[RECORD]['selected']
            network = narrow(allowed, PortSelection(tuple(ports['tcp']), tuple(ports['udp'])).methods)
            count = ip_network(network.cidr).num_addresses * len(network.endpoint_methods)
            if texts[0] == encode({'completion': batch['completion'], 'probe_count': count,
                                   **recorded(allowed, network)}):
                return network.endpoint_methods
    except (KeyError, TypeError, ValueError, RecursionError):
        pass  # Malformed records and ports that are no longer allowed get one answer.
    raise RequestError('endpoint policy: saved port selection must match its original record and the network, '
                       'CIDR and allowed ports now in policy; retain history')
