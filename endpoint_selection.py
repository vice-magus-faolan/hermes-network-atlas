# SPDX-License-Identifier: GPL-3.0-or-later
"""Which ports one endpoint check uses, and which ports a saved batch used.

A new check must stay inside today's grant. Its ports become a Network holding just
those ports, so planning, scheduling and the socket boundary all apply the same grid.
A saved batch keeps the ports in its own evidence, whatever the policy says today:
its immutable batch_stored event must describe exactly that evidence. Reading them
back is not permission to contact them; continuation checks that separately.
"""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import replace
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
PROBE_NAME = r'(tcp|udp)_([1-9][0-9]{0,4})_[0-9]{1,3}'


def only(network: Network, methods: Methods) -> Network:
    """This network with exactly these ports. Callers decide separately whether they are allowed."""
    return replace(network, endpoint_ports=tuple(sorted(port for protocol, port in methods if protocol == 'tcp')),
                   endpoint_udp_ports=tuple(sorted(port for protocol, port in methods if protocol == 'udp')),
                   endpoint_choose_tcp_ports=False, endpoint_choose_udp_ports=False,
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
    """Resolve one new check. An omitted selection uses configured ports, never every possible port."""
    listed = {key: _ports(key, params[key]) for key in CEILINGS if key in params}
    if 'group' in params:
        if listed:
            raise RequestError('group: select a group OR tcp_ports/udp_ports, not both')
        return _allowed(network, _group(network, params['group']), 'group ')
    if listed:
        return _allowed(network, PortSelection(**listed), '')
    if network.endpoint_defaults is not None:
        return _allowed(network, network.endpoint_defaults, 'network.endpoints.defaults.')
    if not network.endpoint_methods:
        raise RequestError('tcp_ports/udp_ports: name the ports to check; this network configures no ports '
                           'for a check that names none')
    return only(network, network.endpoint_methods)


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
    for key, protocol, chosen, setting in (
            ('tcp_ports', 'tcp', ports.tcp_ports, 'endpoint_ports'),
            ('udp_ports', 'udp', ports.udp_ports, 'endpoint_udp_ports')):
        if not all(network.endpoint_allows(protocol, port) for port in chosen):
            raise RequestError(f'{label}{key}: every port must be allowed for this network and protocol, and some '
                               f'are always excluded; status shows configured_scopes {setting} and '
                               f'endpoint_choose_{key}')
    return only(network, ports.methods)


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


def saved(store: Store, batch: sqlite3.Row) -> Methods:
    """Ports an original batch used, proved by its own records and never by today's policy.

    The immutable event, written with the batch, counts the evidence and since this
    feature also lists the ports. Missing or altered evidence therefore refuses; it is
    never read as a smaller check. Batches from before the list still have the count.
    Callers then require the complete address grid for these ports.
    """
    names = [row[0] for row in store.connection.execute(
        'SELECT probe_name FROM probes WHERE batch_id=? LIMIT ?', (batch['id'], Limits().observations + 1))]
    events = [row[0] for row in store.connection.execute(
        "SELECT details_json FROM audit_events WHERE batch_id=? AND action='batch_stored' LIMIT 2", (batch['id'],))]
    parts = [re.fullmatch(PROBE_NAME, name) if isinstance(name, str) else None for name in names]
    methods = tuple(sorted({(part[1], int(part[2])) for part in parts if part is not None}))
    if methods and None not in parts:
        counted = {'completion': batch['completion'], 'probe_count': len(names)}
        listed = {protocol: [port for name, port in methods if name == protocol] for protocol in ('tcp', 'udp')}
        if events in ([encode({**counted, RECORD: listed})], [encode(counted)]):
            return methods
    raise RequestError('endpoint evidence: saved results and their original record must agree; '
                       'retain history and start a new check if needed')
